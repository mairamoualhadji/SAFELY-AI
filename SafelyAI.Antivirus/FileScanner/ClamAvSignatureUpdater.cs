using System.Diagnostics;
using System.Text;

namespace SafelyAI.Antivirus.FileScanner;

public sealed record ClamAvUpdateResult(bool Available, bool Updated, string Message);

/// <summary>Refreshes the official ClamAV signatures into a per-user writable directory.</summary>
public sealed class ClamAvSignatureUpdater
{
    private static readonly SemaphoreSlim UpdateLock = new(1, 1);
    private static readonly TimeSpan UpdateInterval = TimeSpan.FromHours(6);
    private static readonly TimeSpan UpdateTimeout = TimeSpan.FromMinutes(30);
    private const int MaxOutputCharacters = 6_000;

    public async Task<ClamAvUpdateResult> UpdateIfDueAsync(CancellationToken cancellationToken = default)
    {
        var scanner = ClamAvScanEngine.FindInstalledScanner();
        if (scanner is null)
            return new(false, false, "FreshClam est indisponible; aucune mise à jour de signatures n’a été effectuée.");

        var executableDirectory = Path.GetDirectoryName(scanner);
        if (string.IsNullOrWhiteSpace(executableDirectory))
            return new(false, false, "Le chemin de ClamAV est invalide; aucune mise à jour de signatures n’a été effectuée.");

        var freshclam = Path.Combine(executableDirectory, "freshclam.exe");
        if (!File.Exists(freshclam))
            return new(false, false, "FreshClam est indisponible; aucune mise à jour de signatures n’a été effectuée.");

        var repositoryDownloads = Path.Combine("artifacts", "downloads") + Path.DirectorySeparatorChar;
        var isRepositoryPackage = executableDirectory.Contains(repositoryDownloads, StringComparison.OrdinalIgnoreCase);
        var dataRoot = isRepositoryPackage
            ? executableDirectory
            : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SafelyAI", "ClamAV");
        var databaseDirectory = Path.Combine(dataRoot, "database");
        var configPath = Path.Combine(dataRoot, "freshclam.conf");
        Directory.CreateDirectory(databaseDirectory);
        await UpdateLock.WaitAsync(cancellationToken);
        FileStream? updateLease = null;
        try
        {
            try
            {
                updateLease = new FileStream(Path.Combine(dataRoot, "freshclam.update.lock"), FileMode.OpenOrCreate,
                    FileAccess.ReadWrite, FileShare.None);
            }
            catch (IOException)
            {
                return new(true, false, "Une mise à jour FreshClam est déjà en cours dans une autre instance.");
            }
            var newestDatabase = Directory.EnumerateFiles(databaseDirectory, "*.cvd", SearchOption.TopDirectoryOnly)
                .Concat(Directory.EnumerateFiles(databaseDirectory, "*.cld", SearchOption.TopDirectoryOnly))
                .Select(File.GetLastWriteTimeUtc)
                .DefaultIfEmpty(DateTime.MinValue)
                .Max();
            if (DateTime.UtcNow - newestDatabase < UpdateInterval)
                return new(true, false, "Base ClamAV locale présente et vérifiée au cours des dernières 6 heures.");

            var escapedDatabaseDirectory = databaseDirectory.Replace("\\", "\\\\", StringComparison.Ordinal);
            var config = $"DatabaseDirectory \"{escapedDatabaseDirectory}\"{Environment.NewLine}"
                + $"DatabaseMirror database.clamav.net{Environment.NewLine}"
                + $"ConnectTimeout 30{Environment.NewLine}ReceiveTimeout 60{Environment.NewLine}"
                + $"LogTime yes{Environment.NewLine}";
            await File.WriteAllTextAsync(configPath, config, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false), cancellationToken);

            var startInfo = new ProcessStartInfo(freshclam)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                WorkingDirectory = executableDirectory
            };
            startInfo.ArgumentList.Add($"--config-file={configPath}");
            startInfo.ArgumentList.Add("--quiet");

            using var process = Process.Start(startInfo);
            if (process is null) return new(true, false, "Windows n’a pas pu démarrer FreshClam.");

            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(UpdateTimeout);
            var outputTask = ReadBoundedAsync(process.StandardOutput, timeout.Token);
            var errorTask = ReadBoundedAsync(process.StandardError, timeout.Token);
            try
            {
                await process.WaitForExitAsync(timeout.Token);
                var output = await outputTask;
                var error = await errorTask;
                var message = string.IsNullOrWhiteSpace(error) ? output : $"{output} {error}";
                if (process.ExitCode == 0)
                    return new(true, true, "Signatures ClamAV actualisées. " + message.Trim());

                return new(true, false, $"Échec de FreshClam (code {process.ExitCode}); l’ancienne base est conservée. {message.Trim()}");
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                try { if (!process.HasExited) process.Kill(entireProcessTree: true); }
                catch (InvalidOperationException) { }
                catch (System.ComponentModel.Win32Exception) { }
                return new(true, false, "FreshClam a dépassé le délai de 30 minutes; l’ancienne base est conservée.");
            }
        }
        finally
        {
            if (updateLease is not null) await updateLease.DisposeAsync();
            UpdateLock.Release();
        }
    }

    private static async Task<string> ReadBoundedAsync(StreamReader reader, CancellationToken cancellationToken)
    {
        var builder = new StringBuilder();
        var buffer = new char[1024];
        int count;
        while ((count = await reader.ReadAsync(buffer.AsMemory(), cancellationToken)) > 0)
        {
            if (builder.Length < MaxOutputCharacters)
                builder.Append(buffer, 0, Math.Min(count, MaxOutputCharacters - builder.Length));
        }
        return builder.ToString();
    }
}
