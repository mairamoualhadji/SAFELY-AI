using System.Diagnostics;
using System.Globalization;
using System.Text;

namespace SafelyAI.Antivirus.FileScanner;

public sealed record ClamAvDetection(string Path, string SignatureName);
public sealed record ClamAvScanResult(
    bool Available,
    bool Completed,
    IReadOnlyList<ClamAvDetection> Detections,
    string Message);

/// <summary>Optional second-opinion scanner using a local or installed ClamAV CLI.</summary>
public sealed class ClamAvScanEngine
{
    private const int MaxReportedDetections = 10_000;
    private const int MaxDiagnosticCharacters = 8_000;
    private static readonly TimeSpan ScanTimeout = TimeSpan.FromHours(4);

    public static string? FindInstalledScanner()
    {
        if (!OperatingSystem.IsWindows()) return null;

        var appLocal = Path.Combine(AppContext.BaseDirectory, "ClamAV", "clamscan.exe");
        if (File.Exists(appLocal)) return appLocal;

        foreach (var programFiles in new[]
                 {
                     Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                     Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86)
                 }.Where(path => !string.IsNullOrWhiteSpace(path)).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            var candidate = Path.Combine(programFiles, "ClamAV", "clamscan.exe");
            if (File.Exists(candidate)) return candidate;
        }

        foreach (var start in new[] { AppContext.BaseDirectory, Environment.CurrentDirectory }
                     .Where(path => !string.IsNullOrWhiteSpace(path))
                     .Distinct(StringComparer.OrdinalIgnoreCase))
        {
            for (var directory = new DirectoryInfo(start); directory is not null; directory = directory.Parent)
            {
                if (!File.Exists(Path.Combine(directory.FullName, "SafelyAI.sln"))) continue;

                var downloads = Path.Combine(directory.FullName, "artifacts", "downloads");
                if (!Directory.Exists(downloads)) break;

                foreach (var extractedPackage in Directory.EnumerateDirectories(downloads, "clamav-*.win.x64", SearchOption.TopDirectoryOnly))
                {
                    var packageName = Path.GetFileName(extractedPackage);
                    var nestedPackage = Path.Combine(extractedPackage, packageName, "clamscan.exe");
                    if (File.Exists(nestedPackage)) return nestedPackage;

                    var directPackage = Path.Combine(extractedPackage, "clamscan.exe");
                    if (File.Exists(directPackage)) return directPackage;
                }

                break;
            }
        }

        return null;
    }

    public async Task<ClamAvScanResult> ScanAsync(IEnumerable<string> roots, CancellationToken cancellationToken = default)
    {
        var executable = FindInstalledScanner();
        if (executable is null)
            return new(false, false, [], "ClamAV n’a pas été trouvé dans l’installation ou les dossiers locaux; le scan SAFELY AI seul a été utilisé.");

        var databaseDirectory = FindSignatureDatabase(executable);
        if (databaseDirectory is null)
            return new(true, false, [], "ClamAV est présent, mais sa base de signatures (.cvd/.cld) manque. Le scan local SAFELY AI a été conservé; FreshClam doit d’abord télécharger la base.");

        var paths = roots.Where(path => !string.IsNullOrWhiteSpace(path))
            .Select(Path.GetFullPath).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        if (paths.Length == 0)
            return new(true, false, [], "ClamAV n’a reçu aucun chemin valide à analyser.");

        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
        var outputEncoding = Encoding.GetEncoding(CultureInfo.CurrentCulture.TextInfo.OEMCodePage);
        var startInfo = new ProcessStartInfo(executable)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = outputEncoding,
            StandardErrorEncoding = outputEncoding,
            WorkingDirectory = Path.GetDirectoryName(executable)!
        };
        startInfo.ArgumentList.Add("--infected");
        startInfo.ArgumentList.Add("--no-summary");
        startInfo.ArgumentList.Add("--recursive");
        startInfo.ArgumentList.Add("--cross-fs=no");
        startInfo.ArgumentList.Add("--max-filesize=256M");
        startInfo.ArgumentList.Add("--max-scansize=512M");
        startInfo.ArgumentList.Add("--max-recursion=12");
        startInfo.ArgumentList.Add($"--database={databaseDirectory}");
        startInfo.ArgumentList.Add("--max-files=100000");
        foreach (var path in paths) startInfo.ArgumentList.Add(path);

        using var process = Process.Start(startInfo);
        if (process is null)
            return new(true, false, [], "Windows n’a pas pu démarrer le scanner ClamAV.");

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(ScanTimeout);
        var detections = new List<ClamAvDetection>();
        var outputTask = ReadDetectionsAsync(process.StandardOutput, detections, timeout.Token);
        var errorTask = process.StandardError.ReadToEndAsync(timeout.Token);
        try
        {
            await process.WaitForExitAsync(timeout.Token);
            var tooManyDetections = await outputTask;
            var diagnostics = await errorTask;
            if (tooManyDetections)
                return new(true, false, detections, "ClamAV a dépassé la limite d’affichage de détections; ce scan est incomplet.");
            var hasWarnings = diagnostics.Contains("WARNING", StringComparison.OrdinalIgnoreCase)
                || diagnostics.Contains("ERROR", StringComparison.OrdinalIgnoreCase);
            if (process.ExitCode == 0)
                return hasWarnings
                    ? new(true, false, detections, "ClamAV a terminé avec des avertissements; le résultat peut être incomplet. SAFELY AI n’a pas vérifié l’âge de la base de signatures ClamAV.")
                    : new(true, true, detections, $"ClamAV a terminé; {detections.Count:N0} détection(s). Les limites ClamAV peuvent exclure certains fichiers; l’âge de la base de signatures n’a pas été vérifié par SAFELY AI.");
            if (process.ExitCode == 1 && detections.Count > 0)
                return new(true, !hasWarnings, detections,
                    $"ClamAV a signalé {detections.Count:N0} détection(s){(hasWarnings ? " et des avertissements" : "")}; SAFELY AI n’a pas vérifié l’âge de la base de signatures ClamAV.");

            var detail = string.IsNullOrWhiteSpace(diagnostics)
                ? $"code de sortie {process.ExitCode}"
                : diagnostics[..Math.Min(diagnostics.Length, MaxDiagnosticCharacters)].Trim();
            return new(true, false, detections, $"ClamAV n’a pas confirmé un scan complet ({detail}).");
        }
        catch (OperationCanceledException)
        {
            try { if (!process.HasExited) process.Kill(entireProcessTree: true); }
            catch (InvalidOperationException) { }
            catch (System.ComponentModel.Win32Exception) { }
            try { await process.WaitForExitAsync(CancellationToken.None); }
            catch (InvalidOperationException) { }
            try { await Task.WhenAll(outputTask, errorTask); }
            catch (OperationCanceledException) { }
            catch (IOException) { }
            if (cancellationToken.IsCancellationRequested) throw;
            return new(true, false, detections, "Le scan ClamAV a dépassé sa durée maximale et a été interrompu.");
        }
    }

    private static string? FindSignatureDatabase(string executable)
    {
        var executableDirectory = Path.GetDirectoryName(executable);
        if (string.IsNullOrWhiteSpace(executableDirectory)) return null;

        var candidates = new[]
        {
            Path.Combine(executableDirectory, "database"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SafelyAI", "ClamAV", "database"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ClamAV", "database"),
            @"C:\ClamAV\db"
        };

        return candidates.FirstOrDefault(directory => Directory.Exists(directory)
            && Directory.EnumerateFiles(directory, "*.cvd", SearchOption.TopDirectoryOnly)
                .Concat(Directory.EnumerateFiles(directory, "*.cld", SearchOption.TopDirectoryOnly)).Any());
    }

    private static async Task<bool> ReadDetectionsAsync(
        StreamReader reader,
        List<ClamAvDetection> detections,
        CancellationToken cancellationToken)
    {
        var limitExceeded = false;
        while (await reader.ReadLineAsync(cancellationToken) is { } line)
        {
            const string suffix = " FOUND";
            if (!line.EndsWith(suffix, StringComparison.Ordinal)) continue;
            var separator = line.LastIndexOf(": ", line.Length - suffix.Length, StringComparison.Ordinal);
            if (separator <= 0) continue;
            var path = line[..separator].Trim();
            var name = line[(separator + 2)..^suffix.Length].Trim();
            if (path.Length == 0 || name.Length == 0) continue;
            if (detections.Count >= MaxReportedDetections)
            {
                limitExceeded = true;
                continue;
            }
            detections.Add(new(path, name));
        }
        return limitExceeded;
    }
}
