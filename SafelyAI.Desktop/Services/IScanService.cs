using System.IO;
using SafelyAI.Desktop.Models;
using SafelyAI.Antivirus.FileScanner;
using SafelyAI.Antivirus.SignatureEngine;
namespace SafelyAI.Desktop.Services;
public interface IScanService
{
    Task<FileScanResult> RunAsync(ScanType type, string? path = null, IProgress<ScanProgress>? progress = null, CancellationToken cancellationToken = default);
    void RegisterSignature(string sha256, string name);
    DateTime? MalwareBazaarUpdatedAtUtc { get; }
    Task<SignatureFeedUpdateResult> UpdateSignaturesAsync(string authKey, CancellationToken cancellationToken = default);
}

public sealed record ScanProgress(int Percent, string Message);

public sealed class AntivirusScanService : IScanService
{
    private readonly SignatureDatabase _signatures = new();
    private readonly FileScannerService _scanner;
    private readonly ClamAvScanEngine _clamAv = new();
    private readonly ClamAvSignatureUpdater _clamAvUpdater = new();
    public AntivirusScanService() => _scanner = new(_signatures);
    public DateTime? MalwareBazaarUpdatedAtUtc => _signatures.MalwareBazaarUpdatedAtUtc;
    public void RegisterSignature(string sha256, string name) => _signatures.AddSha256(sha256, name);
    public async Task<SignatureFeedUpdateResult> UpdateSignaturesAsync(string authKey, CancellationToken cancellationToken = default)
    {
        using var feed = new MalwareBazaarSignatureFeed(_signatures);
        return await feed.UpdateAsync(authKey, cancellationToken);
    }
    public async Task<FileScanResult> RunAsync(ScanType type, string? path = null, IProgress<ScanProgress>? progress = null, CancellationToken cancellationToken = default)
    {
        IEnumerable<string> roots = type switch
        {
            ScanType.Quick => ScanScopes.Quick(),
            ScanType.Full => ScanScopes.Full(),
            ScanType.Usb => new RemovableDriveScanner(_scanner).GetReadyDrives().Contains(path, StringComparer.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(path) ? [path] : throw new InvalidOperationException("La clé USB sélectionnée n’est plus connectée."),
            ScanType.Custom when !string.IsNullOrWhiteSpace(path) && (File.Exists(path) || Directory.Exists(path)) => [path],
            _ => throw new DirectoryNotFoundException("Sélectionnez un fichier ou un dossier valide pour l’analyse personnalisée.")
        };
        var reporter = progress is null ? null : new Progress<FileScanProgress>(p => progress.Report(new(p.Percent, p.Message)));
        // Directory enumeration and file hashing stay off the WPF dispatcher.
        var scanRoots = roots.ToArray();
        var localResult = await Task.Run(() => _scanner.ScanAsync(scanRoots, reporter, cancellationToken), cancellationToken);
        if (ClamAvScanEngine.FindInstalledScanner() is null)
            return localResult with { EngineStatus = "ClamAV absent; détection locale par SHA-256 et motif EICAR uniquement." };

        try
        {
            progress?.Report(new(98, "Vérification et mise à jour des signatures ClamAV…"));
            var updateResult = await _clamAvUpdater.UpdateIfDueAsync(cancellationToken);
            progress?.Report(new(99, "Seconde analyse locale avec ClamAV en cours…"));
            var clamResult = await _clamAv.ScanAsync(scanRoots, cancellationToken);
            var findings = localResult.Threats.ToList();
            foreach (var detection in clamResult.Detections)
            {
                if (!File.Exists(detection.Path)) continue;
                await using var stream = new FileStream(detection.Path, FileMode.Open, FileAccess.Read,
                    FileShare.ReadWrite | FileShare.Delete, 64 * 1024, FileOptions.Asynchronous | FileOptions.SequentialScan);
                var hash = Convert.ToHexString(await System.Security.Cryptography.SHA256.HashDataAsync(stream, cancellationToken));
                var existing = findings.FindIndex(item =>
                    StringComparer.OrdinalIgnoreCase.Equals(item.Sha256, hash)
                    && StringComparer.OrdinalIgnoreCase.Equals(Path.GetFullPath(item.Path), Path.GetFullPath(detection.Path)));
                var finding = new FileThreat(detection.SignatureName, detection.Path, hash, FileThreatSeverity.High,
                    "Détection confirmée par le moteur ClamAV externe. SAFELY AI n’a pas demandé de suppression ou de quarantaine automatique.", DateTime.Now);
                if (existing >= 0) findings[existing] = finding;
                else findings.Add(finding);
            }
            return localResult with
            {
                ThreatsFound = findings.Count,
                Threats = findings,
                EngineStatus = $"{updateResult.Message} {clamResult.Message}"
            };
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception exception)
        {
            return localResult with { EngineStatus = $"ClamAV indisponible; résultats locaux conservés : {exception.Message}" };
        }
    }
}
