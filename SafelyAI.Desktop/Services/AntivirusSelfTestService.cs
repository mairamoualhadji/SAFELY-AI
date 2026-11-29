using System.Security.Cryptography;
using System.Text;
using System.IO;
using SafelyAI.Antivirus.FileScanner;
using SafelyAI.Antivirus.Quarantine;
using SafelyAI.Antivirus.SignatureEngine;

namespace SafelyAI.Desktop.Services;

public sealed record AntivirusSelfTestResult(bool Passed, string Message);

/// <summary>Checks EICAR detection and a reversible isolated quarantine round-trip without executing the test file.</summary>
public sealed class AntivirusSelfTestService
{
    private const string EicarPattern = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

    public async Task<AntivirusSelfTestResult> RunAsync(CancellationToken cancellationToken = default)
    {
        if (!FileScannerService.VerifyBuiltInContentMatcher())
            return new(false, "L’auto-vérification du détecteur de contenu a échoué.");

        var testDirectory = Path.Combine(Path.GetTempPath(), "SafelyAI", "SelfTest");
        Directory.CreateDirectory(testDirectory);
        var testPath = Path.Combine(testDirectory, $"SAFELYAI-EICAR-SELFTEST-{Guid.NewGuid():N}.com");
        var quarantineDirectory = Path.Combine(testDirectory, $"quarantine-{Guid.NewGuid():N}");
        var stage = "création du dossier temporaire";
        string? restoredPath = null;
        QuarantineItem? quarantined = null;
        QuarantineManager? quarantine = null;

        try
        {
            stage = "écriture du fichier de test EICAR";
            await File.WriteAllBytesAsync(testPath, Encoding.ASCII.GetBytes(EicarPattern), cancellationToken);
            stage = "analyse du fichier par le scanner SAFELY AI";
            var scan = await new FileScannerService(new SignatureDatabase()).ScanAsync([testPath], cancellationToken: cancellationToken);
            var finding = scan.Threats.FirstOrDefault(item => item.Severity == FileThreatSeverity.High
                && item.Name.Contains("EICAR", StringComparison.OrdinalIgnoreCase));
            if (finding is null)
                return new(false, "Le scan local n’a pas détecté le fichier EICAR. Un autre antivirus peut l’avoir intercepté avant SAFELY AI; vérifiez la quarantaine Windows.");

            stage = "mise en quarantaine";
            quarantine = new QuarantineManager(quarantineDirectory);
            quarantined = quarantine.Quarantine(testPath, finding.Sha256);
            if (File.Exists(testPath) || !File.Exists(quarantined.StoredPath))
                return new(false, "La détection a réussi, mais le fichier n’a pas été isolé correctement.");

            stage = "restauration depuis la quarantaine";
            restoredPath = quarantine.Restore(quarantined.Id);
            if (!File.Exists(restoredPath))
                return new(false, "La quarantaine a réussi, mais la restauration du test a échoué.");

            stage = "vérification SHA-256 de la restauration";
            await using var restoredStream = File.OpenRead(restoredPath);
            var restoredHash = Convert.ToHexString(await SHA256.HashDataAsync(restoredStream, cancellationToken));
            if (!StringComparer.OrdinalIgnoreCase.Equals(restoredHash, finding.Sha256))
                return new(false, "Le fichier restauré ne correspond pas à l’empreinte d’origine.");

            return new(true, "Réussi : détecteur EICAR, scan local, quarantaine temporaire réversible et restauration vérifiés. Fichiers de test supprimés; la quarantaine normale n’a pas été modifiée.");
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception exception)
        {
            var externalInterceptionHint = exception is UnauthorizedAccessException
                ? " Windows ou un autre antivirus a peut-être intercepté le fichier de test; consultez son historique de protection."
                : string.Empty;
            return new(false, $"Auto-test interrompu à l’étape « {stage} » : {exception.Message}.{externalInterceptionHint}");
        }
        finally
        {
            // If a failure interrupted the round trip, put our test file back before removing it.
            var pendingQuarantine = quarantined;
            if (quarantine is not null && pendingQuarantine is not null && File.Exists(pendingQuarantine.StoredPath))
            {
                try { restoredPath = quarantine.Restore(pendingQuarantine.Id); }
                catch { }
            }

            foreach (var path in new[] { testPath, restoredPath })
            {
                if (string.IsNullOrWhiteSpace(path)) continue;
                try
                {
                    var fullPath = Path.GetFullPath(path);
                    var root = Path.GetFullPath(testDirectory) + Path.DirectorySeparatorChar;
                    if (fullPath.StartsWith(root, StringComparison.OrdinalIgnoreCase) && File.Exists(fullPath))
                        File.Delete(fullPath);
                }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }

            try
            {
                var fullQuarantineDirectory = Path.GetFullPath(quarantineDirectory);
                var fullTestDirectory = Path.GetFullPath(testDirectory) + Path.DirectorySeparatorChar;
                if (fullQuarantineDirectory.StartsWith(fullTestDirectory, StringComparison.OrdinalIgnoreCase)
                    && Directory.Exists(fullQuarantineDirectory))
                    Directory.Delete(fullQuarantineDirectory, recursive: true);
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }
}
