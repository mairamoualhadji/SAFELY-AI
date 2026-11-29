using System.Security.Cryptography;
using SafelyAI.Antivirus.HeuristicEngine;
using SafelyAI.Antivirus.SignatureEngine;

namespace SafelyAI.Antivirus.FileScanner;

/// <summary>Read-only local scanner. It never executes, deletes, or modifies scanned files.</summary>
public sealed class FileScannerService
{
    private readonly SignatureDatabase _signatures;
    private readonly HeuristicAnalyzer _heuristics;
    private readonly ArchiveSignatureScanner _archiveScanner;
    private const long MaxFileSize = 256L * 1024 * 1024;
    private const int MaxSkippedDetails = 512;

    public FileScannerService(SignatureDatabase? signatures = null, HeuristicAnalyzer? heuristics = null)
    {
        _signatures = signatures ?? new();
        _heuristics = heuristics ?? new();
        _archiveScanner = new(_signatures);
    }

    public async Task<FileScanResult> ScanAsync(IEnumerable<string> roots, IProgress<FileScanProgress>? progress = null, CancellationToken cancellationToken = default)
    {
        var scanRoots = roots.ToArray();
        var threats = new List<FileThreat>();
        var skippedDetails = new List<SkippedFile>();
        var scanned = 0; var skipped = 0; var processed = 0; long bytes = 0;
        foreach (var file in EnumerateFiles(scanRoots, cancellationToken, RecordSkipped))
        {
            cancellationToken.ThrowIfCancellationRequested();
            processed++;
            try
            {
                var info = new FileInfo(file);
                if (info.Length > MaxFileSize)
                {
                    RecordSkipped(file, $"taille supérieure à la limite d’analyse de {MaxFileSize / (1024 * 1024)} Mo");
                    continue;
                }
                string hash;
                var contentSignature = new ContentSignatureMatcher();
                await using (var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 64 * 1024, FileOptions.Asynchronous | FileOptions.SequentialScan))
                {
                    using var digest = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                    var buffer = new byte[64 * 1024];
                    long fileBytes = 0;
                    while (true)
                    {
                        var read = await stream.ReadAsync(buffer, cancellationToken);
                        if (read == 0) break;
                        digest.AppendData(buffer, 0, read);
                        contentSignature.Append(buffer, read);
                        fileBytes += read;
                    }
                    hash = Convert.ToHexString(digest.GetHashAndReset());
                    bytes += fileBytes;
                }
                scanned++;
                if (contentSignature.IsMatch)
                    threats.Add(new(ContentSignatureMatcher.EicarName, file, hash, FileThreatSeverity.High,
                        "Le motif de test EICAR a été trouvé dans le contenu du fichier. Il s’agit d’un fichier de test inoffensif, pas d’un malware réel.", DateTime.Now));
                else if (_signatures.TryMatch(hash, out var signatureName))
                    threats.Add(new(signatureName, file, hash, FileThreatSeverity.High, "Correspondance exacte avec une signature SHA-256 locale.", DateTime.Now));
                else
                {
                    var archive = await _archiveScanner.ScanAsync(file, cancellationToken);
                    if (archive.Incomplete)
                        RecordSkipped(file, "analyse d’archive incomplète ou limitée");
                    if (archive.Match is { } match)
                    {
                        threats.Add(new(match.Name, file, hash, FileThreatSeverity.High,
                            $"Signature SHA-256 exacte dans l’entrée d’archive « {match.EntryPath} » (SHA-256 interne : {match.EntrySha256}). L’archive entière peut être mise en quarantaine.", DateTime.Now));
                        continue;
                    }

                    IReadOnlyList<HeuristicFinding> findings;
                    try { findings = _heuristics.Analyze(file, info.Length); } catch { findings = []; }
                    if (findings.Count > 0)
                        threats.Add(new(string.Join(", ", findings.Select(x => x.Name)), file, hash, FileThreatSeverity.Medium, string.Join(" ", findings.Select(x => x.Details)), DateTime.Now));
                }
            }
            catch (OperationCanceledException) { throw; }
            catch (IOException exception) { RecordSkipped(file, exception.Message); }
            catch (UnauthorizedAccessException exception) { RecordSkipped(file, exception.Message); }
            catch (System.Security.SecurityException exception) { RecordSkipped(file, exception.Message); }
            if (processed % 16 == 0)
            {
                // File count is unknown until enumeration ends; this estimate approaches 95% and never claims completion early.
                var estimate = (int)Math.Min(95, processed * 100L / (processed + 2_000L));
                progress?.Report(new(estimate, $"Analyse locale en cours · {processed:N0} fichier(s) parcouru(s)"));
            }
        }
        progress?.Report(new(100, processed == 0 ? "Aucun fichier accessible dans les emplacements sélectionnés." : $"Analyse terminée · {processed:N0} fichier(s) parcouru(s)"));
        return new(scanned, threats.Count, skipped, bytes, DateTime.Now, threats, SkippedDetails: skippedDetails);

        void RecordSkipped(string path, string reason)
        {
            skipped++;
            if (skippedDetails.Count < MaxSkippedDetails)
                skippedDetails.Add(new(path, reason));
        }
    }

    /// <summary>Runs an in-memory self-check of the streaming EICAR content matcher without creating a file.</summary>
    public static bool VerifyBuiltInContentMatcher() => ContentSignatureMatcher.SelfTest();

    private static IEnumerable<string> EnumerateFiles(IEnumerable<string> roots, CancellationToken cancellationToken,
        Action<string, string> recordSkipped)
    {
        var pending = new Stack<string>(roots.Where(Directory.Exists));
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var root in roots.Where(File.Exists)) if (seen.Add(Path.GetFullPath(root))) yield return Path.GetFullPath(root);
        while (pending.Count > 0)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var dir = pending.Pop();
            IEnumerator<string> entries;
            try
            {
                entries = Directory.EnumerateFileSystemEntries(dir).GetEnumerator();
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or System.Security.SecurityException)
            {
                recordSkipped(dir, exception.Message);
                continue;
            }

            using (entries)
            {
                while (true)
                {
                    bool hasNext;
                    try { hasNext = entries.MoveNext(); }
                    catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or System.Security.SecurityException)
                    {
                        recordSkipped(dir, exception.Message);
                        break;
                    }
                    if (!hasNext) break;

                    var entry = entries.Current;
                    cancellationToken.ThrowIfCancellationRequested();
                    FileAttributes attrs;
                    try { attrs = File.GetAttributes(entry); }
                    catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or System.Security.SecurityException)
                    {
                        recordSkipped(entry, exception.Message);
                        continue;
                    }
                    if ((attrs & FileAttributes.ReparsePoint) != 0) continue;
                    if ((attrs & FileAttributes.Directory) != 0) pending.Push(entry);
                    else if (seen.Add(Path.GetFullPath(entry))) yield return Path.GetFullPath(entry);
                }
            }
        }
    }
}
