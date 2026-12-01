namespace SafelyAI.Infrastructure.Database;

public sealed record StorageQuotaReport(
    string RootPath,
    long UsedBytes,
    long QuotaBytes,
    bool IsExceeded,
    IReadOnlyList<string> PurgeCandidates);

public sealed record StoragePurgeResult(
    bool Confirmed,
    int DeletedFiles,
    long DeletedBytes,
    IReadOnlyList<string> SkippedFiles);

/// <summary>
/// Surveille l'espace SAFELY AI et réalise uniquement une purge contrôlée.
/// Les bases et les clés ne sont jamais candidates à la suppression.
/// </summary>
public sealed class StorageQuotaService
{
    private static readonly HashSet<string> PurgeableExtensions =
        new(StringComparer.OrdinalIgnoreCase) { ".log", ".tmp", ".bak" };

    private readonly string _rootPath;
    private readonly long _quotaBytes;

    public StorageQuotaService(string rootPath, long quotaBytes = 500L * 1024 * 1024)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(rootPath);
        if (quotaBytes <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(quotaBytes));
        }

        _rootPath = Path.GetFullPath(rootPath);
        _quotaBytes = quotaBytes;
        Directory.CreateDirectory(_rootPath);
    }

    public StorageQuotaReport Analyze()
    {
        var files = EnumerateFilesSafely().ToList();
        var usedBytes = files.Sum(file => file.Length);
        var candidates = files
            .Where(file => IsPurgeable(file.FullName))
            .OrderBy(file => file.LastWriteTimeUtc)
            .Select(file => file.FullName)
            .ToArray();

        return new StorageQuotaReport(
            _rootPath,
            usedBytes,
            _quotaBytes,
            usedBytes > _quotaBytes,
            candidates);
    }

    public StoragePurgeResult Purge(bool confirmed, DateTime? olderThanUtc = null)
    {
        var report = Analyze();
        if (!confirmed)
        {
            return new StoragePurgeResult(
                false,
                0,
                0,
                report.PurgeCandidates);
        }

        var cutoff = olderThanUtc ?? DateTime.UtcNow.AddDays(-7);
        var deletedFiles = 0;
        long deletedBytes = 0;
        var skippedFiles = new List<string>();

        foreach (var candidatePath in report.PurgeCandidates)
        {
            var file = new FileInfo(candidatePath);
            if (!file.Exists || file.LastWriteTimeUtc > cutoff)
            {
                skippedFiles.Add(candidatePath);
                continue;
            }

            try
            {
                var length = file.Length;
                file.Delete();
                deletedFiles++;
                deletedBytes += length;
            }
            catch (IOException)
            {
                skippedFiles.Add(candidatePath);
            }
            catch (UnauthorizedAccessException)
            {
                skippedFiles.Add(candidatePath);
            }
        }

        return new StoragePurgeResult(true, deletedFiles, deletedBytes, skippedFiles);
    }

    private IEnumerable<FileInfo> EnumerateFilesSafely()
    {
        var files = new Queue<string>(new[] { _rootPath });
        while (files.Count > 0)
        {
            var directory = files.Dequeue();
            string[] childDirectories;
            string[] childFiles;
            try
            {
                childDirectories = Directory.GetDirectories(directory);
                childFiles = Directory.GetFiles(directory);
            }
            catch (UnauthorizedAccessException)
            {
                continue;
            }

            foreach (var childDirectory in childDirectories)
            {
                files.Enqueue(childDirectory);
            }

            foreach (var childFile in childFiles)
            {
                FileInfo info;
                try { info = new FileInfo(childFile); }
                catch (IOException) { continue; }
                if (info.Exists) { yield return info; }
            }
        }
    }

    private static bool IsPurgeable(string path)
    {
        var fileName = Path.GetFileName(path);
        if (fileName.EndsWith(".db", StringComparison.OrdinalIgnoreCase) ||
            fileName.EndsWith(".db.key", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return PurgeableExtensions.Contains(Path.GetExtension(path));
    }
}
