namespace SafelyAI.Antivirus.FileScanner;

internal static class ClamAvPaths
{
    public static string GetManagedDatabaseDirectory(string scannerExecutable)
    {
        var executableDirectory = Path.GetDirectoryName(Path.GetFullPath(scannerExecutable))
            ?? throw new ArgumentException("Le chemin du scanner ClamAV est invalide.", nameof(scannerExecutable));

        return IsRepositoryDownload(executableDirectory)
            ? Path.Combine(executableDirectory, "database")
            : Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "SafelyAI", "ClamAV", "database");
    }

    public static IEnumerable<string> GetDatabaseDirectories(string scannerExecutable)
    {
        var executableDirectory = Path.GetDirectoryName(Path.GetFullPath(scannerExecutable));
        if (string.IsNullOrWhiteSpace(executableDirectory)) yield break;

        var candidates = new[]
        {
            GetManagedDatabaseDirectory(scannerExecutable),
            Path.Combine(executableDirectory, "database"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SafelyAI", "ClamAV", "database"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ClamAV", "database"),
            @"C:\ClamAV\db"
        };

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var candidate in candidates)
        {
            var fullPath = Path.GetFullPath(candidate);
            if (seen.Add(fullPath)) yield return fullPath;
        }
    }

    private static bool IsRepositoryDownload(string directory)
    {
        var segments = Path.GetFullPath(directory)
            .Split([Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar], StringSplitOptions.RemoveEmptyEntries);
        for (var index = 0; index + 1 < segments.Length; index++)
        {
            if (StringComparer.OrdinalIgnoreCase.Equals(segments[index], "artifacts")
                && StringComparer.OrdinalIgnoreCase.Equals(segments[index + 1], "downloads"))
                return true;
        }
        return false;
    }
}
