using System.Security.Cryptography;
using System.Text.Json;

namespace SafelyAI.Antivirus.Quarantine;

/// <summary>Reversible local isolation with a manifest and hash checks on restore.</summary>
public sealed class QuarantineManager
{
    private readonly string _root;
    private readonly string _manifest;
    private readonly object _gate = new();
    public QuarantineManager(string? root = null)
    {
        _root = root ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SafelyAI", "Quarantine");
        Directory.CreateDirectory(_root);
        _manifest = Path.Combine(_root, "manifest.json");
    }
    public IReadOnlyList<QuarantineItem> GetItems()
    {
        lock (_gate) return ReadManifest();
    }
    public QuarantineItem Quarantine(string sourcePath, string? expectedSha256 = null)
    {
        var source = Path.GetFullPath(sourcePath);
        if (!File.Exists(source)) throw new FileNotFoundException("Le fichier à isoler est introuvable.", source);
        var attributes = File.GetAttributes(source);
        if ((attributes & FileAttributes.ReparsePoint) != 0)
            throw new InvalidOperationException("Les liens symboliques et points de réanalyse ne sont pas mis en quarantaine par cet outil.");
        if (expectedSha256 is not null && (expectedSha256.Length != 64 || !expectedSha256.All(Uri.IsHexDigit)))
            throw new ArgumentException("L’empreinte SHA-256 attendue est invalide.", nameof(expectedSha256));
        lock (_gate)
        {
            var id = Guid.NewGuid().ToString("N"); var target = Path.Combine(_root, id + ".quarantined");
            var hash = Hash(source);
            if (expectedSha256 is not null && !StringComparer.OrdinalIgnoreCase.Equals(hash, expectedSha256))
                throw new InvalidDataException("Le fichier a changé depuis l’analyse. Relancez une analyse avant de le mettre en quarantaine.");
            MoveVerified(source, target);
            try
            {
                var isolatedHash = Hash(target);
                if (!StringComparer.OrdinalIgnoreCase.Equals(isolatedHash, hash))
                    throw new InvalidDataException("Le contenu a changé pendant l’isolement. Le fichier a été remis à son emplacement d’origine.");
                var item = new QuarantineItem(id, Path.GetFileName(source), source, target, isolatedHash, DateTime.Now);
                var items = ReadManifest().ToList(); items.Insert(0, item); WriteManifest(items); return item;
            }
            catch
            {
                if (File.Exists(target))
                {
                    if (!File.Exists(source))
                    {
                        try { MoveVerified(target, source); }
                        catch { /* Preserve the quarantined copy if rollback cannot complete. */ }
                    }
                    else
                    {
                        try { File.Delete(target); }
                        catch { /* Keep the untracked copy recoverable instead of discarding it. */ }
                    }
                }
                throw;
            }
        }
    }
    public string Restore(string id)
    {
        lock (_gate)
        {
            var items = ReadManifest().ToList(); var item = items.FirstOrDefault(x => x.Id == id) ?? throw new InvalidOperationException("Élément de quarantaine introuvable.");
            var storedPath = ResolveStoredPath(item);
            if (!File.Exists(storedPath) || !StringComparer.OrdinalIgnoreCase.Equals(Hash(storedPath), item.Sha256)) throw new InvalidDataException("L’empreinte du fichier isolé ne correspond plus; restauration refusée.");
            var directory = Path.GetDirectoryName(item.OriginalPath)!; Directory.CreateDirectory(directory);
            var destination = item.OriginalPath;
            if (File.Exists(destination)) destination = Path.Combine(directory, $"{Path.GetFileNameWithoutExtension(destination)}-restaure-{DateTime.Now:yyyyMMddHHmmss}{Path.GetExtension(destination)}");
            MoveVerified(storedPath, destination);
            if (!StringComparer.OrdinalIgnoreCase.Equals(Hash(destination), item.Sha256))
            {
                try { MoveVerified(destination, storedPath); }
                catch { /* Keep the unexpected restored copy if rollback cannot complete. */ }
                throw new InvalidDataException("L’empreinte du fichier restauré ne correspond pas à l’original; la quarantaine est conservée.");
            }
            items.Remove(item);
            try { WriteManifest(items); }
            catch
            {
                try { MoveVerified(destination, storedPath); }
                catch { /* Preserve the restored copy if rollback cannot complete. */ }
                throw;
            }
            return destination;
        }
    }
    public void DeletePermanently(string id)
    {
        lock (_gate)
        {
            var items = ReadManifest().ToList(); var item = items.FirstOrDefault(x => x.Id == id) ?? throw new InvalidOperationException("Élément de quarantaine introuvable.");
            var storedPath = ResolveStoredPath(item);
            if (File.Exists(storedPath)) File.Delete(storedPath);
            items.Remove(item); WriteManifest(items);
        }
    }
    private List<QuarantineItem> ReadManifest() => File.Exists(_manifest) ? JsonSerializer.Deserialize<List<QuarantineItem>>(File.ReadAllText(_manifest)) ?? [] : [];
    private void WriteManifest(List<QuarantineItem> items)
    {
        var temp = _manifest + ".tmp"; File.WriteAllText(temp, JsonSerializer.Serialize(items, new JsonSerializerOptions { WriteIndented = true })); File.Move(temp, _manifest, true);
    }
    private string ResolveStoredPath(QuarantineItem item)
    {
        if (item.Id.Length != 32 || !item.Id.All(Uri.IsHexDigit)) throw new InvalidDataException("Identifiant de quarantaine invalide.");
        var expected = Path.GetFullPath(Path.Combine(_root, item.Id + ".quarantined"));
        if (!StringComparer.OrdinalIgnoreCase.Equals(expected, Path.GetFullPath(item.StoredPath))) throw new InvalidDataException("Le chemin de quarantaine ne correspond pas à son identifiant.");
        return expected;
    }

    /// <summary>Moves between volumes by copying, verifying both hashes, and only then removing the source.</summary>
    private static void MoveVerified(string source, string destination)
    {
        var sourceRoot = Path.GetPathRoot(Path.GetFullPath(source));
        var destinationRoot = Path.GetPathRoot(Path.GetFullPath(destination));
        if (StringComparer.OrdinalIgnoreCase.Equals(sourceRoot, destinationRoot))
        {
            File.Move(source, destination);
            return;
        }

        var sourceHash = Hash(source);
        File.Copy(source, destination, overwrite: false);
        try
        {
            var copiedHash = Hash(destination);
            var currentSourceHash = Hash(source);
            if (!StringComparer.OrdinalIgnoreCase.Equals(sourceHash, copiedHash)
                || !StringComparer.OrdinalIgnoreCase.Equals(sourceHash, currentSourceHash))
                throw new InvalidDataException("Le fichier a changé pendant son transfert; la source a été conservée.");

            File.Delete(source);
        }
        catch
        {
            try { if (File.Exists(destination)) File.Delete(destination); }
            catch { /* Keep any remaining copy so the user's data is not discarded. */ }
            throw;
        }
    }

    private static string Hash(string path) { using var stream = File.OpenRead(path); return Convert.ToHexString(SHA256.HashData(stream)); }
}
