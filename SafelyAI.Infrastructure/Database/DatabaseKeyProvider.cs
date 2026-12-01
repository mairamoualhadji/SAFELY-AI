using System.Security.Cryptography;
using System.Runtime.Versioning;

namespace SafelyAI.Infrastructure.Database;

/// <summary>
/// Génère et conserve la clé SQLCipher sous forme protégée par Windows DPAPI.
/// La clé brute n'est jamais écrite dans le dépôt ni dans un fichier en clair.
/// </summary>
[SupportedOSPlatform("windows")]
internal static class DatabaseKeyProvider
{
    private static readonly byte[] Entropy =
    [
        0x53, 0x41, 0x46, 0x45, 0x4C, 0x59, 0x2D, 0x41,
        0x49, 0x2D, 0x44, 0x42, 0x2D, 0x4B, 0x45, 0x59
    ];

    public static byte[] GetOrCreateKey(string keyPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(keyPath);

        var directory = Path.GetDirectoryName(Path.GetFullPath(keyPath));
        if (!string.IsNullOrWhiteSpace(directory))
        {
            Directory.CreateDirectory(directory);
        }

        if (File.Exists(keyPath))
        {
            var protectedKey = File.ReadAllBytes(keyPath);
            try
            {
                return ProtectedData.Unprotect(
                    protectedKey,
                    Entropy,
                    DataProtectionScope.LocalMachine);
            }
            catch (CryptographicException exception)
            {
                throw new InvalidOperationException(
                    $"La clé protégée de la base est illisible : {keyPath}. " +
                    "La base ne doit pas être recréée automatiquement.",
                    exception);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(protectedKey);
            }
        }

        var key = RandomNumberGenerator.GetBytes(32);
        var protectedKeyToWrite = ProtectedData.Protect(
            key,
            Entropy,
            DataProtectionScope.LocalMachine);

        try
        {
            WriteKeyAtomically(keyPath, protectedKeyToWrite);
            return key;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(key);
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(protectedKeyToWrite);
        }
    }

    private static void WriteKeyAtomically(string keyPath, byte[] protectedKey)
    {
        var temporaryPath = $"{keyPath}.{Guid.NewGuid():N}.tmp";
        try
        {
            File.WriteAllBytes(temporaryPath, protectedKey);
            File.Move(temporaryPath, keyPath);
            DatabaseFileSecurity.RestrictKeyFile(keyPath);
        }
        finally
        {
            if (File.Exists(temporaryPath))
            {
                File.Delete(temporaryPath);
            }
        }
    }
}
