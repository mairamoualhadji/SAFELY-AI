namespace SafelyAI.Infrastructure.Database;

/// <summary>
/// Initialise le fournisseur SQLite SQLCipher une seule fois avant toute connexion.
/// </summary>
internal static class SqlCipherProvider
{
    private static readonly object SyncRoot = new();
    private static bool _initialized;

    public static void EnsureInitialized()
    {
        if (_initialized)
        {
            return;
        }

        lock (SyncRoot)
        {
            if (_initialized)
            {
                return;
            }

            SQLitePCL.raw.SetProvider(new SQLitePCL.SQLite3Provider_sqlcipher());
            _initialized = true;
        }
    }
}
