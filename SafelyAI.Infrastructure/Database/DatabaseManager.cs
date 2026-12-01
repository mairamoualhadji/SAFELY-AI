
using System.Security.Cryptography;
using Microsoft.Data.Sqlite;
using SafelyAI.Core.Models;

namespace SafelyAI.Infrastructure.Database;

public class DatabaseManager
{
    private readonly string _connectionString;
    private readonly string _databasePath;

    public DatabaseManager(string databasePath)
    {
        if (string.IsNullOrWhiteSpace(databasePath))
            throw new ArgumentException("Le chemin de la base est obligatoire.", nameof(databasePath));
        _databasePath = Path.GetFullPath(databasePath);
        var directory = Path.GetDirectoryName(_databasePath);
        if (!string.IsNullOrWhiteSpace(directory)) Directory.CreateDirectory(directory);

        SqlCipherProvider.EnsureInitialized();

        if (IsPlainSqliteDatabase(_databasePath))
        {
            throw new InvalidOperationException(
                $"La base existante '{_databasePath}' est une base SQLite non chiffrée. " +
                "Elle n'a pas été modifiée. Une migration explicite vers SQLCipher est requise.");
        }

        var keyPath = $"{_databasePath}.key";
        if (File.Exists(_databasePath) && !File.Exists(keyPath))
        {
            throw new InvalidOperationException(
                $"La base chiffrée '{_databasePath}' existe mais son fichier de clé est absent. " +
                "La base n'a pas été modifiée ; restaurez la clé protégée avant de continuer.");
        }

#pragma warning disable CA1416 // SAFELY AI cible Windows ; DPAPI est volontairement utilisé pour la clé locale.
        var key = DatabaseKeyProvider.GetOrCreateKey(keyPath);
#pragma warning restore CA1416
        try
        {
            var connectionStringBuilder = new SqliteConnectionStringBuilder
            {
                DataSource = _databasePath,
                Mode = SqliteOpenMode.ReadWriteCreate,
                Password = Convert.ToHexString(key)
            };
            _connectionString = connectionStringBuilder.ToString();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    public void Initialize()
    {
        using var connection = new SqliteConnection(_connectionString);
        connection.Open();

        var command = connection.CreateCommand();

        command.CommandText = """
            CREATE TABLE IF NOT EXISTS SecurityEvents (
                Id INTEGER PRIMARY KEY AUTOINCREMENT,
                EventType TEXT NOT NULL,
                Description TEXT NOT NULL,
                Severity TEXT NOT NULL,
                CreatedAt TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS SecurityIncidents (
                Id TEXT PRIMARY KEY,
                Title TEXT NOT NULL,
                Description TEXT NOT NULL,
                Type TEXT NOT NULL,
                Severity TEXT NOT NULL,
                Status TEXT NOT NULL,
                CreatedAt TEXT NOT NULL,
                UpdatedAt TEXT NULL
            );
            """;

        command.ExecuteNonQuery();
    }

    public bool TestConnection()
    {
        try
        {
            using var connection = new SqliteConnection(_connectionString);
            connection.Open();

            return connection.State == System.Data.ConnectionState.Open;
        }
        catch
        {
            return false;
        }
    }
    public void Close()
{
    SqliteConnection.ClearAllPools();
}

    public void SaveIncident(SecurityIncident incident)
    {
        ArgumentNullException.ThrowIfNull(incident);
        using var connection = OpenConnection();
        using var command = connection.CreateCommand();
        command.CommandText = """
            INSERT OR REPLACE INTO SecurityIncidents
            (Id, Title, Description, Type, Severity, Status, CreatedAt, UpdatedAt)
            VALUES ($id, $title, $description, $type, $severity, $status, $created, $updated);
            """;
        AddIncidentParameters(command, incident);
        command.ExecuteNonQuery();
    }

    public IReadOnlyList<SecurityIncident> LoadIncidents()
    {
        using var connection = OpenConnection();
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT Id, Title, Description, Type, Severity, Status, CreatedAt, UpdatedAt FROM SecurityIncidents ORDER BY CreatedAt DESC";
        using var reader = command.ExecuteReader();
        var incidents = new List<SecurityIncident>();
        while (reader.Read())
        {
            incidents.Add(new SecurityIncident
            {
                Id = Guid.Parse(reader.GetString(0)),
                Title = reader.GetString(1),
                Description = reader.GetString(2),
                Type = reader.GetString(3),
                Severity = reader.GetString(4),
                Status = reader.GetString(5),
                CreatedAt = DateTime.Parse(reader.GetString(6), null, System.Globalization.DateTimeStyles.RoundtripKind),
                UpdatedAt = reader.IsDBNull(7) ? null : DateTime.Parse(reader.GetString(7), null, System.Globalization.DateTimeStyles.RoundtripKind)
            });
        }
        return incidents;
    }

    public void SaveEvent(SecurityEvent securityEvent)
    {
        ArgumentNullException.ThrowIfNull(securityEvent);
        using var connection = OpenConnection();
        using var command = connection.CreateCommand();
        command.CommandText = "INSERT INTO SecurityEvents (EventType, Description, Severity, CreatedAt) VALUES ($type, $description, $severity, $created)";
        command.Parameters.AddWithValue("$type", securityEvent.EventType);
        command.Parameters.AddWithValue("$description", securityEvent.Description);
        command.Parameters.AddWithValue("$severity", securityEvent.Severity);
        command.Parameters.AddWithValue("$created", securityEvent.CreatedAt.ToString("O"));
        command.ExecuteNonQuery();
    }

    /// <summary>
    /// Crée une copie SQLCipher restaurable sans modifier la base active.
    /// Le fichier de clé DPAPI protégé est copié avec la sauvegarde.
    /// </summary>
    public void CreateEncryptedBackup(string backupPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(backupPath);

        var destination = Path.GetFullPath(backupPath);
        var destinationKey = $"{destination}.key";
        if (string.Equals(destination, _databasePath, StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException(
                "La sauvegarde doit être différente de la base active.",
                nameof(backupPath));
        }

        if (File.Exists(destination) || File.Exists(destinationKey))
        {
            throw new IOException(
                "La destination de sauvegarde ou sa clé existe déjà. Elle ne sera pas écrasée.");
        }

        var directory = Path.GetDirectoryName(destination);
        if (!string.IsNullOrWhiteSpace(directory))
        {
            Directory.CreateDirectory(directory);
        }

        var temporaryDestination = $"{destination}.{Guid.NewGuid():N}.backup.tmp";
        var temporaryKey = $"{temporaryDestination}.key";
        var keyMoved = false;
        var databaseMoved = false;

        try
        {
            // SQLCipher builds may not expose SQLite's VACUUM INTO command.
            // SAFELY AI opens short-lived connections; after closing the pools,
            // copying the encrypted file preserves its ciphertext and schema.
            SqliteConnection.ClearAllPools();
            File.Copy(_databasePath, temporaryDestination, overwrite: false);

            File.Copy($"{_databasePath}.key", temporaryKey, overwrite: false);
#pragma warning disable CA1416 // Les fichiers de sauvegarde sont protégés sur Windows avec DPAPI et ACL NTFS.
            DatabaseFileSecurity.RestrictKeyFile(temporaryKey);
#pragma warning restore CA1416

            var validation = new DatabaseManager(temporaryDestination);
            if (!validation.TestConnection())
            {
                validation.Close();
                throw new InvalidOperationException(
                    "La validation de la sauvegarde SQLCipher a échoué.");
            }
            validation.Close();

            File.Move(temporaryKey, destinationKey);
            keyMoved = true;
            File.Move(temporaryDestination, destination);
            databaseMoved = true;
        }
        catch
        {
            if (databaseMoved && File.Exists(destination))
            {
                File.Delete(destination);
            }

            if (keyMoved && File.Exists(destinationKey))
            {
                File.Delete(destinationKey);
            }

            throw;
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            DeleteIfExists(temporaryDestination);
            DeleteIfExists(temporaryKey);
        }
    }

    private SqliteConnection OpenConnection()
    {
        var connection = new SqliteConnection(_connectionString);
        connection.Open();
        Initialize();
        return connection;
    }

    private static bool IsPlainSqliteDatabase(string databasePath)
    {
        if (!File.Exists(databasePath) || new FileInfo(databasePath).Length < 16)
        {
            return false;
        }

        Span<byte> header = stackalloc byte[16];
        using var stream = new FileStream(databasePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        _ = stream.Read(header);
        return header.SequenceEqual("SQLite format 3\0"u8);
    }

    private static void DeleteIfExists(string path)
    {
        if (File.Exists(path))
        {
            File.Delete(path);
        }
    }

    private static void AddIncidentParameters(SqliteCommand command, SecurityIncident incident)
    {
        command.Parameters.AddWithValue("$id", incident.Id.ToString());
        command.Parameters.AddWithValue("$title", incident.Title);
        command.Parameters.AddWithValue("$description", incident.Description);
        command.Parameters.AddWithValue("$type", incident.Type);
        command.Parameters.AddWithValue("$severity", incident.Severity);
        command.Parameters.AddWithValue("$status", incident.Status);
        command.Parameters.AddWithValue("$created", incident.CreatedAt.ToString("O"));
        command.Parameters.AddWithValue("$updated", incident.UpdatedAt?.ToString("O") ?? (object)DBNull.Value);
    }
}
