using System.Runtime.Versioning;
using Microsoft.Data.Sqlite;
using SafelyAI.Core.Models;

namespace SafelyAI.Infrastructure.Database;

public sealed record DatabaseMigrationResult(
    string SourcePath,
    string DestinationPath,
    int EventsCopied,
    int IncidentsCopied);

/// <summary>
/// Migre explicitement les données connues d'une ancienne base SQLite vers SQLCipher.
/// La source n'est jamais modifiée et la destination est créée à côté de celle-ci.
/// </summary>
[SupportedOSPlatform("windows")]
public static class DatabaseMigrationService
{
    public static DatabaseMigrationResult MigratePlaintextDatabase(
        string sourcePath,
        string destinationPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sourcePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(destinationPath);

        var source = Path.GetFullPath(sourcePath);
        var destination = Path.GetFullPath(destinationPath);
        var sourceKey = $"{source}.key";
        var destinationKey = $"{destination}.key";

        if (string.Equals(source, destination, StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException(
                "La source et la destination doivent être différentes.",
                nameof(destinationPath));
        }

        if (!File.Exists(source))
        {
            throw new FileNotFoundException("La base source est introuvable.", source);
        }

        if (!IsPlainSqliteDatabase(source))
        {
            throw new InvalidOperationException(
                "La source ne ressemble pas à une base SQLite non chiffrée. " +
                "Aucune migration n'a été effectuée.");
        }

        if (File.Exists(destination) || File.Exists(destinationKey))
        {
            throw new IOException(
                "La destination ou sa clé existe déjà. La migration n'écrase aucun fichier.");
        }

        var destinationDirectory = Path.GetDirectoryName(destination);
        if (!string.IsNullOrWhiteSpace(destinationDirectory))
        {
            Directory.CreateDirectory(destinationDirectory);
        }

        SqlCipherProvider.EnsureInitialized();

        var temporaryDestination =
            $"{destination}.{Guid.NewGuid():N}.migration.tmp";
        var temporaryKey = $"{temporaryDestination}.key";
        var keyMoved = false;
        var databaseMoved = false;

        try
        {
            var events = new List<SecurityEvent>();
            var incidents = new List<SecurityIncident>();

            using (var sourceConnection = OpenPlaintextSource(source))
            {
                if (TableExists(sourceConnection, "SecurityEvents"))
                {
                    events.AddRange(ReadEvents(sourceConnection));
                }

                if (TableExists(sourceConnection, "SecurityIncidents"))
                {
                    incidents.AddRange(ReadIncidents(sourceConnection));
                }
            }

            var destinationManager = new DatabaseManager(temporaryDestination);
            destinationManager.Initialize();
            foreach (var securityEvent in events)
            {
                destinationManager.SaveEvent(securityEvent);
            }

            foreach (var incident in incidents)
            {
                destinationManager.SaveIncident(incident);
            }

            destinationManager.Close();

            var validationManager = new DatabaseManager(temporaryDestination);
            if (!validationManager.TestConnection())
            {
                validationManager.Close();
                throw new InvalidOperationException(
                    "La validation de la base SQLCipher migrée a échoué.");
            }
            validationManager.Close();

            File.Move(temporaryKey, destinationKey);
            keyMoved = true;
            File.Move(temporaryDestination, destination);
            databaseMoved = true;

            return new DatabaseMigrationResult(
                source,
                destination,
                events.Count,
                incidents.Count);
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

    private static SqliteConnection OpenPlaintextSource(string sourcePath)
    {
        var connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = sourcePath,
            Mode = SqliteOpenMode.ReadOnly
        }.ToString();

        var connection = new SqliteConnection(connectionString);
        connection.Open();
        return connection;
    }

    private static bool TableExists(SqliteConnection connection, string tableName)
    {
        using var command = connection.CreateCommand();
        command.CommandText =
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = $name LIMIT 1";
        command.Parameters.AddWithValue("$name", tableName);
        return command.ExecuteScalar() is not null;
    }

    private static IEnumerable<SecurityEvent> ReadEvents(SqliteConnection connection)
    {
        using var command = connection.CreateCommand();
        command.CommandText =
            "SELECT EventType, Description, Severity, CreatedAt FROM SecurityEvents ORDER BY Id";
        using var reader = command.ExecuteReader();
        while (reader.Read())
        {
            yield return new SecurityEvent
            {
                EventType = reader.GetString(0),
                Description = reader.GetString(1),
                Severity = reader.GetString(2),
                CreatedAt = DateTime.Parse(
                    reader.GetString(3),
                    null,
                    System.Globalization.DateTimeStyles.RoundtripKind)
            };
        }
    }

    private static IEnumerable<SecurityIncident> ReadIncidents(SqliteConnection connection)
    {
        using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT Id, Title, Description, Type, Severity, Status, CreatedAt, UpdatedAt
            FROM SecurityIncidents
            ORDER BY CreatedAt;
            """;
        using var reader = command.ExecuteReader();
        while (reader.Read())
        {
            yield return new SecurityIncident
            {
                Id = Guid.Parse(reader.GetString(0)),
                Title = reader.GetString(1),
                Description = reader.GetString(2),
                Type = reader.GetString(3),
                Severity = reader.GetString(4),
                Status = reader.GetString(5),
                CreatedAt = DateTime.Parse(
                    reader.GetString(6),
                    null,
                    System.Globalization.DateTimeStyles.RoundtripKind),
                UpdatedAt = reader.IsDBNull(7)
                    ? null
                    : DateTime.Parse(
                        reader.GetString(7),
                        null,
                        System.Globalization.DateTimeStyles.RoundtripKind)
            };
        }
    }

    private static bool IsPlainSqliteDatabase(string databasePath)
    {
        if (!File.Exists(databasePath) || new FileInfo(databasePath).Length < 16)
        {
            return false;
        }

        Span<byte> header = stackalloc byte[16];
        using var stream = new FileStream(
            databasePath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.ReadWrite);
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
}
