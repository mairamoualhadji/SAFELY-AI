
using System;
using System.IO;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Data.Sqlite;

using SafelyAI.WebProtection.PhishingDetection;
using SafelyAI.WebProtection.DomainReputation;
using SafelyAI.WebProtection.Certificates;
using SafelyAI.WebProtection.DownloadAnalysis;
using SafelyAI.Maintenance.Diagnostics;
using SafelyAI.Maintenance.Repair;
using SafelyAI.Maintenance.Optimization;

// ==========================================
// TEST PHISHING DETECTION
// ==========================================

var detector = new PhishingDetector();

string[] urls =
{
    "https://www.google.com",
    "https://google-login.example.com",
    "https://paypal-security.example.com",
    "http://192.168.1.10/login"
};

foreach (string url in urls)
{
    var result = detector.Analyze(url);

    Console.WriteLine("\nURL : " + result.Url);
    Console.WriteLine("Score : " + result.RiskScore + "/100");
    Console.WriteLine("Niveau : " + result.RiskLevel);

    foreach (string finding in result.Findings)
    {
        Console.WriteLine("- " + finding);
    }
}

// ==========================================
// TEST DOMAIN REPUTATION
// ==========================================

Console.WriteLine("\n=== TEST DOMAIN REPUTATION ===");

var reputationChecker = new DomainReputationChecker();

string[] reputationUrls =
{
    "https://www.google.com",
    "https://secure-login.xyz",
    "https://192.168.1.10",
    "https://paypal-account.top"
};

foreach (string url in reputationUrls)
{
    var result = reputationChecker.Analyze(url);

    Console.WriteLine($"\nURL : {result.Url}");
    Console.WriteLine($"Score : {result.RiskScore}/100");
    Console.WriteLine($"Niveau : {result.RiskLevel}");

    foreach (string finding in result.Findings)
    {
        Console.WriteLine("- " + finding);
    }
}

// ==========================================
// TEST CERTIFICATS HTTPS
// ==========================================

Console.WriteLine("\n=== TEST CERTIFICATS HTTPS ===");

var certificateAnalyzer = new CertificateAnalyzer();

string[] certificateUrls =
{
    "https://www.google.com",
    "https://expired.badssl.com"
};

foreach (string url in certificateUrls)
{
    var result = await certificateAnalyzer.AnalyzeAsync(url);

    Console.WriteLine($"\nURL : {result.Url}");
    Console.WriteLine($"Connexion réussie : {result.ConnectionSuccessful}");

    if (result.ConnectionSuccessful)
    {
        Console.WriteLine($"Sujet : {result.Subject}");
        Console.WriteLine($"Émetteur : {result.Issuer}");
        Console.WriteLine($"Expiration : {result.ExpirationDate}");
    }

    Console.WriteLine($"Score : {result.RiskScore}/100");
    Console.WriteLine($"Niveau : {result.RiskLevel}");

    foreach (string finding in result.Findings)
    {
        Console.WriteLine("- " + finding);
    }
}

// ==========================================
// TEST DOWNLOAD ANALYZER
// ==========================================

Console.WriteLine("\n=== TEST DOWNLOAD ANALYZER ===");

var downloadAnalyzer = new DownloadAnalyzer();

string testFolder = Path.Combine(
    Path.GetTempPath(),
    "SafelyAI-DownloadTests"
);

Directory.CreateDirectory(testFolder);

string[] testFiles =
{
    Path.Combine(testFolder, "document.txt"),
    Path.Combine(testFolder, "setup.exe"),
    Path.Combine(testFolder, "facture.pdf.exe")
};

File.WriteAllText(testFiles[0], "Document de test");
File.WriteAllText(testFiles[1], "Fichier de test inoffensif");
File.WriteAllText(testFiles[2], "Fichier de test inoffensif");

foreach (string file in testFiles)
{
    var result = downloadAnalyzer.Analyze(file);

    Console.WriteLine($"\nFichier : {result.FileName}");
    Console.WriteLine($"Extension : {result.Extension}");
    Console.WriteLine($"Taille : {result.FileSize} octets");
    Console.WriteLine($"SHA-256 : {result.SHA256}");
    Console.WriteLine($"Score : {result.RiskScore}/100");
    Console.WriteLine($"Niveau : {result.RiskLevel}");

    foreach (string finding in result.Findings)
    {
        Console.WriteLine("- " + finding);
    }
}

// ==========================================
// TEST SYSTEM DIAGNOSTICS
// ==========================================

Console.WriteLine("\n=== TEST SYSTEM DIAGNOSTICS ===");

var diagnostics = new SystemDiagnostics();
var system = diagnostics.Analyze();

Console.WriteLine($"Succès : {system.Success}");
Console.WriteLine($"Statut : {system.Status}");
Console.WriteLine($"Ordinateur : {system.ComputerName}");
Console.WriteLine($"Utilisateur : {system.UserName}");
Console.WriteLine($"Système : {system.OperatingSystem}");
Console.WriteLine($"Processeurs logiques : {system.ProcessorCount}");
Console.WriteLine($"Système 64 bits : {system.Is64BitOperatingSystem}");
Console.WriteLine($"RAM totale : {system.TotalMemoryGB} Go");
Console.WriteLine($"RAM disponible : {system.AvailableMemoryGB} Go");
Console.WriteLine($"Disque total : {system.TotalDiskSpaceGB} Go");
Console.WriteLine($"Espace libre : {system.FreeDiskSpaceGB} Go");

// ==========================================
// TEST SYSTEM REPAIR
// ==========================================

Console.WriteLine("\n=== TEST SYSTEM REPAIR ===");

var repair = new SystemRepair();

bool isAdmin = repair.IsAdministrator();

Console.WriteLine($"Windows détecté : {OperatingSystem.IsWindows()}");
Console.WriteLine($"Droits administrateur : {isAdmin}");

if (isAdmin)
{
    Console.WriteLine("Le système est prêt pour les opérations de réparation.");
}
else
{
    Console.WriteLine("Les réparations nécessiteront une exécution en administrateur.");
}

// ==========================================
// TEST SYSTEM OPTIMIZER
// ==========================================

Console.WriteLine("\n=== TEST SYSTEM OPTIMIZER ===");

var optimizer = new SystemOptimizer();

var optimization = optimizer.AnalyzeTemporaryFiles();

Console.WriteLine($"Succès : {optimization.Success}");
Console.WriteLine($"Message : {optimization.Message}");
Console.WriteLine($"Fichiers détectés : {optimization.FilesFound}");
Console.WriteLine($"Fichiers ignorés : {optimization.SkippedFiles}");
Console.WriteLine($"Espace récupérable : {optimization.TotalSize / 1024.0 / 1024.0:F2} Mo");

Console.WriteLine("Aucun fichier supprimé.");

// ==========================================
// TEST NETTOYAGE SECURISE
// ==========================================

Console.WriteLine("\n=== TEST NETTOYAGE SECURISE ===");

var cleanupOptimizer = new SystemOptimizer();

// Test 1 : nettoyage sans confirmation
var test1 = cleanupOptimizer.CleanTemporaryFiles(
    new List<string>(),
    false
);

Console.WriteLine("\nTest sans confirmation :");
Console.WriteLine($"Succès : {test1.Success}");
Console.WriteLine($"Message : {test1.Message}");

// Test 2 : fichier situé hors du dossier temporaire
var test2 = cleanupOptimizer.CleanTemporaryFiles(
    new List<string> { @"C:\Windows\test.txt" },
    true
);

Console.WriteLine("\nTest fichier externe :");
Console.WriteLine($"Fichiers supprimés : {test2.FilesDeleted}");
Console.WriteLine($"Fichiers ignorés : {test2.SkippedFiles}");
Console.WriteLine($"Message : {test2.Message}");

Console.WriteLine("\n=== FIN DES TESTS SAFELY AI ===");

Console.WriteLine("\n=== TEST SUPPRESSION CONTROLEE ===");

var testOptimizer = new SystemOptimizer();

// Création d'un fichier temporaire inoffensif
string testFile = Path.Combine(
    Path.GetTempPath(),
    "SafelyAI_Test_Cleanup.txt"
);

File.WriteAllText(testFile, "Fichier temporaire de test SAFELY AI");

// Vérifier que le fichier existe
Console.WriteLine($"Fichier créé : {File.Exists(testFile)}");

// Demander la suppression avec confirmation
var cleanupResult = testOptimizer.CleanTemporaryFiles(
    new List<string> { testFile },
    true
);

Console.WriteLine($"Nettoyage réussi : {cleanupResult.Success}");
Console.WriteLine($"Fichiers supprimés : {cleanupResult.FilesDeleted}");
Console.WriteLine($"Fichiers ignorés : {cleanupResult.SkippedFiles}");
Console.WriteLine($"Message : {cleanupResult.Message}");

// Vérification finale
Console.WriteLine($"Fichier encore présent : {File.Exists(testFile)}");

Console.WriteLine("\n=== TEST RISK ANALYZER ===");

var riskAnalyzer = new SafelyAI.Response.RiskEngine.RiskAnalyzer();

int[] scores = { 10, 45, 70, 90, 120 };

foreach (int score in scores)
{
    var risk = riskAnalyzer.Analyze(score);

    Console.WriteLine($"\nScore : {score}");
    Console.WriteLine($"Analyse réussie : {risk.Success}");
    Console.WriteLine($"Niveau : {risk.Level}");
    Console.WriteLine($"Recommandation : {risk.Recommendation}");
    Console.WriteLine($"Message : {risk.Message}");
}

Console.WriteLine("\n=== TEST INCIDENT MANAGER ===");

var incidentManager =
    new SafelyAI.Response.IncidentManager.IncidentManager();

// Création d'un incident
var incident = incidentManager.CreateIncident(
    "Activité suspecte",
    "Un comportement inhabituel a été détecté.",
    "Comportement suspect",
    "Élevé"
);

Console.WriteLine($"Incident créé : {incident.Id}");
Console.WriteLine($"Titre : {incident.Title}");
Console.WriteLine($"Gravité : {incident.Severity}");
Console.WriteLine($"Statut : {incident.Status}");

// Vérification de la liste
Console.WriteLine(
    $"Nombre d'incidents : {incidentManager.GetAllIncidents().Count}"
);

// Mise à jour du statut
bool updated = incidentManager.UpdateIncidentStatus(
    incident.Id,
    "En cours"
);

Console.WriteLine($"Mise à jour réussie : {updated}");
Console.WriteLine($"Nouveau statut : {incident.Status}");

// Recherche par identifiant
var found = incidentManager.GetIncidentById(incident.Id);

Console.WriteLine($"Incident retrouvé : {found != null}");

Console.WriteLine("\n=== TEST RECOVERY MANAGER ===");

var recoveryManager =
    new SafelyAI.Response.Recovery.RecoveryManager();

// Créer un fichier de sauvegarde temporaire
string backupPath = Path.Combine(
    Path.GetTempPath(),
    "SafelyAI_Backup_Test.txt"
);

string destinationPath = Path.Combine(
    Path.GetTempPath(),
    "SafelyAI_Restored_Test.txt"
);

// Préparer le fichier de test
File.WriteAllText(backupPath, "Sauvegarde SAFELY AI");

// Nettoyer une éventuelle destination précédente
if (File.Exists(destinationPath))
{
    File.Delete(destinationPath);
}

// Test sans confirmation
var cancelled = recoveryManager.RestoreFile(
    backupPath,
    destinationPath,
    false
);

Console.WriteLine("\n=== TEST DATABASE MANAGER ===");

string databaseDirectory = Path.Combine(
    Path.GetTempPath(),
    $"SafelyAI_DatabaseTest_{Guid.NewGuid():N}"
);
string databasePath = Path.Combine(databaseDirectory, "safely_ai_test.db");

try
{
    var databaseManager =
        new SafelyAI.Infrastructure.Database.DatabaseManager(databasePath);

    Console.WriteLine("\nTest de connexion chiffrée :");
    Console.WriteLine($"Connexion réussie : {databaseManager.TestConnection()}");

    databaseManager.Initialize();
    databaseManager.SaveEvent(new SafelyAI.Core.Models.SecurityEvent
    {
        EventType = "DatabaseSelfTest",
        Description = "Vérification de la persistance SQLCipher.",
        Severity = "Faible"
    });

    databaseManager.Close();

    var reopenedDatabase =
        new SafelyAI.Infrastructure.Database.DatabaseManager(databasePath);
    reopenedDatabase.Initialize();
    Console.WriteLine("Réouverture avec la clé DPAPI : réussie");
    reopenedDatabase.Close();

    var header = File.ReadAllBytes(databasePath).Take(16).ToArray();
    var plainSqliteHeader = "SQLite format 3\0"u8.ToArray();
    Console.WriteLine($"En-tête SQLite lisible en clair : {header.SequenceEqual(plainSqliteHeader)}");
    string keyPath = $"{databasePath}.key";
    Console.WriteLine($"Clé protégée créée : {File.Exists(keyPath)}");

    string temporaryKeyBackupPath = $"{keyPath}.backup";
    File.Move(keyPath, temporaryKeyBackupPath);
    try
    {
        _ = new SafelyAI.Infrastructure.Database.DatabaseManager(databasePath);
        Console.WriteLine("Clé absente refusée : False");
    }
    catch (InvalidOperationException)
    {
        Console.WriteLine("Clé absente refusée : True");
    }
    finally
    {
        File.Move(temporaryKeyBackupPath, keyPath);
    }
}
finally
{
    if (Directory.Exists(databaseDirectory))
    {
        Directory.Delete(databaseDirectory, recursive: true);
    }
}

Console.WriteLine("Fichiers de test supprimés.");

Console.WriteLine("\n=== TEST MIGRATION SQLITE VERS SQLCIPHER ===");

string migrationDirectory = Path.Combine(
    Path.GetTempPath(),
    $"SafelyAI_MigrationTest_{Guid.NewGuid():N}"
);
string legacyDatabasePath = Path.Combine(migrationDirectory, "legacy.db");
string migratedDatabasePath = Path.Combine(migrationDirectory, "safely_ai_migrated.db");

try
{
    Directory.CreateDirectory(migrationDirectory);
    var legacyConnectionString = new SqliteConnectionStringBuilder
    {
        DataSource = legacyDatabasePath,
        Mode = SqliteOpenMode.ReadWriteCreate
    }.ToString();

    using (var legacyConnection = new SqliteConnection(legacyConnectionString))
    {
        legacyConnection.Open();
        using var command = legacyConnection.CreateCommand();
        command.CommandText = """
            CREATE TABLE SecurityEvents (
                Id INTEGER PRIMARY KEY AUTOINCREMENT,
                EventType TEXT NOT NULL,
                Description TEXT NOT NULL,
                Severity TEXT NOT NULL,
                CreatedAt TEXT NOT NULL
            );
            CREATE TABLE SecurityIncidents (
                Id TEXT PRIMARY KEY,
                Title TEXT NOT NULL,
                Description TEXT NOT NULL,
                Type TEXT NOT NULL,
                Severity TEXT NOT NULL,
                Status TEXT NOT NULL,
                CreatedAt TEXT NOT NULL,
                UpdatedAt TEXT NULL
            );
            INSERT INTO SecurityEvents (EventType, Description, Severity, CreatedAt)
            VALUES ('MigrationTest', 'Événement legacy', 'Faible', '2026-11-29T00:00:00.0000000Z');
            INSERT INTO SecurityIncidents
                (Id, Title, Description, Type, Severity, Status, CreatedAt, UpdatedAt)
            VALUES
                ('00000000-0000-0000-0000-000000000001', 'Incident legacy', 'Test de migration',
                 'Migration', 'Modéré', 'Ouvert', '2026-11-29T00:00:00.0000000Z', NULL);
            """;
        command.ExecuteNonQuery();
    }

#pragma warning disable CA1416 // Le scénario de migration est exécuté sur Windows avec DPAPI.
    var migration = SafelyAI.Infrastructure.Database.DatabaseMigrationService
        .MigratePlaintextDatabase(legacyDatabasePath, migratedDatabasePath);
#pragma warning restore CA1416
    var migratedManager =
        new SafelyAI.Infrastructure.Database.DatabaseManager(migratedDatabasePath);
    string backupDatabasePath = Path.Combine(migrationDirectory, "safely_ai_backup.db");
    migratedManager.CreateEncryptedBackup(backupDatabasePath);
    var migratedIncidents = migratedManager.LoadIncidents();
    migratedManager.Close();

    var backupManager =
        new SafelyAI.Infrastructure.Database.DatabaseManager(backupDatabasePath);
    var backupIncidents = backupManager.LoadIncidents();
    backupManager.Close();

#pragma warning disable CA1416 // Audit ACL exécuté sur Windows, cible du service SAFELY AI.
    var backupKeySecurity = new FileInfo($"{backupDatabasePath}.key").GetAccessControl();
    var backupKeyRules = backupKeySecurity.GetAccessRules(
        includeExplicit: true,
        includeInherited: true,
        targetType: typeof(SecurityIdentifier));
    var hasSystemRule = false;
    var hasAdministratorsRule = false;
    foreach (FileSystemAccessRule rule in backupKeyRules)
    {
        if (rule.IdentityReference is not SecurityIdentifier identity)
        {
            continue;
        }

        hasSystemRule |= identity.IsWellKnown(WellKnownSidType.LocalSystemSid);
        hasAdministratorsRule |= identity.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid);
    }
#pragma warning restore CA1416

    var migratedHeader = File.ReadAllBytes(migratedDatabasePath).Take(16).ToArray();
    var backupHeader = File.ReadAllBytes(backupDatabasePath).Take(16).ToArray();
    Console.WriteLine($"Événements migrés : {migration.EventsCopied}");
    Console.WriteLine($"Incidents migrés : {migration.IncidentsCopied}");
    Console.WriteLine($"Source conservée : {File.Exists(legacyDatabasePath)}");
    Console.WriteLine($"Destination chiffrée : {!migratedHeader.SequenceEqual("SQLite format 3\0"u8.ToArray())}");
    Console.WriteLine($"Incident relu après migration : {migratedIncidents.Count == 1}");
    Console.WriteLine($"Sauvegarde chiffrée restaurable : {!backupHeader.SequenceEqual("SQLite format 3\0"u8.ToArray()) && backupIncidents.Count == 1}");
    Console.WriteLine($"ACL clé restreinte : {hasSystemRule && hasAdministratorsRule}");

    string migratedKeyPath = $"{migratedDatabasePath}.key";
    string keyBackupPath = $"{migratedKeyPath}.backup";
    File.Copy(migratedKeyPath, keyBackupPath, overwrite: true);
    try
    {
        File.WriteAllBytes(migratedKeyPath, RandomNumberGenerator.GetBytes(32));
        _ = new SafelyAI.Infrastructure.Database.DatabaseManager(migratedDatabasePath);
        Console.WriteLine("Clé corrompue refusée : False");
    }
    catch (InvalidOperationException)
    {
        Console.WriteLine("Clé corrompue refusée : True");
    }
    finally
    {
        File.Copy(keyBackupPath, migratedKeyPath, overwrite: true);
        File.Delete(keyBackupPath);
    }
}
finally
{
    SqliteConnection.ClearAllPools();
    if (Directory.Exists(migrationDirectory))
    {
        Directory.Delete(migrationDirectory, recursive: true);
    }
}

Console.WriteLine("Fichiers de migration supprimés.");

Console.WriteLine("\n=== TEST QUOTA DE STOCKAGE ===");

string quotaDirectory = Path.Combine(
    Path.GetTempPath(),
    $"SafelyAI_QuotaTest_{Guid.NewGuid():N}"
);

try
{
    Directory.CreateDirectory(quotaDirectory);
    string oldLogPath = Path.Combine(quotaDirectory, "old.log");
    string newLogPath = Path.Combine(quotaDirectory, "new.log");
    string protectedDatabasePath = Path.Combine(quotaDirectory, "safelyai.db");
    string protectedKeyPath = $"{protectedDatabasePath}.key";
    File.WriteAllBytes(oldLogPath, new byte[1024]);
    File.WriteAllBytes(newLogPath, new byte[1024]);
    File.WriteAllBytes(protectedDatabasePath, new byte[1024]);
    File.WriteAllBytes(protectedKeyPath, new byte[1024]);
    File.SetLastWriteTimeUtc(oldLogPath, DateTime.UtcNow.AddDays(-30));

    var quotaService = new SafelyAI.Infrastructure.Database.StorageQuotaService(
        quotaDirectory,
        quotaBytes: 1);
    var quotaReport = quotaService.Analyze();
    var refusedPurge = quotaService.Purge(confirmed: false, DateTime.UtcNow.AddDays(-7));
    var refusalKeptOldLog = !refusedPurge.Confirmed && File.Exists(oldLogPath);
    var purge = quotaService.Purge(confirmed: true, DateTime.UtcNow.AddDays(-7));

    Console.WriteLine($"Quota dépassé : {quotaReport.IsExceeded}");
    Console.WriteLine($"Purge sans confirmation refusée : {refusalKeptOldLog}");
    Console.WriteLine($"Fichier ancien supprimé : {!File.Exists(oldLogPath) && purge.DeletedFiles == 1}");
    Console.WriteLine($"Base et clé conservées : {File.Exists(protectedDatabasePath) && File.Exists(protectedKeyPath)}");
}
finally
{
    if (Directory.Exists(quotaDirectory))
    {
        Directory.Delete(quotaDirectory, recursive: true);
    }
}

Console.WriteLine("Fichiers de quota supprimés.");

Console.WriteLine("\n=== TEST SECURITY LOGGER ===");

string logPath = Path.Combine(
    Path.GetTempPath(),
    "safely_ai_test.log"
);

var logger =
    new SafelyAI.Infrastructure.Logging.SecurityLogger(logPath);

logger.LogInfo("SAFELY AI a démarré.");
logger.LogWarning("Activité inhabituelle détectée.");
logger.LogError("Erreur de test.");

Console.WriteLine("\nVérification du fichier :");
Console.WriteLine($"Fichier créé : {File.Exists(logPath)}");

string logContent = File.ReadAllText(logPath);

Console.WriteLine("\nContenu du journal :");
Console.WriteLine(logContent);

Console.WriteLine(
    $"Nombre d'événements : {File.ReadAllLines(logPath).Length}"
);

File.Delete(logPath);

Console.WriteLine("Fichier de test supprimé.");

Console.WriteLine("\n=== TEST CONFIGURATION MANAGER ===");

string configPath = Path.Combine(
    Path.GetTempPath(),
    "safely_ai_config_test.json"
);

var configManager =
    new SafelyAI.Infrastructure.Configuration.ConfigurationManager(configPath);

// Configuration de test
var testConfig = new
{
    MonitoringEnabled = true,
    ScanFrequency = 30,
    AutomaticUpdates = true
};

// Sauvegarde
configManager.Save(testConfig);

Console.WriteLine("\nTest de sauvegarde :");
Console.WriteLine($"Fichier créé : {configManager.Exists()}");

// Récupération
var loadedConfig = configManager.Load<System.Text.Json.JsonElement>();

Console.WriteLine("\nTest de récupération :");
Console.WriteLine($"Surveillance activée : {loadedConfig.GetProperty("MonitoringEnabled").GetBoolean()}");
Console.WriteLine($"Fréquence : {loadedConfig.GetProperty("ScanFrequency").GetInt32()}");
Console.WriteLine($"Mises à jour automatiques : {loadedConfig.GetProperty("AutomaticUpdates").GetBoolean()}");

// Suppression
bool deleted = configManager.Delete();

Console.WriteLine("\nTest de suppression :");
Console.WriteLine($"Suppression réussie : {deleted}");
Console.WriteLine($"Fichier encore présent : {configManager.Exists()}");

Console.WriteLine("\n=== TEST UPDATE MANAGER ===");

var updateManager =
    new SafelyAI.Infrastructure.Updates.UpdateManager();

Console.WriteLine("\nTest de comparaison des versions :");

bool updateAvailable = updateManager.IsUpdateAvailable(
    "1.0.0",
    "1.1.0"
);

Console.WriteLine($"Mise à jour disponible : {updateAvailable}");

bool noUpdate = updateManager.IsUpdateAvailable(
    "1.1.0",
    "1.0.0"
);

Console.WriteLine($"Aucune mise à jour nécessaire : {!noUpdate}");

bool invalidVersion = updateManager.IsUpdateAvailable(
    "version-invalide",
    "2.0.0"
);

Console.WriteLine($"Version invalide rejetée : {!invalidVersion}");

updateManager.Dispose();

Console.WriteLine("\n=== TEST SECURITY ENGINE ===");

var engine = new SafelyAI.Core.SecurityEngine.SecurityEngineManager();

engine.EventPublisher.ThreatDetected += (sender, e) =>
{
    Console.WriteLine($"Menace signalée : {e.Threat.Name}");
};

engine.EventPublisher.SecurityEventRaised += (sender, e) =>
{
    Console.WriteLine($"Événement signalé : {e.SecurityEvent.EventType}");
};

engine.EventPublisher.IncidentCreated += (sender, e) =>
{
    Console.WriteLine($"Incident signalé : {e.Incident.Title}");
};

// Test de l'analyse d'une menace
var testThreat = new SafelyAI.Core.Models.SecurityThreat
{
    Name = "Fichier suspect",
    ThreatType = "Fichier malveillant",
    Severity = "Critique"
};

var threatResult = engine.AnalyzeThreat(testThreat);

Console.WriteLine($"Analyse réussie : {threatResult.Success}");
Console.WriteLine($"Score : {threatResult.RiskScore}/100");
Console.WriteLine($"Niveau : {threatResult.RiskLevel}");

// Test d'un événement de sécurité
var testEvent = new SafelyAI.Core.Models.SecurityEvent
{
    EventType = "Connexion suspecte",
    Description = "Tentative de connexion inhabituelle.",
    Severity = "Élevé"
};

var eventResult = engine.AnalyzeEvent(testEvent);

Console.WriteLine($"Événement analysé : {eventResult.Success}");
Console.WriteLine($"Score : {eventResult.RiskScore}/100");

// Test de création d'un incident
var testIncident = new SafelyAI.Core.Models.SecurityIncident
{
    Title = "Activité suspecte",
    Description = "Comportement inhabituel détecté.",
    Type = "Sécurité",
    Severity = "Élevé"
};

engine.RegisterIncident(testIncident);

Console.WriteLine("=== FIN TEST SECURITY ENGINE ===");

Console.WriteLine("\n=== TEST LOG EVENT ===");

string eventLogPath = Path.Combine(
    Path.GetTempPath(),
    "SAFELY_AI_LogEvent_Test",
    "security.log"
);

var eventLogger = new SafelyAI.Infrastructure.Logging.SecurityLogger(eventLogPath);

var securityEvent = new SafelyAI.Core.Models.SecurityEvent
{
    EventType = "Connexion suspecte",
    Description = "Une connexion inhabituelle a été détectée.",
    Severity = "Élevé",
    Source = "Test"
};

eventLogger.LogEvent(securityEvent);

Console.WriteLine($"Fichier créé : {File.Exists(eventLogPath)}");

string eventLogContent = File.ReadAllText(eventLogPath);

Console.WriteLine($"Événement enregistré : {eventLogContent.Contains("Connexion suspecte")}");
Console.WriteLine($"Description enregistrée : {eventLogContent.Contains("connexion inhabituelle")}");

Console.WriteLine("=== FIN TEST LOG EVENT ===");

Console.WriteLine("\n=== TEST INCIDENT MANAGER INTERFACE ===");

SafelyAI.Core.Interfaces.IIncidentManager incidentService =
    new SafelyAI.Response.IncidentManager.IncidentManager();

var interfaceIncident = incidentService.CreateIncident(
    "Test interface Core",
    "Vérification de la connexion entre Core et Response.",
    "Sécurité",
    "Élevé"
);

Console.WriteLine($"Incident créé : {interfaceIncident != null}");
Console.WriteLine($"Titre : {interfaceIncident?.Title}");

var foundIncident =
    incidentService.GetIncidentById(interfaceIncident!.Id);

Console.WriteLine($"Incident retrouvé : {foundIncident != null}");

bool statusUpdated = incidentService.UpdateIncidentStatus(
    interfaceIncident.Id,
    "En cours"
);

Console.WriteLine($"Statut modifié : {statusUpdated}");
Console.WriteLine($"Nouveau statut : {interfaceIncident.Status}");

Console.WriteLine("=== FIN TEST INCIDENT MANAGER INTERFACE ===");

Console.WriteLine("\n=== TEST INTEGRATION SECURITY ENGINE ===");


Console.WriteLine("\n=== TEST INTEGRATION SECURITY ENGINE ===");

var integrationIncidentManager =
    new SafelyAI.Response.IncidentManager.IncidentManager();

var securityEngine =
    new SafelyAI.Core.SecurityEngine.SecurityEngineManager(
        integrationIncidentManager
    );

var integrationThreat = new SafelyAI.Core.Models.SecurityThreat
{
    Name = "Fichier suspect",
    Description = "Un comportement potentiellement malveillant a été détecté.",
    ThreatType = "Fichier",
    Severity = "Élevé",
    Source = "Test"
};

var generatedIncident =
    securityEngine.CreateIncidentFromThreat(integrationThreat);

Console.WriteLine($"Incident créé : {generatedIncident != null}");
Console.WriteLine($"Titre : {generatedIncident?.Title}");
Console.WriteLine($"Sévérité : {generatedIncident?.Severity}");

var integrationIncidents =
    integrationIncidentManager.GetAllIncidents();

Console.WriteLine(
    $"Nombre d'incidents enregistrés : {integrationIncidents.Count}"
);

Console.WriteLine("=== FIN TEST INTEGRATION ===");

// ==========================================
// TESTS COMPLETS RECOVERY MANAGER
// ==========================================

Console.WriteLine("\n=== TESTS COMPLETS RECOVERY MANAGER ===");

var recoveryTestManager =
    new SafelyAI.Response.Recovery.RecoveryManager();

string recoveryTestFolder = Path.Combine(
    Path.GetTempPath(),
    "SAFELY_AI_Recovery_Tests_" + Guid.NewGuid().ToString("N")
);

Directory.CreateDirectory(recoveryTestFolder);

string recoveryBackup = Path.Combine(
    recoveryTestFolder,
    "backup.txt"
);

string recoveryDestination = Path.Combine(
    recoveryTestFolder,
    "restored.txt"
);

string existingDestination = Path.Combine(
    recoveryTestFolder,
    "existing.txt"
);

string missingBackup = Path.Combine(
    recoveryTestFolder,
    "missing.txt"
);

File.WriteAllText(recoveryBackup, "Contenu de sauvegarde SAFELY AI");

// TEST 1 : restauration sans confirmation
var recoveryCancelled = recoveryTestManager.RestoreFile(
    recoveryBackup,
    recoveryDestination,
    false
);

Console.WriteLine("\nTest sans confirmation :");
Console.WriteLine($"Restauration refusée : {!recoveryCancelled.Success}");
Console.WriteLine($"Destination créée : {File.Exists(recoveryDestination)}");

// TEST 2 : restauration autorisée
var recoverySuccess = recoveryTestManager.RestoreFile(
    recoveryBackup,
    recoveryDestination,
    true
);

Console.WriteLine("\nTest restauration autorisée :");
Console.WriteLine($"Restauration réussie : {recoverySuccess.Success}");
Console.WriteLine($"Contenu correct : {File.Exists(recoveryDestination) &&
    File.ReadAllText(recoveryDestination) == "Contenu de sauvegarde SAFELY AI"}");

// TEST 3 : empêcher l'écrasement
File.WriteAllText(existingDestination, "Fichier déjà présent");

var recoveryExisting = recoveryTestManager.RestoreFile(
    recoveryBackup,
    existingDestination,
    true
);

Console.WriteLine("\nTest destination déjà existante :");
Console.WriteLine($"Écrasement refusé : {!recoveryExisting.Success}");
Console.WriteLine($"Contenu préservé : {File.ReadAllText(existingDestination) == "Fichier déjà présent"}");

// TEST 4 : sauvegarde inexistante
var recoveryMissing = recoveryTestManager.RestoreFile(
    missingBackup,
    Path.Combine(recoveryTestFolder, "missing_restored.txt"),
    true
);

Console.WriteLine("\nTest sauvegarde inexistante :");
Console.WriteLine($"Restauration refusée : {!recoveryMissing.Success}");

// TEST 5 : historique
var recoveryHistory = recoveryTestManager.GetRecoveryHistory();

Console.WriteLine("\nTest historique :");
Console.WriteLine($"Nombre de restaurations : {recoveryHistory.Count}");
Console.WriteLine($"Historique correct : {recoveryHistory.Count == 1}");
Console.WriteLine($"Identifiant présent : {recoveryHistory.Count == 1 && recoveryHistory[0].Id != Guid.Empty}");

Directory.Delete(recoveryTestFolder, true);

Console.WriteLine("\nDossier de test supprimé.");
Console.WriteLine("=== FIN TESTS COMPLETS RECOVERY MANAGER ===");

