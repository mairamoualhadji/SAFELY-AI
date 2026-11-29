using System.Text;
using System.IO;
using System.Threading.Channels;
using SafelyAI.Antivirus.FileScanner;
using SafelyAI.Antivirus.Quarantine;
using SafelyAI.Antivirus.SignatureEngine;

namespace SafelyAI.Desktop.Services;

/// <summary>
/// Per-user background guard started by the current user's Run key. This is user-mode monitoring,
/// not a kernel minifilter and cannot guarantee interception before a file is opened or executed.
/// </summary>
public sealed class BackgroundProtectionRunner
{
    public const string StartupArgument = "--background-protection";
    public const string StopEventName = "Local\\SAFELY_AI_BACKGROUND_STOP";
    public const string MutexName = "Local\\SAFELY_AI_BACKGROUND_SINGLE_INSTANCE";

    private readonly string _downloads = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
    private readonly string _logPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SafelyAI", "Logs", "background-protection.log");

    public async Task RunAsync(CancellationToken cancellationToken = default)
    {
        if (!OperatingSystem.IsWindows()) return;
        Directory.CreateDirectory(_downloads);
        Directory.CreateDirectory(Path.GetDirectoryName(_logPath)!);

        using var singleInstance = new Mutex(false, MutexName);
        if (!singleInstance.WaitOne(0)) return;
        using var stopEvent = new EventWaitHandle(false, EventResetMode.ManualReset, StopEventName);
        stopEvent.Reset();
        using var linkedCancellation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var stopWait = ThreadPool.RegisterWaitForSingleObject(stopEvent, (_, _) => linkedCancellation.Cancel(), null, Timeout.Infinite, true);
        var signatures = new SignatureDatabase();
        var scanner = new FileScannerService(signatures);
        var clamAvScanner = new ClamAvScanEngine();
        var quarantine = new QuarantineManager();
        var threatHistory = new ThreatHistoryStore();
        using var feed = new MalwareBazaarSignatureFeed(signatures);
        var pollingInterval = GetPollingInterval(AppPreferencesStore.Load().ProtectionMode);
        var downloadsPath = Path.GetFullPath(_downloads);
        var monitoredDirectories = ScanScopes.Quick()
            .Where(Directory.Exists)
            .Select(Path.GetFullPath)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();
        var monitors = monitoredDirectories.Select(directory => new DownloadMonitor(
            directory,
            pollingInterval,
            reconcileExistingOnStart: true,
            maxStartupReconciliationFiles: StringComparer.OrdinalIgnoreCase.Equals(directory, downloadsPath) ? 20_000 : 2_000,
            includeSubdirectories: true)).ToArray();
        var scanQueue = Channel.CreateBounded<DownloadReadyEventArgs>(new BoundedChannelOptions(256)
        {
            FullMode = BoundedChannelFullMode.Wait,
            SingleReader = true,
            SingleWriter = false
        });

        foreach (var monitor in monitors)
        {
            monitor.MonitoringError += message => WriteLog("WARN", message);
            monitor.DownloadReady += (_, item) =>
            {
                if (!scanQueue.Writer.TryWrite(item))
                    WriteLog("ERROR", $"File d’analyse pleine; fichier non traité automatiquement : {item.Path}. Relancez une analyse locale du dossier.");
            };
        }
        Task? scanWorker = null;
        Task? clamAvUpdateWorker = null;
        try
        {
            scanWorker = ProcessScanQueueAsync(scanQueue.Reader, linkedCancellation.Token);
            clamAvUpdateWorker = UpdateClamAvPeriodicallyAsync(linkedCancellation.Token);
            foreach (var monitor in monitors) monitor.Start();
            WriteLog("INFO", $"Protection en arrière-plan active pour {Environment.UserName}; arborescences surveillées : {string.Join("; ", monitoredDirectories)}. Le contrôle initial récursif porte sur Téléchargements (limite de 20 000 fichiers).");
            if (WindowsCredentialStore.TryRead(out var apiKey))
                await TryUpdateFeedAsync(apiKey, feed, linkedCancellation.Token);
            else
                WriteLog("INFO", "Aucune clé MalwareBazaar configurée. Le guard utilise les signatures déjà présentes et EICAR.");

            using var timer = new PeriodicTimer(TimeSpan.FromMinutes(45));
            while (await timer.WaitForNextTickAsync(linkedCancellation.Token))
            {
                if (!WindowsCredentialStore.TryRead(out var refreshKey)) continue;
                await TryUpdateFeedAsync(refreshKey, feed, linkedCancellation.Token);
            }
        }
        catch (OperationCanceledException) when (linkedCancellation.IsCancellationRequested) { }
        finally
        {
            stopWait.Unregister(null);
            foreach (var monitor in monitors)
            {
                monitor.Stop();
                monitor.Dispose();
            }
            scanQueue.Writer.TryComplete();
            linkedCancellation.Cancel();
            if (scanWorker is not null)
            {
                try { await scanWorker; }
                catch (OperationCanceledException) { }
            }
            if (clamAvUpdateWorker is not null)
            {
                try { await clamAvUpdateWorker; }
                catch (OperationCanceledException) { }
            }
            WriteLog("INFO", "Protection en arrière-plan arrêtée.");
        }

        async Task ScanAndRespondAsync(string path, bool isReconciliation)
        {
            try
            {
                if (!File.Exists(path)) return;
                var result = await scanner.ScanAsync([path], cancellationToken: linkedCancellation.Token);
                var findings = result.Threats.ToList();
                if (ClamAvScanEngine.FindInstalledScanner() is not null)
                {
                    var clamResult = await clamAvScanner.ScanAsync([path], linkedCancellation.Token);
                    if (!clamResult.Completed)
                        WriteLog("WARN", $"Analyse ClamAV incomplète pour {path} : {clamResult.Message}");

                    foreach (var detection in clamResult.Detections)
                    {
                        if (!File.Exists(detection.Path)) continue;
                        await using var stream = new FileStream(detection.Path, FileMode.Open, FileAccess.Read,
                            FileShare.ReadWrite | FileShare.Delete, 64 * 1024, FileOptions.Asynchronous | FileOptions.SequentialScan);
                        var hash = Convert.ToHexString(await System.Security.Cryptography.SHA256.HashDataAsync(stream, linkedCancellation.Token));
                        if (findings.Any(item => StringComparer.OrdinalIgnoreCase.Equals(item.Sha256, hash)
                            && StringComparer.OrdinalIgnoreCase.Equals(Path.GetFullPath(item.Path), Path.GetFullPath(detection.Path))))
                            continue;

                        findings.Add(new FileThreat(detection.SignatureName, detection.Path, hash, FileThreatSeverity.High,
                            "Détection ClamAV confirmée; le fichier est isolé automatiquement par le guard SAFELY AI.", DateTime.Now));
                    }
                }

                if (findings.Count == 0)
                {
                    WriteLog("INFO", $"Fichier analysé{(isReconciliation ? " lors du contrôle initial" : " après détection d’un changement")}: {path}; aucune menace confirmée, {result.SkippedFiles} fichier(s) ignoré(s).");
                    return;
                }

                foreach (var finding in findings)
                {
                    try { threatHistory.RecordDetection(finding); }
                    catch (Exception exception) { WriteLog("WARN", $"Historique de détection indisponible : {finding.Name}; {exception.Message}"); }

                    if (finding.Severity != FileThreatSeverity.High) continue;
                    try
                    {
                        var isolated = quarantine.Quarantine(finding.Path, finding.Sha256);
                        try { threatHistory.SetStatus(finding.Sha256, finding.Path, "En quarantaine"); }
                        catch (Exception exception) { WriteLog("WARN", $"État de quarantaine non enregistré dans l’historique : {finding.Name}; {exception.Message}"); }
                        WriteLog("ALERT", $"Match SHA-256 exact isolé : {finding.Name}; fichier {isolated.Name}; id quarantaine {isolated.Id}; SHA-256 {finding.Sha256}.");
                    }
                    catch (Exception exception)
                    {
                        WriteLog("CRITICAL", $"Match SHA-256 exact détecté mais isolement impossible : {finding.Path}; {exception.Message}");
                    }
                }
                foreach (var finding in result.Threats.Where(item => item.Severity != FileThreatSeverity.High))
                    WriteLog("WARN", $"Indicateur heuristique à vérifier : {finding.Name}; {finding.Path}; {finding.Details}");
            }
            catch (OperationCanceledException) { }
            catch (Exception exception) { WriteLog("ERROR", $"Analyse du téléchargement impossible : {path}; {exception.Message}"); }
        }

        async Task ProcessScanQueueAsync(ChannelReader<DownloadReadyEventArgs> reader, CancellationToken token)
        {
            await foreach (var item in reader.ReadAllAsync(token))
                await ScanAndRespondAsync(item.Path, item.IsReconciliation);
        }
    }

    private async Task TryUpdateFeedAsync(string apiKey, MalwareBazaarSignatureFeed feed, CancellationToken cancellationToken)
    {
        try
        {
            var result = await feed.UpdateAsync(apiKey, cancellationToken);
            WriteLog("INFO", $"Flux MalwareBazaar mis à jour : {result.SignatureCount} SHA-256; {result.UpdatedAtUtc:O}.");
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception exception) { WriteLog("WARN", $"Mise à jour du flux échouée; la base locale précédente est conservée : {exception.Message}"); }
    }

    private async Task UpdateClamAvPeriodicallyAsync(CancellationToken cancellationToken)
    {
        var updater = new ClamAvSignatureUpdater();
        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                var result = await updater.UpdateIfDueAsync(cancellationToken);
                WriteLog(result.Updated ? "INFO" : "WARN", result.Message);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
            catch (Exception exception)
            {
                WriteLog("WARN", $"Mise à jour FreshClam impossible; la base existante reste en place : {exception.Message}");
            }

            await Task.Delay(TimeSpan.FromHours(6), cancellationToken);
        }
    }

    private static TimeSpan GetPollingInterval(string? protectionMode) => protectionMode switch
    {
        "Économie de ressources" => TimeSpan.FromSeconds(3),
        "Protection maximale" => TimeSpan.FromMilliseconds(500),
        _ => TimeSpan.FromSeconds(1)
    };

    private void WriteLog(string level, string message)
    {
        try
        {
            var line = $"{DateTimeOffset.Now:O} [{level}] {message}{Environment.NewLine}";
            File.AppendAllText(_logPath, line, Encoding.UTF8);
            var info = new FileInfo(_logPath);
            if (info.Length > 2_000_000)
            {
                var previous = _logPath + ".1";
                File.Move(_logPath, previous, true);
            }
        }
        catch { /* Monitoring must keep running even if diagnostic logging is unavailable. */ }
    }
}
