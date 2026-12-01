using System.Text;
using System.IO;
using System.Collections.Concurrent;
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

    private readonly string _logPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SafelyAI", "Logs", "background-protection.log");

    public async Task RunAsync(CancellationToken cancellationToken = default)
    {
        if (!OperatingSystem.IsWindows()) return;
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
        var downloadsPath = Path.GetFullPath(ScanScopes.Downloads());
        Directory.CreateDirectory(downloadsPath);
        var monitoredDirectories = ScanScopes.Quick()
            .Where(Directory.Exists)
            .Select(Path.GetFullPath)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();
        var monitors = monitoredDirectories.Select(directory => new DownloadMonitor(
            directory,
            pollingInterval,
            reconcileExistingOnStart: StringComparer.OrdinalIgnoreCase.Equals(directory, downloadsPath),
            maxStartupReconciliationFiles: 20_000,
            includeSubdirectories: false)).ToArray();
        // Reserve enough queue space for the entire bounded Downloads startup reconciliation,
        // plus a buffer for newly arriving files while those older files are scanned.
        var scanQueue = Channel.CreateBounded<DownloadReadyEventArgs>(new BoundedChannelOptions(24_576)
        {
            FullMode = BoundedChannelFullMode.Wait,
            SingleReader = true,
            SingleWriter = false
        });
        var overflowedDirectories = new ConcurrentDictionary<string, byte>(StringComparer.OrdinalIgnoreCase);

        foreach (var monitor in monitors)
        {
            monitor.MonitoringError += message => WriteLog("WARN", message);
            monitor.DownloadReady += (_, item) =>
            {
                if (!scanQueue.Writer.TryWrite(item))
                {
                    if (overflowedDirectories.TryAdd(monitor.DirectoryPath, 0))
                        WriteLog("WARN", $"File d’analyse pleine; resynchronisation du dossier planifiée : {monitor.DirectoryPath}.");
                }
            };
        }
        Task? scanWorker = null;
        Task? clamAvUpdateWorker = null;
        try
        {
            var contentMatcherSelfCheckPassed = FileScannerService.VerifyBuiltInContentMatcher();
            WriteLog(contentMatcherSelfCheckPassed ? "INFO" : "CRITICAL",
                contentMatcherSelfCheckPassed
                    ? "Auto-vérification en mémoire du détecteur EICAR réussie; aucun fichier n’a été créé."
                    : "Auto-vérification du détecteur EICAR échouée; le contrôle du contenu doit être considéré indisponible.");
            scanWorker = ProcessScanQueueAsync(scanQueue.Reader, linkedCancellation.Token);
            clamAvUpdateWorker = UpdateClamAvPeriodicallyAsync(linkedCancellation.Token);
            foreach (var monitor in monitors) monitor.Start();
            WriteLog("INFO", $"Protection en arrière-plan active pour {Environment.UserName}; dossiers surveillés au premier niveau : {string.Join("; ", monitoredDirectories)}. Le contrôle initial porte sur au maximum 20 000 fichiers déjà présents au premier niveau de Téléchargements; les autres dossiers ne sont pas rescannés au démarrage.");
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

        async Task ScanBatchAndRespondAsync(IReadOnlyList<DownloadReadyEventArgs> batch)
        {
            try
            {
                var paths = batch.Select(item => item.Path)
                    .Where(File.Exists)
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToArray();
                if (paths.Length == 0) return;

                var result = await scanner.ScanAsync(paths, cancellationToken: linkedCancellation.Token);
                var findings = result.Threats.ToList();
                foreach (var skipped in result.SkippedDetails?.Take(10) ?? [])
                    WriteLog("WARN", $"Fichier ignoré pendant l’analyse : {skipped.Path}; raison : {skipped.Reason}");
                if (result.SkippedFiles > 10)
                    WriteLog("WARN", $"{result.SkippedFiles - 10} autre(s) fichier(s) ignoré(s) dans ce lot; détails non affichés pour limiter la taille du journal.");

                if (ClamAvScanEngine.FindInstalledScanner() is not null)
                {
                    var clamResult = await clamAvScanner.ScanAsync(paths, linkedCancellation.Token);
                    if (!clamResult.Completed)
                        WriteLog("WARN", $"Analyse ClamAV incomplète pour un lot de {paths.Length} fichier(s) : {clamResult.Message}");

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
                    var isReconciliation = batch.Any(item => item.IsReconciliation);
                    WriteLog("INFO", $"Lot de {paths.Length} fichier(s) analysé{(isReconciliation ? " lors du contrôle initial" : " après détection de changements")}; aucune menace confirmée, {result.SkippedFiles} fichier(s) ignoré(s).");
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
            catch (Exception exception) { WriteLog("ERROR", $"Analyse d’un lot de {batch.Count} fichier(s) impossible : {exception.Message}"); }
        }

        async Task ProcessScanQueueAsync(ChannelReader<DownloadReadyEventArgs> reader, CancellationToken token)
        {
            const int batchSize = 32;
            var batch = new List<DownloadReadyEventArgs>(batchSize);
            while (true)
            {
                token.ThrowIfCancellationRequested();
                batch.Clear();
                while (batch.Count < batchSize && reader.TryRead(out var item))
                    batch.Add(item);
                if (batch.Count > 0)
                {
                    await ScanBatchAndRespondAsync(batch);
                    continue;
                }

                var directory = overflowedDirectories.Keys.FirstOrDefault();
                if (directory is not null && overflowedDirectories.TryRemove(directory, out _))
                {
                    await ReconcileOverflowedDirectoryAsync(directory, token);
                    continue;
                }

                // Poll as well as waiting on the channel: an overflow can be reported just as
                // the reader drains the last queued item, leaving no channel write to wake it.
                var readable = reader.WaitToReadAsync(token).AsTask();
                var poll = Task.Delay(TimeSpan.FromSeconds(1), token);
                if (await Task.WhenAny(readable, poll) == readable && !await readable)
                    return;
            }
        }

        async Task ReconcileOverflowedDirectoryAsync(string directory, CancellationToken token)
        {
            const int batchSize = 32;
            var batch = new List<DownloadReadyEventArgs>(batchSize);
            var queued = 0;
            try
            {
                foreach (var path in Directory.EnumerateFiles(directory, "*", SearchOption.TopDirectoryOnly))
                {
                    token.ThrowIfCancellationRequested();
                    if (!File.Exists(path)) continue;
                    batch.Add(new(path, DateTime.Now, IsReconciliation: true));
                    queued++;
                    if (batch.Count < batchSize) continue;
                    await ScanBatchAndRespondAsync(batch);
                    batch.Clear();
                }

                if (batch.Count > 0)
                    await ScanBatchAndRespondAsync(batch);
                WriteLog("INFO", $"Resynchronisation après saturation terminée pour {directory} : {queued:N0} fichier(s) présent(s) recontrôlé(s).");
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                WriteLog("ERROR", $"Resynchronisation après saturation impossible pour {directory} : {exception.Message}");
            }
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
