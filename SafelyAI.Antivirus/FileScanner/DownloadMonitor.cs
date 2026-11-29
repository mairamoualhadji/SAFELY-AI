using System.Collections.Concurrent;

namespace SafelyAI.Antivirus.FileScanner;

public sealed record DownloadReadyEventArgs(string Path, DateTime DetectedAt, bool IsReconciliation);

/// <summary>Opt-in watcher for a user folder tree; optionally reconciles existing files and emits only after sizes settle.</summary>
public sealed class DownloadMonitor : IDisposable
{
    private const int MaxReadyFilesPerCheck = 8;
    private const int MaxPendingFiles = 50_000;
    private readonly FileSystemWatcher _watcher;
    private readonly ConcurrentDictionary<string, (long Length, int StableChecks, bool IsReconciliation)> _pending = new(StringComparer.OrdinalIgnoreCase);
    private readonly Timer _timer;
    private readonly bool _reconcileExistingOnStart;
    private readonly bool _includeSubdirectories;
    private readonly int _maxStartupReconciliationFiles;
    private int _checking;
    private int _pendingLimitReported;
    public event EventHandler<DownloadReadyEventArgs>? DownloadReady;
    public event Action<string>? MonitoringError;
    public DownloadMonitor(string? directory = null, TimeSpan? pollingInterval = null,
        bool reconcileExistingOnStart = true, int maxStartupReconciliationFiles = 20_000, bool includeSubdirectories = false)
    {
        if (maxStartupReconciliationFiles < 1) throw new ArgumentOutOfRangeException(nameof(maxStartupReconciliationFiles));
        _reconcileExistingOnStart = reconcileExistingOnStart;
        _includeSubdirectories = includeSubdirectories;
        _maxStartupReconciliationFiles = maxStartupReconciliationFiles;
        var downloads = directory ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
        if (!Directory.Exists(downloads)) Directory.CreateDirectory(downloads);
        _watcher = new FileSystemWatcher(downloads) { IncludeSubdirectories = includeSubdirectories, InternalBufferSize = 32 * 1024, NotifyFilter = NotifyFilters.FileName | NotifyFilters.Size | NotifyFilters.LastWrite, EnableRaisingEvents = false };
        _watcher.Created += QueueFile; _watcher.Changed += QueueFile; _watcher.Renamed += QueueRenamed; _watcher.Error += OnWatcherError;
        var interval = pollingInterval ?? TimeSpan.FromSeconds(1);
        _timer = new Timer(_ => CheckPending(), null, interval, interval);
    }
    public string DirectoryPath => _watcher.Path;
    public void Start()
    {
        _watcher.EnableRaisingEvents = true;
        if (!_reconcileExistingOnStart) return;
        try
        {
            int queued = 0;
            foreach (var path in EnumerateFilesSafely())
            {
                if (queued == _maxStartupReconciliationFiles)
                {
                    MonitoringError?.Invoke($"Le dossier surveillé contient plus de {_maxStartupReconciliationFiles:N0} fichiers; le contrôle initial est partiel.");
                    break;
                }

                Queue(path, isReconciliation: true);
                queued++;
            }

            if (queued > 0)
                MonitoringError?.Invoke($"Contrôle initial de {queued:N0} fichier(s) déjà présent(s) dans {_watcher.Path} après stabilisation de leur taille.");
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            MonitoringError?.Invoke($"Le contrôle initial du dossier surveillé a échoué : {exception.Message}");
        }
    }
    public void Stop() => _watcher.EnableRaisingEvents = false;
    public void SetPollingInterval(TimeSpan interval) => _timer.Change(interval, interval);
    private void QueueRenamed(object sender, RenamedEventArgs e) => Queue(e.FullPath);
    private void QueueFile(object sender, FileSystemEventArgs e) => Queue(e.FullPath);
    private void Queue(string path, bool isReconciliation = false)
    {
        if (Directory.Exists(path)) return;
        if (!_pending.ContainsKey(path) && _pending.Count >= MaxPendingFiles)
        {
            if (Interlocked.Exchange(ref _pendingLimitReported, 1) == 0)
                MonitoringError?.Invoke($"La file d’attente de {_watcher.Path} a atteint {MaxPendingFiles:N0} fichiers; les nouveaux événements sont temporairement ignorés.");
            return;
        }
        _pending.AddOrUpdate(path, (-1, 0, isReconciliation), (_, previous) => (-1, 0, previous.IsReconciliation && isReconciliation));
    }
    private void OnWatcherError(object sender, ErrorEventArgs e)
    {
        try
        {
            // FileSystemWatcher can overflow and lose events; reconcile the monitored tree instead
            // of silently claiming continuous coverage.
            int queued = 0;
            foreach (var path in EnumerateFilesSafely())
            {
                if (queued == _maxStartupReconciliationFiles)
                {
                    MonitoringError?.Invoke($"Windows a perdu des événements du dossier surveillé. Il contient plus de {_maxStartupReconciliationFiles:N0} fichiers; la resynchronisation est partielle et la surveillance doit être vérifiée.");
                    return;
                }
                Queue(path, isReconciliation: true); queued++;
            }
            MonitoringError?.Invoke($"Windows a perdu des événements sous {_watcher.Path}. Les fichiers présents sont rebalayés; vérifiez les dernières alertes.");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            MonitoringError?.Invoke($"La surveillance de {_watcher.Path} a perdu des événements et le dossier n’a pas pu être resynchronisé : {ex.Message}");
        }
    }

    private IEnumerable<string> EnumerateFilesSafely()
    {
        var directories = new Stack<string>();
        directories.Push(_watcher.Path);
        while (directories.Count > 0)
        {
            var current = directories.Pop();
            IEnumerable<string> files;
            try { files = Directory.EnumerateFiles(current); }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                MonitoringError?.Invoke($"Dossier ignoré pendant la resynchronisation : {current}; {exception.Message}");
                continue;
            }

            foreach (var file in files) yield return file;
            if (!_includeSubdirectories) continue;

            IEnumerable<string> children;
            try { children = Directory.EnumerateDirectories(current); }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                MonitoringError?.Invoke($"Sous-dossiers illisibles pendant la resynchronisation : {current}; {exception.Message}");
                continue;
            }

            foreach (var child in children)
            {
                try
                {
                    if ((File.GetAttributes(child) & FileAttributes.ReparsePoint) == 0)
                        directories.Push(child);
                }
                catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
                {
                    MonitoringError?.Invoke($"Lien ou dossier ignoré pendant la resynchronisation : {child}; {exception.Message}");
                }
            }
        }
    }
    private void CheckPending()
    {
        if (Interlocked.Exchange(ref _checking, 1) != 0) return;
        try
        {
            var emitted = 0;
            foreach (var pair in _pending.ToArray())
            {
                if (emitted >= MaxReadyFilesPerCheck) break;
                try
                {
                    if (!File.Exists(pair.Key)) { _pending.TryRemove(pair.Key, out _); continue; }
                    var length = new FileInfo(pair.Key).Length;
                    var stable = length == pair.Value.Length ? pair.Value.StableChecks + 1 : 0;
                    if (stable >= 2)
                    {
                        if (_pending.TryRemove(pair.Key, out var removed))
                        {
                            DownloadReady?.Invoke(this, new(pair.Key, DateTime.Now, removed.IsReconciliation));
                            emitted++;
                        }
                    }
                    else _pending[pair.Key] = (length, stable, pair.Value.IsReconciliation);
                }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { _pending.TryRemove(pair.Key, out _); }
            }
        }
        finally
        {
            if (_pending.Count < MaxPendingFiles / 2) Volatile.Write(ref _pendingLimitReported, 0);
            Volatile.Write(ref _checking, 0);
        }
    }
    public void Dispose() { _watcher.Dispose(); _timer.Dispose(); _pending.Clear(); }
}
