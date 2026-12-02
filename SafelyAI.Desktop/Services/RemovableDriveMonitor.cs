using System.IO;

namespace SafelyAI.Desktop.Services;

public sealed class RemovableDriveEventArgs(string rootPath) : EventArgs
{
    public string RootPath { get; } = rootPath;
}

/// <summary>Detects removable volumes mounted while the desktop application is running.</summary>
public sealed class RemovableDriveMonitor : IDisposable
{
    private readonly CancellationTokenSource _stop = new();
    private readonly Task _monitorTask;
    private HashSet<string> _knownDrives;
    private bool _disposed;

    public event EventHandler<RemovableDriveEventArgs>? DriveInserted;
    public event EventHandler? DriveListChanged;

    public RemovableDriveMonitor(TimeSpan? pollInterval = null)
    {
        PollInterval = pollInterval ?? TimeSpan.FromSeconds(2);
        if (PollInterval < TimeSpan.FromMilliseconds(500) || PollInterval > TimeSpan.FromMinutes(1))
            throw new ArgumentOutOfRangeException(nameof(pollInterval));

        // Existing drives at application launch are listed for manual scans, but are not
        // treated as newly inserted. Only later mount events trigger an automatic scan.
        _knownDrives = ReadReadyDrives();
        _monitorTask = MonitorAsync(_stop.Token);
    }

    public TimeSpan PollInterval { get; }

    private async Task MonitorAsync(CancellationToken cancellationToken)
    {
        using var timer = new PeriodicTimer(PollInterval);
        try
        {
            while (await timer.WaitForNextTickAsync(cancellationToken).ConfigureAwait(false))
            {
                var current = ReadReadyDrives();
                var inserted = current.Except(_knownDrives, StringComparer.OrdinalIgnoreCase).ToArray();
                var changed = inserted.Length > 0 || _knownDrives.Except(current, StringComparer.OrdinalIgnoreCase).Any();
                _knownDrives = current;

                if (changed)
                    DriveListChanged?.Invoke(this, EventArgs.Empty);

                foreach (var rootPath in inserted)
                    DriveInserted?.Invoke(this, new RemovableDriveEventArgs(rootPath));
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // Normal shutdown when the desktop application closes.
        }
    }

    private static HashSet<string> ReadReadyDrives()
    {
        var drives = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var drive in DriveInfo.GetDrives())
        {
            try
            {
                if (drive.DriveType == DriveType.Removable && drive.IsReady)
                    drives.Add(Path.GetFullPath(drive.RootDirectory.FullName));
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
            catch (System.Security.SecurityException) { }
        }
        return drives;
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _stop.Cancel();
        _stop.Dispose();
    }
}
