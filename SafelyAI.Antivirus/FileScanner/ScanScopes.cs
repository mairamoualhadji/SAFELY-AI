using System.Runtime.InteropServices;

namespace SafelyAI.Antivirus.FileScanner;

public static class ScanScopes
{
    private static readonly Guid DownloadsFolderId = new("374DE290-123F-4565-9164-39C4925E467B");

    public static string Downloads()
    {
        if (OperatingSystem.IsWindows())
        {
            var folderId = DownloadsFolderId;
            IntPtr path = IntPtr.Zero;
            try
            {
                if (SHGetKnownFolderPath(ref folderId, 0, IntPtr.Zero, out path) >= 0 && path != IntPtr.Zero)
                {
                    var resolved = Marshal.PtrToStringUni(path);
                    if (!string.IsNullOrWhiteSpace(resolved)) return resolved;
                }
            }
            catch (DllNotFoundException) { }
            catch (EntryPointNotFoundException) { }
            finally
            {
                if (path != IntPtr.Zero) Marshal.FreeCoTaskMem(path);
            }
        }

        return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
    }

    public static IEnumerable<string> Quick()
    {
        var directories = new[]
        {
            Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
            Downloads(),
            Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
            Path.GetTempPath()
        };
        foreach (var path in directories.Where(path => !string.IsNullOrWhiteSpace(path) && Directory.Exists(path))
                     .Distinct(StringComparer.OrdinalIgnoreCase))
            yield return path;
    }

    public static IEnumerable<string> Full() => DriveInfo.GetDrives().Where(d => d.IsReady && d.DriveType == DriveType.Fixed).Select(d => d.RootDirectory.FullName);

    [DllImport("shell32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int SHGetKnownFolderPath(ref Guid rfid, uint dwFlags, IntPtr hToken, out IntPtr path);
}
