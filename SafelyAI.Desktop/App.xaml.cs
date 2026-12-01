using System.Windows;
using System.IO;
using SafelyAI.Desktop.Services;
using SafelyAI.Desktop.Views;

namespace SafelyAI.Desktop;

public partial class App : Application
{
    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        if (e.Args.Any(argument => StringComparer.OrdinalIgnoreCase.Equals(argument, BackgroundProtectionRunner.StartupArgument)))
        {
            ShutdownMode = ShutdownMode.OnExplicitShutdown;
            try { await new BackgroundProtectionRunner().RunAsync(); }
            catch (Exception exception)
            {
                Environment.ExitCode = 1;
                try
                {
                    var logDirectory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SafelyAI", "Logs");
                    Directory.CreateDirectory(logDirectory);
                    File.AppendAllText(Path.Combine(logDirectory, "background-protection.log"), $"{DateTimeOffset.Now:O} [CRITICAL] Agent impossible à démarrer : {exception.Message}{Environment.NewLine}");
                }
                catch { }
            }
            Shutdown();
            return;
        }

        if (e.Args.Any(argument => StringComparer.OrdinalIgnoreCase.Equals(argument, "--self-test-antivirus")))
        {
            ShutdownMode = ShutdownMode.OnExplicitShutdown;
            try
            {
                var result = await new AntivirusSelfTestService().RunAsync();
                var logDirectory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SafelyAI", "Logs");
                Directory.CreateDirectory(logDirectory);
                File.AppendAllText(Path.Combine(logDirectory, "antivirus-self-test.log"),
                    $"{DateTimeOffset.Now:O} [{(result.Passed ? "PASS" : "FAIL")}] {result.Message}{Environment.NewLine}");
                Environment.ExitCode = result.Passed ? 0 : 1;
            }
            catch (Exception exception)
            {
                Environment.ExitCode = 1;
                try
                {
                    var logDirectory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SafelyAI", "Logs");
                    Directory.CreateDirectory(logDirectory);
                    File.AppendAllText(Path.Combine(logDirectory, "antivirus-self-test.log"),
                        $"{DateTimeOffset.Now:O} [ERROR] {exception.Message}{Environment.NewLine}");
                }
                catch { }
            }
            Shutdown();
            return;
        }

        if (e.Args.Any(argument => StringComparer.OrdinalIgnoreCase.Equals(argument, "--update-clamav-signatures")))
        {
            ShutdownMode = ShutdownMode.OnExplicitShutdown;
            try
            {
                var result = await new SafelyAI.Antivirus.FileScanner.ClamAvSignatureUpdater().UpdateIfDueAsync();
                var logDirectory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SafelyAI", "Logs");
                Directory.CreateDirectory(logDirectory);
                File.AppendAllText(Path.Combine(logDirectory, "clamav-update.log"),
                    $"{DateTimeOffset.Now:O} [{(result.Available ? "INFO" : "ERROR")}] {(result.Updated ? "UPDATED · " : "CHECK · ")}{result.Message}{Environment.NewLine}");
                var isCurrent = result.Message.StartsWith("Base ClamAV locale présente", StringComparison.OrdinalIgnoreCase);
                Environment.ExitCode = result.Updated || isCurrent ? 0 : 1;
            }
            catch (Exception exception)
            {
                Environment.ExitCode = 1;
                try
                {
                    var logDirectory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SafelyAI", "Logs");
                    Directory.CreateDirectory(logDirectory);
                    File.AppendAllText(Path.Combine(logDirectory, "clamav-update.log"),
                        $"{DateTimeOffset.Now:O} [ERROR] {exception.Message}{Environment.NewLine}");
                }
                catch { }
            }
            Shutdown();
            return;
        }

        var mainWindow = new MainWindow();
        MainWindow = mainWindow;
        mainWindow.Show();
    }
}
