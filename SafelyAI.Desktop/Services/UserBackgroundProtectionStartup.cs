using System.Diagnostics;
using System.IO;
using System.Security;
using System.Security.Principal;
using System.Text;
using System.Xml;
using Microsoft.Win32;
using System.Xml.Linq;

namespace SafelyAI.Desktop.Services;

/// <summary>Opt-in current-user logon startup for SAFELY AI's user-mode download guard.</summary>
public static class UserBackgroundProtectionStartup
{
    private const string RunKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string ValueName = "SAFELY AI Background Protection";
    private const string TaskName = "SAFELY AI Background Protection";

    public static bool IsEnabled()
    {
        if (!OperatingSystem.IsWindows()) return false;
        using var key = Registry.CurrentUser.OpenSubKey(RunKeyPath, writable: false);
        return key?.GetValue(ValueName) is string value
            && !string.IsNullOrWhiteSpace(value)
            && IsScheduledTaskRegistered();
    }

    private static bool IsScheduledTaskRegistered()
    {
        try
        {
            RunSchtasks("/Query", "/TN", TaskName);
            return true;
        }
        catch (InvalidOperationException)
        {
            return false;
        }
        catch (TimeoutException)
        {
            return false;
        }
        catch (FileNotFoundException)
        {
            return false;
        }
    }

    public static void EnableAndStart()
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Le démarrage automatique nécessite Windows.");
        var processPath = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(processPath) || !File.Exists(processPath))
            throw new InvalidOperationException("Impossible de déterminer le chemin de l’application SAFELY AI.");
        var executable = Path.GetFullPath(processPath);
        var launchArguments = new List<string>();
        if (Path.GetFileNameWithoutExtension(executable).Equals("dotnet", StringComparison.OrdinalIgnoreCase))
        {
            var entryAssembly = Environment.GetCommandLineArgs().FirstOrDefault(argument => argument.EndsWith(".dll", StringComparison.OrdinalIgnoreCase));
            if (entryAssembly is null || !File.Exists(entryAssembly))
                throw new InvalidOperationException("L’assembly SAFELY AI n’a pas pu être localisé pour le démarrage en arrière-plan.");
            launchArguments.Add(Path.GetFullPath(entryAssembly));
        }
        launchArguments.Add(BackgroundProtectionRunner.StartupArgument);
        var command = $"\"{executable}\" {string.Join(" ", launchArguments.Select(QuoteArgument))}";

        try
        {
            RegisterRestartableTask(executable, launchArguments);
            using (var key = Registry.CurrentUser.CreateSubKey(RunKeyPath, writable: true))
            {
                if (key is null) throw new SecurityException("Impossible d’ouvrir le registre de démarrage de l’utilisateur.");
                key.SetValue(ValueName, command, RegistryValueKind.String);
            }

            var startInfo = new ProcessStartInfo(executable)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                WindowStyle = ProcessWindowStyle.Hidden
            };
            foreach (var argument in launchArguments) startInfo.ArgumentList.Add(argument);
            using var guardProcess = Process.Start(startInfo);
        }
        catch
        {
            // Do not leave an automatic-start entry behind when the immediate launch fails.
            Disable();
            throw;
        }
    }

    private static string QuoteArgument(string argument) => $"\"{argument.Replace("\"", "\\\"")}\"";

    private static void RegisterRestartableTask(string executable, IReadOnlyList<string> arguments)
    {
        var sid = WindowsIdentity.GetCurrent().User?.Value
            ?? throw new SecurityException("Impossible de déterminer l’utilisateur Windows pour la tâche de protection.");
        XNamespace ns = "http://schemas.microsoft.com/windows/2004/02/mit/task";
        var task = new XDocument(new XDeclaration("1.0", "UTF-16", null), new XElement(ns + "Task", new XAttribute("version", "1.4"),
            new XElement(ns + "RegistrationInfo", new XElement(ns + "Description", "Protection en arrière-plan SAFELY AI pour la session utilisateur.")),
            new XElement(ns + "Triggers", new XElement(ns + "LogonTrigger",
                new XElement(ns + "Enabled", "true"), new XElement(ns + "UserId", sid))),
            new XElement(ns + "Principals", new XElement(ns + "Principal", new XAttribute("id", "Author"),
                new XElement(ns + "UserId", sid), new XElement(ns + "LogonType", "InteractiveToken"), new XElement(ns + "RunLevel", "LeastPrivilege"))),
            new XElement(ns + "Settings",
                new XElement(ns + "MultipleInstancesPolicy", "IgnoreNew"),
                new XElement(ns + "DisallowStartIfOnBatteries", "false"),
                new XElement(ns + "StopIfGoingOnBatteries", "false"),
                new XElement(ns + "StartWhenAvailable", "true"),
                new XElement(ns + "Enabled", "true"),
                new XElement(ns + "ExecutionTimeLimit", "PT0S"),
                new XElement(ns + "RestartOnFailure", new XElement(ns + "Interval", "PT1M"), new XElement(ns + "Count", "3"))),
            new XElement(ns + "Actions", new XAttribute("Context", "Author"), new XElement(ns + "Exec",
                new XElement(ns + "Command", executable),
                new XElement(ns + "Arguments", string.Join(" ", arguments.Select(QuoteArgument))),
                new XElement(ns + "WorkingDirectory", Path.GetDirectoryName(executable)!)))));

        var taskDirectory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SafelyAI", "Tasks");
        Directory.CreateDirectory(taskDirectory);
        var xmlPath = Path.Combine(taskDirectory, $"{Guid.NewGuid():N}.xml");
        try
        {
            // schtasks.exe imports UTF-16 task files reliably; a UTF-8 file without a declaration
            // is misread by some Windows builds as malformed XML at line 1, column 2.
            using (var writer = XmlWriter.Create(xmlPath, new XmlWriterSettings
            {
                Encoding = Encoding.Unicode,
                Indent = true
            }))
                task.Save(writer);
            RunSchtasks("/Create", "/TN", TaskName, "/XML", xmlPath, "/F");
        }
        finally
        {
            try { File.Delete(xmlPath); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }

    private static void RunSchtasks(params string[] arguments)
    {
        var schtasks = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "schtasks.exe");
        if (!File.Exists(schtasks)) throw new FileNotFoundException("schtasks.exe est introuvable.", schtasks);
        var startInfo = new ProcessStartInfo(schtasks)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        foreach (var argument in arguments) startInfo.ArgumentList.Add(argument);
        using var process = Process.Start(startInfo) ?? throw new InvalidOperationException("Windows n’a pas pu démarrer le Planificateur de tâches.");
        var standardOutput = process.StandardOutput.ReadToEndAsync();
        var standardError = process.StandardError.ReadToEndAsync();
        if (!process.WaitForExit(30_000))
        {
            process.Kill(entireProcessTree: true);
            throw new TimeoutException("Le Planificateur de tâches n’a pas répondu.");
        }
        Task.WaitAll(standardOutput, standardError);
        if (process.ExitCode != 0)
        {
            var details = string.Join(Environment.NewLine,
                new[] { standardError.Result, standardOutput.Result }.Where(value => !string.IsNullOrWhiteSpace(value)).Select(value => value.Trim()));
            throw new InvalidOperationException(
                $"Le Planificateur de tâches a refusé l’opération sur « {TaskName} » (code {process.ExitCode})."
                + (details.Length > 0 ? $"{Environment.NewLine}{details}" : string.Empty));
        }
    }

    public static void Disable()
    {
        if (!OperatingSystem.IsWindows()) return;
        using (var key = Registry.CurrentUser.OpenSubKey(RunKeyPath, writable: true))
            key?.DeleteValue(ValueName, throwOnMissingValue: false);

        try { RunSchtasks("/Delete", "/TN", TaskName, "/F"); }
        catch (InvalidOperationException) { }
        catch (TimeoutException) { }
        catch (FileNotFoundException) { }

        try
        {
            using var stopEvent = EventWaitHandle.OpenExisting(BackgroundProtectionRunner.StopEventName);
            stopEvent.Set();
        }
        catch (WaitHandleCannotBeOpenedException) { }
        catch (UnauthorizedAccessException) { }
    }
}
