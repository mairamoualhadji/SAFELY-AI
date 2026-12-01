using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace SafelyAI.Infrastructure.Database;

/// <summary>
/// Restreint le fichier de clé aux comptes système et administrateurs locaux.
/// </summary>
[SupportedOSPlatform("windows")]
internal static class DatabaseFileSecurity
{
    public static void RestrictKeyFile(string keyPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(keyPath);

        var security = new FileSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(CreateRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null)));
        security.AddAccessRule(CreateRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null)));

        new FileInfo(keyPath).SetAccessControl(security);
    }

    private static FileSystemAccessRule CreateRule(SecurityIdentifier identity)
    {
        return new FileSystemAccessRule(
            identity,
            FileSystemRights.FullControl,
            InheritanceFlags.None,
            PropagationFlags.NoPropagateInherit,
            AccessControlType.Allow);
    }
}
