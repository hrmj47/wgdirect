using System;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Windows.Forms;

[assembly: AssemblyTitle("WireGuard Direct Manager Setup")]
[assembly: AssemblyDescription("Installs the bilingual WireGuard Direct Manager for Windows")]
[assembly: AssemblyProduct("WireGuard Direct Manager")]
[assembly: AssemblyCopyright("Copyright (c) 2026 hrmj47")]
[assembly: AssemblyFileVersion("1.3.0.0")]
[assembly: AssemblyVersion("1.3.0.0")]

internal static class SetupLauncher
{
    private const string Title = "WireGuard Direct Manager Setup";
    private const string PayloadName = "WGDirect.Payload";

    [STAThread]
    private static int Main(string[] args)
    {
        bool test = args.Length == 1 && args[0] == "--self-test";
        bool elevated = args.Length == 1 && args[0] == "--elevated-install";
        if (args.Length != 0 && !test && !elevated)
            return 2;

        try
        {
            if (!test && !IsAdministrator())
            {
                if (elevated)
                    throw new InvalidOperationException("Setup needs Windows administrator access.");

                using (Process child = Process.Start(new ProcessStartInfo
                {
                    FileName = Assembly.GetExecutingAssembly().Location,
                    Arguments = "--elevated-install",
                    WorkingDirectory = Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                    UseShellExecute = true,
                    Verb = "runas",
                    WindowStyle = ProcessWindowStyle.Hidden
                }))
                {
                    child.WaitForExit();
                    return child.ExitCode;
                }
            }

            return RunSetup(test);
        }
        catch (System.ComponentModel.Win32Exception error)
        {
            if (error.NativeErrorCode != 1223)
                ShowFailure(test, error);
            return error.NativeErrorCode == 1223 ? 1223 : 1;
        }
        catch (Exception error)
        {
            ShowFailure(test, error);
            return 1;
        }
    }

    private static bool IsAdministrator()
    {
        using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
            return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }

    private static void ShowFailure(bool test, Exception error)
    {
        if (test)
            Console.Error.WriteLine(error.Message);
        else
            MessageBox.Show(error.Message, Title, MessageBoxButtons.OK, MessageBoxIcon.Error);
    }

    private static int RunSetup(bool test)
    {
        string parent = test ? Path.GetTempPath() : Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        string staging = Path.Combine(parent, "WGDirect-Setup-" + Guid.NewGuid().ToString("N"));
        if (test)
            Directory.CreateDirectory(staging);
        else
            CreateProtectedStage(staging);

        try
        {
            ExtractPayload(staging);
            int result = RunWizard(staging, true, test);
            if (test && result == 0)
                result = RunWizard(staging, false, true);
            if (!test && result != 0)
                throw new InvalidOperationException("The setup wizard exited with code " + result + ".");
            return result;
        }
        finally
        {
            foreach (string file in Directory.EnumerateFiles(staging))
                File.Delete(file);
            Directory.Delete(staging);
        }
    }

    private static void CreateProtectedStage(string path)
    {
        if (Directory.Exists(path))
            throw new IOException("The setup staging directory already exists.");

        var administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var security = new DirectorySecurity();
        security.SetOwner(administrators);
        security.SetAccessRuleProtection(true, false);
        foreach (SecurityIdentifier identity in new[] { administrators, system })
            security.AddAccessRule(new FileSystemAccessRule(identity, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None, AccessControlType.Allow));

        DirectoryInfo directory = Directory.CreateDirectory(path, security);
        DirectorySecurity actual = directory.GetAccessControl();
        if ((directory.Attributes & FileAttributes.ReparsePoint) != 0 || !actual.AreAccessRulesProtected ||
            !administrators.Equals(actual.GetOwner(typeof(SecurityIdentifier))) ||
            actual.GetAccessRules(true, true, typeof(SecurityIdentifier)).Count != 2)
            throw new IOException("Setup could not verify its protected staging directory.");
        foreach (FileSystemAccessRule rule in actual.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            if (rule.AccessControlType != AccessControlType.Allow ||
                (!administrators.Equals(rule.IdentityReference) && !system.Equals(rule.IdentityReference)))
                throw new IOException("Unexpected permissions on the setup staging directory.");
        }
    }

    private static void ExtractPayload(string staging)
    {
        using (Stream payload = Assembly.GetExecutingAssembly().GetManifestResourceStream(PayloadName))
        using (var archive = new ZipArchive(payload, ZipArchiveMode.Read))
        {
            foreach (ZipArchiveEntry entry in archive.Entries)
            {
                if (String.IsNullOrEmpty(entry.Name) || entry.FullName != entry.Name ||
                    entry.Name == "." || entry.Name == ".." ||
                    entry.Name.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
                    throw new InvalidDataException("The installer contains an invalid file name.");
                entry.ExtractToFile(Path.Combine(staging, entry.Name));
            }
        }
    }

    private static int RunWizard(string staging, bool setup, bool test)
    {
        string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        string powershell = Path.Combine(windows, @"System32\WindowsPowerShell\v1.0\powershell.exe");
        string arguments = "-NoProfile -STA -ExecutionPolicy Bypass -File \"" + Path.Combine(staging, "Desktop.ps1") + "\"";
        if (setup)
            arguments += " -Setup";
        if (test)
            arguments += " -SmokeTest";

        using (Process wizard = Process.Start(new ProcessStartInfo
        {
            FileName = powershell,
            Arguments = arguments,
            WorkingDirectory = staging,
            UseShellExecute = false,
            CreateNoWindow = true
        }))
        {
            wizard.WaitForExit();
            return wizard.ExitCode;
        }
    }
}
