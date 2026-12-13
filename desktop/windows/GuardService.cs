using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.ServiceProcess;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

internal sealed class GuardService : ServiceBase
{
    internal const string Name = "EnvGuardCCLocalGuard";
    private const string PipeName = "EnvGuardCCLocalGuard-v1";
    private static readonly PipeAccessRights ClientRights =
        PipeAccessRights.ReadData | PipeAccessRights.WriteData |
        PipeAccessRights.ReadAttributes | PipeAccessRights.Synchronize;
    private static readonly SecurityIdentifier SystemSid = Sid(WellKnownSidType.LocalSystemSid);
    private static readonly SecurityIdentifier AdminSid = Sid(WellKnownSidType.BuiltinAdministratorsSid);
    private static readonly SecurityIdentifier UsersSid = Sid(WellKnownSidType.BuiltinUsersSid);
    private static readonly string Image = Assembly.GetExecutingAssembly().Location;
    private static readonly string Root = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "EnvGuardCC Guard Service");
    private static readonly string SystemDirectory = Environment.SystemDirectory;
    private static readonly string ServiceRegistryKey = @"SYSTEM\CurrentControlSet\Services\" + Name;
    private readonly object pipeLock = new object();
    private Thread listener;
    private NamedPipeServerStream activePipe;
    private volatile bool stopping;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint processId);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool QueryServiceStatusEx(
        SafeHandle service, int level, [Out] uint[] status, int bytes, out int needed);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern ScHandle OpenSCManager(string machine, string database, uint access);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern ScHandle OpenService(ScHandle manager, string name, uint access);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool CloseServiceHandle(IntPtr handle);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(
        IntPtr token, int informationClass, IntPtr information, int bytes, out int needed);

    private sealed class ScHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        private ScHandle() : base(true) {}
        protected override bool ReleaseHandle() { return CloseServiceHandle(handle); }
    }

    private static SecurityIdentifier Sid(WellKnownSidType type)
    {
        return new SecurityIdentifier(type, null);
    }

    private GuardService()
    {
        ServiceName = Name;
    }

    private static int Main(string[] args)
    {
        try
        {
            if (args.Length == 0)
            {
                Run(new GuardService());
                return 0;
            }
            if (args.Length == 1 && args[0] == "--connect") return Connect();
            if (args.Length == 1 && (args[0] == "--setup" || args[0] == "--provision" || args[0] == "--remove"))
            {
                bool remove = args[0] == "--remove";
                if (remove && InstalledImage() == null) return 0;
                string user = WindowsIdentity.GetCurrent().User.Value;
                if (args[0] == "--provision" && IsCurrentInstall(user)) return 0;
                return RequestAdministrator(remove ? "--remove-elevated" : "--setup-elevated " + user);
            }
            if (args.Length == 2 && args[0] == "--setup-elevated")
            {
                RequireAdministrator();
                Install(new SecurityIdentifier(args[1]));
                return 0;
            }
            if (args.Length == 1 && args[0] == "--remove-elevated")
            {
                RequireAdministrator();
                Remove();
                return 0;
            }
            return 2;
        }
        catch (Win32Exception error)
        {
            Console.Error.WriteLine(error.Message);
            return error.NativeErrorCode == 1223 ? 1223 : 1;
        }
        catch (Exception error)
        {
            Console.Error.WriteLine(error.Message);
            return 1;
        }
    }

    private static int RequestAdministrator(string args)
    {
        if (new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(AdminSid))
            return Main(args.Split(' '));
        using (Process process = Process.Start(new ProcessStartInfo(Image, args)
        {
            WorkingDirectory = SystemDirectory,
            UseShellExecute = true,
            Verb = "runas",
        }))
        {
            process.WaitForExit();
            return process.ExitCode;
        }
    }

    private static void RequireAdministrator()
    {
        if (!new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(AdminSid))
            throw new UnauthorizedAccessException("Administrator approval is required for service maintenance.");
    }

    private static string InstalledImage()
    {
        using (RegistryKey key = Registry.LocalMachine.OpenSubKey(ServiceRegistryKey))
            return key == null ? null : Convert.ToString(key.GetValue("ImagePath"));
    }

    private static string InstalledDirectory(string imagePath)
    {
        if (imagePath == null || imagePath.Length < 2 || imagePath[0] != '"' ||
            imagePath[imagePath.Length - 1] != '"')
            throw new IOException("Unexpected EnvGuardCC service executable path.");
        string image = imagePath.Substring(1, imagePath.Length - 2);
        string directory = Path.GetDirectoryName(Path.GetFullPath(image));
        Guid id;
        if (!String.Equals(Path.GetDirectoryName(directory), Root, StringComparison.OrdinalIgnoreCase) ||
            !Guid.TryParseExact(Path.GetFileName(directory), "N", out id) ||
            !String.Equals(Path.GetFileName(image), Path.GetFileName(Image), StringComparison.OrdinalIgnoreCase))
            throw new IOException("Unexpected EnvGuardCC service executable path.");
        AssertRegularDirectory(directory);
        return directory;
    }

    private static void AssertRegularDirectory(string directory)
    {
        if ((File.GetAttributes(directory) & FileAttributes.ReparsePoint) != 0)
            throw new IOException("Refusing to use a redirected service directory.");
    }

    private static void EnsureProtectedRoot()
    {
        DirectorySecurity security = new DirectorySecurity();
        security.SetOwner(AdminSid);
        security.SetAccessRuleProtection(true, false);
        foreach (SecurityIdentifier sid in new[] { SystemSid, AdminSid, UsersSid })
            security.AddAccessRule(new FileSystemAccessRule(sid,
                sid.Equals(UsersSid) ? FileSystemRights.ReadAndExecute : FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None, AccessControlType.Allow));
        Directory.CreateDirectory(Root, security);
        AssertRegularDirectory(Root);
        DirectorySecurity actual = Directory.GetAccessControl(Root);
        IdentityReference owner = actual.GetOwner(typeof(SecurityIdentifier));
        if (!actual.AreAccessRulesProtected || (!owner.Equals(AdminSid) && !owner.Equals(SystemSid)))
            throw new IOException("The service directory does not have a trusted owner or ACL.");
        FileSystemRights readOnly = FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize;
        foreach (FileSystemAccessRule rule in actual.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            if (rule.AccessControlType != AccessControlType.Allow ||
                rule.IdentityReference.Equals(SystemSid) || rule.IdentityReference.Equals(AdminSid)) continue;
            if ((rule.FileSystemRights & ~readOnly) != 0)
                throw new IOException("The service directory grants write access to a non-administrator.");
        }
    }

    private static string Manifest()
    {
        using (Stream stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("GuardPayload"))
        using (StreamReader reader = new StreamReader(stream))
            return reader.ReadToEnd();
    }

    private static bool IsCurrentInstall(string user)
    {
        try
        {
            string directory = InstalledDirectory(InstalledImage());
            using (ServiceController service = new ServiceController(Name))
                return service.Status == ServiceControllerStatus.Running &&
                    File.ReadAllText(Path.Combine(directory, "client.sid")) == user &&
                    File.ReadAllText(Path.Combine(directory, "payload.sha256")) == Manifest();
        }
        catch (IOException) { return false; }
        catch (InvalidOperationException) { return false; }
        catch (ArgumentException) { return false; }
        catch (UnauthorizedAccessException) { return false; }
    }

    private static void CopyPayload(string destination, SecurityIdentifier user)
    {
        string source = Directory.GetParent(Path.GetDirectoryName(Image)).FullName;
        string manifest = Manifest();
        foreach (string entry in manifest.Split(new[] { '\n' }, StringSplitOptions.RemoveEmptyEntries))
        {
            if (entry.StartsWith("#", StringComparison.Ordinal)) continue;
            string relative = entry.Substring(65).TrimEnd('\r').Replace('/', Path.DirectorySeparatorChar);
            string target = Path.Combine(destination, relative);
            Directory.CreateDirectory(Path.GetDirectoryName(target));
            File.Copy(Path.Combine(source, relative), target);
            using (SHA256 sha = SHA256.Create())
            using (Stream file = File.OpenRead(target))
            {
                string hash = BitConverter.ToString(sha.ComputeHash(file)).Replace("-", "");
                if (!hash.Equals(entry.Substring(0, 64), StringComparison.OrdinalIgnoreCase))
                    throw new IOException("Service payload failed verification: " + relative);
            }
        }
        File.Copy(Image, Path.Combine(destination, Path.GetFileName(Image)));
        File.WriteAllText(Path.Combine(destination, "client.sid"), user.Value);
        File.WriteAllText(Path.Combine(destination, "payload.sha256"), manifest);
    }

    private static void Install(SecurityIdentifier user)
    {
        EnsureProtectedRoot();
        using (File.Open(Path.Combine(Root, "maintenance.lock"), FileMode.OpenOrCreate, FileAccess.Write, FileShare.None))
        {
            string previous = InstalledImage();
            string oldDirectory = previous == null ? null : InstalledDirectory(previous);
            string previousDacl = previous == null ? null : ReadServiceDacl();
            string destination = Path.Combine(Root, Guid.NewGuid().ToString("N"));
            bool switched = false;
            Directory.CreateDirectory(destination);
            try
            {
                CopyPayload(destination, user);
                if (previous != null) StopService();
                string binary = Path.Combine(destination, Path.GetFileName(Image));
                Sc((previous == null ? "create" : "config") + " " + Name +
                    " binPath= " + ImageArgument("\"" + binary + "\"") + " start= auto obj= LocalSystem " +
                    "DisplayName= \"EnvGuardCC Local Guard\"");
                switched = true;
                // The enrolled desktop user needs to authenticate the pipe server's PID.
                // Only SYSTEM and administrators can change or control the service.
                Sc("sdset " + Name + " D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;LC;;;" + user.Value + ")");
                StartService();
            }
            catch
            {
                if (switched)
                {
                    StopService();
                    if (previous == null) Sc("delete " + Name);
                    else
                    {
                        Sc("config " + Name + " binPath= " + ImageArgument(previous));
                        Sc("sdset " + Name + " " + previousDacl);
                        StartService();
                    }
                }
                Directory.Delete(destination, true);
                throw;
            }
            if (oldDirectory != null)
            {
                try { Directory.Delete(oldDirectory, true); }
                catch (IOException) { /* An open image can be collected on the next maintenance run. */ }
            }
        }
    }

    private static void Remove()
    {
        if (InstalledImage() == null) return;
        EnsureProtectedRoot();
        using (File.Open(Path.Combine(Root, "maintenance.lock"), FileMode.OpenOrCreate, FileAccess.Write, FileShare.None))
        {
            string directory = InstalledDirectory(InstalledImage());
            StopService();
            try
            {
                using (Process worker = Process.Start(WorkerStart(directory, "--service-cleanup", false)))
                {
                    if (!worker.WaitForExit(40000))
                    {
                        worker.Kill();
                        throw new IOException("Local blocking restoration timed out.");
                    }
                    if (worker.ExitCode != 0) throw new IOException("Local blocking could not be restored.");
                }
                Sc("delete " + Name);
            }
            catch { StartService(); throw; }
            Directory.Delete(directory, true);
        }
    }

    private static string ImageArgument(string imagePath)
    {
        return "\"" + imagePath.Replace("\"", "\\\"") + "\"";
    }

    private static string ReadServiceDacl()
    {
        foreach (string line in Sc("sdshow " + Name).Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
        {
            string entry = line.Trim();
            if (entry.StartsWith("D:", StringComparison.Ordinal) || entry.StartsWith("O:", StringComparison.Ordinal))
                return new RawSecurityDescriptor(entry).GetSddlForm(AccessControlSections.Access);
        }
        throw new IOException("The existing EnvGuardCC service permissions could not be read.");
    }

    private static string Sc(string arguments)
    {
        using (Process process = Process.Start(new ProcessStartInfo(Path.Combine(SystemDirectory, "sc.exe"), arguments)
        {
            WorkingDirectory = SystemDirectory,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
        }))
        {
            string output = process.StandardOutput.ReadToEnd();
            process.WaitForExit();
            if (process.ExitCode != 0) throw new IOException(output.Trim());
            return output;
        }
    }

    private static void StopService()
    {
        using (ServiceController service = new ServiceController(Name))
        {
            if (service.Status == ServiceControllerStatus.Stopped) return;
            if (service.Status != ServiceControllerStatus.StopPending) service.Stop();
            service.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(45));
        }
    }

    private static void StartService()
    {
        using (ServiceController service = new ServiceController(Name))
        {
            service.Start();
            service.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(15));
        }
    }

    protected override void OnStart(string[] args)
    {
        string sid = File.ReadAllText(Path.Combine(Path.GetDirectoryName(Image), "client.sid"));
        PipeSecurity security = new PipeSecurity();
        security.SetAccessRuleProtection(true, false);
        security.AddAccessRule(new PipeAccessRule(Sid(WellKnownSidType.NetworkSid),
            PipeAccessRights.FullControl, AccessControlType.Deny));
        security.AddAccessRule(new PipeAccessRule(SystemSid, PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(sid), ClientRights, AccessControlType.Allow));
        activePipe = CreatePipe(security);
        listener = new Thread(() => Listen(security)) { IsBackground = true };
        listener.Start();
    }

    private static NamedPipeServerStream CreatePipe(PipeSecurity security)
    {
        return new NamedPipeServerStream(PipeName, PipeDirection.InOut, 1, PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous, 65536, 65536, security);
    }

    private void Listen(PipeSecurity security)
    {
        while (!stopping)
        {
            NamedPipeServerStream pipe;
            lock (pipeLock) { pipe = activePipe; }
            if (pipe == null) break;
            try
            {
                pipe.WaitForConnection();
                if (!stopping) Serve(pipe);
            }
            catch (IOException) { /* The desktop disconnected. */ }
            catch (ObjectDisposedException) { /* SCM is stopping the service. */ }
            catch (Exception error)
            {
                try { EventLog.WriteEntry(error.Message, EventLogEntryType.Error); }
                catch (Exception) { /* The next connection can retry. */ }
            }
            finally
            {
                lock (pipeLock)
                {
                    pipe.Dispose();
                    activePipe = stopping ? null : CreatePipe(security);
                }
            }
        }
    }

    private static ProcessStartInfo WorkerStart(string directory, string operation, bool connect)
    {
        ProcessStartInfo start = new ProcessStartInfo(Path.Combine(directory, "runtime", "node.exe"),
            "\"scripts\\local-guard-worker.mjs\" " + operation)
        {
            WorkingDirectory = directory,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = connect,
            RedirectStandardOutput = connect,
            RedirectStandardError = connect,
        };
        // Keep runtime import, PowerShell module and temporary-file resolution in trusted directories.
        string windows = Directory.GetParent(SystemDirectory).FullName;
        start.EnvironmentVariables.Clear();
        start.EnvironmentVariables["SystemRoot"] = windows;
        start.EnvironmentVariables["WINDIR"] = windows;
        start.EnvironmentVariables["SystemDrive"] = Path.GetPathRoot(windows).TrimEnd('\\');
        start.EnvironmentVariables["COMSPEC"] = Path.Combine(SystemDirectory, "cmd.exe");
        start.EnvironmentVariables["PATHEXT"] = ".COM;.EXE;.BAT;.CMD";
        start.EnvironmentVariables["PATH"] = SystemDirectory + ";" + Path.Combine(SystemDirectory, "Wbem") + ";" + Path.Combine(SystemDirectory, "WindowsPowerShell", "v1.0");
        start.EnvironmentVariables["PSModulePath"] = Path.Combine(SystemDirectory, "WindowsPowerShell", "v1.0", "Modules");
        start.EnvironmentVariables["TEMP"] = Root;
        start.EnvironmentVariables["TMP"] = Root;
        start.EnvironmentVariables["ENVGUARD_GUARD_STATE"] = Root;
        return start;
    }

    private static async Task RelayAsync(Stream input, Stream output)
    {
        byte[] buffer = new byte[4096];
        int read;
        while ((read = await input.ReadAsync(buffer, 0, buffer.Length).ConfigureAwait(false)) > 0)
        {
            await output.WriteAsync(buffer, 0, read).ConfigureAwait(false);
            await output.FlushAsync().ConfigureAwait(false);
        }
    }

    private static void Serve(NamedPipeServerStream pipe)
    {
        using (Process worker = Process.Start(WorkerStart(Path.GetDirectoryName(Image), "--service-session", true)))
        {
            worker.BeginErrorReadLine();
            Task upload = RelayAsync(pipe, worker.StandardInput.BaseStream);
            Task download = RelayAsync(worker.StandardOutput.BaseStream, pipe);
            Task.WaitAny(upload, download);
            pipe.Dispose();
            worker.StandardInput.Close();
            // EOF invokes the same crash restoration as the former session worker.
            if (!worker.WaitForExit(40000)) worker.Kill();
        }
    }

    protected override void OnStop()
    {
        stopping = true;
        RequestAdditionalTime(45000);
        lock (pipeLock) { if (activePipe != null) activePipe.Dispose(); }
        if (listener != null) listener.Join(42000);
    }

    private static int Connect()
    {
        CheckClientIntegrity();
        string installed = InstalledImage();
        if (installed != null)
        {
            string installedDir = InstalledDirectory(installed);
            string installedManifest = Path.Combine(installedDir, "payload.sha256");
            if (!File.Exists(installedManifest) || File.ReadAllText(installedManifest) != Manifest())
                throw new IOException("EGCC_SERVICE_OUTDATED");
        }
        using (NamedPipeClientStream pipe = new NamedPipeClientStream(".", PipeName, ClientRights,
            PipeOptions.Asynchronous, TokenImpersonationLevel.Identification, HandleInheritability.None))
        using (ScHandle manager = OpenSCManager(null, null, 1))
        {
            if (manager.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error(), "EGCC_OPEN_SCM");
            using (ScHandle service = OpenService(manager, Name, 4))
                VerifyServicePipe(service, pipe);
            Task upload = RelayAsync(Console.OpenStandardInput(), pipe);
            Task download = RelayAsync(pipe, Console.OpenStandardOutput());
            Task[] transfers = { upload, download };
            transfers[Task.WaitAny(transfers)].GetAwaiter().GetResult();
            return 0;
        }
    }

    private static void VerifyServicePipe(ScHandle service, NamedPipeClientStream pipe)
    {
        if (service.IsInvalid)
            throw new IOException("EGCC_OPEN_SERVICE:" + Marshal.GetLastWin32Error());
        int needed;
        uint[] status = new uint[9];
        if (!QueryServiceStatusEx(service, 0, status, status.Length * 4, out needed))
            throw new IOException("EGCC_QUERY_SERVICE:" + Marshal.GetLastWin32Error());
        if (status[1] != 4) throw new IOException("EGCC_SERVICE_STOPPED");
        try { pipe.Connect(4000); }
        catch (UnauthorizedAccessException) { throw new IOException("EGCC_PIPE_ACCESS"); }
        catch (System.TimeoutException) { throw new IOException("EGCC_PIPE_TIMEOUT"); }
        uint actual;
        if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle, out actual) ||
            !QueryServiceStatusEx(service, 0, status, status.Length * 4, out needed) ||
            status[1] != 4 || actual != status[7])
            throw new IOException("EGCC_PIPE_IDENTITY");
    }

    private static void CheckClientIntegrity()
    {
        const int tokenIntegrityLevel = 25;
        using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
        {
            int needed;
            GetTokenInformation(identity.Token, tokenIntegrityLevel, IntPtr.Zero, 0, out needed);
            if (needed <= 0) throw new IOException("EGCC_CLIENT_TOKEN");
            IntPtr buffer = Marshal.AllocHGlobal(needed);
            try
            {
                if (!GetTokenInformation(identity.Token, tokenIntegrityLevel, buffer, needed, out needed))
                    throw new IOException("EGCC_CLIENT_TOKEN");
                string sid = new SecurityIdentifier(Marshal.ReadIntPtr(buffer)).Value;
                if (sid == "S-1-16-4096" || sid == "S-1-16-0")
                    throw new IOException("EGCC_CLIENT_LOW_INTEGRITY");
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }
    }
}
