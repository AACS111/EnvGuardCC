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
    private readonly object sessionLock = new object();
    private readonly System.Collections.Generic.List<Thread> workerThreads =
        new System.Collections.Generic.List<Thread>();
    private readonly System.Collections.Generic.List<NamedPipeServerStream> activePipes =
        new System.Collections.Generic.List<NamedPipeServerStream>();
    private Thread listener;
    private NamedPipeServerStream activePipe;
    private volatile bool stopping;

    private const uint PipeAccessDuplex = 0x00000003u;
    private const uint FileFlagOverlapped = 0x40000000u;
    private const uint FileFlagFirstPipeInstance = 0x00080000u;
    private const uint PipeTypeByte = 0x00000000u;
    private const uint PipeReadModeByte = 0x00000000u;
    private const uint PipeWait = 0x00000000u;
    private const uint PipeRejectRemoteClients = 0x00000008u;

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes
    {
        public int nLength;
        public IntPtr lpSecurityDescriptor;
        [MarshalAs(UnmanagedType.Bool)]
        public bool bInheritHandle;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ShellExecuteInfo
    {
        public int cbSize;
        public uint fMask;
        public IntPtr hwnd;
        public string lpVerb;
        public string lpFile;
        public string lpParameters;
        public string lpDirectory;
        public int nShow;
        public IntPtr hInstApp;
        public IntPtr lpIDList;
        public string lpClass;
        public IntPtr hkeyClass;
        public uint dwHotKey;
        public IntPtr hIconOrMonitor;
        public IntPtr hProcess;
    }

    private const uint SeeMaskNoCloseProcess = 0x00000040u;
    private const uint InfiniteTimeout = 0xFFFFFFFFu;
    private const uint AsfwAny = 0xFFFFFFFFu;
    private const int SwHide = 0;

    [DllImport("user32.dll")]
    private static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")]
    private static extern bool AllowSetForegroundWindow(uint processId);
    [DllImport("shell32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool ShellExecuteEx(ref ShellExecuteInfo info);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetExitCodeProcess(IntPtr handle, out uint exitCode);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafePipeHandle CreateNamedPipe(
        string lpName,
        uint dwOpenMode,
        uint dwPipeMode,
        uint nMaxInstances,
        uint nOutBufferSize,
        uint nInBufferSize,
        uint nDefaultTimeout,
        ref SecurityAttributes lpSecurityAttributes);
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
        try { AllowSetForegroundWindow(AsfwAny); } catch (Exception) { }
        ShellExecuteInfo info = new ShellExecuteInfo
        {
            cbSize = Marshal.SizeOf(typeof(ShellExecuteInfo)),
            fMask = SeeMaskNoCloseProcess,
            hwnd = GetForegroundWindow(),
            lpVerb = "runas",
            lpFile = Image,
            lpParameters = args,
            lpDirectory = SystemDirectory,
            nShow = SwHide,
        };
        if (!ShellExecuteEx(ref info))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        if (info.hProcess == IntPtr.Zero) return 0;
        try
        {
            WaitForSingleObject(info.hProcess, InfiniteTimeout);
            uint exitCode;
            if (!GetExitCodeProcess(info.hProcess, out exitCode))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            return unchecked((int)exitCode);
        }
        finally
        {
            CloseHandle(info.hProcess);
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

    private static string ParseInstalledDirectory(string imagePath)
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
        return directory;
    }

    private static string InstalledDirectory(string imagePath)
    {
        string directory = ParseInstalledDirectory(imagePath);
        if (!Directory.Exists(directory))
            throw new DirectoryNotFoundException("The installed service directory is missing.");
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

    private static string ComputeSha256(string path)
    {
        using (SHA256 sha = SHA256.Create())
        using (Stream file = File.OpenRead(path))
            return BitConverter.ToString(sha.ComputeHash(file)).Replace("-", "");
    }

    private static bool VerifyInstalledPayload(string directory, string manifest)
    {
        try
        {
            AssertRegularDirectory(directory);
            string manifestPath = Path.Combine(directory, "payload.sha256");
            if (!File.Exists(manifestPath) || File.ReadAllText(manifestPath) != manifest) return false;
            foreach (string entry in manifest.Split(new[] { '\n' }, StringSplitOptions.RemoveEmptyEntries))
            {
                if (entry.StartsWith("#", StringComparison.Ordinal)) continue;
                string relative = entry.Substring(65).TrimEnd('\r').Replace('/', Path.DirectorySeparatorChar);
                string filePath = Path.Combine(directory, relative);
                if (!File.Exists(filePath)) return false;
                if (!ComputeSha256(filePath).Equals(entry.Substring(0, 64), StringComparison.OrdinalIgnoreCase))
                    return false;
            }
            return File.Exists(Path.Combine(directory, Path.GetFileName(Image)));
        }
        catch (IOException) { return false; }
        catch (UnauthorizedAccessException) { return false; }
    }

    private static bool IsCurrentInstall(string user)
    {
        try
        {
            string directory = InstalledDirectory(InstalledImage());
            using (ServiceController service = new ServiceController(Name))
                return service.Status == ServiceControllerStatus.Running &&
                    File.ReadAllText(Path.Combine(directory, "client.sid")) == user &&
                    VerifyInstalledPayload(directory, Manifest());
        }
        catch (IOException) { return false; }
        catch (InvalidOperationException) { return false; }
        catch (ArgumentException) { return false; }
        catch (UnauthorizedAccessException) { return false; }
    }

    private static void CopyVerifiedPayloadFiles(string source, string destination, string manifest)
    {
        foreach (string entry in manifest.Split(new[] { '\n' }, StringSplitOptions.RemoveEmptyEntries))
        {
            if (entry.StartsWith("#", StringComparison.Ordinal)) continue;
            string relative = entry.Substring(65).TrimEnd('\r').Replace('/', Path.DirectorySeparatorChar);
            string sourcePath = Path.Combine(source, relative);
            if (!File.Exists(sourcePath))
                throw new IOException("Service payload file is missing: " + relative);
            string target = Path.Combine(destination, relative);
            Directory.CreateDirectory(Path.GetDirectoryName(target));
            File.Copy(sourcePath, target);
            string hash = ComputeSha256(target);
            if (!hash.Equals(entry.Substring(0, 64), StringComparison.OrdinalIgnoreCase))
                throw new IOException("Service payload failed verification: " + relative);
        }
    }

    private static void CopyPayload(string destination, SecurityIdentifier user, FileStream lockedImageStream)
    {
        string source = Directory.GetParent(Path.GetDirectoryName(Image)).FullName;
        string manifest = Manifest();
        CopyVerifiedPayloadFiles(source, destination, manifest);
        lockedImageStream.Position = 0;
        using (FileStream targetExe = File.Create(Path.Combine(destination, Path.GetFileName(Image))))
            lockedImageStream.CopyTo(targetExe);
        File.WriteAllText(Path.Combine(destination, "client.sid"), user.Value);
        File.WriteAllText(Path.Combine(destination, "payload.sha256"), manifest);
    }

    private static void CleanupStaleDirectories(string keepDirectory)
    {
        if (!Directory.Exists(Root)) return;
        foreach (string candidate in Directory.GetDirectories(Root))
        {
            if (keepDirectory != null && String.Equals(candidate, keepDirectory, StringComparison.OrdinalIgnoreCase))
                continue;
            Guid ignored;
            if (!Guid.TryParseExact(Path.GetFileName(candidate), "N", out ignored)) continue;
            try
            {
                if ((File.GetAttributes(candidate) & FileAttributes.ReparsePoint) == 0)
                    Directory.Delete(candidate, true);
            }
            catch (IOException) { /* Best-effort cleanup of stale directories. */ }
            catch (UnauthorizedAccessException) { /* Best-effort cleanup of stale directories. */ }
        }
    }

    private static void Install(SecurityIdentifier user)
    {
        using (FileStream imageStream = new FileStream(Image, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            EnsureProtectedRoot();
            using (File.Open(Path.Combine(Root, "maintenance.lock"), FileMode.OpenOrCreate, FileAccess.Write, FileShare.None))
            {
                string previous = InstalledImage();
                string oldDirectory = null;
                if (previous != null)
                {
                    try { oldDirectory = ParseInstalledDirectory(previous); }
                    catch (IOException) { oldDirectory = null; }
                }
                string previousDacl = previous == null ? null : ReadServiceDacl();
                string destination = Path.Combine(Root, Guid.NewGuid().ToString("N"));
                bool switched = false;
                Directory.CreateDirectory(destination);
                try
                {
                    CopyPayload(destination, user, imageStream);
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
                            try { StartService(); } catch (Exception) { }
                        }
                    }
                    try { Directory.Delete(destination, true); } catch (IOException) { }
                    throw;
                }
                if (oldDirectory != null)
                {
                    try
                    {
                        if (Directory.Exists(oldDirectory) &&
                            (File.GetAttributes(oldDirectory) & FileAttributes.ReparsePoint) == 0)
                            Directory.Delete(oldDirectory, true);
                    }
                    catch (IOException) { /* An open image can be collected on the next maintenance run. */ }
                }
                CleanupStaleDirectories(destination);
            }
        }
    }

    private static bool IsServiceRunning()
    {
        try
        {
            using (ServiceController service = new ServiceController(Name))
            {
                return service.Status == ServiceControllerStatus.Running ||
                    service.Status == ServiceControllerStatus.StartPending;
            }
        }
        catch (InvalidOperationException) { return false; }
        catch (Win32Exception) { return false; }
    }

    private static void Remove()
    {
        string installed = InstalledImage();
        if (installed == null) return;
        EnsureProtectedRoot();
        using (File.Open(Path.Combine(Root, "maintenance.lock"), FileMode.OpenOrCreate, FileAccess.Write, FileShare.None))
        {
            string directory = null;
            try { directory = ParseInstalledDirectory(installed); }
            catch (IOException) { directory = null; }
            string manifest = Manifest();
            bool wasRunning = IsServiceRunning();
            bool installedVerified = directory != null && VerifyInstalledPayload(directory, manifest);
            StopService();
            string cleanupStagingDir = null;
            try
            {
                string cleanupDir;
                if (installedVerified)
                {
                    cleanupDir = directory;
                }
                else
                {
                    string source = Directory.GetParent(Path.GetDirectoryName(Image)).FullName;
                    cleanupStagingDir = Path.Combine(Root, Guid.NewGuid().ToString("N"));
                    Directory.CreateDirectory(cleanupStagingDir);
                    CopyVerifiedPayloadFiles(source, cleanupStagingDir, manifest);
                    cleanupDir = cleanupStagingDir;
                }
                using (Process worker = Process.Start(WorkerStart(cleanupDir, "--service-cleanup", false)))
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
            catch (Exception error)
            {
                if (installedVerified && wasRunning)
                {
                    try { StartService(); }
                    catch (Exception restartError)
                    {
                        throw new IOException(
                            error.Message + " (Failed to restart service: " + restartError.Message + ")", error);
                    }
                }
                throw;
            }
            finally
            {
                if (cleanupStagingDir != null && Directory.Exists(cleanupStagingDir))
                {
                    try { Directory.Delete(cleanupStagingDir, true); }
                    catch (IOException) { }
                    catch (UnauthorizedAccessException) { }
                }
            }
            if (directory != null && Directory.Exists(directory))
            {
                try
                {
                    if ((File.GetAttributes(directory) & FileAttributes.ReparsePoint) == 0)
                        Directory.Delete(directory, true);
                }
                catch (IOException) { /* Service is already deleted; do not restart or abort uninstall. */ }
                catch (UnauthorizedAccessException) { }
            }
            CleanupStaleDirectories(null);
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
        activePipe = CreatePipe(security, true);
        listener = new Thread(() => Listen(security)) { IsBackground = true };
        listener.Start();
    }

    private static NamedPipeServerStream CreatePipe(PipeSecurity security, bool firstInstance)
    {
        byte[] sd = security.GetSecurityDescriptorBinaryForm();
        GCHandle pinned = GCHandle.Alloc(sd, GCHandleType.Pinned);
        try
        {
            SecurityAttributes attributes = new SecurityAttributes
            {
                nLength = Marshal.SizeOf(typeof(SecurityAttributes)),
                lpSecurityDescriptor = pinned.AddrOfPinnedObject(),
                bInheritHandle = false,
            };
            uint openMode = PipeAccessDuplex | FileFlagOverlapped | (firstInstance ? FileFlagFirstPipeInstance : 0u);
            uint pipeMode = PipeTypeByte | PipeReadModeByte | PipeWait | PipeRejectRemoteClients;
            SafePipeHandle handle = CreateNamedPipe(
                @"\\.\pipe\" + PipeName, openMode, pipeMode, 4u, 65536u, 65536u, 0u, ref attributes);
            if (handle.IsInvalid)
            {
                int error = Marshal.GetLastWin32Error();
                handle.Dispose();
                throw new Win32Exception(error);
            }
            try
            {
                return new NamedPipeServerStream(PipeDirection.InOut, true, false, handle);
            }
            catch
            {
                handle.Dispose();
                throw;
            }
        }
        finally
        {
            pinned.Free();
        }
    }

    private NamedPipeServerStream CreatePipeWithRetry(PipeSecurity security)
    {
        while (!stopping)
        {
            try { return CreatePipe(security, false); }
            catch (Exception error)
            {
                try { EventLog.WriteEntry(error.Message, EventLogEntryType.Error); }
                catch (Exception) { }
                Thread.Sleep(500);
            }
        }
        return null;
    }

    private bool StartWorker(NamedPipeServerStream sessionPipe, NamedPipeServerStream nextPipe)
    {
        Thread thread = null;
        thread = new Thread(() => ServeSerialized(sessionPipe, thread)) { IsBackground = true };
        lock (pipeLock)
        {
            if (stopping) return false;
            activePipe = nextPipe;
            activePipes.Add(sessionPipe);
            workerThreads.Add(thread);
        }
        try
        {
            thread.Start();
            return true;
        }
        catch
        {
            lock (pipeLock)
            {
                activePipes.Remove(sessionPipe);
                workerThreads.Remove(thread);
            }
            throw;
        }
    }

    private void ServeSerialized(NamedPipeServerStream pipe, Thread self)
    {
        try
        {
            lock (sessionLock)
            {
                if (stopping) return;
                Serve(pipe);
            }
        }
        catch (IOException) { /* The desktop disconnected. */ }
        catch (ObjectDisposedException) { /* SCM is stopping the service. */ }
        catch (Exception error)
        {
            try { EventLog.WriteEntry(error.Message, EventLogEntryType.Error); }
            catch (Exception) { }
        }
        finally
        {
            try { pipe.Dispose(); } catch (Exception) { }
            lock (pipeLock)
            {
                activePipes.Remove(pipe);
                workerThreads.Remove(self);
            }
        }
    }

    private void Listen(PipeSecurity security)
    {
        while (!stopping)
        {
            NamedPipeServerStream pipe;
            lock (pipeLock)
            {
                pipe = activePipe;
            }
            if (pipe == null && !stopping)
            {
                NamedPipeServerStream created = CreatePipeWithRetry(security);
                if (created == null) break;
                lock (pipeLock)
                {
                    if (stopping)
                    {
                        try { created.Dispose(); } catch (Exception) { }
                        break;
                    }
                    if (activePipe == null) activePipe = created;
                    else
                    {
                        try { created.Dispose(); } catch (Exception) { }
                    }
                    pipe = activePipe;
                }
            }
            if (pipe == null) break;
            bool handedOff = false;
            try
            {
                pipe.WaitForConnection();
                if (!stopping)
                {
                    NamedPipeServerStream nextPipe = CreatePipeWithRetry(security);
                    if (nextPipe != null)
                    {
                        if (StartWorker(pipe, nextPipe))
                        {
                            handedOff = true;
                        }
                        else
                        {
                            try { nextPipe.Dispose(); } catch (Exception) { }
                        }
                    }
                }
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
                if (!handedOff)
                {
                    try { pipe.Dispose(); } catch (Exception) { }
                    lock (pipeLock)
                    {
                        if (activePipe == pipe) activePipe = null;
                    }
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
        start.EnvironmentVariables["ProgramData"] = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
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
        NamedPipeServerStream currentPipe;
        NamedPipeServerStream[] openPipes;
        Thread[] pendingWorkers;
        lock (pipeLock)
        {
            currentPipe = activePipe;
            activePipe = null;
            openPipes = activePipes.ToArray();
            pendingWorkers = workerThreads.ToArray();
        }
        if (currentPipe != null)
        {
            try { currentPipe.Dispose(); } catch (Exception) { }
        }
        foreach (NamedPipeServerStream openPipe in openPipes)
        {
            try { openPipe.Dispose(); } catch (Exception) { }
        }
        if (listener != null) listener.Join(5000);
        DateTime deadline = DateTime.UtcNow.AddMilliseconds(42000);
        foreach (Thread thread in pendingWorkers)
        {
            int remaining = (int)(deadline - DateTime.UtcNow).TotalMilliseconds;
            if (remaining <= 0) break;
            if ((thread.ThreadState & System.Threading.ThreadState.Unstarted) != 0) continue;
            try { thread.Join(remaining); }
            catch (ThreadStateException) { }
        }
    }

    private static int Connect()
    {
        CheckClientIntegrity();
        string installed = InstalledImage();
        if (installed != null)
        {
            string installedDir = null;
            try { installedDir = ParseInstalledDirectory(installed); }
            catch (IOException) { installedDir = null; }
            string manifest = Manifest();
            string installedManifest = installedDir == null ? null : Path.Combine(installedDir, "payload.sha256");
            if (installedDir == null || !Directory.Exists(installedDir) ||
                !File.Exists(installedManifest) || File.ReadAllText(installedManifest) != manifest)
                throw new IOException("EGCC_SERVICE_OUTDATED");
            if (!VerifyInstalledPayload(installedDir, manifest))
                throw new IOException("EGCC_SERVICE_CORRUPT");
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
