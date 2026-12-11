using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.ServiceProcess;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Web.Script.Serialization;

namespace EnvGuardCC
{
    public sealed class EnvGuardCCGuardService : ServiceBase
    {
        public const string DefaultServiceName = "EnvGuardCCGuardService";
        private static readonly Regex HexShaRegex = new Regex("^[a-f0-9]{64}$", RegexOptions.Compiled);
        private static readonly Regex SidRegex = new Regex("^S-1-\\d+(?:-\\d+)+$", RegexOptions.Compiled);

        private readonly object childLock = new object();
        private readonly ManualResetEvent stopEvent = new ManualResetEvent(false);
        private Process activeChild;
        private Thread workerThread;
        private volatile bool stopping;
        private string serviceRoot;
        private string runtimeDir;
        private string sessionsDir;
        private string ownerSid;
        private string appVersion;
        private string bundleSha256;
        private string nodeExePath;
        private string workerScriptPath;
        private string configPath;
        private string sessionPath;
        private string logPath;

        public EnvGuardCCGuardService()
        {
            ServiceName = DefaultServiceName;
            CanStop = true;
            CanShutdown = true;
            AutoLog = false;
        }

        public static void Main(string[] args)
        {
            ServiceBase.Run(new EnvGuardCCGuardService());
        }

        protected override void OnStart(string[] args)
        {
            serviceRoot = Path.GetFullPath(AppDomain.CurrentDomain.BaseDirectory);
            runtimeDir = Path.Combine(serviceRoot, "runtime");
            sessionsDir = Path.Combine(serviceRoot, "sessions");
            logPath = Path.Combine(runtimeDir, "service.log");

            LoadManifest();

            string appDir = Path.Combine(serviceRoot, "app");
            AssertNotReparsePoint(serviceRoot);
            AssertNotReparsePoint(appDir);
            nodeExePath = Path.Combine(appDir, "node.exe");
            workerScriptPath = Path.Combine(appDir, "scripts", "local-guard-worker.mjs");
            if (!File.Exists(nodeExePath))
            {
                throw new FileNotFoundException("Missing bundled Node runtime.", nodeExePath);
            }
            if (!File.Exists(workerScriptPath))
            {
                throw new FileNotFoundException("Missing worker script.", workerScriptPath);
            }

            Directory.CreateDirectory(runtimeDir);
            Directory.CreateDirectory(sessionsDir);
            AssertNotReparsePoint(runtimeDir);
            AssertNotReparsePoint(sessionsDir);
            configPath = Path.Combine(runtimeDir, "worker-config.json");
            sessionPath = Path.Combine(sessionsDir, ownerSid + ".json");
            TryDeleteFile(sessionPath);
            TryDeleteFile(configPath);

            stopping = false;
            stopEvent.Reset();
            workerThread = new Thread(RunLoop);
            workerThread.IsBackground = true;
            workerThread.Start();
        }

        protected override void OnStop()
        {
            StopWorker();
        }

        protected override void OnShutdown()
        {
            StopWorker();
        }

        private void LoadManifest()
        {
            string manifestPath = Path.Combine(serviceRoot, "manifest.json");
            if (!File.Exists(manifestPath))
            {
                throw new FileNotFoundException("Missing service manifest.", manifestPath);
            }
            string raw = File.ReadAllText(manifestPath, Encoding.UTF8);
            JavaScriptSerializer serializer = new JavaScriptSerializer();
            Dictionary<string, object> manifest = serializer.Deserialize<Dictionary<string, object>>(raw);
            if (manifest == null)
            {
                throw new InvalidDataException("Invalid manifest JSON.");
            }

            appVersion = ReadStringField(manifest, "appVersion");
            bundleSha256 = ReadStringField(manifest, "bundleSha256");
            ownerSid = ReadStringField(manifest, "ownerSid");

            if (string.IsNullOrEmpty(appVersion) || appVersion.Length > 64 || appVersion.IndexOf('\r') >= 0 || appVersion.IndexOf('\n') >= 0)
            {
                throw new InvalidDataException("Invalid manifest appVersion.");
            }
            if (!HexShaRegex.IsMatch(bundleSha256))
            {
                throw new InvalidDataException("Invalid manifest bundleSha256.");
            }
            if (!SidRegex.IsMatch(ownerSid))
            {
                throw new InvalidDataException("Invalid manifest ownerSid.");
            }
        }

        private static string ReadStringField(Dictionary<string, object> map, string key)
        {
            object val;
            if (!map.TryGetValue(key, out val) || val == null)
            {
                return string.Empty;
            }
            return Convert.ToString(val).Trim();
        }

        private static string GenerateTokenHex()
        {
            byte[] bytes = new byte[32];
            using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider())
            {
                rng.GetBytes(bytes);
            }
            StringBuilder sb = new StringBuilder(64);
            for (int i = 0; i < bytes.Length; i++)
            {
                sb.Append(bytes[i].ToString("x2"));
            }
            return sb.ToString();
        }

        private void RunLoop()
        {
            int[] backoffsMs = new int[] { 1000, 2000, 5000, 15000, 30000 };
            int failureCount = 0;

            while (!stopping)
            {
                DateTime startedAt = DateTime.UtcNow;
                Process proc = null;
                try
                {
                    TryDeleteFile(sessionPath);
                    string token = GenerateTokenHex();
                    Dictionary<string, object> cfg = new Dictionary<string, object>();
                    cfg["token"] = token;
                    cfg["serviceMode"] = true;
                    cfg["appVersion"] = appVersion;
                    cfg["bundleSha256"] = bundleSha256;
                    cfg["ownerSid"] = ownerSid;
                    cfg["infoFile"] = sessionPath;

                    JavaScriptSerializer serializer = new JavaScriptSerializer();
                    string json = serializer.Serialize(cfg);
                    File.WriteAllText(configPath, json, new UTF8Encoding(false));

                    ProcessStartInfo psi = new ProcessStartInfo();
                    psi.FileName = nodeExePath;
                    psi.Arguments = "\"" + workerScriptPath + "\" --config \"" + configPath + "\"";
                    psi.WorkingDirectory = Path.Combine(serviceRoot, "app");
                    psi.UseShellExecute = false;
                    psi.CreateNoWindow = true;
                    psi.RedirectStandardOutput = true;
                    psi.RedirectStandardError = true;

                    proc = new Process();
                    proc.StartInfo = psi;
                    proc.OutputDataReceived += delegate(object sender, DataReceivedEventArgs e)
                    {
                        if (!string.IsNullOrEmpty(e.Data))
                        {
                            AppendLog("[stdout] " + e.Data);
                        }
                    };
                    proc.ErrorDataReceived += delegate(object sender, DataReceivedEventArgs e)
                    {
                        if (!string.IsNullOrEmpty(e.Data))
                        {
                            AppendLog("[stderr] " + e.Data);
                        }
                    };

                    lock (childLock)
                    {
                        if (stopping)
                        {
                            break;
                        }
                        if (!proc.Start())
                        {
                            throw new InvalidOperationException("Failed to start node worker.");
                        }
                        activeChild = proc;
                    }

                    proc.BeginOutputReadLine();
                    proc.BeginErrorReadLine();
                    proc.WaitForExit();
                }
                catch (Exception ex)
                {
                    AppendLog("[host-error] " + ex.Message);
                }
                finally
                {
                    if (proc != null)
                    {
                        lock (childLock)
                        {
                            if (activeChild == proc)
                            {
                                activeChild = null;
                            }
                        }
                        try
                        {
                            if (!proc.HasExited)
                            {
                                proc.Kill();
                                proc.WaitForExit(3000);
                            }
                        }
                        catch
                        {
                        }
                        try
                        {
                            proc.Dispose();
                        }
                        catch
                        {
                        }
                    }
                    TryDeleteFile(sessionPath);
                    TryDeleteFile(configPath);
                }

                if (stopping)
                {
                    break;
                }

                if ((DateTime.UtcNow - startedAt).TotalSeconds >= 60.0)
                {
                    failureCount = 0;
                }
                else if (failureCount < backoffsMs.Length - 1)
                {
                    failureCount++;
                }

                int delayMs = backoffsMs[failureCount];
                if (stopEvent.WaitOne(delayMs))
                {
                    break;
                }
            }
        }

        private void StopWorker()
        {
            stopping = true;
            stopEvent.Set();

            Process childToKill = null;
            lock (childLock)
            {
                childToKill = activeChild;
            }

            if (childToKill != null)
            {
                try
                {
                    if (!childToKill.HasExited)
                    {
                        childToKill.Kill();
                        childToKill.WaitForExit(5000);
                    }
                }
                catch
                {
                }
            }

            if (workerThread != null && workerThread.IsAlive)
            {
                try
                {
                    workerThread.Join(6000);
                }
                catch
                {
                }
            }

            TryDeleteFile(sessionPath);
            TryDeleteFile(configPath);
        }

        private void AppendLog(string line)
        {
            try
            {
                if (string.IsNullOrEmpty(logPath))
                {
                    return;
                }
                FileInfo info = new FileInfo(logPath);
                if (info.Exists && info.Length > 512 * 1024)
                {
                    string rotated = logPath + ".1";
                    TryDeleteFile(rotated);
                    File.Move(logPath, rotated);
                }
                File.AppendAllText(logPath, DateTime.UtcNow.ToString("o") + " " + line + Environment.NewLine, Encoding.UTF8);
            }
            catch
            {
            }
        }

        private static void AssertNotReparsePoint(string path)
        {
            if (Directory.Exists(path))
            {
                FileAttributes attrs = File.GetAttributes(path);
                if ((attrs & FileAttributes.ReparsePoint) != 0)
                {
                    throw new UnauthorizedAccessException("Untrusted reparse point in service directory: " + path);
                }
            }
        }

        private static void TryDeleteFile(string path)
        {
            try
            {
                if (!string.IsNullOrEmpty(path) && File.Exists(path))
                {
                    File.Delete(path);
                }
            }
            catch
            {
            }
        }
    }
}
