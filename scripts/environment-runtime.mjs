import { execFile, spawn } from "node:child_process";
import { mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import net from "node:net";
import { promisify } from "node:util";
import { windowsSystemExecutable } from "./windows-timezone.mjs";
import { selectedProxy } from "./gateway-proxy.mjs";
import { proxyAddress } from './proxy-settings.mjs';
import { createDesktopGateway } from "./desktop-gateway.mjs";
import { readGuardSitesSync, resolveGuardSuffixes } from "./guard-sites.mjs";
import { stopManagedProcess } from "./managed-process.mjs";
import { runtimePolicyScript, verifyRuntimePolicy, migrateRuntimePolicy } from "../src/detection/runtime-policy.mjs";
import { findBrowser, findDesktop } from "./application-paths.mjs";
import { seedManagedProfile } from "./browser-catalog.mjs";

export { findBrowser, findDesktop };
export function validatePolicy(delta) {
  if (!delta || typeof delta !== "object" || Array.isArray(delta)) throw new Error("无效环境配置。");
  const result = {};
  for (const [key, value] of Object.entries(delta)) {
    // undefined 视为未设置（JSON 里不会出现），不能当成未知字段拒掉。
    if (value === undefined) continue;
    if (key === "fontMode" && ["none", "traditional", "one", "two", "three"].includes(value)) result[key] = value;
    else if (key === "vendorFontLimit" && [0, 1, 2].includes(value)) result[key] = value;
    else if (key === "languages" && Array.isArray(value) && value.length > 0 && value.length <= 12 && value.every((item) => typeof item === "string" && /^[a-z]{2,3}(?:-[A-Za-z0-9]{2,8})*$/.test(item))) { Intl.getCanonicalLocales(value); result[key] = value; }
    else if (key === "locale" && typeof value === "string" && /^[a-z]{2,3}(?:-[A-Za-z0-9]{2,8})*$/.test(value)) { Intl.getCanonicalLocales(value); result[key] = value; }
    // 声明面时区：只接受 IANA 名称（用 Intl 验证）与合法的 UTC 偏移（UTC-12…UTC+14）。
    else if (key === "timezone" && typeof value === "string" && value.length <= 64 && /^[A-Za-z][A-Za-z0-9_+-]*(?:\/[A-Za-z0-9_+-]+)*$/.test(value)) {
      // 非法 IANA 名会在构造时抛 RangeError；换成可读错误，避免把英文异常堆给界面。
      try { new Intl.DateTimeFormat("en-US", { timeZone: value }); } catch { throw new Error(`不支持的时区：${value}`); }
      result[key] = value;
    }
    else if (key === "offsetMinutes" && Number.isInteger(value) && value >= -720 && value <= 840) result[key] = value;
    else if (key === "uaPlatform" && ["Windows", "macOS", "Linux", "Android", "iOS", "Chrome OS"].includes(value)) result[key] = value;
    else if (key === "geolocation") {
      if (value === null) {
        result[key] = null;
      } else if (value && typeof value === "object" && !Array.isArray(value)
        && typeof value.latitude === "number" && Number.isFinite(value.latitude) && Math.abs(value.latitude) <= 90
        && typeof value.longitude === "number" && Number.isFinite(value.longitude) && Math.abs(value.longitude) <= 180
        && (value.accuracy === undefined || (typeof value.accuracy === "number" && Number.isFinite(value.accuracy) && value.accuracy >= 1 && value.accuracy <= 100000))) {
        result[key] = { latitude: value.latitude, longitude: value.longitude, accuracy: value.accuracy ?? 150 };
      } else {
        throw new Error("无效的地理位置覆盖参数。");
      }
    }
    else if ((key === "webrtcDisabled" || key === "webrtcRelayOnly") && typeof value === "boolean") result[key] = value;
    else throw new Error(`不支持自动应用的字段：${key}`);
  }
  if (!Object.keys(result).length) throw new Error("没有可执行配置。");
  return result;
}

async function removeDocumentScript(client, identifier, sessionId) {
  try { await client.send("Page.removeScriptToEvaluateOnNewDocument", { identifier }, sessionId); }
  catch (error) {
    // Navigation can discard an old registration. Native interface restoration must still run.
    if (!/Script not found|No script with given identifier/i.test(error.message)) throw error;
  }
}

export class DebugConnection {
  pending = new Map(); listeners = new Set(); counter = 0; closed = false;
  constructor(write, close) { this.write = write; this.closeTransport = close; }
  receive(raw) {
    let message;
    try { message = JSON.parse(raw); } catch { return; }
    if (!message || typeof message !== "object") return;
    if (message.id) { const task = this.pending.get(message.id); if (!task) return; clearTimeout(task.timer); this.pending.delete(message.id); if (message.error) task.reject(new Error(message.error.message)); else task.resolve(message.result); }
    else for (const listener of this.listeners) listener(message);
  }
  send(method, params = {}, sessionId) {
    if (this.closed) {
      return Promise.reject(new Error("环境连接已关闭"));
    }
    const id = ++this.counter;
    return new Promise((resolve, reject) => {
      if (this.closed) {
        reject(new Error("环境连接已关闭"));
        return;
      }
      // 7s 在慢机器/首次导航时容易误判超时；默认 20s，可用环境变量覆盖。
      const timeoutMs = Number(process.env.CHECKCC_CDP_TIMEOUT || 20000);
      const timer = setTimeout(() => { this.pending.delete(id); reject(new Error(`客户端没有响应：${method}`)); }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      try { this.write(JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) })); }
      catch (error) { clearTimeout(timer); this.pending.delete(id); reject(error); }
    });
  }
  disconnect() {
    if (this.closed) return;
    this.closed = true;
    for (const task of this.pending.values()) { clearTimeout(task.timer); task.reject(new Error("环境连接已关闭")); }
    this.pending.clear();
    this.closeTransport();
  }
}

async function unusedPort() {
  const server = net.createServer();
  await new Promise((resolve, reject) => { server.once("error", reject); server.listen(0, "127.0.0.1", resolve); });
  const port = server.address().port;
  await new Promise((resolve) => server.close(resolve));
  return port;
}

export function sanitizeChildEnv(env = process.env) {
  const cleaned = {};
  for (const [key, value] of Object.entries(env || {})) {
    if (/^(?:CHECKCC|ENVGUARDCC)_/i.test(key)) continue;
    cleaned[key] = value;
  }
  return cleaned;
}

export function browserLanguageArgs(policy = {}) {
  const languages = Array.isArray(policy?.languages)
    ? policy.languages.filter((item) => typeof item === "string" && item.trim())
    : [];
  const primary = languages[0] || (typeof policy?.locale === "string" && policy.locale.trim() ? policy.locale.trim() : "");
  if (!primary) return [];
  const acceptLang = languages.length ? languages.join(",") : primary;
  return [`--lang=${primary}`, `--accept-lang=${acceptLang}`];
}

export function buildManagedLaunchArgs({
  kind = "web",
  profile,
  networkArgs = [],
  policy = {},
  headless = false,
  usePortChannel = false,
  debugPort = null,
  allowDesktopDebug = false,
  incognito = false,
  windowSize = null,
  startPage = "about:blank",
}) {
  const langArgs = browserLanguageArgs(policy);
  if (kind !== "web") {
    const debugArgs = allowDesktopDebug && Number.isInteger(debugPort) && debugPort > 0
      ? [`--remote-debugging-port=${debugPort}`, "--remote-debugging-address=127.0.0.1"]
      : [];
    return [
      `--user-data-dir=${profile}`,
      ...debugArgs,
      "--no-first-run",
      "--no-default-browser-check",
      ...langArgs,
      ...networkArgs,
    ];
  }
  const debugArgs = usePortChannel
    ? [`--remote-debugging-port=${debugPort}`, "--remote-debugging-address=127.0.0.1"]
    : ["--remote-debugging-pipe"];
  const sizeArgs = windowSize && Number.isInteger(windowSize.width) && Number.isInteger(windowSize.height)
    && windowSize.width >= 320 && windowSize.height >= 240
    ? [`--window-size=${windowSize.width},${windowSize.height}`]
    : [];
  return [
    `--user-data-dir=${profile}`,
    ...debugArgs,
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-blink-features=AutomationControlled",
    ...langArgs,
    ...networkArgs,
    ...(incognito ? ["--incognito"] : []),
    ...sizeArgs,
    ...(headless ? ["--headless=new", "--disable-gpu"] : []),
    startPage,
  ];
}

export function browserNetworkArgs(proxy = selectedProxy(), { protectedWeb = false } = {}) {
  if (!proxy) return [];
  if (proxy.url.username || proxy.url.password) throw new Error("隔离浏览器暂不支持带认证的上游代理，请使用无认证的本机代理端口。");
  const excludedHosts = [...new Set([proxy.url.hostname, "localhost", "127.0.0.1", "[::1]"].filter(Boolean))];
  return [
    `--proxy-server=${proxyAddress(proxy.url)}`, "--disable-quic",
    ...(protectedWeb ? ['--proxy-bypass-list=<-loopback>;localhost;127.0.0.1;[::1]', '--force-webrtc-ip-handling-policy=disable_non_proxied_udp'] : []),
    `--host-resolver-rules=MAP * ~NOTFOUND, ${excludedHosts.map((host) => `EXCLUDE ${host}`).join(", ")}`,
  ];
}

/**
 * Disable Chromium's automatic DNS-over-HTTPS (DoH) upgrade in the isolated
 * managed browser profile (`Local State`).
 *
 * A fresh Chromium profile defaults to `dns_over_https.mode = "automatic"`,
 * which silently upgrades system DNS like 223.5.5.5 / 119.29.29.29 to HTTPS
 * TCP/443 DoH (`dns.alidns.com` / `doh.pub`), bypassing UDP/53 firewall rules
 * and Clash TUN `any:53` hijacking while matching Clash `DIRECT` rules.
 */
export async function hardenManagedBrowserLocalState(profileDir) {
  if (!profileDir || typeof profileDir !== "string") return false;
  const localStatePath = path.join(profileDir, "Local State");
  let state = {};
  try {
    const raw = await readFile(localStatePath, "utf8");
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return false;
    state = parsed;
  } catch (error) {
    if (error?.code !== "ENOENT") return false;
  }
  const existing = state.dns_over_https && typeof state.dns_over_https === "object" && !Array.isArray(state.dns_over_https)
    ? state.dns_over_https
    : {};
  if (existing.mode === "off" && (existing.templates === "" || existing.templates === undefined)) {
    return false;
  }
  state.dns_over_https = { ...existing, mode: "off", templates: "" };
  await mkdir(profileDir, { recursive: true });
  const tmp = `${localStatePath}.${process.pid}.${Date.now()}.${Math.random().toString(36).slice(2, 8)}.tmp`;
  try {
    await writeFile(tmp, JSON.stringify(state), { mode: 0o600 });
    await rename(tmp, localStatePath);
  } finally {
    await rm(tmp, { force: true }).catch(() => {});
  }
  return true;
}

const execFileAsync = promisify(execFile);
const pidAlive = (pid) => { try { process.kill(pid, 0); return true; } catch { return false; } };

export async function inspectProcessCommandLine(pid, { platform = process.platform, run = execFileAsync } = {}) {
  if (!Number.isInteger(pid) || pid <= 1) return "";
  try {
    if (platform === "win32") {
      const psExe = windowsSystemExecutable("WindowsPowerShell\\v1.0\\powershell.exe");
      const script = `$p = Get-CimInstance Win32_Process -Filter "ProcessId=${pid}" -ErrorAction SilentlyContinue; if ($p) { "$($p.Name) $($p.CommandLine)" }`;
      const { stdout } = await run(psExe, ["-NoProfile", "-NonInteractive", "-Command", script], { windowsHide: true, timeout: 3000, maxBuffer: 65536 });
      return String(stdout ?? "").trim();
    }
    const { stdout } = await run("ps", ["-p", String(pid), "-o", "args="], { timeout: 3000, maxBuffer: 65536 });
    return String(stdout ?? "").trim();
  } catch {
    return "";
  }
}

export function isManagedBrowserCmdline(cmdline, profile = "") {
  if (typeof cmdline !== "string" || !cmdline.trim()) return false;
  const userDataDirMatch = cmdline.match(/(?:^|\s)["']?--user-data-dir=(?:"([^"]+)"|'([^']+)'|([^\s"']+))/i);
  if (!userDataDirMatch) return false;
  const extracted = (userDataDirMatch[1] || userDataDirMatch[2] || userDataDirMatch[3] || "")
    .trim()
    .replace(/[\\/]+/g, "/")
    .replace(/\/+$/, "")
    .toLowerCase();
  if (!extracted) return false;
  const normProfile = typeof profile === "string" && profile.trim()
    ? profile.trim().replace(/[\\/]+/g, "/").replace(/\/+$/, "").toLowerCase()
    : "";
  if (normProfile) return extracted === normProfile;
  return /(?:^|\/)(?:protected-(?:web|desktop)|profiles\/[^/]+\/browser)$/i.test(extracted);
}

/**
 * 清掉上一次遗留的受管进程。
 * Chrome 会把「同 user-data-dir 的新启动」委托给已运行实例，并把命令行里的非开关 token
 * （可执行文件路径、--host-resolver-rules 里的 * / ~NOTFOUND / EXCLUDE / 127.0.0.1 / localhost）
 * 当成 URL 逐个打开。所以每次接入前必须先确保旧实例已退出。
 */
export async function clearStaleManaged(pidFile, {
  profile = "",
  platform = process.platform,
  inspectProcess = inspectProcessCommandLine,
  isAlive = pidAlive,
  killPid = (pid) => process.kill(pid),
} = {}) {
  let stale = null;
  try { stale = Number((await readFile(pidFile, "utf8")).trim()); }
  catch { /* 没有记录：首次接入或已被清理 */ }
  if (Number.isInteger(stale) && stale > 1 && isAlive(stale)) {
    const cmdline = await inspectProcess(stale, { platform });
    if (isManagedBrowserCmdline(cmdline, profile)) {
      try { killPid(stale); } catch { /* 已被别的途径结束 */ }
      const deadline = Date.now() + 3000;
      while (Date.now() < deadline && isAlive(stale)) await new Promise((resolve) => setTimeout(resolve, 100));
      if (isAlive(stale)) throw new Error("上一次的受管浏览器仍在运行，请先手动关闭它再接入。");
    }
  }
  await rm(pidFile, { force: true }).catch(() => {});
}

async function readReusableDebugEndpoint(profile, expectedNetworkKey) {
  const candidates = [];
  const metaFile = path.join(profile, "checkcc-debug.json");
  try {
    const meta = JSON.parse(await readFile(metaFile, "utf8"));
    if (meta && meta.relay !== true && typeof meta.port === "number" && meta.port > 0 && meta.port < 65536) {
      // 代理已变化时禁止复用旧浏览器，避免走错出口节点。
      if (meta.networkKey !== expectedNetworkKey) return null;
      candidates.push(meta.port);
    }
  } catch { return null; }
  for (const port of candidates) {
    try {
      const info = await (await fetch(`http://127.0.0.1:${port}/json/version`, { signal: AbortSignal.timeout(400) })).json();
      const url = new URL(info.webSocketDebuggerUrl);
      if ((url.hostname === "127.0.0.1" || url.hostname === "localhost") && Number(url.port) === port && url.pathname.startsWith("/devtools/browser/")) {
        return { port, endpoint: url.href };
      }
    } catch { /* Port is stale or closed. */ }
  }
  return null;
}

const isOAuthKind = (kind) => typeof kind === "string" && kind.startsWith("web-oauth");

export class EnvironmentRuntime {
  clients = new Map(); inFlightLaunches = new Set(); policy = {}; loaded = false; enabled = true;
  constructor({ stateDir, browserPath, browserPathProvider, headless = false, networkProxy, resolveProxy, allowDesktopDebug = false, spawnProcess = spawn, stopProcess = stopManagedProcess, canLaunch = null }) {
    this.stateDir = stateDir;
    this.browserPath = browserPath;
    this.browserPathProvider = browserPathProvider;
    this.headless = headless;
    this.networkProxy = networkProxy;
    this.resolveProxy = typeof resolveProxy === "function" ? resolveProxy : null;
    this.allowDesktopDebug = allowDesktopDebug === true;
    this.spawnProcess = spawnProcess;
    this.stopProcess = stopProcess;
    this.canLaunch = typeof canLaunch === "function" ? canLaunch : null;
  }

  proxyFor(overrideProxy) {
    if (overrideProxy !== undefined) return overrideProxy;
    if (this.networkProxy !== undefined) return this.networkProxy;
    return this.resolveProxy ? this.resolveProxy() : selectedProxy({ stateDir: this.stateDir });
  }
  async resolveNetworkProxy(overrideProxy) {
    return await this.proxyFor(overrideProxy);
  }
  // macOS 的浏览器清单给的是 .app bundle；直接 spawn bundle 会 EACCES。接入时解析到真正的可执行文件。
  // 受管浏览器由偏好决定：provider 优先，其次显式路径，最后才回退到默认候选。
  async managedBrowser() {
    const value = this.browserPathProvider ? await this.browserPathProvider() : (this.browserPath ?? await findBrowser());
    // provider 可以只给路径（旧约定）或 { id, path }（便于按浏览器取书签）。
    const browser = typeof value === "string" ? { id: null, path: value } : value;
    // Windows Chrome 对含空格的正斜杠程序路径解析异常，会把路径和开关当成网址。
    // 在启动边界统一为原生路径，同时覆盖清单、显式路径及 provider。
    if (process.platform === "darwin" && browser.path.endsWith(".app")) {
      browser.path = path.join(browser.path, "Contents", "MacOS", path.basename(browser.path, ".app"));
    }
    return process.platform === "win32" ? { ...browser, path: path.normalize(browser.path) } : browser;
  }
  async load() {
    if (this.loaded) return;
    try { this.policy = validatePolicy(migrateRuntimePolicy(JSON.parse(await readFile(path.join(this.stateDir, "environment-policy.json"), "utf8")))); } catch { this.policy = {}; }
    this.loaded = true;
  }
  source(origin) {
    if (!this.enabled || !Object.keys(this.policy).length) return "void 0";
    const install = runtimePolicyScript(this.policy);
    const suffixes = resolveGuardSuffixes(readGuardSitesSync(this.stateDir));
    return `(() => { const u = new URL(location.href); const h = u.hostname.toLowerCase(); const s = ${JSON.stringify(suffixes)}; const matchHost = d => s.some(x => d === x || d.endsWith('.' + x)); if (matchHost(h) || u.origin === ${JSON.stringify(origin)} || u.protocol === 'file:' || (u.protocol === 'about:' && Array.from(location.ancestorOrigins || []).some(a => { try { const ah = new URL(a).hostname.toLowerCase(); return matchHost(ah) || a === ${JSON.stringify(origin)}; } catch { return false; } }))) return ${install}; return null; })()`;
  }
  async launch(kind, origin, options = {}) {
    const networkProxy = await this.resolveNetworkProxy(options.networkProxy);
    const needsProxyRelay = Boolean(networkProxy && (networkProxy.url.username || networkProxy.url.password));
    const expectedNetworkKey = networkProxy?.url.href || null;
    const startPage = options.startPage || (this.headless ? "about:blank" : "https://www.google.com/");
    const profile = options.profileDir || path.join(this.stateDir, `protected-${kind}`);
    const oauthSlot = String(path.basename(profile || "default")).replace(/[^a-zA-Z0-9_-]/g, "_").slice(0, 48) || "default";
    const clientKey = kind === "web" && options.incognito === true ? `web-oauth-${oauthSlot}` : kind;
    const allowDesktopDebug = options.allowDesktopDebug ?? this.allowDesktopDebug;
    let resolveDone;
    const launchEntry = {
      kind: clientKey,
      aborted: false,
      controller: new AbortController(),
      child: null,
      proxyRelay: null,
      socket: null,
      client: null,
      done: new Promise((resolve) => { resolveDone = resolve; }),
    };
    const assertNotAborted = () => {
      if (launchEntry.aborted) throw new Error("受控环境已关闭，启动已中止。");
      if (this.canLaunch && !this.canLaunch()) throw new Error("当前处于出口硬熔断锁定状态，受控浏览器启动已中止。");
    };
    this.inFlightLaunches.add(launchEntry);
    let child = null;
    let proxyRelay = null;
    let client = null;
    let touchedPidOrMeta = false;
    const pidFile = path.join(this.stateDir, `managed-${clientKey}.pid`);
    const debugMetaFile = path.join(profile, "checkcc-debug.json");
    try {
    assertNotAborted();
    await mkdir(profile, { recursive: true });
    assertNotAborted();
    // 受管浏览器已开着且代理一致时直接复用，避免重启 EnvGuardCC 后再点自检撞配置目录锁；
    // 带认证代理依赖当前进程内的临时中继端口，不能跨重启复用旧浏览器实例。
    if (kind === "web" && !this.headless && !options.incognito && options.reuseExisting !== false && !needsProxyRelay) {
      const reusable = await readReusableDebugEndpoint(profile, expectedNetworkKey);
      assertNotAborted();
      if (reusable) {
        try {
          const socket = new WebSocket(reusable.endpoint);
          launchEntry.socket = socket;
          await new Promise((resolve, reject) => {
            const onAbort = () => { clearTimeout(timeout); try { socket.close(); } catch {} reject(new Error("受控环境已关闭，启动已中止。")); };
            const timeout = setTimeout(() => { launchEntry.controller.signal.removeEventListener("abort", onAbort); try { socket.close(); } catch {} reject(new Error("timeout")); }, 2000);
            if (launchEntry.aborted) { onAbort(); return; }
            launchEntry.controller.signal.addEventListener("abort", onAbort, { once: true });
            socket.addEventListener("open", () => { clearTimeout(timeout); launchEntry.controller.signal.removeEventListener("abort", onAbort); resolve(); }, { once: true });
            socket.addEventListener("error", () => { clearTimeout(timeout); launchEntry.controller.signal.removeEventListener("abort", onAbort); reject(new Error("error")); }, { once: true });
          });
          const reuseClient = new DebugConnection((text) => socket.send(text), () => socket.close());
          client = reuseClient;
          launchEntry.client = reuseClient;
          socket.addEventListener("message", (event) => reuseClient.receive(event.data));
          socket.addEventListener("close", () => { if (this.clients.get(clientKey)?.client === reuseClient) this.clients.delete(clientKey); reuseClient.disconnect(); });
          const instance = { kind: clientKey, profileDir: path.resolve(profile), child: null, client: reuseClient, origin, networkKey: expectedNetworkKey, reused: true, sessions: new Map(), tasks: new Set(), errors: [] };
          reuseClient.listeners.add((event) => {
            if (event.method === "Target.detachedFromTarget") instance.sessions.delete(event.params.sessionId);
            if (event.method !== "Target.attachedToTarget") return;
            const { sessionId, targetInfo } = event.params;
            const task = (async () => {
              try {
                if (["page", "iframe"].includes(targetInfo.type)) {
                  await reuseClient.send("Page.enable", {}, sessionId);
                  const registration = await reuseClient.send("Page.addScriptToEvaluateOnNewDocument", { source: this.source(origin) }, sessionId);
                  instance.sessions.set(sessionId, { script: registration.identifier, type: targetInfo.type, targetId: targetInfo.targetId });
                  await this.configure(instance, sessionId, { evaluate: false });
                  await reuseClient.send("Target.setAutoAttach", { autoAttach: true, waitForDebuggerOnStart: true, flatten: true }, sessionId).catch(() => {});
                  await reuseClient.send("Runtime.runIfWaitingForDebugger", {}, sessionId);
                }
              } catch (error) {
          if (instance.errors.length >= 50) instance.errors.shift();
          instance.errors.push(error.message);
        }
              finally { await reuseClient.send("Runtime.runIfWaitingForDebugger", {}, sessionId).catch(() => {}); }
            })();
            instance.tasks.add(task); task.finally(() => instance.tasks.delete(task));
          });
          await reuseClient.send("Target.setAutoAttach", { autoAttach: true, waitForDebuggerOnStart: false, flatten: true });
          await Promise.all([...instance.tasks]);
          assertNotAborted();
          this.clients.set(clientKey, instance);
          return instance;
        } catch (reuseError) {
          if (launchEntry.aborted) await client?.send?.("Browser.close").catch(() => {});
          client?.disconnect();
          client = null;
          launchEntry.client = null;
          if (launchEntry.aborted || (this.canLaunch && !this.canLaunch())) throw reuseError;
          /* Fall back to fresh launch if reuse handshake fails. */
        }
      }
    }
    // 同 profile 的旧实例会委托接管本次启动，并把命令行当成 URL 打开（会刷出一堆垃圾标签页）。
    touchedPidOrMeta = true;
    await clearStaleManaged(pidFile, { profile });
    assertNotAborted();
    await rm(debugMetaFile, { force: true }).catch(() => {});
    // 受管 profile 里若残留上次的会话，下次打开会把那些垃圾标签页恢复回来。
    for (const name of ["Current Session", "Current Tabs", "Last Session", "Last Tabs"]) {
      await rm(path.join(profile, "Default", name), { force: true }).catch(() => {});
    }
    // Use the same real upstream as the gateway, without sending proxy credentials to argv.
    let browserProxy = networkProxy;
    if (needsProxyRelay) {
      proxyRelay = createDesktopGateway({ proxy: networkProxy });
      launchEntry.proxyRelay = proxyRelay;
      await new Promise((resolve, reject) => {
        proxyRelay.server.once("error", reject);
        proxyRelay.server.listen(0, "127.0.0.1", resolve);
      });
      assertNotAborted();
      browserProxy = { url: new URL(`http://127.0.0.1:${proxyRelay.server.address().port}`), source: networkProxy.source };
    }
    const networkArgs = browserProxy
      ? browserNetworkArgs(browserProxy, { protectedWeb: kind === 'web' })
      : ['--no-proxy-server', ...(kind === 'web' ? ['--disable-quic', '--force-webrtc-ip-handling-policy=disable_non_proxied_udp'] : [])];
    const childEnv = sanitizeChildEnv(process.env);
    let spawnError;
    // 受管浏览器由偏好决定；provider 可返回路径或 { id, path }。
    const chosen = kind === "web" ? await this.managedBrowser() : null;
    assertNotAborted();
    // 受管实例默认是干净配置：只补一份书签，登录态/扩展/Cookie 一律不复制。
    if (chosen) {
      try { await seedManagedProfile({ browserId: chosen.id, profileDir: profile }); } catch { /* 书签是附加项，失败不影响接入 */ }
      try { await hardenManagedBrowserLocalState(profile); } catch { /* DoH 硬化失败不阻断接入 */ }
    }
    assertNotAborted();
    if (kind !== "web" && !allowDesktopDebug) {
      if (process.platform === "darwin") throw new Error("当前 macOS Claude 未提供可验证的独立调试接入，请使用受控浏览器；未修改个人客户端资料。");
      const executable = await findDesktop();
      assertNotAborted();
      const args = buildManagedLaunchArgs({
        kind,
        profile,
        networkArgs,
        policy: this.policy,
        headless: this.headless,
        allowDesktopDebug: false,
      });
      options.beforeSpawn?.();
      assertNotAborted();
      child = this.spawnProcess(executable, args, { env: childEnv, windowsHide: this.headless, stdio: "ignore" });
      launchEntry.child = child;
      child.on("error", (error) => { spawnError = error; });
      child.unref();
      assertNotAborted();
      if (child.pid) { try { await writeFile(pidFile, String(child.pid), { mode: 0o600 }); } catch { /* 记不下来也不阻断接入 */ } }
      assertNotAborted();
      const instance = { kind: clientKey, profileDir: path.resolve(profile), child, client: null, safeMode: true, origin, networkKey: networkProxy?.url.href || null, proxyRelay, sessions: new Map(), tasks: new Set(), errors: [] };
      child.once("exit", () => { if (this.clients.get(clientKey) === instance) this.clients.delete(clientKey); void proxyRelay?.close(); void rm(pidFile, { force: true }).catch(() => {}); });
      this.clients.set(clientKey, instance);
      return instance;
    }
    // headless 走 pipe（实测稳定）；Windows 上 headful 必须走 port，因为 Chrome 自我重启时管道会断。
    // headful 的 Chrome 可能重执行/脱离管道；macOS 的 headful 必须走固定调试端口，只有 headless 用 pipe 才稳定。
    const usePortChannel = kind !== "web" || !this.headless;
    if (!usePortChannel) {
      const args = buildManagedLaunchArgs({
        kind,
        profile,
        networkArgs,
        policy: this.policy,
        headless: this.headless,
        usePortChannel: false,
        incognito: options.incognito === true,
        windowSize: options.windowSize ?? null,
        startPage,
      });
      options.beforeSpawn?.();
      assertNotAborted();
      child = this.spawnProcess(chosen.path, args, { env: childEnv, windowsHide: this.headless, stdio: ["ignore", "ignore", "ignore", "pipe", "pipe"] });
      launchEntry.child = child;
      child.on("error", (error) => { spawnError = error; });
      client = new DebugConnection((text) => child.stdio[3].write(text + "\0"), () => child.stdio[3].end());
      launchEntry.client = client;
      let buffer = "";
      child.stdio[3].on("error", () => client.disconnect());
      child.stdio[4].setEncoding("utf8");
      child.stdio[4].on("data", (chunk) => { buffer += chunk; let end; while ((end = buffer.indexOf("\0")) >= 0) { const raw = buffer.slice(0, end); buffer = buffer.slice(end + 1); if (raw) client.receive(raw); } });
      assertNotAborted();
    } else {
      if (kind !== "web" && process.platform === "darwin") throw new Error("当前 macOS Claude 未提供可验证的独立调试接入，请使用受控浏览器；未修改个人客户端资料。");
      const port = await unusedPort();
      assertNotAborted();
      const executable = kind === "web" ? chosen.path : await findDesktop();
      assertNotAborted();
      // 受管实例是全新 profile：不带 --no-first-run 会打开首次运行页（Windows 上那个页面会自动下载 Chrome 安装包，
      // 表现就是每点一次接入多一个 chrome (N).exe）。桌面上启动 Claude 时这些开关无害。
      const args = buildManagedLaunchArgs({
        kind,
        profile,
        networkArgs,
        policy: this.policy,
        headless: this.headless,
        usePortChannel: true,
        debugPort: port,
        allowDesktopDebug,
        incognito: options.incognito === true,
        windowSize: options.windowSize ?? null,
        startPage,
      });
      options.beforeSpawn?.();
      assertNotAborted();
      child = this.spawnProcess(executable, args, { env: childEnv, windowsHide: this.headless, stdio: "ignore" });
      launchEntry.child = child;
      child.on("error", (error) => { spawnError = error; });
      child.unref();
      assertNotAborted();
      try {
        let endpoint;
        const rawReadyTimeout = Number(process.env.CHECKCC_BROWSER_READY_TIMEOUT);
        const readyTimeoutMs = Number.isFinite(rawReadyTimeout) && rawReadyTimeout > 0
          ? rawReadyTimeout
          : (kind === "web" ? 20000 : 12000);
        const readyDeadline = Date.now() + readyTimeoutMs;
        while (Date.now() < readyDeadline) {
          if (launchEntry.aborted || child.exitCode !== null || spawnError) break;
          try { const info = await (await fetch(`http://127.0.0.1:${port}/json/version`, { signal: AbortSignal.any([AbortSignal.timeout(300), launchEntry.controller.signal]) })).json(); const url = new URL(info.webSocketDebuggerUrl); if (url.hostname === "127.0.0.1" || url.hostname === "localhost") { if (Number(url.port) === port && url.pathname.startsWith("/devtools/browser/")) { endpoint = url.href; break; } } } catch { /* Wait for this explicitly launched instance. */ }
          if (launchEntry.aborted || child.exitCode !== null || spawnError) break;
          const remaining = readyDeadline - Date.now();
          if (remaining <= 0) break;
          await new Promise((resolve) => setTimeout(resolve, Math.min(200, remaining)));
        }
        assertNotAborted();
        if (!endpoint) {
          if (kind === "web") {
            if (spawnError) {
              throw new Error(`受管浏览器未开放脚本接入：无法启动浏览器进程（${spawnError.message}）。`);
            }
            if (child.exitCode !== null) {
              throw new Error(`受管浏览器未开放脚本接入：浏览器进程已提前退出（退出码 ${child.exitCode}），请先关闭使用同一配置目录的浏览器后重试。`);
            }
            throw new Error("受管浏览器未开放脚本接入：等待调试端口超时（配置目录较大或正在升级迁移），请稍后重试。");
          }
          throw new Error("桌面端未开放脚本接入。若客户端已运行，请先正常退出后重试；当前版本也可能禁用了调试接入。未修改桌面端或系统字体。");
        }
        const socket = new WebSocket(endpoint);
        launchEntry.socket = socket;
        await new Promise((resolve, reject) => {
          const onAbort = () => { clearTimeout(timeout); try { socket.close(); } catch {} reject(new Error("受控环境已关闭，启动已中止。")); };
          const timeout = setTimeout(() => { launchEntry.controller.signal.removeEventListener("abort", onAbort); try { socket.close(); } catch {} reject(new Error(kind === "web" ? "受管浏览器接入超时" : "桌面端接入超时")); }, 3000);
          if (launchEntry.aborted) { onAbort(); return; }
          launchEntry.controller.signal.addEventListener("abort", onAbort, { once: true });
          socket.addEventListener("open", () => { clearTimeout(timeout); launchEntry.controller.signal.removeEventListener("abort", onAbort); resolve(); }, { once: true });
          socket.addEventListener("error", () => { clearTimeout(timeout); launchEntry.controller.signal.removeEventListener("abort", onAbort); reject(new Error(kind === "web" ? "受管浏览器接入失败" : "桌面端接入失败")); }, { once: true });
        });
        const portClient = new DebugConnection((text) => socket.send(text), () => socket.close());
        client = portClient;
        launchEntry.client = portClient;
        socket.addEventListener("message", (event) => portClient.receive(event.data));
        socket.addEventListener("close", () => { if (this.clients.get(clientKey)?.client === portClient) this.clients.delete(clientKey); portClient.disconnect(); });
        if (kind === "web" && !options.incognito && !proxyRelay) {
          await writeFile(debugMetaFile, JSON.stringify({ port, networkKey: expectedNetworkKey }), { mode: 0o600 }).catch(() => {});
        }
      } catch (handshakeError) {
        // CDP 握手失败时清理已拉起的子进程，避免遗留孤儿浏览器/桌面进程。
        await this.stopProcess(child).catch(() => {});
        await proxyRelay?.close().catch(() => {});
        throw handshakeError;
      }
    }
    assertNotAborted();
    child.on("error", () => { client?.disconnect(); void proxyRelay?.close(); });
    // 记下 pid：下次接入前要先把旧实例清掉（否则会被委托接管并刷出垃圾标签页）。
    if (child.pid) { try { await writeFile(pidFile, String(child.pid), { mode: 0o600 }); } catch { /* 记不下来也不阻断接入 */ } }
    const instance = { kind: clientKey, profileDir: path.resolve(profile), child, client, origin, networkKey: networkProxy?.url.href || null, proxyRelay, sessions: new Map(), tasks: new Set(), errors: [] };
    child.once("exit", () => { if (this.clients.get(clientKey) === instance) this.clients.delete(clientKey); client.disconnect(); void proxyRelay?.close(); void rm(pidFile, { force: true }).catch(() => {}); void rm(debugMetaFile, { force: true }).catch(() => {}); });
    client.listeners.add((event) => {
      if (event.method === "Target.detachedFromTarget") instance.sessions.delete(event.params.sessionId);
      if (event.method !== "Target.attachedToTarget") return;
      const { sessionId, targetInfo } = event.params;
      const task = (async () => {
        try {
          if (["page", "iframe"].includes(targetInfo.type)) {
            await client.send("Page.enable", {}, sessionId);
            const registration = await client.send("Page.addScriptToEvaluateOnNewDocument", { source: this.source(origin) }, sessionId);
            instance.sessions.set(sessionId, { script: registration.identifier, type: targetInfo.type, targetId: targetInfo.targetId });
            await this.configure(instance, sessionId, { evaluate: false });
            // Recursively catch cross-origin renderer frames before their scripts run.
            await client.send("Target.setAutoAttach", { autoAttach: true, waitForDebuggerOnStart: true, flatten: true }, sessionId).catch(() => {});
            // A replacement iframe can defer evaluation while waiting for the
            // debugger. Its document script and emulation are already installed,
            // so resume before evaluating the current document.
            await client.send("Runtime.runIfWaitingForDebugger", {}, sessionId);
            await client.send("Runtime.evaluate", { expression: this.source(origin), returnByValue: true }, sessionId);
          }
        } catch (error) {
          if (instance.errors.length >= 50) instance.errors.shift();
          instance.errors.push(error.message);
        }
        finally { await client.send("Runtime.runIfWaitingForDebugger", {}, sessionId).catch(() => {}); }
      })();
      instance.tasks.add(task); task.finally(() => instance.tasks.delete(task));
    });
    await client.send("Target.setAutoAttach", { autoAttach: true, waitForDebuggerOnStart: true, flatten: true });
    // 受管实例只用于验证声明面，不需要下载能力：禁掉下载，避免任何页面（首次运行页/promo/重定向）
    // 往用户目录写文件（典型症状：每点一次接入就多一个 chrome (N).exe）。
    await client.send("Browser.setDownloadBehavior", { behavior: "deny" }).catch(() => {});
    await Promise.all([...instance.tasks]);
    assertNotAborted();
    this.clients.set(clientKey, instance);
    if (kind === "web") {
      const createPage = async (url) => {
        const { targetId } = await client.send("Target.createTarget", { url: "about:blank" });
        for (let attempt = 0; attempt < 20; attempt++) {
          assertNotAborted();
          await Promise.all([...instance.tasks]);
          const entry = [...instance.sessions].find(([, item]) => item.targetId === targetId);
          if (entry) { await client.send("Page.navigate", { url }, entry[0]); return; }
          await new Promise((resolve) => setTimeout(resolve, 50));
        }
        throw new Error("无法在页面首次脚本运行前安装环境保护。");
      };
      // 只有 headless 测试实例需要本地验证页；用户可见的受管浏览器只保留启动页（Google），
      // 不再额外打开 EnvGuardCC 本地页和 Claude 验证页。
      if (this.headless) await createPage(origin);
    }
    assertNotAborted();
    return instance;
    } catch (launchError) {
      if (client && this.clients.get(clientKey)?.client === client) this.clients.delete(clientKey);
      client?.disconnect();
      if (launchEntry.socket && launchEntry.socket.readyState <= 1) {
        try { launchEntry.socket.close(); } catch { /* ignore */ }
      }
      if (child) await this.stopProcess(child).catch(() => {});
      await proxyRelay?.close().catch(() => {});
      if (touchedPidOrMeta) {
        await rm(pidFile, { force: true }).catch(() => {});
        await rm(debugMetaFile, { force: true }).catch(() => {});
      }
      throw launchError;
    } finally {
      this.inFlightLaunches.delete(launchEntry);
      resolveDone();
    }
  }
  async configure(instance, sessionId, { evaluate = true } = {}) {
    const { client } = instance;
    const registration = instance.sessions.get(sessionId);
    if (registration && !registration.baseline) {
      // Subframes can attach before they have an execution context. Capture the
      // browser's native values once, before applying any emulation, and share them.
      instance.baseline ??= client.send("Runtime.evaluate", { expression: "(() => { const s = globalThis[Symbol.for('checkcc.runtime-policy.v1')]; return {languages:s?.languages ?? [...navigator.languages],locale:(s?.intl.DateTimeFormat ?? Intl.DateTimeFormat)().resolvedOptions().locale}; })()", returnByValue: true }, sessionId).then(result => {
        if (!result.result?.value) { instance.baseline = null; throw new Error("无法读取浏览器原始语言与区域，未应用覆盖。"); }
        return result.result.value;
      }).catch(error => { instance.baseline = null; throw error; });
      registration.baseline = structuredClone(await instance.baseline);
    }
    if (this.enabled && this.policy.languages) {
      const { userAgent } = await client.send("Browser.getVersion");
      await client.send("Emulation.setUserAgentOverride", { userAgent, acceptLanguage: this.policy.languages.join(",") }, sessionId);
    }
    if (this.enabled && this.policy.locale) await client.send("Emulation.setLocaleOverride", { locale: this.policy.locale }, sessionId);
    if (this.enabled && this.policy.geolocation) {
      const { latitude, longitude, accuracy = 150 } = this.policy.geolocation;
      await client.send("Emulation.setGeolocationOverride", { latitude, longitude, accuracy }, sessionId);
    } else if (this.enabled) {
      await client.send("Emulation.clearGeolocationOverride", {}, sessionId).catch(() => {});
    }
    if (evaluate) return client.send("Runtime.evaluate", { expression: this.source(instance.origin), returnByValue: true }, sessionId);
  }
  async apply(delta, origin, kinds = ["web", "desktop"]) {
    if (!/^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin)) throw new Error("仅支持本机检测页面。");
    await this.load();
    this.policy = { ...this.policy, ...validatePolicy(delta) };
    this.enabled = true;
    await mkdir(this.stateDir, { recursive: true });
    const file = path.join(this.stateDir, "environment-policy.json");
    const tmp = `${file}.${process.pid}.${Date.now()}.${Math.random().toString(36).slice(2, 8)}.tmp`;
    try {
      await writeFile(tmp, JSON.stringify(this.policy), { mode: 0o600 });
      await rename(tmp, file);
    } finally {
      await rm(tmp, { force: true }).catch(() => {});
    }
    const rawResults = await Promise.all(kinds.map(async (kind) => {
      try {
        if (!["web", "desktop"].includes(kind) && !isOAuthKind(kind)) throw new Error("不支持的执行环境");
        let existing = this.clients.get(kind);
        // 上一次启动失败/浏览器已退出时，clients 里可能留下死实例；不清理会让后续每次重试都报“环境连接已关闭”。
        if (existing && ((existing.client && existing.client.closed) || (existing.child && existing.child.exitCode !== null))) {
          try { existing.client?.disconnect(); } catch { /* 已断开 */ }
          await this.stopProcess(existing.child).catch(() => {});
          await existing.proxyRelay?.close().catch(() => {});
          this.clients.delete(kind);
          existing = undefined;
        }
        const proxy = await this.resolveNetworkProxy();
        if (!isOAuthKind(kind) && existing && existing.networkKey !== (proxy?.url.href || null)) {
          await existing.client?.send("Browser.close").catch(() => {});
          await this.stopProcess(existing.child);
          await existing.proxyRelay?.close().catch(() => {});
          existing.client?.disconnect();
          this.clients.delete(kind);
          existing = undefined;
        }
        if (isOAuthKind(kind) && !existing) return null;
        const instance = existing ?? await this.launch(kind, origin);
        if (instance.safeMode || !instance.client) {
          return { target: kind, state: "unverified", safeMode: true, detail: "桌面端已按安全模式启动（独立配置目录 + 代理 + 环境变量清洗，未开启调试端口）。", pages: 0 };
        }
        const observations = [];
        await Promise.all([...instance.tasks]);
        for (const [sessionId, registration] of instance.sessions) {
          try {
            if (existing) { await removeDocumentScript(instance.client, registration.script, sessionId); const next = await instance.client.send("Page.addScriptToEvaluateOnNewDocument", { source: this.source(instance.origin) }, sessionId); registration.script = next.identifier; }
            const result = await this.configure(instance, sessionId);
            if (result.result?.value) observations.push(result.result.value);
          } catch (error) {
            if (!instance.sessions.has(sessionId) || /Session with given id not found|No session with given id|Target closed/i.test(error.message)) {
              instance.sessions.delete(sessionId);
              continue;
            }
            throw error;
          }
        }
        if (isOAuthKind(kind)) return null;
        const verified = observations.some((sample) => sample.claudePage) && observations.every((sample) => verifyRuntimePolicy(this.policy, sample));
        return { target: kind, state: verified ? "verified" : "unverified", detail: verified ? "当前已接入页面的指定接口复测通过；新页面由启动器持续接入。不代表所有指纹接口或真实风控均通过。" : "脚本已尝试接入，但尚无足够的目标页面验证结果。请在受保护窗口打开对应页面后重试。", pages: observations.length };
      } catch (error) { return isOAuthKind(kind) ? null : { target: kind, state: "failed", detail: error.message, pages: 0 }; }
    }));
    const results = rawResults.filter(Boolean);
    return { policy: this.policy, results, appliedAt: new Date().toISOString() };
  }
  async restore({ persist = true } = {}) {
    this.policy = {}; this.loaded = true; this.enabled = false;
    await mkdir(this.stateDir, { recursive: true });
    if (persist) await writeFile(path.join(this.stateDir, "environment-policy.json"), "{}", { mode: 0o600 });
    const results = [];
    for (const instance of this.clients.values()) {
      const oauth = isOAuthKind(instance.kind);
      if (!instance.client) {
        if (!oauth) results.push({ target: instance.kind, state: "restored", detail: "安全模式桌面端未注入调试脚本。", pages: 0 });
        continue;
      }
      try {
        await Promise.all([...instance.tasks]);
        let verified = true;
        for (const [sessionId, registration] of instance.sessions) {
          try {
            await removeDocumentScript(instance.client, registration.script, sessionId);
            await instance.client.send("Emulation.setUserAgentOverride", { userAgent: "" }, sessionId);
            await instance.client.send("Emulation.setLocaleOverride", { locale: "" }, sessionId);
            await instance.client.send("Emulation.clearGeolocationOverride", {}, sessionId);
            await instance.client.send("Runtime.evaluate", { expression: `(() => { const key = Symbol.for('checkcc.runtime-policy.v1'); const s = globalThis[key]; if (s) { for (const [o,k,d] of s.originals.reverse()) Object.defineProperty(o,k,d); delete globalThis[key]; } })()` }, sessionId);
            const next = await instance.client.send("Page.addScriptToEvaluateOnNewDocument", { source: this.source(instance.origin) }, sessionId); registration.script = next.identifier;
            const observed = await instance.client.send("Runtime.evaluate", { expression: "({languages:[...navigator.languages],locale:Intl.DateTimeFormat().resolvedOptions().locale,protected:!!globalThis[Symbol.for('checkcc.runtime-policy.v1')]})", returnByValue: true }, sessionId);
            const value = observed.result?.value;
            verified &&= Boolean(registration.baseline && value && !value.protected && JSON.stringify(value.languages) === JSON.stringify(registration.baseline.languages) && value.locale === registration.baseline.locale);
          } catch (error) {
            // A closed frame no longer has an override to restore. Continue with live pages.
            if (!instance.sessions.has(sessionId) || /Session with given id not found|No session with given id|Target closed/i.test(error.message)) { instance.sessions.delete(sessionId); continue; }
            throw error;
          }
        }
        if (!oauth) results.push({ target: instance.kind, state: verified ? "restored" : "unverified", detail: verified ? "接口屏蔽与语言/区域覆盖均已撤销，并核对原始值。" : "已尝试撤销，但部分页面未能核对原始值，请重新打开受保护窗口。", pages: instance.sessions.size });
      } catch (error) { if (!oauth) results.push({ target: instance.kind, state: "failed", detail: error.message, pages: 0 }); }
    }
    return { policy: {}, results, appliedAt: new Date().toISOString() };
  }
  async suspend() {
    await this.load();
    const desired = this.policy;
    const report = await this.restore({ persist: false });
    this.policy = desired;
    return report;
  }

  async probeBrowserHeaders(gatewayUrl) {
    const instance = this.clients.get("web");
    if (!instance) return { state: "unverified", detail: "受控浏览器未连接，无法验证实际请求头。" };
    let foundLocalTab = false;
    for (const sessionId of instance.sessions.keys()) {
      try {
        const report = await instance.client.send("Runtime.evaluate", {
          expression: `(() => { if (location.origin !== ${JSON.stringify(instance.origin)}) return null; return (async () => { try { const r = await fetch(${JSON.stringify(gatewayUrl + "/__checkcc/browser-probe")}, {headers:{'X-CheckCC-Client':'gateway-ui'},cache:'no-store'}); if (!r.ok) return { localTab: true, httpError: r.status }; const data = await r.json(); return { localTab: true, ...data }; } catch { return { localTab: true, probeError: true }; } })(); })()`,
          awaitPromise: true, returnByValue: true,
        }, sessionId);
        if (report.exceptionDetails) {
          try {
            const originCheck = await instance.client.send("Runtime.evaluate", {
              expression: `location.origin === ${JSON.stringify(instance.origin)}`,
              returnByValue: true,
            }, sessionId);
            if (originCheck?.result?.value === true) foundLocalTab = true;
          } catch { /* ignore */ }
          continue;
        }
        const value = report.result?.value;
        if (!value) continue;
        foundLocalTab = true;
        if (value.httpError || value.probeError) continue;
        const expected = this.policy.languages?.[0];
        const verified = value.kind === "browser-headers-probe" && Boolean(expected) && value.receivedLanguage?.split(",")[0].trim().toLowerCase() === expected.toLowerCase();
        return { state: verified ? "verified" : "unverified", receivedLanguage: value.receivedLanguage ?? "", sampledAt: value.sampledAt, detail: verified ? "网关受控接收端已收到浏览器实际发出的目标语言头。" : "收到的浏览器请求语言与目标不一致。" };
      } catch {
        // Distinguish unreachable/timed-out probe on an active local tab vs non-local tabs.
        try {
          const originCheck = await instance.client.send("Runtime.evaluate", {
            expression: `location.origin === ${JSON.stringify(instance.origin)}`,
            returnByValue: true,
          }, sessionId);
          if (originCheck?.result?.value === true) foundLocalTab = true;
        } catch { /* session closed or unresponsive */ }
      }
    }
    if (!this.headless && !foundLocalTab && instance.sessions.size > 0) {
      return {
        state: "unverified",
        skippedNoLocalTab: true,
        detail: "受控浏览器当前未打开本机检测页，已通过 CDP 应用请求头覆盖（打开本机检测页可复核实际请求头）。",
      };
    }
    return { state: "unverified", detail: "受控浏览器中未找到可执行接收端验证的本机页面，请保留启动器打开的检测页。" };
  }

  /**
   * Read-only Claude account self-check executed strictly inside the managed
   * browser's same-origin https://claude.ai context.
   *
   * Security & proxy invariants:
   * - Refuses to run unless an active proxy is configured AND the managed
   *   browser is bound to that exact proxy (never falls back to direct).
   * - Only runs when explicitly invoked by the user; never called by routine
   *   health checks.
   * - Never extracts, returns, or persists sessionKey / Cookie values.
   * - When `autoLaunch` / `autoOpenTab` are enabled, reuses the active profile's
   *   normal (non-headless) managed browser so UA/GPU/TLS fingerprints remain
   *   identical to regular browsing, and cleans up temporary tabs/instances
   *   automatically unless user login or Cloudflare verification is required.
   */
  async inspectClaudeAccount(options = {}) {
    const activeProxy = await this.resolveNetworkProxy(options.networkProxy);
    const hasActiveProxy = Boolean(activeProxy?.url?.href);
    const tunReady = options.tunReady === true;
    if (!hasActiveProxy && !tunReady) {
      throw new Error("账号自检仅允许通过已就绪的虚拟网卡（TUN）或已配置的代理节点执行，当前未检测到可用通道，已拒绝直连请求。");
    }
    const expectedNetworkKey = hasActiveProxy ? activeProxy.url.href : null;
    const resolvedProxyAddress = hasActiveProxy ? proxyAddress(activeProxy.url) : null;

    const autoLaunch = options.autoLaunch === true;
    const autoOpenTab = options.autoOpenTab === true;
    const navigationTimeoutMs = Number.isFinite(options.navigationTimeoutMs) && options.navigationTimeoutMs > 0
      ? options.navigationTimeoutMs
      : 15000;
    const pollIntervalMs = Number.isFinite(options.pollIntervalMs) && options.pollIntervalMs > 0
      ? options.pollIntervalMs
      : 250;

    let instance = this.clients.get("web");
    const isInstanceAlive = (inst) => Boolean(
      inst && inst.client && !inst.client.closed && (inst.reused === true || (inst.child?.exitCode === null && inst.child?.signalCode == null)),
    );

    let autoLaunched = false;
    let tempTargetId = null;
    let keepOpenForUser = false;

    const findClaudeSession = async (preferredTargetId = null) => {
      await Promise.all([...instance.tasks]);
      const orderedSessions = [...instance.sessions.entries()].sort(([, a], [, b]) => {
        if (preferredTargetId) {
          const aMatch = a?.targetId === preferredTargetId ? 0 : 1;
          const bMatch = b?.targetId === preferredTargetId ? 0 : 1;
          if (aMatch !== bMatch) return aMatch - bMatch;
        }
        const aPage = a?.type === "page" ? 0 : 1;
        const bPage = b?.type === "page" ? 0 : 1;
        return aPage - bPage;
      });
      for (const [sessionId, meta] of orderedSessions) {
        if (preferredTargetId && meta?.targetId !== preferredTargetId) continue;
        try {
          const probe = await instance.client.send("Runtime.evaluate", {
            expression: "location.origin === 'https://claude.ai'",
            returnByValue: true,
          }, sessionId);
          if (probe?.result?.value === true) {
            return sessionId;
          }
        } catch { /* Ignore closed or cross-origin targets. */ }
      }
      return null;
    };

    const waitForClaudeSession = async (preferredTargetId = null) => {
      const deadline = Date.now() + navigationTimeoutMs;
      while (Date.now() <= deadline) {
        if (!isInstanceAlive(instance)) return null;
        const found = await findClaudeSession(preferredTargetId);
        if (found) return found;
        if (Date.now() >= deadline) break;
        await new Promise((resolve) => setTimeout(resolve, pollIntervalMs));
      }
      return null;
    };

    try {
    const expectedProfileDir = path.resolve(options.profileDir || path.join(this.stateDir, "protected-web"));
    if (isInstanceAlive(instance)) {
      if (expectedProfileDir && instance.profileDir && path.resolve(instance.profileDir) !== expectedProfileDir) {
        throw new Error("当前受管浏览器属于其他账号配置目录，请先关闭旧窗口或重新接入当前账号浏览器后再执行账号自检。");
      }
      if (hasActiveProxy) {
        if (!instance.networkKey) {
          throw new Error("当前受管浏览器处于无代理直连模式，账号自检已拒绝执行。请配置代理并重新接入受管浏览器。");
        }
        if (instance.networkKey !== expectedNetworkKey) {
          throw new Error("受管浏览器当前绑定的代理节点与系统已选代理不一致，请重新接入受管浏览器后再执行账号自检。");
        }
      } else if (instance.networkKey) {
        throw new Error("受管浏览器当前绑定了独立代理节点，与当前虚拟网卡（TUN）路由不一致，请重新接入受管浏览器后再执行账号自检。");
      }
    } else if (autoLaunch) {
      await this.load();
      instance = await this.launch("web", options.origin || "http://127.0.0.1:3000", {
        profileDir: options.profileDir,
        networkProxy: activeProxy,
        windowSize: options.windowSize ?? null,
        startPage: "https://claude.ai/",
      });
      autoLaunched = !instance?.reused;
      if (instance?.reused) keepOpenForUser = true;
      const networkMismatch = hasActiveProxy
        ? (!instance?.networkKey || instance.networkKey !== expectedNetworkKey)
        : Boolean(instance?.networkKey);
      if (networkMismatch) {
        keepOpenForUser = false;
        throw new Error("自动启动的受管浏览器未绑定到当前保护通道，账号自检已中止。");
      }
    } else {
      throw new Error("受管浏览器未连接。请先通过 EnvGuardCC 启动受管浏览器并登录 https://claude.ai 后再执行账号自检。");
    }
    let claudeSessionId = await findClaudeSession();
    if (!claudeSessionId && autoLaunched) {
      claudeSessionId = await waitForClaudeSession(null);
    }
    if (!claudeSessionId && autoOpenTab && isInstanceAlive(instance)) {
      const created = await instance.client.send("Target.createTarget", { url: "https://claude.ai/" });
      tempTargetId = created?.targetId || null;
      claudeSessionId = await waitForClaudeSession(tempTargetId);
    }
    if (!claudeSessionId) {
      if (autoLaunched || tempTargetId) {
        keepOpenForUser = true;
        throw new Error("已自动打开受管浏览器访问 https://claude.ai，但页面在超时内未就绪；请检查代理连通性或在打开的窗口完成加载后重试。");
      }
      throw new Error("受管浏览器中未检测到已打开的 https://claude.ai 页面，请先在受管浏览器中打开并登录 Claude 后重试。");
    }

    const expression = `(async () => {
      if (location.origin !== 'https://claude.ai') return { ok: false, reason: 'wrong_origin' };
      const isCloudflareChallenge = () => {
        const title = (document.title || '').toLowerCase();
        if (title.includes('just a moment') || title.includes('attention required')) return true;
        return Boolean(document.querySelector('#challenge-running, #challenge-form, iframe[src*="challenges.cloudflare.com"]'));
      };
      if (isCloudflareChallenge()) {
        return { ok: false, reason: 'cloudflare_challenge', status: 403 };
      }
      const getJson = async (url) => {
        try {
          const res = await fetch(url, { method: 'GET', credentials: 'include', cache: 'no-store' });
          let data = null;
          try { data = await res.json(); } catch { data = null; }
          return { ok: res.ok, status: res.status, data };
        } catch (err) {
          return { ok: false, status: 0, error: err && err.message ? err.message : String(err), data: null };
        }
      };

      const orgRes = await getJson('/api/organizations');
      if (!orgRes.ok || !Array.isArray(orgRes.data)) {
        if (orgRes.status === 403 && !orgRes.data && isCloudflareChallenge()) {
          return { ok: false, reason: 'cloudflare_challenge', status: 403 };
        }
        return {
          ok: false,
          reason: orgRes.status === 401 ? 'unauthenticated' : orgRes.status === 403 ? 'forbidden' : 'organizations_failed',
          status: orgRes.status,
          error: orgRes.error || null,
        };
      }
      const orgs = orgRes.data;
      if (orgs.length === 0) {
        return { ok: false, reason: 'no_organizations', status: orgRes.status };
      }
      const primaryOrg = orgs.find((o) => Array.isArray(o && o.capabilities) && o.capabilities.includes('chat')) || orgs[0];
      const orgUuid = typeof primaryOrg?.uuid === 'string' ? primaryOrg.uuid : '';

      const [accountRes, bootstrapRes, appStartRes, kycRes, subRes] = await Promise.all([
        getJson('/api/account'),
        getJson('/api/bootstrap'),
        orgUuid ? getJson('/edge-api/bootstrap/' + encodeURIComponent(orgUuid) + '/app_start') : Promise.resolve(null),
        orgUuid ? getJson('/api/organizations/' + encodeURIComponent(orgUuid) + '/kyc_status') : Promise.resolve(null),
        orgUuid ? getJson('/api/organizations/' + encodeURIComponent(orgUuid) + '/subscription_details') : Promise.resolve(null),
      ]);

      return {
        ok: true,
        status: orgRes.status,
        primaryOrg: {
          uuid: primaryOrg?.uuid ?? null,
          name: primaryOrg?.name ?? null,
          created_at: primaryOrg?.created_at ?? null,
          capabilities: Array.isArray(primaryOrg?.capabilities) ? primaryOrg.capabilities : [],
          billing_type: primaryOrg?.billing_type ?? null,
          rate_limit_tier: primaryOrg?.rate_limit_tier ?? null,
          active_flags: Array.isArray(primaryOrg?.active_flags) ? primaryOrg.active_flags : [],
        },
        organizationCount: orgs.length,
        accountEmail:
          accountRes?.data?.email_address ??
          bootstrapRes?.data?.account?.email_address ??
          bootstrapRes?.data?.email_address ??
          null,
        appStart: appStartRes ? {
          ok: appStartRes.ok,
          status: appStartRes.status,
          hold_notice: appStartRes.data && Object.prototype.hasOwnProperty.call(appStartRes.data, 'hold_notice')
            ? appStartRes.data.hold_notice
            : undefined,
          access_block: appStartRes.data?.access_block ?? null,
        } : null,
        kyc: kycRes ? {
          ok: kycRes.ok,
          status: kycRes.status,
          kyc_status: kycRes.data?.status ?? null,
          created_at: kycRes.data?.created_at ?? null,
          vendor_inquiry_url: kycRes.data?.vendor_inquiry_url ?? kycRes.data?.verification_url ?? null,
        } : null,
        subscription: subRes ? {
          ok: subRes.ok,
          status: subRes.status,
          sub_status: subRes.data?.status ?? null,
          billing_interval: subRes.data?.billing_interval ?? null,
          subscription_details_url: subRes.data?.subscription_details_url ?? null,
          payment_paused_until: subRes.data?.payment_paused_until ?? null,
          plan_ending_at: subRes.data?.plan_ending_at ?? null,
        } : null,
      };
    })()`;

    const evalRes = await instance.client.send("Runtime.evaluate", {
      expression,
      awaitPromise: true,
      returnByValue: true,
    }, claudeSessionId);
    if (evalRes?.exceptionDetails) {
      throw new Error("在受管浏览器中执行账号自检失败，请确认 Claude 页面正常加载后重试。");
    }
    const raw = evalRes?.result?.value;
    if (!raw || typeof raw !== "object") {
      throw new Error("未收到 Claude 账号自检返回结果，请刷新受管浏览器中的 Claude 页面后重试。");
    }
    if (!raw.ok) {
      if (raw.reason === "cloudflare_challenge") {
        keepOpenForUser = true;
        throw new Error("受管浏览器中的 claude.ai 正在等待 Cloudflare 人机验证，请在已打开的浏览器窗口完成验证后再点一次账号自检。");
      }
      if (raw.reason === "unauthenticated") {
        keepOpenForUser = true;
        throw new Error(
          autoLaunched || tempTargetId
            ? "已自动打开 claude.ai，但当前配置尚未登录或登录已过期；请在受管浏览器窗口登录一次后再点账号自检（登录态会自动保存，以后一键即测）。"
            : "受管浏览器中的 Claude 尚未登录或登录已过期，请先登录 https://claude.ai 后再执行账号自检。",
        );
      }
      if (raw.reason === "forbidden") {
        return {
          checkedAt: new Date().toISOString(),
          proxyAddress: resolvedProxyAddress,
          alive: false,
          httpStatus: 403,
          email: null,
          organizationUuid: null,
          organizationName: null,
          organizationCount: 0,
          createdAt: null,
          accountAgeDays: null,
          capabilities: [],
          hasChatCapability: false,
          plan: "Unknown",
          billingType: null,
          rateLimitTier: null,
          activeFlags: ["http_403"],
          subscriptionStatus: null,
          billingInterval: null,
          subscriptionChannel: null,
          holdNotice: "http_403_forbidden",
          holdNoticeChecked: true,
          accessBlock: "http_403",
          kycStatus: "unavailable",
          kycCreatedAt: null,
          kycVerificationUrl: null,
        };
      }
      throw new Error(`Claude 账号接口请求失败${raw.status ? ` (HTTP ${raw.status})` : ""}${raw.error ? `：${raw.error}` : ""}。请确认当前代理节点可正常访问 claude.ai。`);
    }

    const org = raw.primaryOrg || {};
    const capabilities = Array.isArray(org.capabilities) ? org.capabilities.filter((c) => typeof c === "string") : [];
    const hasChatCapability = capabilities.includes("chat");
    const rateLimitTier = typeof org.rate_limit_tier === "string" ? org.rate_limit_tier : null;
    const billingType = typeof org.billing_type === "string" ? org.billing_type : null;

    let plan = "Free";
    const tierLower = (rateLimitTier || "").toLowerCase();
    if (capabilities.includes("claude_max") || tierLower.includes("max_20x") || tierLower.includes("max_5x") || tierLower.includes("claude_max")) {
      plan = tierLower.includes("20x") ? "Max 20x" : tierLower.includes("5x") ? "Max 5x" : "Max";
    } else if (capabilities.includes("claude_pro") || tierLower.includes("pro")) {
      plan = "Pro";
    } else if (capabilities.includes("claude_team") || tierLower.includes("team")) {
      plan = "Team";
    } else if (capabilities.includes("claude_enterprise") || tierLower.includes("enterprise")) {
      plan = "Enterprise";
    }

    const createdAt = typeof org.created_at === "string" ? org.created_at : null;
    const createdMs = createdAt ? Date.parse(createdAt) : NaN;
    const accountAgeDays = Number.isFinite(createdMs)
      ? Math.max(0, Math.floor((Date.now() - createdMs) / 86400000))
      : null;

    const subUrl = typeof raw.subscription?.subscription_details_url === "string"
      ? raw.subscription.subscription_details_url
      : "";
    let subscriptionChannel = null;
    if (/play\.google\.com/i.test(subUrl) || /google/i.test(billingType || "")) {
      subscriptionChannel = "google_play";
    } else if (/apple\.com/i.test(subUrl) || /apple/i.test(billingType || "")) {
      subscriptionChannel = "apple";
    } else if (/stripe/i.test(subUrl) || /stripe/i.test(billingType || "")) {
      subscriptionChannel = "stripe";
    } else if (billingType && billingType !== "none") {
      subscriptionChannel = billingType;
    }

    const rawHold = raw.appStart?.hold_notice;
    const holdNoticeChecked = Boolean(raw.appStart?.ok && rawHold !== undefined);
    const holdNotice = rawHold == null
      ? null
      : typeof rawHold === "string"
        ? rawHold
        : JSON.stringify(rawHold).slice(0, 240);

    const rawAccessBlock = raw.appStart?.access_block;
    const accessBlock = rawAccessBlock == null
      ? null
      : typeof rawAccessBlock === "string"
        ? rawAccessBlock
        : JSON.stringify(rawAccessBlock).slice(0, 240);

    const rawKycStatus = typeof raw.kyc?.kyc_status === "string" ? raw.kyc.kyc_status.trim() : "";
    const kycStatus = rawKycStatus || (raw.kyc?.ok ? "not_required" : "unavailable");

    const rawKycUrl = typeof raw.kyc?.vendor_inquiry_url === "string" ? raw.kyc.vendor_inquiry_url.trim() : "";
    let kycVerificationUrl = null;
    if (rawKycUrl) {
      try {
        const parsed = new URL(rawKycUrl);
        if (
          parsed.protocol === "https:" &&
          !parsed.username &&
          !parsed.password &&
          (parsed.hostname === "withpersona.com" || parsed.hostname.endsWith(".withpersona.com"))
        ) {
          kycVerificationUrl = parsed.href;
        }
      } catch { /* Ignore malformed URLs. */ }
    }

    const activeFlags = Array.isArray(org.active_flags)
      ? org.active_flags.map((f) => (typeof f === "string" ? f : typeof f?.type === "string" ? f.type : null)).filter(Boolean)
      : [];

    return {
      checkedAt: new Date().toISOString(),
      proxyAddress: resolvedProxyAddress,
      alive: hasChatCapability && !holdNotice && !accessBlock,
      httpStatus: raw.status ?? 200,
      email: typeof raw.accountEmail === "string" ? raw.accountEmail : null,
      organizationUuid: typeof org.uuid === "string" ? org.uuid : null,
      organizationName: typeof org.name === "string" ? org.name : null,
      organizationCount: Number(raw.organizationCount) || 1,
      createdAt,
      accountAgeDays,
      capabilities,
      hasChatCapability,
      plan,
      billingType,
      rateLimitTier,
      activeFlags,
      subscriptionStatus: typeof raw.subscription?.sub_status === "string" ? raw.subscription.sub_status : null,
      billingInterval: typeof raw.subscription?.billing_interval === "string" ? raw.subscription.billing_interval : null,
      subscriptionChannel,
      holdNotice,
      holdNoticeChecked,
      accessBlock,
      kycStatus,
      kycCreatedAt: typeof raw.kyc?.created_at === "string" ? raw.kyc.created_at : null,
      kycVerificationUrl,
    };
    } finally {
      if (!keepOpenForUser) {
        if (autoLaunched && instance) {
          try {
            await instance.client?.send("Browser.close").catch(() => {});
            await this.stopProcess(instance.child).catch(() => {});
            await instance.proxyRelay?.close().catch(() => {});
            instance.client?.disconnect();
            if (this.clients.get("web") === instance) this.clients.delete("web");
            await rm(path.join(this.stateDir, "managed-web.pid"), { force: true }).catch(() => {});
          } catch { /* Best-effort cleanup of temporary auto-launched browser. */ }
        } else if (tempTargetId && instance?.client && !instance.client.closed) {
          await instance.client.send("Target.closeTarget", { targetId: tempTargetId }).catch(() => {});
        }
      }
    }
  }
  async inspectCurrent() {
    const results = [];
    for (const instance of this.clients.values()) {
      if (isOAuthKind(instance.kind)) continue;
      if (!instance.client) {
        results.push({ target: instance.kind, state: "unverified", safeMode: true, detail: "桌面端正以安全模式运行（未开启调试端口）。", pages: 0 });
        continue;
      }
      const observations = [];
      let failure = false;
      await Promise.all([...instance.tasks]);
      for (const sessionId of instance.sessions.keys()) {
        try {
          const response = await instance.client.send("Runtime.evaluate", { expression: this.source(instance.origin), returnByValue: true }, sessionId);
          if (response.exceptionDetails) failure = true;
          if (response.result?.value) observations.push(response.result.value);
        } catch { failure = true; }
      }
      const verified = this.enabled && !failure && observations.some((sample) => sample.claudePage) && observations.every((sample) => verifyRuntimePolicy(this.policy, sample));
      results.push({ target: instance.kind, state: verified ? "verified" : "unverified", detail: verified ? "当前仍打开的 Claude 页面指定接口已重新采样通过。" : "当前目标页面已关闭、离开 Claude，或接口尚未完成验证。", pages: observations.length });
    }
    if (!this.clients.has("web")) results.unshift({ target: "web", state: "unverified", detail: "受控浏览器未连接。", pages: 0 });
    return { policy: this.enabled ? this.policy : {}, results, appliedAt: new Date().toISOString() };
  }
  async close() {
    const pendingInFlight = [...this.inFlightLaunches];
    for (const entry of pendingInFlight) {
      entry.aborted = true;
    }
    if (pendingInFlight.length) {
      await Promise.allSettled(
        pendingInFlight.map((entry) => {
          if (!entry.client) return Promise.resolve();
          let timer;
          return Promise.race([
            entry.client.send("Browser.close").catch(() => {}),
            new Promise((resolve) => { timer = setTimeout(resolve, 1000); timer.unref?.(); }),
          ]).finally(() => clearTimeout(timer));
        }),
      );
    }
    for (const entry of pendingInFlight) {
      try { entry.controller.abort(new Error("受控环境已关闭，启动已中止。")); } catch { /* ignore */ }
      try {
        if (entry.socket && entry.socket.readyState <= 1) entry.socket.close();
      } catch { /* ignore */ }
      try { entry.client?.disconnect(); } catch { /* ignore */ }
    }
    const inFlightFailures = [];
    if (pendingInFlight.length) {
      await Promise.allSettled([
        ...pendingInFlight.map(async (entry) => {
          if (!entry.child) return;
          try {
            await this.stopProcess(entry.child);
          } catch (error) {
            inFlightFailures.push({ target: entry.kind, state: "failed", detail: error?.message || String(error), pages: 0 });
          }
        }),
        ...pendingInFlight.map((entry) => entry.proxyRelay ? entry.proxyRelay.close().catch(() => {}) : Promise.resolve()),
        ...pendingInFlight.map((entry) => entry.done),
      ]);
    }
    const restored = await this.restore({ persist: false });
    for (const [kind, { client, child, proxyRelay }] of [...this.clients]) {
      try {
        await client?.send("Browser.close").catch(() => {});
        await this.stopProcess(child);
        await proxyRelay?.close().catch(() => {});
        client?.disconnect(); this.clients.delete(kind);
        await rm(path.join(this.stateDir, `managed-${kind}.pid`), { force: true }).catch(() => {});
        const result = restored.results.find(item => item.target === kind);
        if (result) Object.assign(result, { state: "restored", detail: "受控客户端已关闭，临时接口和代理配置已释放。" });
      } catch (error) {
        const result = restored.results.find(item => item.target === kind);
        if (result) Object.assign(result, { state: "failed", detail: error.message });
        else restored.results.push({ target: kind, state: "failed", detail: error.message, pages: 0 });
      }
    }
    for (const failure of inFlightFailures) {
      const existing = restored.results.find((item) => item.target === failure.target);
      if (existing) Object.assign(existing, { state: "failed", detail: failure.detail });
      else restored.results.push(failure);
    }
    return restored;
  }
}
