// Local companion. System writes require an authenticated, explicit UI request.
import http from "node:http";
import { randomBytes, timingSafeEqual } from "node:crypto";
import { mkdir, readFile, rename, writeFile, rm } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createProtectionService } from "./protection-service.mjs";
import { EnvironmentRuntime, validatePolicy } from "./environment-runtime.mjs";
import { BrowserCloakController } from "./browser-cloak.mjs";
import { detectInstalledBrowsers, loadBrowserPreference, pickBrowser, saveBrowserPreference } from "./browser-catalog.mjs";
import { readSystemTimezone, readAutomaticTimezone, setSystemTimezone, validIanaTimezone, sameTimezone, timezoneSupported } from "./system-timezone.mjs";
import { resetTimezoneServiceAuthorization } from "./timezone-service.mjs";
import { findBrowser, findDesktop } from "./application-paths.mjs";
import { proxyStatus, selectBrowserProxy, selectedProxy } from './gateway-proxy.mjs';
import { proxyAddress, saveProxySettings } from './proxy-settings.mjs';
import { listClashProxyGroups, selectClashProxyNode } from './clash-controller.mjs';
import { collectNetworkDiagnostics, collectNegativeProbes, stabilizeExitPrimary } from './gateway-diagnostics.mjs';
import { checkPostResetIpCollision, readExitHistory, recordExit, recordPreResetExitSnapshot } from './exit-history.mjs';
import {
  assertProfileExitIpMatch,
  createAccountProfile,
  deleteAccountProfile,
  getActiveProfile,
  loadAccountProfiles,
  resolveProfileProxy,
  rotateAccountProfile,
  switchAccountProfile,
  updateAccountProfile,
} from './account-profiles.mjs';
import { createClipboardAutoScrubber, scrubClipboardImage, scrubFileBuffer } from './metadata-scrubber.mjs';
import { createClaudeProxySettings } from './claude-proxy-settings.mjs';
import { createClaudeLocaleSettings } from './claude-locale-settings.mjs';
import { DesktopLauncher } from "./desktop-launcher.mjs";
import { HELPER_PROTOCOL, assertCurrentHelper, shutdownHelper } from "./helper-connection.mjs";
import { createTimezoneStatusReader } from "./timezone-status.mjs";
import { createLocalGuard } from "./local-guard.mjs";
import { repairWindowsGuardService } from "./windows-guard-service.mjs";
import { createLocalGatekeeper } from "./local-gatekeeper.mjs";
import { createWindowsTun } from "./windows-tun.mjs";
import { createMacTun } from "./macos-tun.mjs";
import { GUARD_SITE_PRESETS, readGuardSitesSync, saveGuardSites } from "./guard-sites.mjs";
import { detectUnmanagedClaudeDesktop, createUnmanagedClaudeStatusReader } from "./unmanaged-claude-detector.mjs";
import { listMacClaudeDesktopPids, stopClaudeDesktopProcesses } from "./claude-desktop-processes.mjs";
import { createSessionMonitor, countClaudeInstances, detectBypassSockets, detectEnvironmentConflicts, checkRiskDomainRouting, inspectClaudeIdentities, inspectClaudeHistory, inspectBootWakeRisks } from "./session-monitor.mjs";
import { inspectDesktopExposure } from "./desktop-exposure-audit.mjs";
import { isHostingExit } from "../src/detection/exit-quality.mjs";
import { evaluateExitPolicy } from "../src/detection/exit-policy.mjs";

const port = 3001;
const localOrigin = /^https?:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/;
const allowedZones = new Set([
  "Korea Standard Time", "Tokyo Standard Time", "China Standard Time", "Taipei Standard Time",
  "Singapore Standard Time", "SE Asia Standard Time", "Myanmar Standard Time", "India Standard Time",
  "Sri Lanka Standard Time", "Nepal Standard Time", "Bangladesh Standard Time", "Pakistan Standard Time",
  "Arabian Standard Time", "Arab Standard Time", "Arabic Standard Time", "Iran Standard Time",
  "Israel Standard Time", "Middle East Standard Time", "Turkey Standard Time", "Georgian Standard Time",
  "Caucasus Standard Time", "Azerbaijan Standard Time", "West Asia Standard Time", "Ekaterinburg Standard Time",
  "Omsk Standard Time", "N. Central Asia Standard Time", "North Asia Standard Time", "North Asia East Standard Time",
  "Yakutsk Standard Time", "Vladivostok Standard Time", "Magadan Standard Time", "Russia Time Zone 11",
  "Russia Time Zone 3", "Russian Standard Time", "Kaliningrad Standard Time", "Ulaanbaatar Standard Time",
  "GMT Standard Time", "Greenwich Standard Time", "Romance Standard Time", "W. Europe Standard Time",
  "Central Europe Standard Time", "Central European Standard Time", "GTB Standard Time", "FLE Standard Time",
  "Eastern Standard Time", "Central Standard Time", "Mountain Standard Time", "US Mountain Standard Time",
  "Pacific Standard Time", "Alaskan Standard Time", "Hawaiian Standard Time", "SA Pacific Standard Time",
  "E. South America Standard Time", "Argentina Standard Time", "Pacific SA Standard Time", "Venezuela Standard Time",
  "AUS Eastern Standard Time", "E. Australia Standard Time", "Cen. Australia Standard Time",
  "W. Australia Standard Time", "New Zealand Standard Time", "Egypt Standard Time",
  "South Africa Standard Time", "W. Central Africa Standard Time", "E. Africa Standard Time", "Morocco Standard Time",
]);
let secret = randomBytes(32).toString("hex");
let allowedOriginCheck = (origin) => localOrigin.test(origin);
let strictTokenMode = false;
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const stateDir = process.env.CHECKCC_STATE_DIR || path.join(root, "node_modules", ".check-cc-local");
const backupFile = path.join(stateDir, "timezone-backup.json");
const profileFile = path.join(stateDir, "region-profile.json");
const isTunReady = () => Boolean(tun && tun.status().state === "ready");
const selectProxy = () => selectedProxy({ stateDir, tunReady: isTunReady() });
const selectManagedBrowserProxy = () => selectBrowserProxy({ stateDir, tunReady: isTunReady() });
async function verifyProfileBoundExit(profile, { existingExit = null } = {}) {
  if (profile?.proxyError) resolveProfileProxy(profile);
  if (!profile?.boundExitIp) return existingExit;
  if (existingExit?.ip) {
    assertProfileExitIpMatch(profile, existingExit.ip);
    return existingExit;
  }
  const proxy = resolveProfileProxy(profile, selectProxy());
  const upstream = new URL(process.env.CHECKCC_UPSTREAM || "https://api.anthropic.com");
  const { exit } = await collectNetworkDiagnostics(upstream, { signalId: "country", proxy });
  let actualIp = exit?.primary?.ip ?? null;
  let primary = exit?.primary ?? null;
  if (!actualIp) {
    const fallback = await collectNetworkDiagnostics(upstream, { signalId: "ipv4", proxy });
    actualIp = fallback?.exit?.ipv4 ?? null;
    if (actualIp) primary = { ip: actualIp, countryCode: null, city: null, org: null };
  }
  assertProfileExitIpMatch(profile, actualIp);
  return primary;
}
const legacyClaudeProxy = createClaudeProxySettings({ stateDir });
const claudeLocaleSettings = createClaudeLocaleSettings({ stateDir });
const clipboardScrubber = createClipboardAutoScrubber({ stateDir });
const desktopLauncher = new DesktopLauncher({ stateDir, resolveProxy: selectProxy, allowDirect: () => !tun || isTunReady(), reuseExistingProfile: true });
let changing = false;
let protectionChanging = 0;
let repairingGuardService = false;
let repairGuardServiceRunner = repairWindowsGuardService;
let desktopChanging = false;
let accountSwitchGeneration = 0;
let stopDesktop = stopClaudeDesktopProcesses;
let closing = false;
let closePending = null;
let initializing = true;
let exitSample = null;
let exitSampleError = null;
let directExitSample = null;
const sampleDirectExit = async () => {
  const upstream = new URL(process.env.CHECKCC_UPSTREAM || "https://api.anthropic.com");
  const checkedAtFallback = new Date().toISOString();
  try {
    const { exit, checkedAt } = await collectNetworkDiagnostics(upstream, { signalId: "country", proxy: null });
    if (!exit.primary) {
      directExitSample = { value: null, error: "未能取得本地直连出口信息。", checkedAt: checkedAt || checkedAtFallback };
      return directExitSample;
    }
    directExitSample = { value: { ...exit, checkedAt }, error: null, checkedAt };
    return directExitSample;
  } catch (error) {
    directExitSample = { value: null, error: error instanceof Error ? error.message : String(error), checkedAt: checkedAtFallback };
    return directExitSample;
  }
};
const sampleExit = async () => {
  const proxy = selectProxy();
  const upstream = new URL(process.env.CHECKCC_UPSTREAM || "https://api.anthropic.com");
  const activeTarget = protection?.report?.()?.target ?? null;
  const previousPrimary = exitSample?.value?.primary ?? (activeTarget?.ip ? {
    ip: activeTarget.ip,
    countryCode: activeTarget.countryCode,
    source: activeTarget.geoSource ?? null,
    city: activeTarget.city ?? null,
    regionName: activeTarget.region ?? null,
    timezone: activeTarget.timezone ?? null,
    latitude: activeTarget.latitude ?? null,
    longitude: activeTarget.longitude ?? null,
    asn: activeTarget.asn ?? null,
    org: activeTarget.org ?? null,
  } : null);
  const preferredGeoSource = activeTarget?.geoSource ?? previousPrimary?.source ?? null;
  const { exit, checkedAt } = await collectNetworkDiagnostics(upstream, { signalId: "country", proxy, preferredGeoSource });
  if ((selectProxy()?.url.href ?? null) !== (proxy?.url.href ?? null)) throw new Error("采样期间代理已切换，请重新检测。");
  if (!exit.primary) throw new Error(proxy ? `通过代理（${proxyAddress(proxy.url)}）连接失败，未能取得出口信息。` : "未能通过当前网络取得出口信息，请检查连接后重试。");
  const stableExit = stabilizeExitPrimary(exit, previousPrimary);
  exitSample = { value: { ...stableExit, checkedAt }, address: proxy ? proxyAddress(proxy.url) : null };
  exitSampleError = null;
  return stableExit;
};
// 受管浏览器按偏好挑选：列表里被排除的浏览器不会被拉起。
const browserChoice = async () => pickBrowser(await detectInstalledBrowsers(), await loadBrowserPreference(stateDir));
const environmentRuntime = new EnvironmentRuntime({ stateDir, resolveProxy: selectManagedBrowserProxy, canLaunch: () => !protection?.isCircuitBreakActive?.(), browserPathProvider: async () => {
  const choice = await browserChoice();
  if (!choice?.path) throw new Error("没有可接入的浏览器：请至少在列表里保留一个 Chromium 内核浏览器（Chrome / Edge / Brave / Vivaldi / Chromium）。");
  return { id: choice.id, path: choice.path };
} });
const browserCloak = new BrowserCloakController(environmentRuntime, { gatewayUrl: process.env.CHECKCC_GATEWAY_URL || "http://127.0.0.1:3010", getAuthToken: () => (strictTokenMode ? secret : null), acquire: () => { if (changing || protectionChanging || closing) return false; changing = true; return true; }, release: () => { changing = false; } });

let timezoneReader = readSystemTimezone;
const currentZone = () => timezoneReader();
const timezoneStatus = createTimezoneStatusReader(currentZone);
const claudeProcessStatus = createUnmanagedClaudeStatusReader(async () => {
  if (process.platform === "darwin") return { desktopRunning: (await listMacClaudeDesktopPids()).length > 0 };
  return detectUnmanagedClaudeDesktop({ stateDir, managedPids: desktopLauncher.child?.pid ? [desktopLauncher.child.pid] : [] });
});
const setZone = async zone => {
  if (process.platform === "darwin") {
    const current = await currentZone();
    if (sameTimezone(current, zone) && !await readAutomaticTimezone()) return current;
    if (!await readBackup()) await saveBackup(current);
  }
  try { return await setSystemTimezone(zone); }
  finally { timezoneStatus.invalidate(); }
};
async function capabilities() {
  const exists = async find => { try { await find(); return true; } catch { return false; } };
  return {
    timezoneRead: timezoneSupported(process.platform), timezoneWrite: timezoneSupported(process.platform),
    timezoneFormat: process.platform === 'win32' ? 'windows' : 'iana', timezoneAuthorization: process.platform === 'darwin',
    browserLaunch: await exists(findBrowser), desktopLaunch: await exists(findDesktop),
    desktopMode: process.platform === 'darwin' ? 'standard' : 'managed', desktopScripts: process.platform === 'win32',
    desktopReason: process.platform === 'darwin' ? '当前 macOS Claude 不支持已验证的独立资料及调试接入；仅可普通打开，不声明已受保护。' : '',
  };
}
const localGatekeeper = createLocalGatekeeper({
  stateDir,
  resolveUpstream: selectProxy,
  takeoverSystemProxy: false,
  onBlocked: (info) => {
    void sessionMonitor?.recordNetworkInterception?.({ type: 'gatekeeper', ...info }).catch?.(() => {});
  },
});
let localGuard;
let protection;
let tun;
let sessionMonitor;
const createPlatformTun = () => process.platform === 'win32' ? createWindowsTun() : process.platform === 'darwin' ? createMacTun() : null;
async function readBackup() {
  try {
    const value = JSON.parse(await readFile(backupFile, "utf8"));
    if (value.platform && value.platform !== process.platform || !value.platform && process.platform !== "win32") throw new Error("时区备份来自其他平台，请保留原文件并手动核对。");
    if (typeof value.timezone !== "string" || !value.timezone || value.timezone.length >= 128) throw new Error("原始时区备份格式无效，已保留原文件。");
    if (value.automaticTimezone !== undefined && typeof value.automaticTimezone !== "boolean") throw new Error("自动时区备份格式无效，已保留原文件。");
    return value;
  } catch (error) { if (error.code === "ENOENT") return null; throw error; }
}
async function restoreSavedTimezone() {
  const backup = await readBackup();
  if (!backup) return;
  if (process.platform === "darwin") {
    // Legacy backups contain no automatic setting: retain its current value.
    const automaticTimezone = backup.automaticTimezone ?? await readAutomaticTimezone();
    if (!sameTimezone(await currentZone(), backup.timezone) || await readAutomaticTimezone() !== automaticTimezone) {
      await setSystemTimezone(backup.timezone, { automaticTimezone });
    }
  } else if (!sameTimezone(await currentZone(), backup.timezone)) await setZone(backup.timezone);
  await rm(backupFile, { force: true });
}
async function saveBackup(timezone) {
  await mkdir(stateDir, { recursive: true });
  await writeFile(backupFile + ".tmp", JSON.stringify({ timezone, platform: process.platform, ...(process.platform === "darwin" ? { automaticTimezone: await readAutomaticTimezone() } : {}), savedAt: new Date().toISOString() }), { mode: 0o600 });
  await rename(backupFile + ".tmp", backupFile);
}
function authenticated(value) {
  if (typeof value !== "string" || !/^[a-f0-9]{64}$/.test(value)) return false;
  return timingSafeEqual(Buffer.from(value), Buffer.from(secret));
}
async function saveProfile(profile) {
  await mkdir(stateDir, { recursive: true });
  await writeFile(profileFile + ".tmp", JSON.stringify(profile, null, 2), { mode: 0o600 });
  await rename(profileFile + ".tmp", profileFile);
}

// 只接受网关会用到的字段，且语言/时区格式必须合法；不写入任何本机环境。
async function readProfile() {
  try {
    const value = JSON.parse(await readFile(profileFile, "utf8"));
    return value && typeof value === "object" ? value : null;
  } catch (error) { if (error.code === "ENOENT") return null; throw error; }
}

function validTarget(value) {
  if (!value || typeof value !== "object") return null;
  const lang = typeof value.language === "string" ? value.language : "";
  const locale = typeof value.locale === "string" ? value.locale : lang;
  const timezone = typeof value.timezone === "string" && /^[A-Za-z_]+\/[A-Za-z0-9_+\-/]+$/.test(value.timezone) ? value.timezone : null;
  if (!/^[a-z]{2}(-[A-Za-z]{2,4})?$/.test(lang)) return null;
  if (!/^[a-z]{2}(-[A-Za-z]{2,4})?$/.test(locale)) return null;
  const latitude = typeof value.latitude === "number" && Number.isFinite(value.latitude) && Math.abs(value.latitude) <= 90 ? value.latitude : null;
  const longitude = typeof value.longitude === "number" && Number.isFinite(value.longitude) && Math.abs(value.longitude) <= 180 ? value.longitude : null;
  return {
    language: lang,
    locale,
    timezone,
    countryName: typeof value.countryName === "string" ? value.countryName.slice(0, 64) : null,
    city: typeof value.city === "string" ? value.city.slice(0, 64) : null,
    ...(latitude !== null && longitude !== null ? { latitude, longitude } : {}),
  };
}

async function parseBody(req, maxBytes = 2048) {
  let body = "";
  for await (const chunk of req) {
    body += chunk;
    if (Buffer.byteLength(body) > maxBytes) throw new Error("请求内容过大。");
  }
  return JSON.parse(body);
}

function resetLifecycleForReuse() {
  closing = false;
  closePending = null;
  desktopLauncher.closed = false;
  desktopLauncher.state = "idle";
  desktopLauncher.child = null;
  desktopLauncher.relay = null;
  desktopLauncher.gatewayUrl = null;
  desktopLauncher.startedAt = null;
  desktopLauncher.error = null;
}

async function closeRuntime({ reusable = false } = {}) {
  if (closePending) return closePending;
  closing = true;
  protection.cancelActiveWork();
  const pending = (async () => {
    while (changing || protectionChanging || desktopChanging) await new Promise(resolve => setTimeout(resolve, 100));
    const issues = [];
    const attempt = async operation => { try { return await operation(); } catch (error) { issues.push(error.message); } };
    await Promise.all([
      attempt(() => browserCloak.close()),
      attempt(() => desktopLauncher.close()),
    ]);
    clipboardScrubber.stop();
    protection.stopTunWatch?.();
    // protection.stop(skipGuardShutdown: true) handles gateway/browser/timezone/locale/session archival,
    // while localGuard.shutdown() handles hosts/firewall/gatekeeper/guard-service detach on disjoint resources.
    const [protectionReport] = await Promise.all([
      attempt(() => protection.stop({ shutdown: true, skipGuardShutdown: true })),
      attempt(() => localGuard.shutdown()),
    ]);
    await attempt(() => sessionMonitor?.stopSession?.({ reason: "shutdown" }));
    await Promise.all([
      attempt(() => legacyClaudeProxy.restore()),
      attempt(() => claudeLocaleSettings.restore()),
    ]);
    if (protectionReport?.phase === "restore_failed") issues.push(...protectionReport.issues);
    const runtimeReport = await attempt(() => environmentRuntime.close());
    for (const result of runtimeReport?.results ?? []) if (result.state !== "restored") issues.push(result.detail);
    await attempt(restoreSavedTimezone);
    if (issues.length) throw new Error([...new Set(issues)].join("；"));
    // A reused helper keeps listening after restoration; only a terminal shutdown stays closed.
    if (reusable) resetLifecycleForReuse();
    return runtimeReport;
  })().catch(error => { closing = false; closePending = null; desktopLauncher.closed = false; throw error; });
  closePending = pending;
  return pending;
}

function canReleaseLocalGuard({ report = protection.report(), breakerActive = false, tunReady = !tun || tun.status().state === "ready" } = {}) {
  return Boolean(
    !closing
    && report.enabled
    && !breakerActive
    && !protection.isCircuitBreakActive?.()
    && !protection.isGuardExpectedBlocked?.()
    && report.phase !== "restart_required"
    && report.phase !== "starting"
    && report.phase !== "stopping"
    && tunReady
  );
}

async function handleRequest(req, res) {
  const send = (status, data) => { res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" }); res.end(JSON.stringify(data)); };
  const origin = req.headers.origin;
  if (req.headers.host !== `127.0.0.1:${server.address()?.port ?? port}` || req.socket.remoteAddress !== "127.0.0.1" || !allowedOriginCheck(origin)) return send(403, { error: "仅允许本机 EnvGuardCC 页面访问。" });
  res.setHeader("Access-Control-Allow-Origin", origin);
  res.setHeader("Vary", "Origin");
  if (req.method === "OPTIONS") {
    if (!["GET", "POST"].includes(req.headers["access-control-request-method"])) return send(405, { error: "不支持的请求方法。" });
    res.setHeader("Access-Control-Allow-Methods", "GET, POST");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type, X-CheckCC-Client, X-CheckCC-Token");
    res.setHeader("Access-Control-Allow-Private-Network", "true");
    res.writeHead(204); return res.end();
  }
  if (req.headers["x-checkcc-client"] !== "repair-ui") return send(403, { error: "缺少客户端标识。" });
  if (initializing) return send(503, { error: "正在恢复上次配置，请稍候。" });
  if (closing && req.method === "POST" && req.url !== "/shutdown") return send(503, { error: "应用正在恢复配置并退出，请稍候。" });
  if (req.url === "/prepare-update") {
    if (req.method !== "POST") return send(405, { error: "仅支持 POST。" });
    if (!authenticated(req.headers["x-checkcc-token"])) return send(403, { error: "会话已失效。" });
    try {
      while (changing || protectionChanging || desktopChanging) await new Promise(resolve => setTimeout(resolve, 100));
      const report = protection.report();
      const wasProtected = Boolean(report.enabled || report.desiredEnabled);
      protection.cancelActiveWork?.();
      await browserCloak.close();
      desktopChanging = true;
      try {
        await stopDesktop();
      } finally {
        await desktopLauncher.stop().catch(() => {});
        claudeProcessStatus.invalidate();
        desktopChanging = false;
      }
      return send(200, { ok: true, claudeClosed: true, wasProtected });
    } catch (error) {
      return send(409, { error: error.message || "更新前准备失败。" });
    }
  }
  if (req.url === "/shutdown") {
    if (req.method !== "POST") return send(405, { error: "仅支持 POST。" });
    if (!authenticated(req.headers["x-checkcc-token"])) return send(403, { error: "会话已失效。" });
    try {
      const body = req.headers["content-type"]?.startsWith("application/json") ? await parseBody(req) : {};
      await closeRuntime({ reusable: body.stopServer !== true });
      if (body.stopServer === true) res.once("finish", () => server.close());
      return send(200, { restored: true });
    }
    catch (error) { return send(500, { error: error.message }); }
  }
  if (req.url === "/claude-desktop") {
    if (req.method === "GET") {
      const processes = await claudeProcessStatus.read();
      const status = desktopLauncher.snapshot();
      return send(200, { ...status, desktopRunning: status.state === "running" || Boolean(processes.desktopRunning) });
    }
    if (req.method !== "POST") return send(405, { error: "仅支持 GET/POST。" });
    if (!authenticated(req.headers["x-checkcc-token"])) return send(403, { error: "会话已失效，请重新连接本机服务。" });
    if (!req.headers["content-type"]?.startsWith("application/json")) return send(415, { error: "必须使用 JSON。" });
    const operation = await parseBody(req).catch(() => null);
    if (closing || desktopChanging) return send(409, { error: "Claude 桌面端正在切换状态，请稍候。" });
    if (operation?.action === "stop") {
      desktopChanging = true;
      try {
        try { await stopDesktop(); }
        finally { await desktopLauncher.stop(); }
        return send(200, { ...desktopLauncher.snapshot(), desktopRunning: false });
      } catch (error) { return send(400, { error: error.message }); }
      finally { claudeProcessStatus.invalidate(); desktopChanging = false; }
    }
    if (changing || protectionChanging) return send(409, { error: "保护配置正在更新，请稍后启动 Claude。" });
    if (process.platform === "darwin" && operation?.action !== "open") return send(409, { error: "Mac 客户端仅支持显式普通打开，不支持托管启动。" });
    const protectionState = protection.report();
    if (!protectionState.enabled || !["active", "partial"].includes(protectionState.phase) || protection.isGuardExpectedBlocked?.()) {
      return send(409, { error: protectionState.enabled && protection.isGuardExpectedBlocked?.() ? "正在复检防误连通道，请稍候再启动 Claude。" : "请先开启保护，再启动 Claude。" });
    }
    changing = true;
    desktopChanging = true;
    try {
      if (tun && (await tun.refresh()).state !== 'ready') return send(409, { error: '请先开启虚拟网卡并确认路由，再启动 Claude。' });
      const body = operation;
      if (!body || (process.platform === "darwin" ? body.action !== "open" : body.action !== "launch")) return send(400, { error: "无效启动操作。" });
      if (process.platform === "win32" && body.action === "launch") {
        const unmanaged = await claudeProcessStatus.read({ force: true }).catch(() => null);
        if (unmanaged?.detected && !body.forceRestart) {
          return send(409, {
            code: "UNMANAGED_CLAUDE_RUNNING",
            unmanagedRunning: true,
            error: "检测到已有非受管 Claude Desktop 正在运行，请先关闭或点击一键接管重启。",
          });
        }
        if (unmanaged?.detected && body.forceRestart) {
          await stopDesktop();
          await desktopLauncher.stop();
          claudeProcessStatus.invalidate();
        }
      }
      const activeProfile = await getActiveProfile(stateDir);
      await verifyProfileBoundExit(activeProfile);
      const desktopTarget = {
        ...protectionState.target,
        ...(activeProfile && !activeProfile.builtin ? { profileDir: path.join(stateDir, "profiles", activeProfile.id, "desktop") } : {}),
        ...(activeProfile && !activeProfile.builtin && activeProfile.claudeConfigDir ? { claudeConfigDir: activeProfile.claudeConfigDir } : {}),
        ...(activeProfile?.proxyUrl || activeProfile?.proxyError ? { proxy: resolveProfileProxy(activeProfile, selectProxy()) } : {}),
      };
      if (protection.isCircuitBreakActive?.()) {
        return send(409, { error: "当前处于出口硬熔断锁定状态，请先切回合规节点并确认出口锚点后再启动桌面端。" });
      }
      if (process.platform === "win32" && tun && canReleaseLocalGuard()) {
        await localGuard.syncQuicGuard({
          tunOnly: true,
          canUnblock: () => canReleaseLocalGuard(),
        });
      }
      const launched = await desktopLauncher.launch(desktopTarget);
      claudeProcessStatus.invalidate();
      return send(200, launched);
    } catch (error) { return send(400, { error: error.message }); }
    finally { desktopChanging = false; changing = false; }
  }
  if (req.url === "/protection" || req.url === "/protection?powerOnly=1") {
    if (req.method === "GET") {
      const report = protection.report();
      if (req.url === "/protection?powerOnly=1") {
        return send(200, { enabled: Boolean(report.enabled), desiredEnabled: Boolean(report.desiredEnabled) });
      }
      if (timezoneSupported(process.platform)) Object.assign(report, changing || protectionChanging ? timezoneStatus.invalidate() : timezoneStatus());
      if (process.platform === "win32") report.unmanagedClaudeDesktop = await claudeProcessStatus.read();
      if (localGuard?.inspectHostsHealth) {
        let breakerActive = true;
        try {
          const policy = await protection.getExitPolicy?.();
          breakerActive = Boolean(policy?.circuitBreak?.active);
        } catch {
          breakerActive = true;
        }
        const expectedBlocked = !canReleaseLocalGuard({ report, breakerActive });
        report.hostsHealth = await localGuard.inspectHostsHealth({ expectedBlocked }).catch(() => null);
      }
      return send(200, report);
    }
    if (req.method !== "POST") return send(405, { error: "仅支持 GET/POST。" });
    if (!authenticated(req.headers["x-checkcc-token"])) return send(403, { error: "会话已失效。" });
    if (!req.headers["content-type"]?.startsWith("application/json")) return send(415, { error: "必须使用 JSON。" });
    try {
      const body = await parseBody(req);
      if (body.action === 'enable-tun') {
        if (!tun) return send(400, { error: '当前平台不支持一键开启虚拟网卡。' });
        if (changing || protectionChanging) return send(409, { error: '配置正在执行，请稍后重试。' });
        changing = true;
        try { await tun.enable(); return send(200, protection.report()); }
        finally { changing = false; }
      }
      if (body.action === "observe") return send(200, protection.observe(body));
      if (body.action === "monitor") return send(200, await protection.monitor(body.enabled, body.intervalMs));
      if (body.action === 'power-suspend') {
        return send(200, await protection.suspendForSleep());
      }
      if (body.action === 'power-wake') {
        return send(200, await protection.resumeFromWake(origin));
      }
      if (body.action === 'power-display-off') {
        return send(200, protection.setDisplayPower?.(false) ?? protection.report());
      }
      if (body.action === 'power-display-on') {
        return send(200, protection.setDisplayPower?.(true) ?? protection.report());
      }
      if (body.action === 'startup') {
        const current = protection.report();
        if (!body.enabled) {
          if (current.enabled || current.desiredEnabled) return send(200, await protection.stop(origin));
          return send(200, current);
        }
        // 退出保护时系统时区会被恢复；启动时只读取“已开启”状态而不重新 apply，会让时区/浏览器配置与出口失配。
        if (current.enabled) return send(200, await protection.resume(origin, { background: true }));
        // 自动启动没有页面参与：启动后立即补一轮后台检测，否则首轮得分要等到下一个检测间隔才出现。
        const started = await protection.start(origin);
        void protection.retest().catch(() => {});
        return send(200, started);
      }
      if (body.action === 'test') {
        if (changing || protectionChanging) return send(409, { error: "配置正在执行，请稍后检测。" });
        return send(200, await protection.retest());
      }
      if (body.action === 'restart' || body.action === 'stop') {
        resetTimezoneServiceAuthorization();
        const handover = protectionChanging > 0;
        protectionChanging++;
        try {
          // A retry may join an existing protection transaction, but never bypass
          // an unrelated system write while the first request is still waiting.
          if (!handover || !protection.operationCount) {
            while (changing && !protection.operationCount) await new Promise(resolve => setTimeout(resolve, 50));
            if (!handover) changing = true;
          }
          return send(200, await protection[body.action](body.action === 'stop' ? undefined : origin));
        } finally { if (!handover) changing = false; protectionChanging--; }
      }
      if (!["start", "stop", "test", "resume"].includes(body.action)) return send(400, { error: "无效操作。" });
      if (protectionChanging) return send(409, { error: "配置正在执行，请稍后重试。" });
      if (body.action === 'start' || body.action === 'stop') resetTimezoneServiceAuthorization();
      protectionChanging++;
      try {
        // Reserve explicit protection actions so background sync cannot starve them.
        while (changing) await new Promise(resolve => setTimeout(resolve, 50));
        changing = true;
        try { return send(200, await protection[body.action](origin, { background: body.background === true })); } finally { changing = false; }
      } finally { protectionChanging--; }
    } catch (error) { return send(400, { error: error.message }); }
  }
  if (req.method === "GET" && req.url === "/session?tokenOnly=1") {
    if (strictTokenMode && !authenticated(req.headers["x-checkcc-token"])) return send(403, { error: "会话已失效。" });
    return send(200, { token: secret });
  }
  // 本地浏览器清单与接入偏好：纯只读存在性探测，不启动任何浏览器，也不阻塞重写防火墙规则。
  if (req.method === "GET" && req.url === "/browsers") {
    if (!authenticated(req.headers["x-checkcc-token"])) return send(403, { error: "会话已失效，请重新打开详情。" });
    try {
      const preference = await loadBrowserPreference(stateDir);
      const browsers = await detectInstalledBrowsers();
      const active = pickBrowser(browsers, preference);
      return send(200, { browsers, ...preference, active: active ? { id: active.id, name: active.name, path: active.path } : null });
    } catch (error) { return send(500, { error: error.message }); }
  }
  if (req.method === "POST" && req.url === "/browsers") {
    if (!authenticated(req.headers["x-checkcc-token"])) return send(403, { error: "会话已失效，请重新打开详情。" });
    if (!req.headers["content-type"]?.startsWith("application/json")) return send(415, { error: "必须使用 JSON。" });
    try {
      const body = await parseBody(req);
      const previousPreference = await loadBrowserPreference(stateDir);
      const browsers = await detectInstalledBrowsers();
      const previousActivePath = pickBrowser(browsers, previousPreference)?.path ?? null;
      const preference = await saveBrowserPreference(stateDir, body);
      browserCloak.invalidate();
      const active = pickBrowser(browsers, preference);
      if (active?.path !== previousActivePath && canReleaseLocalGuard()) {
        // 仅在生效浏览器路径实际变化时异步刷新 QUIC 防火墙规则，避免阻塞弹窗保存响应。
        void localGuard?.syncQuicGuard?.({ tunOnly: Boolean(tun), canUnblock: () => canReleaseLocalGuard() }).catch(() => {});
      }
      return send(200, { browsers, ...preference, active: active ? { id: active.id, name: active.name, path: active.path } : null });
    } catch (error) { return send(400, { error: error.message }); }
  }
  if (req.method === "GET" && req.url === "/session") {
    if (strictTokenMode && !authenticated(req.headers["x-checkcc-token"])) return send(403, { error: "会话已失效。" });
    try { return send(200, { token: secret, helperProtocol: HELPER_PROTOCOL, shutdown: 1, desktopLauncher: 1, environmentScripts: 1, browserCloak: 1, externalProxy: 1, platform: process.platform, capabilities: await capabilities(), timezone: timezoneSupported(process.platform) ? await currentZone() : "", canRestore: Boolean(await readBackup()), profile: await readProfile() }); }
    catch (error) {
      console.error("[repair] Session initialization failed:", error.message, error.cause?.code ?? error.code ?? "");
      return send(500, { error: "本机助手初始化失败：" + error.message });
    }
  }
  if (req.url === '/guard-sites') {
    const payload = () => ({
      ...readGuardSitesSync(stateDir),
      lockOnExit: Boolean(localGuard?.getLockOnExit?.()),
      blockIpv6: localGuard?.getBlockIpv6?.() !== false,
      blockStunDnsUdp: localGuard?.getBlockStunDnsUdp?.() !== false,
      allowDesktopDebug: Boolean(environmentRuntime.allowDesktopDebug),
      availablePresets: GUARD_SITE_PRESETS.map(({ id, locked, name, description, suffixes }) => ({ id, locked, name, description, suffixes })),
    });
    if (req.method === 'GET') return send(200, payload());
    if (req.method !== 'POST') return send(405, { error: '仅支持 GET/POST。' });
    if (!authenticated(req.headers['x-checkcc-token'])) return send(403, { error: '会话已失效。' });
    if (!req.headers['content-type']?.startsWith('application/json')) return send(415, { error: '必须使用 JSON。' });
    if (changing || protectionChanging) return send(409, { error: '配置正在执行，请稍后重试。' });
    changing = true;
    try {
      const body = await parseBody(req);
      let firewallChanged = false;
      if (typeof body?.lockOnExit === 'boolean') {
        await localGuard?.setLockOnExit?.(body.lockOnExit);
      }
      if (typeof body?.blockIpv6 === 'boolean') {
        await localGuard?.setBlockIpv6?.(body.blockIpv6);
        firewallChanged = true;
      }
      if (typeof body?.blockStunDnsUdp === 'boolean') {
        await localGuard?.setBlockStunDnsUdp?.(body.blockStunDnsUdp);
        firewallChanged = true;
      }
      if (typeof body?.allowDesktopDebug === 'boolean') {
        environmentRuntime.allowDesktopDebug = body.allowDesktopDebug;
      }
      if (body?.presets !== undefined || body?.customDomains !== undefined) {
        await saveGuardSites(stateDir, body);
        browserCloak.invalidate();
        if (protection.report().enabled) {
          await browserCloak.sync(origin, { launch: false, force: true }).catch(() => {});
        } else if (tun) {
          await localGuard?.engage?.().catch(() => {});
        }
      }
      if (firewallChanged && process.platform === 'win32' && canReleaseLocalGuard()) {
        await localGuard?.syncQuicGuard?.({ tunOnly: Boolean(tun), canUnblock: () => canReleaseLocalGuard() }).catch(() => {});
      }
      return send(200, payload());
    } catch (error) { return send(400, { error: error.message }); }
    finally { changing = false; }
  }
  if (req.url === '/exit-policy') {
    if (req.method === 'GET') {
      try { return send(200, await protection.getExitPolicy()); }
      catch (error) { return send(500, { error: error.message }); }
    }
    if (req.method !== 'POST') return send(405, { error: '仅支持 GET/POST。' });
    if (!authenticated(req.headers['x-checkcc-token'])) return send(403, { error: '会话已失效。' });
    if (!req.headers['content-type']?.startsWith('application/json')) return send(415, { error: '必须使用 JSON。' });
    if (changing || protectionChanging) return send(409, { error: '已有配置执行中，请稍后重试。' });
    changing = true;
    try {
      const body = await parseBody(req);
      if (body?.action === 'confirm-anchor') {
        const liveExit = await sampleExit();
        if (liveExit.consistentCountry === false) {
          throw new Error('多来源出口国家判定冲突，无法确认锚点，请检查代理节点后重试。');
        }
        const updated = await protection.confirmExitAnchor(liveExit.primary);
        return send(200, updated);
      }
      const updated = await protection.updateExitPolicy(body || {});
      return send(200, updated);
    } catch (error) { return send(400, { error: error.message }); }
    finally { changing = false; }
  }
  if (req.url === '/clash-proxies') {
    if (req.method !== 'GET') return send(405, { error: '仅支持 GET。' });
    try { return send(200, await listClashProxyGroups()); }
    catch (error) { return send(500, { error: error.message }); }
  }
  if (req.url === '/account-profiles') {
    if (req.method === 'GET') {
      try { return send(200, await loadAccountProfiles(stateDir)); }
      catch (error) { return send(500, { error: error.message }); }
    }
    if (req.method !== 'POST') return send(405, { error: '仅支持 GET/POST。' });
    if (!authenticated(req.headers['x-checkcc-token'])) return send(403, { error: '会话已失效。' });
    if (!req.headers['content-type']?.startsWith('application/json')) return send(415, { error: '必须使用 JSON。' });
    try {
      const body = await parseBody(req);
      if (body?.action === 'create') {
        if (changing || protectionChanging) return send(409, { error: '已有配置执行中，请稍后重试。' });
        changing = true;
        try { return send(200, await createAccountProfile(stateDir, body)); }
        finally { changing = false; }
      }
      if (body?.action === 'update') {
        if (changing || protectionChanging) return send(409, { error: '已有配置执行中，请稍后重试。' });
        changing = true;
        try {
          const updated = await updateAccountProfile(stateDir, body.id, body);
          if (!body.id || body.id === updated.activeId) {
            accountSwitchGeneration++;
            sessionMonitor?.setAccountCheck?.(null);
            exitSample = null;
            exitSampleError = null;
            browserCloak.invalidate();
          }
          return send(200, updated);
        }
        finally { changing = false; }
      }
      if (body?.action === 'switch') {
        if (changing || protectionChanging) return send(409, { error: '已有配置执行中，请稍后重试。' });
        changing = true;
        let previousActiveId = null;
        let didSwitchStore = false;
        try {
          const store = await loadAccountProfiles(stateDir);
          previousActiveId = store.activeId;
          const targetProfile = store.profiles.find((p) => p.id === body.id);
          if (!targetProfile) throw new Error("未找到指定的账号配置。");
          if (targetProfile.clashGroup && targetProfile.clashNode) {
            await selectClashProxyNode(targetProfile.clashGroup, targetProfile.clashNode);
          }
          const verifiedExit = await verifyProfileBoundExit(targetProfile);
          const switched = await switchAccountProfile(stateDir, body.id);
          didSwitchStore = true;
          if (targetProfile.proxyUrl) {
            await saveProxySettings(stateDir, { mode: 'custom', address: targetProfile.proxyUrl });
          }
          accountSwitchGeneration++;
          exitSample = null;
          exitSampleError = null;
          sessionMonitor?.setAccountCheck?.(null);
          browserCloak.invalidate();
          if (protection.report().enabled) {
            await protection.resume(origin, { background: true }).catch(() => {});
          }
          return send(200, { ...switched, verifiedExit });
        } catch (error) {
          if (didSwitchStore && previousActiveId && previousActiveId !== body.id) {
            await switchAccountProfile(stateDir, previousActiveId).catch(() => {});
          }
          throw error;
        } finally {
          changing = false;
        }
      }
      if (body?.action === 'bind-current-exit') {
        if (changing || protectionChanging) return send(409, { error: '已有配置执行中，请稍后重试。' });
        changing = true;
        try {
          const store = await loadAccountProfiles(stateDir);
          const targetProfile = body?.id
            ? store.profiles.find((p) => p.id === body.id)
            : (store.profiles.find((p) => p.id === store.activeId) || store.profiles[0]);
          if (!targetProfile) throw new Error('未找到指定的账号配置。');
          const proxy = resolveProfileProxy(targetProfile, selectProxy());
          const upstream = new URL(process.env.CHECKCC_UPSTREAM || "https://api.anthropic.com");
          const { exit } = await collectNetworkDiagnostics(upstream, { signalId: "country", proxy });
          if (!exit?.primary?.ip) throw new Error("未能取得当前出口 IP，请检查代理是否正常运行。");
          const label = [exit.primary.countryCode, exit.primary.city, exit.primary.org].filter(Boolean).join(" · ") || null;
          const updatedStore = await updateAccountProfile(stateDir, targetProfile.id, {
            boundExitIp: exit.primary.ip,
            boundExitLabel: label,
          });
          accountSwitchGeneration++;
          sessionMonitor?.setAccountCheck?.(null);
          exitSample = null;
          exitSampleError = null;
          browserCloak.invalidate();
          return send(200, { ...updatedStore, verifiedExit: exit.primary });
        } finally {
          changing = false;
        }
      }
      if (body?.action === 'delete') {
        if (changing || protectionChanging) return send(409, { error: '已有配置执行中，请稍后重试。' });
        changing = true;
        try {
          const beforeDelete = await loadAccountProfiles(stateDir);
          const deleted = await deleteAccountProfile(stateDir, body.id);
          if (body.id === beforeDelete.activeId || beforeDelete.activeId !== deleted.activeId) {
            accountSwitchGeneration++;
            sessionMonitor?.setAccountCheck?.(null);
            exitSample = null;
            exitSampleError = null;
            browserCloak.invalidate();
          }
          return send(200, deleted);
        }
        finally { changing = false; }
      }
      if (body?.action === 'verify-exit') {
        const store = await loadAccountProfiles(stateDir);
        const targetProfile = body?.id
          ? store.profiles.find((p) => p.id === body.id)
          : (store.profiles.find((p) => p.id === store.activeId) || store.profiles[0]);
        if (!targetProfile) throw new Error('未找到指定的账号配置。');
        const proxy = resolveProfileProxy(targetProfile, selectProxy());
        const upstream = new URL(process.env.CHECKCC_UPSTREAM || "https://api.anthropic.com");
        const { exit, checkedAt } = await collectNetworkDiagnostics(upstream, { signalId: "country", proxy });
        if (!exit.primary) throw new Error("未能通过该 Profile 代理取得出口信息，请检查代理是否运行。");
        return send(200, { profileId: targetProfile.id, proxyUrl: targetProfile.proxyUrl, exit: { ...exit, checkedAt } });
      }
      if (body?.action === 'launch-oauth') {
        if (changing || protectionChanging) return send(409, { error: '已有配置执行中，请稍后重试。' });
        if (protection.isCircuitBreakActive?.()) {
          return send(409, { error: '当前处于出口硬熔断锁定状态，请先切回合规节点并确认出口锚点后再打开无痕 OAuth 登录。' });
        }
        changing = true;
        try {
          if (tun && (await tun.refresh()).state !== 'ready') return send(409, { error: '请先开启虚拟网卡并确认路由，再打开无痕 OAuth 登录。' });
          if (!protection.report().enabled && localGuard.isEnabled()) {
            return send(409, { error: '已开启本地防误连：请先启动环境防护后再打开无痕 OAuth 登录。' });
          }
          const store = await loadAccountProfiles(stateDir);
          const targetProfile = store.profiles.find((p) => p.id === body.id) || store.profiles.find((p) => p.id === store.activeId) || store.profiles[0];
          const proxy = resolveProfileProxy(targetProfile, await selectManagedBrowserProxy());
          const requestedUrl = typeof body.url === 'string' && /^https:\/\/(claude\.ai|accounts\.google\.com|console\.anthropic\.com)\//i.test(body.url)
            ? body.url
            : 'https://claude.ai/login';
          let verifiedExit = null;
          if (body.verifyExitFirst === true || targetProfile.boundExitIp) {
            const upstream = new URL(process.env.CHECKCC_UPSTREAM || "https://api.anthropic.com");
            const diag = await collectNetworkDiagnostics(upstream, { signalId: "country", proxy });
            if (!diag.exit?.primary || diag.exit.consistentCountry === false) {
              throw new Error("打开前核验该 Profile 出口信息失败或国家判定冲突，已取消启动。");
            }
            const activePolicy = await protection.getExitPolicy();
            if (activePolicy?.circuitBreak?.active) {
              return send(409, { error: '当前处于出口硬熔断锁定状态，请先切回合规节点并确认出口锚点后再打开无痕 OAuth 登录。' });
            }
            const compliance = evaluateExitPolicy(activePolicy, diag.exit.primary);
            if (!compliance.allowed) {
              throw new Error(compliance.reason || "该 Profile 出口不符合当前出口策略，已取消启动。");
            }
            verifiedExit = diag.exit.primary;
            await verifyProfileBoundExit(targetProfile, { existingExit: verifiedExit });
          }
          const ensureOAuthLaunchAllowed = () => {
            if (protection.isCircuitBreakActive?.()) {
              throw Object.assign(new Error('当前处于出口硬熔断锁定状态，请先切回合规节点并确认出口锚点后再打开无痕 OAuth 登录。'), { statusCode: 409 });
            }
            if (tun && tun.status().state !== 'ready') {
              throw Object.assign(new Error('请先开启虚拟网卡并确认路由，再打开无痕 OAuth 登录。'), { statusCode: 409 });
            }
            if (!protection.report().enabled && localGuard.isEnabled()) {
              throw Object.assign(new Error('已开启本地防误连：请先启动环境防护后再打开无痕 OAuth 登录。'), { statusCode: 409 });
            }
          };
          try {
            ensureOAuthLaunchAllowed();
          } catch (error) {
            return send(error.statusCode || 409, { error: error.message });
          }
          await environmentRuntime.launch('web', origin, {
            profileDir: path.join(stateDir, 'oauth-incognito', targetProfile.id),
            networkProxy: proxy,
            incognito: true,
            windowSize: targetProfile.windowSize,
            startPage: requestedUrl,
            beforeSpawn: ensureOAuthLaunchAllowed,
          });
          return send(200, { launched: true, profileId: targetProfile.id, incognito: true, startPage: requestedUrl, verifiedExit });
        } finally {
          changing = false;
        }
      }
      return send(400, { error: '未知账号配置操作。' });
    } catch (error) { return send(400, { error: error.message }); }
  }
  if (req.url === '/negative-probes') {
    if (req.method !== 'POST') return send(405, { error: '仅支持 POST。' });
    if (!authenticated(req.headers['x-checkcc-token'])) return send(403, { error: '会话已失效。' });
    try {
      const tunReady = Boolean(tun && tun.status().state === 'ready');
      const expectedExitIp = exitSample?.value?.primary?.ip ?? protection.report().target?.ip ?? null;
      const result = await collectNegativeProbes({ tunReady, expectedExitIp });
      return send(200, result);
    } catch (error) { return send(500, { error: error.message }); }
  }
  if (req.url === '/post-reset/check') {
    if (req.method !== 'GET') return send(405, { error: '仅支持 GET。' });
    try {
      const currentIp = exitSample?.value?.primary?.ip ?? protection.report().target?.ip ?? null;
      const result = await checkPostResetIpCollision(stateDir, currentIp);
      return send(200, result);
    } catch (error) { return send(500, { error: error.message }); }
  }
  if (req.url === '/post-reset/snapshot') {
    if (req.method !== 'POST') return send(405, { error: '仅支持 POST。' });
    if (!authenticated(req.headers['x-checkcc-token'])) return send(403, { error: '会话已失效。' });
    try {
      const body = req.headers['content-type']?.startsWith('application/json') ? await parseBody(req).catch(() => ({})) : {};
      const extraIps = [
        ...(Array.isArray(body?.extraIps) ? body.extraIps : []),
        ...(exitSample?.value?.primary?.ip ? [exitSample.value.primary.ip] : []),
        ...(protection.report().target?.ip ? [protection.report().target.ip] : []),
      ];
      const snapshot = await recordPreResetExitSnapshot(stateDir, { extraIps });
      return send(200, snapshot || { recordedAt: null, ips: [] });
    } catch (error) { return send(500, { error: error.message }); }
  }
  if (req.url === '/post-reset/rotate-profile') {
    if (req.method !== 'POST') return send(405, { error: '仅支持 POST。' });
    if (!authenticated(req.headers['x-checkcc-token'])) return send(403, { error: '会话已失效。' });
    if (changing || protectionChanging) return send(409, { error: '已有配置执行中，请稍后重试。' });
    changing = true;
    try {
      const rotated = await rotateAccountProfile(stateDir);
      accountSwitchGeneration++;
      sessionMonitor?.setAccountCheck?.(null);
      exitSample = null;
      exitSampleError = null;
      browserCloak.invalidate();
      return send(200, rotated);
    } catch (error) { return send(500, { error: error.message }); }
    finally { changing = false; }
  }
  if (req.url === '/metadata-scrub/status') {
    if (req.method !== 'GET') return send(405, { error: '仅支持 GET。' });
    try {
      const gatewayUrl = process.env.CHECKCC_GATEWAY_URL || 'http://127.0.0.1:3010';
      let gateway = null;
      try {
        const res = await fetch(`${gatewayUrl}/__checkcc/status`, {
          headers: { Origin: origin, 'X-CheckCC-Client': 'gateway-ui', ...(strictTokenMode ? { 'X-CheckCC-Token': secret } : {}) },
          signal: AbortSignal.timeout(1500),
        });
        if (res.ok) {
          const data = await res.json();
          if (data?.metadataScrub) gateway = data.metadataScrub;
        }
      } catch {
        // Gateway may not be running in standalone helper tests.
      }
      return send(200, {
        clipboard: clipboardScrubber.status(),
        gateway,
      });
    } catch (error) { return send(500, { error: error.message }); }
  }
  if (req.url === '/metadata-scrub/settings') {
    if (req.method !== 'POST') return send(405, { error: '仅支持 POST。' });
    if (!authenticated(req.headers['x-checkcc-token'])) return send(403, { error: '会话已失效。' });
    if (!req.headers['content-type']?.startsWith('application/json')) return send(415, { error: '必须使用 JSON。' });
    try {
      const body = await parseBody(req);
      const patch = {};
      if (typeof body?.autoClipboard === 'boolean') patch.autoClipboard = body.autoClipboard;
      if (typeof body?.keepIcc === 'boolean') patch.keepIcc = body.keepIcc;
      const clipboard = await clipboardScrubber.updateSettings(patch);
      return send(200, { clipboard });
    } catch (error) { return send(400, { error: error.message }); }
  }
  if (req.url === '/metadata-scrub/file') {
    if (req.method !== 'POST') return send(405, { error: '仅支持 POST。' });
    if (!authenticated(req.headers['x-checkcc-token'])) return send(403, { error: '会话已失效。' });
    if (!req.headers['content-type']?.startsWith('application/json')) return send(415, { error: '必须使用 JSON。' });
    try {
      const body = await parseBody(req, 20 * 1024 * 1024);
      if (typeof body?.dataBase64 !== 'string' || !body.dataBase64) return send(400, { error: '缺少文件内容。' });
      const rawBuffer = Buffer.from(body.dataBase64, 'base64');
      const result = scrubFileBuffer(rawBuffer, { keepIcc: body.keepIcc !== false });
      return send(200, {
        format: result.format,
        originalBytes: result.originalBytes,
        cleanedBytes: result.cleanedBytes,
        bytesRemoved: result.bytesRemoved,
        removed: result.removed,
        cleanBase64: result.cleanBuffer.toString('base64'),
      });
    } catch (error) { return send(400, { error: error.message }); }
  }
  if (req.url === '/metadata-scrub/clipboard') {
    if (req.method !== 'POST') return send(405, { error: '仅支持 POST。' });
    if (!authenticated(req.headers['x-checkcc-token'])) return send(403, { error: '会话已失效。' });
    try {
      const result = await scrubClipboardImage();
      if (!result.ok && result.hasImage === false) {
        return send(200, { ok: true, empty: true, hasImage: false, message: result.error || '当前系统剪贴板中没有图片。' });
      }
      if (!result.ok) return send(400, { error: result.error || '剪贴板图片清洗失败。', hasImage: false });
      return send(200, result);
    } catch (error) { return send(500, { error: error.message }); }
  }
  if (req.url === "/session-monitor") {
    if (req.method !== "GET") return send(405, { error: "仅支持 GET。" });
    try {
      await sessionMonitor.load();
      await sessionMonitor.refreshIdentities();
      return send(200, sessionMonitor.snapshot());
    } catch (error) { return send(500, { error: error.message }); }
  }
  if (req.url === "/session-monitor/history") {
    if (req.method !== "POST") return send(405, { error: "仅支持 POST。" });
    if (!authenticated(req.headers["x-checkcc-token"])) return send(403, { error: "会话已失效。" });
    try {
      return send(200, { events: await sessionMonitor.getEventHistory() });
    } catch (error) { return send(500, { error: error.message }); }
  }
  if (req.url === "/session-monitor/report") {
    if (req.method !== "POST") return send(405, { error: "仅支持 POST。" });
    if (!authenticated(req.headers["x-checkcc-token"])) return send(403, { error: "会话已失效。" });
    try {
      const result = await sessionMonitor.generateReport();
      return send(200, result);
    } catch (error) { return send(500, { error: error.message }); }
  }
  if (req.url === "/session-monitor/reset") {
    if (req.method !== "POST") return send(405, { error: "仅支持 POST。" });
    if (!authenticated(req.headers["x-checkcc-token"])) return send(403, { error: "会话已失效。" });
    try {
      const body = req.headers["content-type"]?.startsWith("application/json") ? await parseBody(req).catch(() => ({})) : {};
      const snap = await sessionMonitor.resetHistory({ reason: body?.reason || "manual" });
      return send(200, snap);
    } catch (error) { return send(500, { error: error.message }); }
  }
  if (req.url === "/session-monitor/domain-check") {
    if (req.method !== "POST") return send(405, { error: "仅支持 POST。" });
    if (!authenticated(req.headers["x-checkcc-token"])) return send(403, { error: "会话已失效。" });
    try {
      const proxy = proxyStatus({ stateDir, tunReady: isTunReady() });
      const result = await checkRiskDomainRouting({
        tunState: tun?.status?.().state ?? "unknown",
        proxyAddress: proxy.state !== "unavailable" ? proxy.address : null,
      });
      return send(200, result);
    } catch (error) { return send(500, { error: error.message }); }
  }
  if (req.url === "/session-monitor/account-check") {
    if (req.method !== "POST") return send(405, { error: "仅支持 POST。" });
    if (!authenticated(req.headers["x-checkcc-token"])) return send(403, { error: "会话已失效。" });
    if (protection.isCircuitBreakActive?.()) {
      return send(409, { error: "当前处于出口硬熔断锁定状态，请先切回合规节点并确认出口锚点后再执行账号自检。" });
    }
    if (changing || protectionChanging) return send(409, { error: "已有配置执行中，请稍后重试。" });
    const genBefore = accountSwitchGeneration;
    try {
      const activeProfile = await getActiveProfile(stateDir);
      await verifyProfileBoundExit(activeProfile);
      if (protection.isCircuitBreakActive?.()) {
        return send(409, { error: "当前处于出口硬熔断锁定状态，请先切回合规节点并确认出口锚点后再执行账号自检。" });
      }
      const profileProxy = activeProfile?.proxyUrl || activeProfile?.proxyError ? resolveProfileProxy(activeProfile, selectProxy()) : undefined;
      const accountCheck = await environmentRuntime.inspectClaudeAccount({
        autoLaunch: true,
        autoOpenTab: true,
        origin,
        profileDir: activeProfile?.browserProfileDir,
        networkProxy: profileProxy,
        tunReady: isTunReady(),
        windowSize: activeProfile?.windowSize ?? null,
      });
      if (protection.isCircuitBreakActive?.()) {
        return send(409, { error: "当前处于出口硬熔断锁定状态，本次账号自检结果已丢弃，请先切回合规节点并确认出口锚点。" });
      }
      if (genBefore !== accountSwitchGeneration || changing) {
        return send(409, { error: "账号配置已切换，本次旧账号自检结果已丢弃，请重新自检。" });
      }
      sessionMonitor.setAccountCheck(accountCheck);
      const result = await sessionMonitor.generateReport({ refresh: false });
      return send(200, result);
    } catch (error) { return send(400, { error: error.message }); }
  }
  if (req.url === '/local-guard') {
    if (req.method === 'GET') {
      try {
        const report = protection.report();
        let breakerActive = true;
        try {
          const policy = await protection.getExitPolicy?.();
          breakerActive = Boolean(policy?.circuitBreak?.active);
        } catch {
          breakerActive = true;
        }
        const expectedBlocked = !canReleaseLocalGuard({ report, breakerActive });
        return send(200, await localGuard.inspect({ expectedBlocked }));
      } catch (error) { return send(500, { error: error.message }); }
    }
    if (req.method === 'POST') {
      if (!authenticated(req.headers['x-checkcc-token'])) return send(403, { error: '会话已失效。' });
      if (!req.headers['content-type']?.startsWith('application/json')) return send(415, { error: '必须使用 JSON。' });
      try {
        const body = await parseBody(req);
        if (body?.action !== 'repair-hosts') {
          return send(405, { error: '本地防误连默认强制开启，不支持手动关闭。' });
        }
        if (changing || protectionChanging) return send(409, { error: '配置正在执行，请稍后重试。' });
        changing = true;
        try {
          let tunVerified = !tun;
          if (tun) {
            const refreshed = await tun.refresh().catch(() => null);
            tunVerified = refreshed?.state === 'ready' && tun.status().state === 'ready';
          }
          const currentReport = protection.report();
          let breakerActive = true;
          try {
            const policy = await protection.getExitPolicy?.();
            breakerActive = Boolean(policy?.circuitBreak?.active);
          } catch {
            breakerActive = true;
          }
          const canRelease = canReleaseLocalGuard({ report: currentReport, breakerActive, tunReady: tunVerified });
          const expectedBlocked = !canRelease;
          const initialGuardErrorVersion = protection.getGuardErrorVersion?.() ?? null;
          const guard = await localGuard.repairHosts({
            expectedBlocked,
            canUnblock: () => canReleaseLocalGuard(),
            blockQuic: !expectedBlocked && process.platform === 'win32',
            tunOnly: !expectedBlocked && Boolean(tun) && process.platform === 'win32',
          });
          const hh = guard?.hostsHealth;
          const verified = Boolean(
            hh
            && !hh.readError
            && !hh.hasDuplicateBlock
            && hh.readOnly === false
            && (!expectedBlocked ? !hh.hasResidualBlock : (hh.hasGuardBlock === true && hh.hasExpectedEntries !== false)),
          );
          if (!verified) {
            const verifyCode = hh?.errorCode || guard?.lastErrorCode || (hh?.readError ? 'HOSTS_READ_FAILED' : hh?.readOnly === null ? 'HOSTS_STAT_FAILED' : hh?.readOnly ? 'HOSTS_READONLY' : 'HOSTS_REPAIR_INCOMPLETE');
            const verifyMsg = hh?.readError
              ? `修复后无法核验 hosts 状态：${hh.readError}`
              : hh?.readOnly === null
                ? '修复后无法核验 hosts 文件只读属性，请确认文件未被安全软件锁定后重试。'
                : hh?.readOnly
                  ? 'hosts 文件仍处于只读状态，请解除只读属性或在安全软件中放行后重试。'
                  : !expectedBlocked
                    ? '修复后检测到 hosts 仍存在残留或重复拦截条目，可能被安全软件还原。'
                    : '修复后未能确认受管 hosts 拦截条目生效，请检查安全软件拦截或文件权限。';
            const status = hh?.lockReason === 'read_denied' || hh?.lockReason === 'security_software' ? 423 : 409;
            return send(status, { ok: false, error: verifyMsg, code: verifyCode, guard, report: protection.report() });
          }
          protection.clearGuardError?.(initialGuardErrorVersion);
          const nextReport = protection.report();
          nextReport.hostsHealth = guard.hostsHealth ?? null;
          return send(200, { ok: true, guard, report: nextReport });
        } finally {
          changing = false;
        }
      } catch (error) {
        const code = error?.hostsCode ?? error?.code ?? null;
        const status = code === 'HOSTS_LOCKED_BY_SECURITY_SOFTWARE'
          ? 423
          : code && String(code).startsWith('HOSTS_')
            ? 400
            : 500;
        return send(status, {
          error: error?.message || String(error),
          code,
        });
      }
    }
    return send(405, { error: '本地防误连默认强制开启，不支持手动关闭。' });
  }
  if (req.url === '/local-guard/service') {
    if (process.platform !== 'win32') return send(404, { error: 'Windows 防误连服务仅支持 Windows。' });
    if (req.method !== 'POST') return send(405, { error: '仅支持 POST。' });
    if (!authenticated(req.headers['x-checkcc-token'])) return send(403, { error: '会话已失效。' });
    if (repairingGuardService) {
      return send(409, { error: '防误连系统服务正在更新或修复中，请确认 Windows 管理员授权弹窗并等待完成。' });
    }
    if (protection.report().enabled) {
      return send(409, { error: '请先关闭环境防护，再更新或修复防误连服务。' });
    }
    repairingGuardService = true;
    let lockAcquired = false;
    try {
      if (changing || protectionChanging) {
        // 防误连服务未就绪时，后台可能仍有在途的自动重连或探测占着锁；
        // 先中止无效的在途恢复任务并短暂等待排空，避免与用户手动更新服务互相撞锁。
        protection.cancelActiveWork?.();
        const deadline = Date.now() + 8000;
        while ((changing || protectionChanging) && !closing && Date.now() < deadline) {
          await new Promise((resolve) => setTimeout(resolve, 50));
        }
      }
      if (closing) return send(503, { error: '应用正在恢复配置并退出，请稍候。' });
      if (protection.report().enabled) {
        return send(409, { error: '请先关闭环境防护，再更新或修复防误连服务。' });
      }
      if (changing || protectionChanging) {
        return send(409, { error: '后台正在执行其他配置操作，请等待几秒后重试。' });
      }
      protectionChanging++;
      lockAcquired = true;
      await localGuard?.resetWindowsSession?.().catch(() => {});
      await repairGuardServiceRunner();
      await protection.armGuard();
      return send(200, { ready: true });
    } catch (error) {
      return send(400, { error: error.message });
    } finally {
      if (lockAcquired) protectionChanging--;
      repairingGuardService = false;
    }
  }
  if (req.url === '/proxy') {
    const report = async () => {
      const current = proxyStatus({ stateDir, tunReady: isTunReady() });
      const exit = current.state !== 'unavailable' && exitSample?.address === current.address ? exitSample.value : null;
      const exitError = current.state !== 'unavailable' && exitSampleError?.address === current.address ? exitSampleError.message : null;
      const directExit = current.address ? (directExitSample?.value ?? null) : exit;
      const directExitError = current.address ? (directExitSample?.error ?? null) : exitError;
      return { ...current, exit, exitError, directExit, directExitError, history: await readExitHistory(stateDir) };
    };
    if (req.method === 'GET') return send(200, await report());
    if (req.method !== 'POST') return send(405, { error: '仅支持 GET/POST。' });
    if (!authenticated(req.headers['x-checkcc-token'])) return send(403, { error: '会话已失效。' });
    if (!req.headers['content-type']?.startsWith('application/json')) return send(415, { error: '必须使用 JSON。' });
    try {
      const body = await parseBody(req);
      if (body.action === 'probe') {
        const proxy = selectProxy();
        const proxyHref = proxy?.url.href ?? null;
        const proxyAddr = proxy ? proxyAddress(proxy.url) : null;
        // 有显式/系统代理时并行探测代理出口与本地直连出口，便于用户对照；代理失败时明确报错且绝不回退直连。
        const directTask = proxy ? sampleDirectExit() : Promise.resolve(null);
        try {
          const exit = await sampleExit();
          if (exit.consistentCountry !== false) await recordExit(stateDir, exit.primary.ip, { countryCode: exit.primary.countryCode }).catch(() => {});
        } catch (probeError) {
          if ((selectProxy()?.url.href ?? null) === proxyHref) {
            exitSample = null;
            exitSampleError = {
              message: probeError instanceof Error ? probeError.message : String(probeError),
              address: proxyAddr,
              checkedAt: new Date().toISOString(),
            };
          }
        }
        await directTask;
        return send(200, await report());
      }
      if (body.action !== 'save') return send(400, { error: '未知代理操作。' });
      if (changing || protectionChanging) return send(409, { error: '配置正在执行，请稍后重试。' });
      changing = true;
      try {
        await saveProxySettings(stateDir, body.settings);
        exitSample = null;
        exitSampleError = null;
        browserCloak.invalidate();
        if (protection.report().enabled) await protection.resume(origin, { background: true });
        return send(200, await report());
      } finally { changing = false; }
    } catch (error) { return send(400, { error: error.message }); }
  }
  if (req.method === "POST" && ["/environment", "/environment/restore", "/browser-cloak"].includes(req.url)) {
    if (!authenticated(req.headers["x-checkcc-token"])) return send(403, { error: "会话已失效，请重新打开详情。" });
    if (!req.headers["content-type"]?.startsWith("application/json")) return send(415, { error: "必须使用 JSON。" });
    // Join an in-flight browser sync instead of reporting a configuration error.
    if (!protectionChanging && changing && req.url === "/browser-cloak" && browserCloak.pending && !protection.isCircuitBreakActive?.()) {
      const pending = browserCloak.pending;
      try {
        const body = await parseBody(req);
        if (body.launch === true) return send(409, { error: "浏览器正在同步，请稍后重试接入。" });
        return send(200, await pending);
      }
      catch (error) { return send(400, { error: error.message }); }
    }
    if (changing || protectionChanging) return send(409, { error: "已有配置执行中。" });
    if (protection.isCircuitBreakActive?.() && !req.url.endsWith("/restore")) {
      return send(409, { error: "当前处于出口硬熔断锁定状态，请先切回合规节点并确认出口锚点后再接入受管环境。" });
    }
    changing = true;
    try {
      const body = await parseBody(req);
      if (req.url === "/browser-cloak") {
        if (body.launch === true && tun && (await tun.refresh()).state !== 'ready') return send(409, { error: '请先开启虚拟网卡并确认路由，再打开受管浏览器。' });
        if (body.launch === true && !protection.report().enabled && localGuard.isEnabled()) {
          return send(409, { error: "已开启本地防误连：请先启动环境防护后再打开受管浏览器。" });
        }
        if (body.launch === true) {
          const activeProfile = await getActiveProfile(stateDir);
          await verifyProfileBoundExit(activeProfile);
        }
        if (protection.isCircuitBreakActive?.()) {
          return send(409, { error: "当前处于出口硬熔断锁定状态，请先切回合规节点并确认出口锚点后再接入受管环境。" });
        }
        const report = await browserCloak.sync(origin, { launch: body.launch === true, force: body.force === true });
        protection.refreshBrowser(report);
        return send(200, report);
      }
      if (req.url === '/environment' && tun) {
        validatePolicy(body.policy);
        if (!protection.report().enabled) return send(409, { error: '请先启动环境防护后再接入浏览器。' });
        if ((await tun.refresh()).state !== 'ready') return send(409, { error: '请先开启虚拟网卡并确认路由，再接入浏览器。' });
      }
      if (!req.url.endsWith("/restore")) {
        const activeProfile = await getActiveProfile(stateDir);
        await verifyProfileBoundExit(activeProfile);
        if (protection.isCircuitBreakActive?.()) {
          return send(409, { error: "当前处于出口硬熔断锁定状态，请先切回合规节点并确认出口锚点后再接入受管环境。" });
        }
      }
      browserCloak.detach();
      const targets = protection.report().enabled ? ([...environmentRuntime.clients.keys()].length ? [...environmentRuntime.clients.keys()] : ["web"]) : undefined;
      return send(200, req.url.endsWith("/restore") ? await environmentRuntime.restore() : await environmentRuntime.apply(body.policy, origin, targets));
    } catch (error) { return send(400, { error: error.message }); }
    finally { changing = false; }
  }
  // 写入出口目标，供 Claude 网关层读取；只存数据，不修改系统设置。
  if (req.method === "POST" && req.url === "/profile") {
    if (!authenticated(req.headers["x-checkcc-token"])) return send(403, { error: "会话已失效，请重新打开面板。" });
    if (!req.headers["content-type"]?.startsWith("application/json")) return send(415, { error: "必须使用 JSON。" });
    try {
      const body = await parseBody(req);
      const target = validTarget(body?.target);
      if (!target) return send(400, { error: "出口目标格式无效。" });
      const profile = { target, updatedAt: new Date().toISOString() };
      await saveProfile(profile);
      return send(200, { profile, gateway: `http://127.0.0.1:3010` });
    } catch (error) {
      if (error instanceof SyntaxError) return send(400, { error: "无效的 JSON。" });
      return send(500, { error: "无法写入出口目标配置。" });
    }
  }
  if (req.method !== "POST" || !["/timezone", "/timezone/restore"].includes(req.url)) return send(404, { error: "未找到此操作。" });
  if (!authenticated(req.headers["x-checkcc-token"])) return send(403, { error: "会话已失效，请重新打开详情。" });
  if (!req.headers["content-type"]?.startsWith("application/json")) return send(415, { error: "必须使用 JSON。" });
  if (changing || protectionChanging) return send(409, { error: "已有时区修改正在执行。" });
  if (!timezoneSupported(process.platform)) return send(400, { error: "当前系统不支持修改时区。" });
  changing = true;
  try {
    const body = await parseBody(req);
    const restoring = req.url === "/timezone/restore";
    let target;
    if (restoring) {
      const backup = await readBackup();
      if (!backup) return send(409, { error: "没有可恢复的原始时区。" });
      target = backup.timezone;
    } else {
      if (!body || typeof body.timezone !== "string" || !(process.platform === "darwin" ? validIanaTimezone(body.timezone) : allowedZones.has(body.timezone))) return send(400, { error: "请选择列表中的有效时区。" });
      target = body.timezone;
    }
    resetTimezoneServiceAuthorization();
    // Pass timezone as data, never interpolate a browser value into PowerShell code.
    const before = await currentZone();
    if (restoring && process.platform === "darwin") {
      await restoreSavedTimezone();
    } else if (!sameTimezone(before, target) || !restoring && process.platform === "darwin" && await readAutomaticTimezone()) {
      if (!restoring && !await readBackup()) await saveBackup(before);
      await setZone(target);
    }
    const actual = await currentZone();
    if (process.platform === "darwin" ? !sameTimezone(actual, target) : actual !== target) throw new Error("系统未返回预期时区，请在系统设置中核对。");
    if (restoring) await rm(backupFile, { force: true });
    return send(200, { timezone: actual, canRestore: Boolean(await readBackup()) });
  } catch (error) {
    if (error instanceof SyntaxError) return send(400, { error: "无效的 JSON 请求。" });
    console.error("[repair] Timezone operation failed:", error.message);
    return send(500, { error: error.message || "时区操作未完成，请核对系统设置；原始备份已保留。" });
  } finally { changing = false; }
}
// Node's HTTP server does not consume rejected promises from async listeners.
// Keep an unexpected request failure local to that request, not the desktop process.
const server = http.createServer((req, res) => {
  void handleRequest(req, res).catch(error => {
    console.error('[repair] Request failed:', req.method, req.url, error.message);
    if (res.destroyed || res.writableEnded) return;
    if (res.headersSent) { res.destroy(); return; }
    res.writeHead(500, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
    res.end(JSON.stringify({ error: '本机助手请求失败：' + error.message }));
  });
});
server.requestTimeout = 120000;
server.headersTimeout = 10000;
server.on("error", (error) => { if (error.code !== "EADDRINUSE") console.error(`[repair] ${error.code}: ${error.message}`); });
export async function startRepairHelper(listenPort = port, { readTimezone = readSystemTimezone, createGuard = createLocalGuard, createTun = createPlatformTun, stopDesktopProcesses = stopClaudeDesktopProcesses, repairGuardService = repairWindowsGuardService, authToken = null, allowedOrigin = null, requireAuthToken = false, onTunDropped } = {}) {
  stopDesktop = stopDesktopProcesses;
  repairGuardServiceRunner = repairGuardService;
  if (typeof authToken === "string" && /^[a-f0-9]{64}$/.test(authToken)) {
    secret = authToken;
  }
  strictTokenMode = Boolean(requireAuthToken);
  if (typeof allowedOrigin === "function") {
    allowedOriginCheck = (origin) => typeof origin === "string" && origin === allowedOrigin();
  } else if (typeof allowedOrigin === "string" && allowedOrigin) {
    allowedOriginCheck = (origin) => origin === allowedOrigin;
  } else {
    allowedOriginCheck = (origin) => localOrigin.test(origin);
  }
  tun = createTun();
  localGuard = createGuard({ stateDir, gatekeeper: localGatekeeper });
  const readLocalIdentities = () => inspectClaudeIdentities({
    stateDir,
    localAppDataDir: process.env.LOCALAPPDATA || "",
    appDataDir: process.env.APPDATA || "",
    platform: process.platform,
  });
  const readLocalHistory = () => inspectClaudeHistory({
    stateDir,
    localAppDataDir: process.env.LOCALAPPDATA || "",
    appDataDir: process.env.APPDATA || "",
    platform: process.platform,
  });
  const readBootWake = ({ protectionStartedAt } = {}) => inspectBootWakeRisks({
    platform: process.platform,
    protectionStartedAt,
  });
  const readDesktopExposure = ({ tunState, exitCountryCode } = {}) => inspectDesktopExposure({
    platform: process.platform,
    tunState,
    exitCountryCode,
  });
  let cachedSampleIdentities = { at: 0, value: null };
  let cachedSampleConflicts = { at: 0, tunState: null, value: [] };
  sessionMonitor = createSessionMonitor({
    stateDir,
    inspectIdentities: readLocalIdentities,
    inspectHistory: readLocalHistory,
    inspectBootWake: readBootWake,
    inspectDesktopExposure: readDesktopExposure,
    startupGraceMs: 25_000,
    sampleSnapshot: async () => {
      const now = Date.now();
      const report = protection?.report?.();
      const target = report?.target ?? null;
      const geo = exitSample?.value?.primary ?? null;
      const exitSource = target?.ip ? target : (geo?.ip ? geo : null);
      const currentExit = exitSource ? {
        ip: exitSource.ip,
        countryCode: exitSource.countryCode ?? null,
        city: exitSource.city ?? null,
        org: exitSource.org ?? exitSource.asn ?? exitSource.isp ?? null,
        networkType: (typeof exitSource.hosting === "boolean" ? exitSource.hosting : isHostingExit(exitSource)) ? "datacenter" : "unknown",
      } : null;
      const guardInfo = await localGuard?.inspect?.().catch(() => null);
      let timezoneSynced = null;
      let timezoneDetail = "";
      if (timezoneSupported(process.platform) && target) {
        const tzState = timezoneStatus();
        const targetZone = process.platform === "win32" ? (target.windowsTimezone || target.timezone) : target.timezone;
        if (tzState.systemTimezone && targetZone) {
          timezoneSynced = sameTimezone(tzState.systemTimezone, targetZone);
          if (!timezoneSynced) timezoneDetail = `系统时区 ${tzState.systemTimezone}，目标时区 ${targetZone}`;
        }
      }
      const unmanagedDesktop = process.platform === "win32"
      ? await claudeProcessStatus.read().catch(() => null)
        : null;
      const webResult = browserCloak?.report?.results?.find(item => item.target === "web");
      const webPages = (webResult?.pages && webResult.pages > 0)
        ? webResult.pages
        : (environmentRuntime?.clients?.has?.("web") ? 1 : 0);
      const claudeInstances = await countClaudeInstances({ platform: process.platform, webPages }).catch(() => ({ total: webPages, desktop: 0, claudeCode: 0, web: webPages }));
      const claudeProcessCount = claudeInstances.total;
      if (!cachedSampleIdentities.value || now - cachedSampleIdentities.at >= 120_000) {
        cachedSampleIdentities = { at: now, value: await readLocalIdentities().catch(() => cachedSampleIdentities.value) };
      }
      const identities = cachedSampleIdentities.value;
      const accountHashes = identities?.accounts?.length
        ? identities.accounts.map((a) => a.accountUuid)
        : (identities?.deviceIds?.filter((d) => d.key === "user_id").map((d) => d.value) ?? []);
      // 无 Claude 桌面或 CLI 进程运行时跳过重型 PowerShell 端口/进程扫描，大幅降低瞬时内存尖峰。
      const bypassEvents = (claudeInstances.desktop > 0 || claudeInstances.claudeCode > 0)
        ? await detectBypassSockets({ platform: process.platform }).catch(() => [])
        : [];
      const latestReport = protection?.report?.() ?? report;
      const tunInfo = tun?.status?.() ?? {};
      const tunState = tunInfo.state ?? "unknown";
      const tunPowerTransition = Boolean(
        latestReport?.tun?.powerTransition
        || latestReport?.tun?.sleepSuspended
        || latestReport?.tun?.displayOff
        || tunInfo.wakeTransition
        || tunInfo.missingReason === "network_offline"
      );
      if (bypassEvents.length > 0 && tun && (tunState !== "ready" || latestReport?.enabled || latestReport?.phase === "starting")) {
        void protection?.remediateDirectBypass?.(bypassEvents)?.catch?.(() => {});
      }
      if (cachedSampleConflicts.tunState !== tunState || now - cachedSampleConflicts.at >= 120_000) {
        cachedSampleConflicts = {
          at: now,
          tunState,
          value: await detectEnvironmentConflicts({ platform: process.platform, tunState }).catch(() => cachedSampleConflicts.value),
        };
      }
      const environmentConflicts = cachedSampleConflicts.value;
      const startedAt = sessionMonitor?.snapshot?.()?.startedAt;
      const sinceMs = startedAt ? Date.parse(startedAt) : 0;
      const firewallDrops = (await localGuard?.readFirewallDrops?.(sinceMs).catch(() => [])) ?? [];
      return {
        platform: process.platform,
        currentExit,
        tunState,
        tunPowerTransition,
        guardActive: Boolean(guardInfo?.active),
        quicBlockedPrograms: guardInfo?.quicBlockedPrograms ?? 0,
        timezoneSynced,
        timezoneDetail,
        unmanagedDesktop,
        claudeProcessCount,
        claudeInstances,
        accountHashes,
        identities,
        environmentConflicts,
        bypassEvents,
        firewallDrops,
      };
    },
  });
  protection = createProtectionService({ stateDir, runtime: environmentRuntime, browserCloak, currentZone, setZone, restoreTimezone: process.platform === "darwin" ? restoreSavedTimezone : undefined, canTest: () => !changing && !protectionChanging && !closing, detectExit: sampleExit, localGuard, tun, claudeLocaleSettings, sessionMonitor, authToken: strictTokenMode ? secret : null, defaultOrigin: allowedOrigin, onTunDropped: () => {
    try { desktopLauncher.dropDirectConnections(); }
    finally { onTunDropped?.(); }
  } });
  timezoneReader = readTimezone;
  try {
    // Never silently abandon an active routing configuration from an older version.
    try {
      const legacy = JSON.parse(await readFile(path.join(stateDir, 'traffic-layer.json'), 'utf8'));
      if (legacy.applied) throw new Error('旧版代理联动尚未恢复，请先使用旧版应用恢复原始代理配置，再启动当前版本。');
    } catch (error) { if (error.code !== 'ENOENT') throw error; }
    await new Promise((resolve, reject) => { server.once("error", reject); server.listen(listenPort, "127.0.0.1", resolve); });
    claudeProcessStatus.invalidate();
    await sessionMonitor.load().catch(() => {});
    await clipboardScrubber.load().catch(() => {});
    server.once('close', () => clipboardScrubber.stop());
    await protection.recover();
    if (tun) await localGatekeeper.setBlocked(true);
    if (process.env.CHECKCC_ENABLE_GATEKEEPER === "1") await localGatekeeper.start();
    if (tun) {
      void protection.armGuard().catch(() => {});
      const runRecovery = async resume => {
        protectionChanging++;
        try { return await resume(); }
        finally { protectionChanging--; }
      };
      protection.setTunRecoveryRunner?.(runRecovery);
      const TUN_CHECK_ERROR_REPEAT_MS = 5 * 60 * 1000;
      let lastTunCheckError = null;
      let lastTunCheckErrorLoggedAt = 0;
      let suppressedTunCheckErrors = 0;
      const checkTun = () => {
        if (closing) return;
        void protection.checkTun(runRecovery).then(() => {
          lastTunCheckError = null;
          lastTunCheckErrorLoggedAt = 0;
          suppressedTunCheckErrors = 0;
        }, error => {
          const message = String(error?.message || error || '未知错误');
          const now = Date.now();
          if (message === lastTunCheckError && now - lastTunCheckErrorLoggedAt < TUN_CHECK_ERROR_REPEAT_MS) {
            suppressedTunCheckErrors += 1;
            return;
          }
          const suffix = message === lastTunCheckError && suppressedTunCheckErrors > 0
            ? `（已合并 ${suppressedTunCheckErrors} 次相同提示）`
            : '';
          lastTunCheckError = message;
          lastTunCheckErrorLoggedAt = now;
          suppressedTunCheckErrors = 0;
          console.error('虚拟网卡检测：', message + suffix);
        });
      };
      checkTun();
      const stopTunWatch = tun.startWatch?.({ intervalMs: 250 });
      const timer = setInterval(checkTun, 5000);
      timer.unref();
      server.once('close', () => {
        clearInterval(timer);
        stopTunWatch?.();
        protection.stopTunWatch?.();
      });
    } else if (protection.report().enabled) {
      await localGatekeeper.setBlocked(false).catch(() => {});
    }
    await legacyClaudeProxy.restore();
    if (!protection.report().enabled) await claudeLocaleSettings.restore();
    await desktopLauncher.localeProfile.restore();
    initializing = false;
    return { server, url: `http://127.0.0.1:${server.address().port}`, closeRuntime, isTunReady, canForwardDirect: () => !tun || isTunReady() };
  } catch (error) {
    if (error.code !== "EADDRINUSE") {
      if (server.listening && initializing) await new Promise(resolve => server.close(resolve));
      throw error;
    }
    const response = await fetch(`http://127.0.0.1:${listenPort}/session`, { headers: { Origin: "http://localhost:3000", "X-CheckCC-Client": "repair-ui" }, signal: AbortSignal.timeout(3500) });
    const session = await response.json();
    if (!response.ok || !/^[a-f0-9]{64}$/.test(session.token)) throw new Error("本机助手端口被其他服务占用。");
    if (session.environmentScripts !== 1 || session.browserCloak !== 1) throw new Error("3001 端口上的本机助手为旧版本，请退出旧 repair:helper 后重启 npm run dev。");
    assertCurrentHelper(session);
    if (session.externalProxy !== 1) throw new Error("端口上的本机助手版本过旧，请退出后重试。");
    const url = `http://127.0.0.1:${listenPort}`;
    // The listener belongs to the existing helper process; restore its runtime only.
    return { server: null, url, closeRuntime: () => shutdownHelper(url, "http://localhost:3000", session, false) };
  }
}
if (path.resolve(process.argv[1] ?? "") === fileURLToPath(import.meta.url)) startRepairHelper().then((helper) => {
  console.log(`EnvGuardCC local repair helper ready at ${helper.url}`);
  if (!helper.server) return;
  let stopping = false;
  const stop = async () => {
    if (stopping) return; stopping = true;
    try {
      await helper.closeRuntime();
      if (helper.server.listening) {
        helper.server.closeAllConnections();
        await new Promise((resolve) => helper.server.close(resolve));
      }
      process.off("SIGINT", onSignal); process.off("SIGTERM", onSignal);
    } catch (error) { stopping = false; throw error; }
  };
  const onSignal = () => void stop().catch((error) => { console.error(`[repair] 自动恢复未完成：${error.message}`); process.exitCode = 1; });
  process.on("SIGINT", onSignal); process.on("SIGTERM", onSignal);
}).catch((error) => { console.error(error.message); process.exitCode = 1; });
