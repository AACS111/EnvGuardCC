// Claude API gateway and diagnostics use the same native Node HTTP(S) route.
import http from "node:http";
import { isIP } from "node:net";
import { probeLiveGateway, PROBE_SIGNAL_IDS } from "./gateway-message-probe.mjs";
import { requestTransport, selectedProxy, proxyStatus } from "./gateway-proxy.mjs";
import { createSimulationRunner } from "./simulation-runner.mjs";
import { randomUUID, timingSafeEqual } from "node:crypto";
import { readFile, mkdir, writeFile, rename, rm } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { collectEdgeTrace, collectNetworkDiagnostics, extractClientClues, transportRequest } from "./gateway-diagnostics.mjs";
import { readExitHistory, recordExit } from "./exit-history.mjs";
import { userAgentPlatform } from "../src/detection/environment-profile.mjs";
import { createUpdateChecker } from "./app-updates.mjs";
import { createSubscriptionLoader } from "./claude-subscriptions.mjs";
import { scrubAnthropicMessagesPayload } from "./metadata-scrubber.mjs";
/**
 * 声明面归一化：UA 与 Client Hints 必须自洽。
 * 只修正矛盾，不伪造平台——韩国用户同样使用 Windows，伪造成 macOS 只会与 UA/TLS 指纹冲突。
 * 没有 sec-ch-ua 的客户端不凭空补头：凭空出现的 UA-CH 本身就是指纹。
 */
export function alignClientHints(headers) {
  const userAgent = headers["user-agent"];
  const hints = headers["sec-ch-ua"];
  if (typeof userAgent !== "string" || typeof hints !== "string" || !hints) return headers;
  const platform = userAgentPlatform(userAgent);
  if (platform) {
    const value = platform === "Chrome OS" ? "Chrome OS" : platform;
    headers["sec-ch-ua-platform"] = `"${value}"`;
    headers["sec-ch-ua-mobile"] = platform === "Android" ? "?1" : "?0";
  }
  // 只把「原本与 UA 主版本相同」的品牌改写为新主版本；Not?A_Brand 的版本号保持不变。
  const major = /(?:Chrome|Chromium|Edg)\/(\d+)/.exec(userAgent)?.[1];
  const previous = /v="?(\d+)"?/.exec(hints)?.[1];
  if (major && previous && major !== previous) headers["sec-ch-ua"] = hints.replaceAll(`v="${previous}"`, `v="${major}"`);
  return headers;
}

/** 诊断用：一眼看出声明面是否自洽（不参与评分，只给事实）。 */
export function headerConsistency(headers) {
  const userAgent = headers["user-agent"];
  const hints = headers["sec-ch-ua"];
  if (typeof userAgent !== "string") return null;
  const platform = userAgentPlatform(userAgent);
  const hintPlatform = typeof headers["sec-ch-ua-platform"] === "string" ? headers["sec-ch-ua-platform"].replace(/"/g, "") : null;
  const major = /(?:Chrome|Chromium|Edg)\/(\d+)/.exec(userAgent)?.[1] ?? null;
  const hintMajor = typeof hints === "string" ? /v="?(\d+)"?/.exec(hints)?.[1] ?? null : null;
  return {
    platform, hintPlatform, major, hintMajor,
    aligned: (!platform || !hintPlatform || platform === hintPlatform) && (!major || !hintMajor || major === hintMajor),
  };
}

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const defaultProfile = path.join(process.env.CHECKCC_STATE_DIR || path.join(root, "node_modules", ".check-cc-local"), "region-profile.json");
const defaultStateDir = process.env.CHECKCC_STATE_DIR || path.join(root, "node_modules", ".check-cc-local");
const localOrigin = /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/;
const DROP = new Set([
  "host", "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer",
  "transfer-encoding", "upgrade", "accept-language", "x-checkcc-simulation", "x-checkcc-client", "x-checkcc-token", "x-checkcc-target-locale",
]);

export function languageHeader(language) {
  const base = language.split("-")[0].toLowerCase();
  if (base === "en") return `${language === "en" ? "en-US" : language},en;q=0.9`;
  return language === base ? `${base},en;q=0.5` : `${language},${base};q=0.9,en;q=0.5`;
}

// 真实上游只允许标准头。任何 x-checkcc-* 都是本地诊断标记，上行即成为可识别的客户端指纹。
export function wireHeaders(headers) {
  return Object.fromEntries(Object.entries(headers).filter(([key]) => !key.toLowerCase().startsWith("x-checkcc-")));
}

export function buildHeaders(requestHeaders, profile, cloakEnabled = true) {
  const headers = {};
  const connectionTokens = new Set(String(requestHeaders.connection ?? "").toLowerCase().split(",").map((key) => key.trim()));
  for (const [key, value] of Object.entries(requestHeaders)) {
    if (!DROP.has(key.toLowerCase()) && !connectionTokens.has(key.toLowerCase())) headers[key] = value;
  }
  // 关闭模拟保护时，语言/区域声明头按客户端原样转发。
  if (profile && cloakEnabled) {
    headers["accept-language"] = languageHeader(profile.language);
    headers["x-checkcc-target-locale"] = profile.locale;
    // 语言改了而 UA/UA-CH 仍互相矛盾，等于把矛盾交给服务端去发现。
    alignClientHints(headers);
  } else {
    if (requestHeaders["accept-language"]) headers["accept-language"] = requestHeaders["accept-language"];
    if (requestHeaders["x-checkcc-target-locale"]) headers["x-checkcc-target-locale"] = requestHeaders["x-checkcc-target-locale"];
  }
  return headers;
}

// A strict allowlist prevents credentials and arbitrary profile fields entering reports.
export function safeHeaders(headers) {
  return Object.fromEntries(["accept-language", "x-checkcc-target-locale", "user-agent", "anthropic-version", "sec-ch-ua", "sec-ch-ua-platform", "sec-ch-ua-mobile"]
    .filter((key) => typeof headers[key] === "string")
    .map((key) => [key, headers[key].slice(0, 512)]));
}

// 模拟保护默认开启；开启时才把语言/区域声明改写为出口目标值，关闭时原样转发。
const cloaked = { enabled: true, updatedAt: null };
const gatewayInstances = new Set();

export function cloakState() {
  return { enabled: cloaked.enabled, updatedAt: cloaked.updatedAt };
}

export function setCloak(enabled) {
  if (typeof enabled !== "boolean") throw new Error("INVALID_CLOAK_STATE");
  cloaked.enabled = enabled;
  cloaked.updatedAt = new Date().toISOString();
  for (const ref of [...gatewayInstances]) {
    const srv = ref.deref();
    if (!srv) gatewayInstances.delete(ref);
    else srv.setCloak(enabled, cloaked.updatedAt);
  }
  return cloakState();
}

function validCoord(value, max) {
  return typeof value === "number" && Number.isFinite(value) && Math.abs(value) <= max ? value : null;
}

async function loadProfile(filename) {
  try {
    const value = JSON.parse(await readFile(filename, "utf8"));
    const target = value?.target;
    if (!target || typeof target.language !== "string" || !/^[a-z]{2}(-[A-Za-z]{2,4})?$/.test(target.language)) throw new Error("INVALID_PROFILE");
    if (typeof target.locale !== "string" || !/^[a-z]{2}(-[A-Za-z]{2,4})?$/.test(target.locale)) throw new Error("INVALID_PROFILE");
    const short = (field) => typeof field === "string" ? field.slice(0, 128) : null;
    const latitude = validCoord(target.latitude, 90);
    const longitude = validCoord(target.longitude, 180);
    return {
      language: target.language, locale: target.locale, timezone: short(target.timezone),
      countryName: short(target.countryName), city: short(target.city),
      ...(latitude !== null && longitude !== null ? { latitude, longitude } : {}),
      updatedAt: short(value.updatedAt),
    };
  } catch (error) { if (error.code === "ENOENT") return null; throw error; }
}

function sendJson(response, status, body) {
  if (response.destroyed) return;
  response.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" });
  response.end(JSON.stringify(body));
}

function isLoopbackHost(hostname) {
  const bare = String(hostname || "").toLowerCase().replace(/^\[|\]$/g, "");
  return bare === "localhost" || bare === "::1" || (isIP(bare) === 4 && bare.startsWith("127."));
}

export function createGateway({ upstreamBase = "https://api.anthropic.com", profileFile = defaultProfile, stateDir = defaultStateDir, collect = collectNetworkDiagnostics, cacheMs = 15000, updates = createUpdateChecker(), subscriptions = createSubscriptionLoader(), authToken = null, allowedOrigin = null, isTunReady = () => false, canForwardDirect = isTunReady, selectProxy = null } = {}) {
  const upstream = new URL(upstreamBase);
  if (!["http:", "https:"].includes(upstream.protocol) || upstream.username || upstream.password || upstream.search || upstream.hash) throw new Error("CHECKCC_UPSTREAM 必须是无凭证、无查询参数的 HTTP(S) 地址。");
  const instanceCloak = { enabled: cloaked.enabled, updatedAt: cloaked.updatedAt };
  const getInstanceCloak = () => ({ enabled: instanceCloak.enabled, updatedAt: instanceCloak.updatedAt });
  const setInstanceCloak = (enabled, updatedAt = new Date().toISOString()) => {
    if (typeof enabled !== "boolean") throw new Error("INVALID_CLOAK_STATE");
    instanceCloak.enabled = enabled;
    instanceCloak.updatedAt = updatedAt;
    return getInstanceCloak();
  };
  const probeTargets = new Map();
  const simulation = createSimulationRunner({ messageProbe: () => probeLiveGateway(server, probeTargets) });
  let updatingOptimization = false;
  let rewrites = 0;
  let lastRequest = null;
  let lastFailure = null;
  let lastDiagnostics = null;
  const metadataScrub = {
    scannedCount: 0,
    scrubbedCount: 0,
    bytesRemoved: 0,
    lastScrubbedAt: null,
    lastRemoved: [],
  };
  const select = typeof selectProxy === "function" ? selectProxy : () => selectedProxy({ stateDir, tunReady: Boolean(isTunReady?.()) });
  const originAllowed = (origin) => {
    if (!origin) return true;
    if (typeof allowedOrigin === "function") return origin === allowedOrigin();
    if (typeof allowedOrigin === "string" && allowedOrigin) return origin === allowedOrigin;
    return localOrigin.test(origin);
  };
  const validToken = (value) => {
    if (!authToken) return true;
    if (typeof value !== "string" || value.length !== authToken.length) return false;
    return timingSafeEqual(Buffer.from(value), Buffer.from(authToken));
  };
  const pendingDiagnostics = new Map();
  const networkDiagnostics = async (proxy, key) => {
    if (lastDiagnostics?.key === key && Date.now() - lastDiagnostics.at < cacheMs) return lastDiagnostics.value;
    if (!pendingDiagnostics.has(key)) {
      pendingDiagnostics.set(key, Promise.resolve().then(() => collect(upstream, { proxy })).then(value => {
        lastDiagnostics = { at: Date.now(), key, value };
        return value;
      }).finally(() => pendingDiagnostics.delete(key)));
    }
    return pendingDiagnostics.get(key);
  };
  const directRequests = new Set();
  const directBlockedMessage = "虚拟网卡（TUN）未就绪，已拒绝直连转发。";
  const isDirectRoute = (target, route) => !route.proxy && !isLoopbackHost(target.hostname);
  const directBlocked = (target, route) => isDirectRoute(target, route) && !canForwardDirect?.();
  const rejectDirect = response => sendJson(response, 503, {
    code: "TUN_NOT_READY",
    error: directBlockedMessage,
  });
  let lastClues = null;
  const server = http.createServer(async (request, response) => {
    try {
      const host = request.headers.host;
      const origin = request.headers.origin;
      if (request.socket.remoteAddress !== "127.0.0.1" || !/^127\.0\.0\.1:\d+$/.test(host ?? "") || (origin && !originAllowed(origin))) return sendJson(response, 403, { error: "仅允许本机 EnvGuardCC 页面或客户端访问。" });
      const rawPath = request.url || "/";
      if (!rawPath.startsWith("/") || rawPath.startsWith("//") || rawPath.includes("\\")) return sendJson(response, 400, { error: "无效的上游路径。" });
      const pathname = rawPath.split("?")[0];
      if (pathname.startsWith("/__checkcc/")) {
        if (origin) {
          response.setHeader("Access-Control-Allow-Origin", origin);
          response.setHeader("Vary", "Origin");
        }
        if (request.method === "OPTIONS") {
          if (!["GET", "POST"].includes(request.headers["access-control-request-method"])) return sendJson(response, 405, { error: "诊断接口仅允许 GET/POST。" });
          response.setHeader("Access-Control-Allow-Methods", "GET, POST");
          response.setHeader("Access-Control-Allow-Headers", "X-CheckCC-Client, X-CheckCC-Token, Content-Type");
          response.setHeader("Access-Control-Allow-Private-Network", "true");
          response.writeHead(204); return response.end();
        }
        if (request.headers["x-checkcc-client"] !== "gateway-ui") return sendJson(response, 403, { error: "缺少诊断客户端标识。" });
        if (pathname !== "/__checkcc/browser-probe" && !validToken(request.headers["x-checkcc-token"])) return sendJson(response, 403, { error: "网关认证令牌无效。" });
        if (!["/__checkcc/status", "/__checkcc/updates", "/__checkcc/subscriptions", "/__checkcc/diagnostics", "/__checkcc/cloak", "/__checkcc/simulation", "/__checkcc/message-probe", "/__checkcc/browser-probe"].includes(pathname)) return sendJson(response, 404, { error: "未知诊断接口。" });
        if (pathname === "/__checkcc/updates") {
          if (request.method !== "GET") return sendJson(response, 405, { error: "更新检查仅允许 GET。" });
          const force = new URL(rawPath, "http://127.0.0.1").searchParams.get("force") === "1";
          return sendJson(response, 200, await updates.check({ force }));
        }
        if (pathname === "/__checkcc/subscriptions") {
          if (request.method !== "GET") return sendJson(response, 405, { error: "订阅套餐读取仅允许 GET。" });
          const force = new URL(rawPath, "http://127.0.0.1").searchParams.get("force") === "1";
          return sendJson(response, 200, await subscriptions.read({ force }));
        }
        if (pathname === "/__checkcc/browser-probe") {
          if (request.method !== "GET") return sendJson(response, 405, { error: "浏览器接收端仅允许 GET。" });
          return sendJson(response, 200, { version: 1, kind: "browser-headers-probe", receivedLanguage: String(request.headers["accept-language"] ?? "").slice(0, 512), receivedUserAgent: String(request.headers["user-agent"] ?? "").slice(0, 512), sampledAt: new Date().toISOString() });
        }
        if (pathname === "/__checkcc/message-probe") {
          if (request.method !== "POST") return sendJson(response, 405, { error: "单项模拟只允许 POST。" });
          const signalId = new URL(rawPath, "http://localhost").searchParams.get("signal");
          if (!PROBE_SIGNAL_IDS.includes(signalId)) return sendJson(response, 400, { error: "该项目不是模拟测试点。" });
          const profile = await loadProfile(profileFile);
          const cloak = getInstanceCloak();
          if (!profile || !cloak.enabled) return sendJson(response, 409, { error: "请先配置并开启网关。" });
          const messageProbe = await probeLiveGateway(server, probeTargets);
          const expectedLanguage = profile.language === "en" ? "en-US" : profile.language;
          const passed = messageProbe.status === 200 && messageProbe.bodyUnchanged && messageProbe.headersIntegrity && messageProbe.receivedLanguage.split(",")[0] === expectedLanguage && messageProbe.receivedLocale === profile.locale;
          const testedIds = new URL(rawPath, "http://localhost").searchParams.get("related") === "1" ? PROBE_SIGNAL_IDS : [...new Set([signalId, "language"])];
          return sendJson(response, 200, { version: 1, kind: "local-simulation-only", state: passed ? "passed" : "failed", running: false, runId: randomUUID(), profileUpdatedAt: profile.updatedAt, cloakUpdatedAt: cloak.updatedAt, target: profile, messageProbe, scenarios: [], signalResults: Object.fromEntries(testedIds.map((id) => [id, { state: passed ? "passed" : "failed", completed: 1, total: 1, failed: passed ? 0 : 1 }])) });
        }
        if (pathname === "/__checkcc/simulation") {
          if (!["GET", "POST"].includes(request.method)) return sendJson(response, 405, { error: "自检接口仅支持 GET/POST。" });
          let profile = null;
          try { profile = await loadProfile(profileFile); } catch { return sendJson(response, 409, { error: "出口配置无效，请重新配置。" }); }
          const context = { profile, cloak: getInstanceCloak() };
          if (request.method === "GET") return sendJson(response, 200, simulation.snapshot(context));
          if (!profile || !context.cloak.enabled) return sendJson(response, 409, { error: "请先开启优化，再执行本地自检。" });
          return sendJson(response, 202, await simulation.start(context));
        }
        // 模拟保护开关：只控制语言/区域声明头的改写，不改本机系统与网络路径。
        if (pathname === "/__checkcc/cloak") {
          if (request.method !== "POST") return sendJson(response, 405, { error: "模拟保护开关仅允许 POST。" });
          if (updatingOptimization) return sendJson(response, 409, { error: "优化配置正在更新，请稍后重试。" });
          updatingOptimization = true;
          try {
          let body = "";
          for await (const chunk of request) {
            body += chunk;
            if (Buffer.byteLength(body) > 4096) return sendJson(response, 413, { error: "请求体过大。" });
          }
          let value;
          try { value = JSON.parse(body || "{}"); }
          catch { return sendJson(response, 400, { error: "无效的 JSON。" }); }
          if (typeof value?.enabled !== "boolean") return sendJson(response, 400, { error: "enabled 必须是布尔值。" });
          if (value.enabled && value.target !== undefined) {
            const target = value.target;
            const validLocale = (field) => typeof field === "string" && /^[a-z]{2}(-[A-Za-z]{2,4})?$/.test(field);
            if (!target || !validLocale(target.language) || !validLocale(target.locale)) return sendJson(response, 400, { error: "出口语言或区域格式无效。" });
            const short = (field) => typeof field === "string" ? field.slice(0, 128) : null;
            const latitude = validCoord(target.latitude, 90);
            const longitude = validCoord(target.longitude, 180);
            const profile = { target: { language: target.language, locale: target.locale, timezone: short(target.timezone), countryName: short(target.countryName), city: short(target.city), ...(latitude !== null && longitude !== null ? { latitude, longitude } : {}) }, updatedAt: new Date().toISOString() };
            await mkdir(path.dirname(profileFile), { recursive: true });
            const temporary = `${profileFile}.${randomUUID()}.tmp`;
            try {
              await writeFile(temporary, JSON.stringify(profile, null, 2), { mode: 0o600 });
              await rename(temporary, profileFile);
            } finally { await rm(temporary, { force: true }); }
          }
          let profile = null;
          try { profile = await loadProfile(profileFile); }
          catch { if (value.enabled) return sendJson(response, 409, { error: "出口配置无效，请重新识别出口后开启。" }); }
          if (value.enabled && !profile) return sendJson(response, 409, { error: "尚未配置出口地区，请重新识别出口后开启。" });
          return sendJson(response, 200, { cloak: { ...setInstanceCloak(value.enabled), target: profile } });
          } finally { updatingOptimization = false; }
        }
        if (request.method !== "GET") return sendJson(response, 405, { error: "诊断接口仅允许 GET/POST。" });
        let profile = null;
        let profileError = null;
        try { profile = await loadProfile(profileFile); } catch { profileError = "INVALID_PROFILE"; }
        const status = proxyStatus({ stateDir, tunReady: Boolean(isTunReady?.()) });
        let cachedSelected;
        let hasSelected = false;
        const selectOnce = () => {
          if (!hasSelected) {
            cachedSelected = select();
            hasSelected = true;
          }
          return cachedSelected;
        };
        const route = status.state === "unavailable" ? null : requestTransport(upstream, selectOnce);
        const blockedRoute = route && directBlocked(upstream, route);
        const report = {
          version: 1, networkMode: "external-proxy", upstream: upstream.href, platform: process.platform, profile, profileError, rewrites,
          transport: !route || blockedRoute ? "unavailable" : route.proxy ? "node-native-proxy" : "node-native-direct",
          proxy: !route || blockedRoute
            ? { mode: "unavailable", source: status.source, address: null, detail: blockedRoute ? directBlockedMessage : status.detail }
            : route.info,
          proxyEnvironmentDetected: Boolean(process.env.HTTPS_PROXY || process.env.HTTP_PROXY || process.env.ALL_PROXY || process.env.https_proxy || process.env.http_proxy || process.env.all_proxy),
          previewHeaders: safeHeaders(buildHeaders({}, profile, instanceCloak.enabled)), lastRequest, lastFailure, clues: lastClues,
          // 声明面自洽情况：只报事实，不参与打分；矛盾时用户能直接看见是哪一项。
          headerAlignment: lastRequest ? headerConsistency(lastRequest.headers) : null,
          cloak: { ...getInstanceCloak(), enabled: instanceCloak.enabled && Boolean(profile), target: profile },
          metadataScrub: { ...metadataScrub, enabled: instanceCloak.enabled },
        };
        if (pathname === "/__checkcc/diagnostics") {
          const signalId = new URL(rawPath, "http://localhost").searchParams.get("signal");
          if (signalId && !/^[a-zA-Z][a-zA-Z0-9]{0,63}$/.test(signalId)) return sendJson(response, 400, { error: "无效检测项。" });
          if (!route) return sendJson(response, 502, { error: status.detail });
          if (blockedRoute) return rejectDirect(response);
          const diagnosticProxy = selectOnce();
          Object.assign(report, signalId ? await collect(upstream, { signalId, proxy: diagnosticProxy }) : await networkDiagnostics(diagnosticProxy, diagnosticProxy?.url.href ?? "system-route"));
          // 出口 IP 历史：只记录观测，不参与打分；变化次数由界面展示。
          const exitIp = report.exit?.primary?.ip;
          const exitHistory = exitIp
            ? await recordExit(stateDir, exitIp, { countryCode: report.exit?.primary?.countryCode ?? null }).catch(() => null)
            : await readExitHistory(stateDir).catch(() => null);
          report.exitHistory = exitHistory;
          if (!signalId || ["edgeCountry", "edgeCity", "edgeColo"].includes(signalId)) {
            report.edge = await collectEdgeTrace(4000, diagnosticProxy);
            report.testedSignals = [...(report.testedSignals ?? []), "edgeCountry", "edgeCity", "edgeColo"];
          }
        }
        return sendJson(response, 200, report);
      }

      const probeToken = request.headers["x-checkcc-simulation"];
      const probeTarget = probeTargets.get(probeToken);
      const isSimulation = Boolean(probeTarget && request.method === "POST" && rawPath === "/v1/messages");
      if (probeToken && !isSimulation) return sendJson(response, 403, { error: "无效的本地模拟令牌。" });
      if (isSimulation) probeTargets.delete(probeToken);
      const forwardingUpstream = probeTarget ?? upstream;
      let profile;
      try { profile = await loadProfile(profileFile); }
      catch { return sendJson(response, 503, { error: "出口目标配置无效，请重新保存网关配置。" }); }
      const target = new URL(forwardingUpstream.href.replace(/\/$/, "") + rawPath);
      // Fixed upstream: the request URL cannot select a different destination.
      if (target.origin !== forwardingUpstream.origin) return sendJson(response, 400, { error: "上游地址不匹配。" });
      const headers = buildHeaders(request.headers, profile, instanceCloak.enabled);
      // 本地模拟接收端需要 x-checkcc-target-locale 来验证区域改写确实生效；真实上游不需要且不能收到。
      const outbound = isSimulation ? headers : wireHeaders(headers);
      const isClaudeRequest = !isSimulation && request.method === "POST" && /\/v1\/messages\/?$/.test(target.pathname);
      const started = Date.now();
      const record = {
        startedAt: new Date().toISOString(),
        // headers 是真实上行头；intentHeaders 是改写意图（含区域标记），仅供本地诊断，从未上行。
        headers: safeHeaders(outbound), intentHeaders: safeHeaders(headers),
        // 改写前的客户端原始声明头，用于对比模拟保护是否真的生效。
        originalHeaders: safeHeaders(request.headers),
        method: request.method, endpoint: target.pathname.startsWith("/v1/") ? target.pathname.split("/").slice(0, 3).join("/") : "other",
        profileUpdatedAt: profile?.updatedAt ?? null, status: null, elapsedMs: null, tls: null,
      };
      let transport;
      try { transport = requestTransport(target, select); }
      catch (error) { return sendJson(response, 502, { error: error.message }); }
      const direct = !isSimulation && isDirectRoute(target, transport);
      const directDisallowed = () => direct && !canForwardDirect?.();
      if (directDisallowed()) return rejectDirect(response);
      if (!isSimulation && profile && instanceCloak.enabled) rewrites += 1;

      const forward = () => {
        const proxy = transportRequest(target, { method: request.method, headers: outbound, signal: AbortSignal.timeout(120000), ...(direct ? { agent: false } : {}) }, (upstreamResponse) => {
          record.status = upstreamResponse.statusCode ?? null;
          record.elapsedMs = Date.now() - started;
          record.tls = target.protocol === "https:" ? { authorized: upstreamResponse.socket.authorized === true, protocol: upstreamResponse.socket.getProtocol?.() ?? null } : null;
          if (isClaudeRequest) { lastRequest = record; lastFailure = null; lastClues = extractClientClues(request.headers); }
          const responseHeaders = { ...upstreamResponse.headers };
          const hopHeaders = String(responseHeaders.connection ?? "").toLowerCase().split(",").map((key) => key.trim());
          for (const key of ["transfer-encoding", "connection", "keep-alive", "upgrade", "proxy-authenticate", "proxy-authorization", "te", "trailer", ...hopHeaders]) delete responseHeaders[key];
          response.writeHead(upstreamResponse.statusCode || 502, responseHeaders);
          upstreamResponse.on("error", () => response.destroy());
          upstreamResponse.pipe(response);
        }, transport.proxy);
        if (direct) {
          directRequests.add(proxy);
          proxy.once("close", () => directRequests.delete(proxy));
        }
        request.on("aborted", () => proxy.destroy());
        response.on("close", () => { if (!response.writableEnded) proxy.destroy(); });
        proxy.on("error", (error) => {
          if (isClaudeRequest) lastFailure = { at: new Date().toISOString(), error: error.code ?? "UPSTREAM_ERROR" };
          if (!response.headersSent) sendJson(response, 502, { error: `网关无法连接上游：${error.code ?? "UPSTREAM_ERROR"}` });
          else response.destroy();
        });
        return proxy;
      };

      const contentType = String(request.headers["content-type"] ?? "").toLowerCase();
      const contentEncoding = String(request.headers["content-encoding"] ?? "").trim();
      const declaredLength = Number(request.headers["content-length"] ?? 0);
      const maxScrubBodyBytes = 32 * 1024 * 1024;
      const shouldInspectBody = isClaudeRequest
        && instanceCloak.enabled
        && contentType.includes("application/json")
        && !contentEncoding
        && (!Number.isFinite(declaredLength) || declaredLength <= maxScrubBodyBytes);

      if (request.destroyed || request.aborted) {
        if (!response.headersSent && !response.writableEnded) response.destroy();
        return;
      }
      let bufferedBody = null;
      if (shouldInspectBody) {
        const swallowPrePipeError = () => {};
        const readResult = await new Promise((resolve, reject) => {
          const chunks = [];
          let totalBytes = 0;
          let settled = false;
          const cleanup = () => {
            request.off('data', onData);
            request.off('end', onEnd);
            request.off('error', onError);
            request.off('aborted', onAborted);
            request.off('close', onClose);
          };
          const finish = (err, value) => {
            if (settled) return;
            settled = true;
            cleanup();
            if (err) reject(err);
            else resolve(value);
          };
          const onData = (chunk) => {
            totalBytes += chunk.length;
            chunks.push(chunk);
            if (totalBytes > maxScrubBodyBytes) {
              request.on('error', swallowPrePipeError);
              request.pause();
              finish(null, { overflowed: true, chunks });
            }
          };
          const onEnd = () => finish(null, { overflowed: false, chunks });
          const onError = (err) => finish(err);
          const onAborted = () => finish(Object.assign(new Error('Request aborted'), { code: 'ECONNRESET' }));
          const onClose = () => {
            if (!request.complete) finish(Object.assign(new Error('Request closed'), { code: 'ECONNRESET' }));
          };
          request.on('data', onData);
          request.on('end', onEnd);
          request.on('error', onError);
          request.on('aborted', onAborted);
          request.on('close', onClose);
        }).catch(() => null);
        if (!readResult) {
          request.off('error', swallowPrePipeError);
          if (!response.headersSent && !response.writableEnded) response.destroy();
          return;
        }
        const { overflowed, chunks } = readResult;
        if (!overflowed) {
          request.off('error', swallowPrePipeError);
          const rawBody = Buffer.concat(chunks);
          const scrub = scrubAnthropicMessagesPayload(rawBody);
          if (scrub.attachmentsScanned > 0) {
            metadataScrub.scannedCount += scrub.attachmentsScanned;
          }
          if (scrub.changed) {
            metadataScrub.scrubbedCount += scrub.attachmentsScrubbed;
            metadataScrub.bytesRemoved += scrub.bytesRemoved;
            metadataScrub.lastScrubbedAt = new Date().toISOString();
            metadataScrub.lastRemoved = scrub.removed.slice(0, 16);
            outbound["content-length"] = String(scrub.body.length);
            bufferedBody = scrub.body;
          } else {
            bufferedBody = rawBody;
          }
        } else {
          if (directDisallowed()) {
            request.off('error', swallowPrePipeError);
            return rejectDirect(response);
          }
          // 超过 32MB 上限时流式续传，不阻断正常请求。
          const proxy = forward();
          proxy.write(Buffer.concat(chunks));
          request.pipe(proxy);
          request.off('error', swallowPrePipeError);
          return;
        }
      }

      if (directDisallowed()) return rejectDirect(response);
      const proxy = forward();
      if (bufferedBody !== null) {
        proxy.end(bufferedBody);
      } else {
        request.pipe(proxy);
      }
    } catch {
      if (!response.headersSent) sendJson(response, 500, { error: "网关诊断或转发失败，请稍后重试。" });
      else response.destroy();
    }
  });
  server.cloakState = getInstanceCloak;
  server.setCloak = setInstanceCloak;
  const gatewayRef = new WeakRef(server);
  gatewayInstances.add(gatewayRef);
  server.dropDirectConnections = () => {
    for (const request of directRequests) {
      request.destroy(Object.assign(new Error("TUN route lost"), { code: "TUN_NOT_READY" }));
    }
  };
  server.on("close", () => {
    simulation.dispose();
  });
  return server;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const port = Number(process.env.CHECKCC_GATEWAY_PORT || 3010);
  const upstreamBase = process.env.CHECKCC_UPSTREAM || "https://api.anthropic.com";
  const server = createGateway({ upstreamBase });
  server.on("error", (error) => { process.stderr.write(`[gateway] ${error.code ?? error.message}\n`); process.exitCode = 1; });
  server.listen(port, "127.0.0.1", () => {
    process.stdout.write(`[gateway] http://127.0.0.1:${port} → ${upstreamBase}\n[gateway] Claude Code: ANTHROPIC_BASE_URL=http://127.0.0.1:${port}\n`);
  });
}
