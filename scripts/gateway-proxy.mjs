import http from "node:http";
import https from "node:https";
import tls from "node:tls";
import net, { isIP } from "node:net";
import { execFileSync } from "node:child_process";
import { maskProxySettings, proxyAddress, readProxySettings } from './proxy-settings.mjs';
import { connectSocksProxy } from './socks-proxy.mjs';
import { readGatekeeperBackupSync } from './local-gatekeeper.mjs';
import { windowsSystemExecutable } from './windows-timezone.mjs';

export function parseMacProxy(output) {
  const fields = Object.fromEntries([...output.matchAll(/^\s*(\w+)\s*:\s*(.*?)\s*$/gm)].map(([, key, value]) => [key, value]));
  for (const protocol of ['HTTPS', 'HTTP']) {
    if (fields[protocol + 'Enable'] !== '1') continue;
    const host = fields[protocol + 'Proxy'], port = Number(fields[protocol + 'Port']);
    if (!host || !Number.isInteger(port) || port < 1 || port > 65535 || /[\s/@?#]/.test(host)) return { state: 'unsupported', detail: '系统静态代理地址或端口无效，请在代理软件中检查 HTTP/HTTPS 系统代理设置。' };
    return { state: 'configured', address: `http://${host.includes(':') && !host.startsWith('[') ? '[' + host + ']' : host}:${port}`, detail: '使用 macOS 静态代理。' };
  }
  if (fields.ProxyAutoConfigEnable === '1' || fields.ProxyAutoDiscoveryEnable === '1') return { state: 'unsupported', detail: '系统使用 PAC 或自动发现，当前自动连接暂不支持 PAC，请在代理软件中启用 HTTP/HTTPS 系统代理或 TUN。' };
  if (fields.SOCKSEnable === '1') {
    const host = fields.SOCKSProxy, port = Number(fields.SOCKSPort);
    if (host && Number.isInteger(port) && port > 0 && port <= 65535 && !/[\s/@?#]/.test(host)) return { state: 'configured', address: `socks5://${host.includes(':') && !host.startsWith('[') ? '[' + host + ']' : host}:${port}`, detail: '使用 macOS SOCKS5 系统代理。' };
    return { state: 'unsupported', detail: '系统 SOCKS5 代理地址或端口无效。' };
  }
  if (!output.includes('<dictionary>')) return { state: 'failed', detail: '无法识别 macOS 系统代理返回值。' };
  return { state: 'disabled', detail: '未启用静态系统代理；连接使用系统路由，可能由 TUN 接管。' };
}

const SYSTEM_PROXY_CACHE_TTL_MS = 4000;
let systemProxyCache = { checkedAt: 0, value: null };

function parseWindowsProxyServerValue(value) {
  if (!value || typeof value !== 'string') return null;
  const trimmed = value.trim();
  if (!trimmed) return null;
  // Recognize a full single proxy URL before checking '=' so credentials containing '=' are not split as protocol maps.
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed)) return trimmed;
  let address = trimmed;
  if (trimmed.includes('=')) {
    const protocols = {};
    for (const entry of trimmed.split(';')) {
      const idx = entry.indexOf('=');
      if (idx <= 0) continue;
      const key = entry.slice(0, idx).trim().toLowerCase();
      const val = entry.slice(idx + 1).trim();
      if (key && val) protocols[key] = val;
    }
    const socks = protocols.socks;
    address = protocols.https || protocols.http || (socks ? (/^[a-z][a-z0-9+.-]*:\/\//i.test(socks) ? socks : `socks5://${socks}`) : '');
  }
  if (!address) return null;
  // Windows 注册表 ProxyServer 常自带 http:// 前缀；重复添加会得到 http://http://... 并让后续解析失败。
  return /^[a-z][a-z0-9+.-]*:\/\//i.test(address) ? address : `http://${address}`;
}

function parseWindowsProxyOutput(output) {
  if (!/ProxyEnable\s+REG_DWORD\s+0x1\b/i.test(output)) return { state: 'disabled' };
  const value = output.match(/ProxyServer\s+REG_SZ\s+(.+)/i)?.[1].trim();
  const address = parseWindowsProxyServerValue(value);
  return address ? { state: 'configured', address } : { state: 'disabled' };
}

export function systemProxyStatus({ platform = process.platform, run = execFileSync } = {}) {
  const useCache = run === execFileSync && platform === process.platform;
  if (useCache && systemProxyCache.value && Date.now() - systemProxyCache.checkedAt < SYSTEM_PROXY_CACHE_TTL_MS) {
    return systemProxyCache.value;
  }
  let result;
  if (platform === 'darwin') {
    try { result = parseMacProxy(run('/usr/sbin/scutil', ['--proxy'], { encoding: 'utf8', timeout: 3000 })); }
    catch { result = { state: 'failed', detail: '读取 macOS 系统代理失败，请检查系统代理状态后重试。' }; }
  } else if (platform !== 'win32') {
    result = { state: 'disabled', detail: '使用显式代理或系统路由。' };
  } else {
    try {
      const key = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
      const regCmd = run === execFileSync ? windowsSystemExecutable('reg.exe') : 'reg';
      if (useCache) {
        // 生产路径单次 reg query 同时读取 ProxyEnable 和 ProxyServer，减少 50% 进程开销。
        const output = run(regCmd, ['query', key], { encoding: 'utf8', windowsHide: true, timeout: 2000 });
        result = parseWindowsProxyOutput(output);
      } else {
        const query = name => run(regCmd, ['query', key, '/v', name], { encoding: 'utf8', windowsHide: true, timeout: 2000 });
        if (!/ProxyEnable\s+REG_DWORD\s+0x1\b/i.test(query('ProxyEnable'))) {
          result = { state: 'disabled' };
        } else {
          result = parseWindowsProxyOutput(`ProxyEnable REG_DWORD 0x1\n${query('ProxyServer')}`);
        }
      }
    } catch {
      result = { state: 'disabled' };
    }
  }
  if (useCache) {
    systemProxyCache = { checkedAt: Date.now(), value: result };
  }
  return result;
}

export function systemProxy(options) {
  const status = systemProxyStatus(options);
  if (status.state === 'failed' || status.state === 'unsupported') throw new Error(status.detail);
  return status.address || null;
}

export function resolveProxy(env = process.env, providedSystemProxy) {
  if (env.CHECKCC_PROXY === 'direct') return null;
  const explicit = env.CHECKCC_PROXY || env.HTTPS_PROXY || env.https_proxy || env.HTTP_PROXY || env.http_proxy || env.ALL_PROXY || env.all_proxy;
  const raw = explicit || (providedSystemProxy === undefined ? systemProxy() : providedSystemProxy);
  if (!raw) return null;
  const url = new URL(raw.includes('://') ? raw : `http://${raw}`);
  if (!['http:', 'https:', 'socks5:'].includes(url.protocol) || !url.hostname) throw new Error('网关支持 HTTP、HTTPS 或 SOCKS5 代理地址。');
  if (!['', '/'].includes(url.pathname) || url.search || url.hash) throw new Error('代理地址不能包含路径、查询或片段。');
  return { url, source: explicit ? 'environment' : 'system' };
}

function unwrapGatekeeperProxy(raw, stateDir) {
  if (!raw || !stateDir) return raw;
  const backup = readGatekeeperBackupSync(stateDir);
  if (!backup?.gatekeeperAddress) return raw;
  try {
    const current = proxyAddress(new URL(raw.includes('://') ? raw : `http://${raw}`));
    if (current !== backup.gatekeeperAddress) return raw;
  } catch {
    return raw;
  }
  const orig = backup.original;
  if (!orig?.proxyEnable || !orig.proxyServer) return null;
  return parseWindowsProxyServerValue(orig.proxyServer);
}

export function selectedProxy({ env = process.env, providedSystemProxy, stateDir, tunReady = false } = {}) {
  if (env.CHECKCC_PROXY) return resolveProxy(env, providedSystemProxy);
  // 虚拟网卡（TUN）核验就绪时优先级高于系统代理与历史手动端口，直接走系统路由（TUN）。
  if (tunReady) return null;
  const resolvedStateDir = stateDir ?? env.CHECKCC_STATE_DIR;
  const settings = readProxySettings(resolvedStateDir);
  if (settings.mode === 'custom') return { url: new URL(settings.address), source: 'custom' };
  const liveSystem = providedSystemProxy === undefined ? systemProxy() : providedSystemProxy;
  const unwrapped = unwrapGatekeeperProxy(liveSystem, resolvedStateDir);
  return resolveProxy(env, unwrapped);
}

function defaultProbeLoopbackPort(host, port, timeoutMs = 300) {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (alive) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(alive);
    };
    const socket = net.connect({ host, port });
    socket.setTimeout(timeoutMs, () => finish(false));
    socket.once('connect', () => finish(true));
    socket.once('error', () => finish(false));
  });
}

function proxyPort(url) {
  if (url.port) return Number(url.port);
  if (url.protocol === 'https:') return 443;
  if (url.protocol === 'socks5:') return 1080;
  return 80;
}

const CLASH_TUN_PROXY_CACHE_TTL_MS = 3000;
let clashTunProxyCache = { checkedAt: 0, value: null };

async function defaultDiscoverClashTunProxy({ env } = {}) {
  const { discoverClashTunProxy } = await import('./clash-controller.mjs');
  return await discoverClashTunProxy({ env, includeAuthMetadata: true });
}

async function cachedDiscoverClashTunProxy(discoverFn, { env, bypassCache = false } = {}) {
  const useCache = discoverFn === defaultDiscoverClashTunProxy && env === process.env;
  if (useCache && !bypassCache && Date.now() - clashTunProxyCache.checkedAt < CLASH_TUN_PROXY_CACHE_TTL_MS) {
    return { value: clashTunProxyCache.value, fromCache: true };
  }
  const found = await discoverFn({ env }).catch(() => null);
  if (useCache) {
    clashTunProxyCache = { checkedAt: Date.now(), value: found };
  }
  return { value: found, fromCache: false };
}

function invalidateClashTunProxyCache() {
  clashTunProxyCache = { checkedAt: 0, value: null };
}

async function probeLoopbackCandidate(candidate, probePort) {
  if (!candidate?.url || !loopback(candidate.url.hostname)) return false;
  const host = candidate.url.hostname.replace(/^\[|\]$/g, '');
  const connectHost = host.toLowerCase() === 'localhost' ? '127.0.0.1' : host;
  return Boolean(await probePort(connectHost, proxyPort(candidate.url)));
}

/**
 * Resolve the proxy for the managed browser.
 *
 * When TUN is active, using `--no-proxy-server` forces Chromium to perform local
 * DNS / auto-DoH queries that frequently leak via Clash concurrent nameservers,
 * router LAN DNS, or domestic DoH upgrade. Preferring a verified live loopback
 * proxy (the active TUN Clash instance's verified unauthenticated port, or a
 * verified live loopback system proxy) lets Chromium delegate DNS strictly
 * through the proxy together with `--host-resolver-rules=MAP * ~NOTFOUND`,
 * while TUN + local guard still protect the transport layer.
 */
export async function selectBrowserProxy({
  env = process.env,
  providedSystemProxy,
  stateDir,
  tunReady = false,
  probePort = defaultProbeLoopbackPort,
  discoverTunProxy = defaultDiscoverClashTunProxy,
} = {}) {
  if (env.CHECKCC_PROXY) return resolveProxy(env, providedSystemProxy);
  if (!tunReady) {
    return selectedProxy({ env, providedSystemProxy, stateDir, tunReady: false });
  }
  const resolvedStateDir = stateDir ?? env.CHECKCC_STATE_DIR;

  // 1. Prefer the active TUN Clash instance's verified unauthenticated local port
  //    so the managed browser stays on the exact same exit as TUN and never hits 407.
  const excludedAuthPorts = new Set();
  let clashResult = await cachedDiscoverClashTunProxy(discoverTunProxy, { env });
  if (clashResult.value?.url) {
    if (await probeLoopbackCandidate(clashResult.value, probePort)) {
      return clashResult.value;
    }
    // Cached port died or switched within TTL: invalidate and re-discover once.
    if (clashResult.fromCache) {
      invalidateClashTunProxyCache();
      clashResult = await cachedDiscoverClashTunProxy(discoverTunProxy, { env, bypassCache: true });
      if (clashResult.value?.url && await probeLoopbackCandidate(clashResult.value, probePort)) {
        return clashResult.value;
      }
    }
  }
  if (clashResult.value?.authRequired && Array.isArray(clashResult.value.authPorts)) {
    for (const p of clashResult.value.authPorts) excludedAuthPorts.add(Number(p));
  }

  // 2. Fallback to the active loopback system proxy (same path as the user's regular browser),
  //    skipping ports known to require authentication on the active TUN Clash instance.
  try {
    const liveSystem = providedSystemProxy === undefined ? systemProxy() : providedSystemProxy;
    const unwrapped = unwrapGatekeeperProxy(liveSystem, resolvedStateDir);
    if (unwrapped) {
      const candidate = resolveProxy({}, unwrapped);
      if (candidate && loopback(candidate.url.hostname)) {
        const port = proxyPort(candidate.url);
        const hasInlineAuth = Boolean(candidate.url.username || candidate.url.password);
        if ((hasInlineAuth || !excludedAuthPorts.has(port)) && await probeLoopbackCandidate(candidate, probePort)) {
          return candidate;
        }
      }
    }
  } catch {
    // Ignore unreadable/unsupported system proxy in TUN mode; safely stay on TUN routing.
  }

  // 3. No verified loopback proxy port available: safely stay on TUN system routing.
  return null;
}

export function proxyStatus({ env = process.env, stateDir, tunReady = false } = {}) {
  let settings = { mode: 'auto' };
  try {
    const resolvedStateDir = stateDir ?? env.CHECKCC_STATE_DIR;
    settings = readProxySettings(resolvedStateDir);
    const selected = selectedProxy({ env, stateDir: resolvedStateDir, tunReady });
    return { settings: maskProxySettings(settings), state: selected ? 'configured' : 'system-route', source: selected?.source || (tunReady ? 'tun' : 'system'), address: selected ? proxyAddress(selected.url) : null, detail: selected?.source === 'custom' && !env.CHECKCC_PROXY ? '使用用户指定的自定义代理。' : selected ? '跟随当前系统代理设置。' : tunReady ? '优先使用虚拟网卡（TUN）路由。' : '使用系统路由。' };
  } catch (error) { return { settings: maskProxySettings(settings), state: 'unavailable', source: 'system', address: null, detail: error.message }; }
}

function loopback(hostname) {
  const bare = String(hostname || "").toLowerCase().replace(/^\[|\]$/g, "");
  return bare === "localhost" || bare === "::1" || (isIP(bare) === 4 && bare.startsWith("127."));
}

export function proxyInfo(url, proxyOverride) {
  const proxy = loopback(url.hostname) ? null : proxyOverride === undefined ? selectedProxy() : proxyOverride;
  return proxy ? { mode: proxy.url.protocol === 'socks5:' ? 'socks5' : 'http-connect', source: proxy.source, address: proxyAddress(proxy.url) } : { mode: "direct", source: "direct", address: null };
}

export function requestTransport(url, select = selectedProxy) {
  const proxy = loopback(url.hostname) ? null : select();
  return { proxy, info: proxyInfo(url, proxy) };
}

// CONNECT 始终把目标域名交给代理；HTTPS 仍校验目标证书，不降级 TLS。
export function proxyRequest(url, options, onResponse, proxyOverride) {
  const proxy = loopback(url.hostname) ? null : proxyOverride === undefined ? selectedProxy() : proxyOverride;
  const secure = url.protocol === "https:";
  const transport = secure ? https : http;
  if (!proxy) return transport.request(url, options, onResponse);
  const lifecycle = new AbortController();
  const originalAbort = () => lifecycle.abort();
  options.signal?.addEventListener("abort", originalAbort, { once: true });
  if (options.signal?.aborted) lifecycle.abort();
  const agent = new (secure ? https.Agent : http.Agent)({ keepAlive: false });
  agent.createConnection = (connectionOptions, callback) => {
    const port = url.port || (secure ? "443" : "80");
    const bareHost = url.hostname.replace(/^\[|\]$/g, "");
    const servername = isIP(bareHost) ? undefined : bareHost;
    const secureSocket = tunnel => {
      if (lifecycle.signal.aborted) {
        tunnel.destroy();
        callback(Object.assign(new Error('Proxy connection aborted'), { code: 'ABORT_ERR' }));
        return;
      }
      if (!secure) { callback(null, tunnel); return; }
      let tlsSettled = false;
      const socket = tls.connect({ ...connectionOptions, socket: tunnel, servername, rejectUnauthorized: true });
      const abort = () => socket.destroy(Object.assign(new Error('Proxy connection aborted'), { code: 'ABORT_ERR' }));
      lifecycle.signal.addEventListener('abort', abort, { once: true });
      const failed = error => {
        if (tlsSettled) return;
        tlsSettled = true;
        lifecycle.signal.removeEventListener('abort', abort);
        socket.destroy();
        tunnel.destroy();
        callback(error);
      };
      socket.once('error', failed);
      socket.once('secureConnect', () => {
        if (tlsSettled) return;
        tlsSettled = true;
        lifecycle.signal.removeEventListener('abort', abort);
        socket.off('error', failed);
        callback(null, socket);
      });
      if (lifecycle.signal.aborted) abort();
    };
    if (proxy.url.protocol === 'socks5:') {
      void connectSocksProxy(proxy, url.hostname, port, lifecycle.signal).then(secureSocket, callback);
      return;
    }
    const authority = `${url.hostname}:${port}`;
    const headers = { Host: authority };
    const decodeCred = (v) => { try { return decodeURIComponent(v || ''); } catch { return v || ''; } };
    if (proxy.url.username || proxy.url.password) headers["Proxy-Authorization"] = `Basic ${Buffer.from(`${decodeCred(proxy.url.username)}:${decodeCred(proxy.url.password)}`).toString("base64")}`;
    let socket;
    let settled = false;
    const finish = (error, connected) => {
      if (settled) return;
      settled = true;
      lifecycle.signal.removeEventListener("abort", abort);
      callback(error, connected);
    };
    const connect = (proxy.url.protocol === "https:" ? https : http).request({
      hostname: proxy.url.hostname.replace(/^\[|\]$/g, ""),
      port: Number(proxy.url.port || (proxy.url.protocol === "https:" ? 443 : 80)),
      method: "CONNECT",
      path: authority,
      headers,
      agent: false,
    });
    const abort = () => {
      const error = new Error("Proxy connection aborted");
      error.code = "ABORT_ERR";
      socket?.destroy();
      connect.destroy(error);
      finish(error);
    };
    connect.once("error", (error) => finish(error));
    lifecycle.signal.addEventListener("abort", abort, { once: true });
    if (lifecycle.signal.aborted) { abort(); return; }
    connect.setTimeout(5000, () => {
      const error = new Error("Proxy CONNECT timed out");
      error.code = "PROXY_CONNECT_TIMEOUT";
      connect.destroy(error);
    });
    connect.once("connect", (response, tunnel, head) => {
      socket = tunnel;
      if (settled) { tunnel.destroy(); return; }
      if (response.statusCode !== 200) {
        tunnel.destroy();
        const error = new Error(`Proxy CONNECT HTTP ${response.statusCode}`);
        error.code = "PROXY_CONNECT_FAILED";
        finish(error);
        return;
      }
      tunnel.setTimeout(0);
      if (head.length) tunnel.unshift(head);
      if (!secure) { finish(null, tunnel); return; }
      socket = tls.connect({ ...connectionOptions, socket: tunnel, servername, rejectUnauthorized: true });
      const onTlsError = (error) => {
        tunnel.destroy();
        finish(error);
      };
      socket.once("error", onTlsError);
      socket.once("secureConnect", () => {
        socket.off("error", onTlsError);
        finish(null, socket);
      });
    });
    connect.end();
  };
  const request = transport.request(url, { ...options, agent }, onResponse);
  const destroy = request.destroy.bind(request);
  request.destroy = (error) => {
    lifecycle.abort();
    return destroy(error);
  };
  request.once("close", () => {
    lifecycle.abort();
    agent.destroy();
    options.signal?.removeEventListener("abort", originalAbort);
  });
  return request;
}
