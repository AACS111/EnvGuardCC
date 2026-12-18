import { execFile } from 'node:child_process';
import dgram from 'node:dgram';
import os from 'node:os';
import { setTimeout as delay } from 'node:timers/promises';
import { promisify } from 'node:util';
import { windowsSystemExecutable } from './windows-timezone.mjs';

const runCommand = promisify(execFile);
export const PROBE_TARGETS = Object.freeze(['1.1.1.1', '208.67.222.222']);
export const TUN_PATTERN = /\b(?:wintun|u?tun\d*|mihomo|flclash|clash|sing-box|meta\s+tunnel)\b/i;
const UNREACHABLE_CODES = new Set(['ENETUNREACH', 'EHOSTUNREACH', 'EADDRNOTAVAIL', 'WSAENETUNREACH', 'WSAEHOSTUNREACH']);
const COMMAND_TIMEOUT_MS = 8000;
const ADAPTER_CACHE_TTL_MS = 60_000;
const DEFAULT_MAX_RETRIES = 2;
const DEFAULT_RETRY_DELAY_MS = 250;
const MAX_TIMEOUT_RETRY_BUDGET_MS = 12_000;
const DEFAULT_OFFLINE_CONFIRM_MS = 1500;
const DEFAULT_CLOCK_JUMP_THRESHOLD_MS = 4000;
const DEFAULT_WAKE_GRACE_MS = 15_000;

// Non-CIM adapter metadata lookup: avoids Get-NetAdapter/Find-NetRoute WMI startup overhead.
const adapterScript = String.raw`
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$items = [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | ForEach-Object {
  $ips = @($_.GetIPProperties().UnicastAddresses | ForEach-Object { $_.Address.IPAddressToString })
  @{ name = $_.Name; description = $_.Description; up = $_.OperationalStatus -eq 'Up'; ips = $ips }
}
ConvertTo-Json -InputObject @($items) -Compress
`;

function cleanText(value) {
  return String(value ?? '').replace(/\s+/g, ' ').trim();
}

function isTimeoutError(error) {
  return Boolean(
    error && (
      error.killed
      || error.signal === 'SIGTERM'
      || error.code === 'ETIMEDOUT'
      || error.name === 'TimeoutError'
    )
  );
}

function stripPowerShellClixml(value) {
  return cleanText(String(value ?? '').replace(/<Objs[\s\S]*?<\/Objs>/g, ' ').replace(/#<\s*CLIXML/g, ' '));
}

function formatTunError(error) {
  if (!error) return '未知错误';
  if (isTimeoutError(error)) {
    const custom = !error.cmd && cleanText(error.message);
    return custom ? `路由查询超时：${custom.slice(0, 160)}` : '路由查询命令执行超时';
  }
  if (error instanceof SyntaxError) {
    return `路由输出解析失败：${cleanText(error.message).slice(0, 160)}`;
  }
  const stderr = stripPowerShellClixml(error.stderr);
  let message = cleanText(error.message);
  if (error.cmd && message.startsWith(`Command failed: ${cleanText(error.cmd)}`)) {
    message = cleanText(message.slice(`Command failed: ${cleanText(error.cmd)}`.length));
  }
  const detail = (stderr || message).slice(0, 200);
  if (error.code !== undefined && error.code !== null) {
    return detail ? `命令失败（${error.code}）：${detail}` : `命令失败（${error.code}）`;
  }
  return detail || String(error);
}

function isTunAdapterNameOrDesc(adapter) {
  return Boolean(adapter) && TUN_PATTERN.test(`${adapter.name ?? ''} ${adapter.description ?? ''}`);
}

function isTunAdapter(adapter) {
  return adapter?.up === true && isTunAdapterNameOrDesc(adapter);
}

function ipv4ToInt(ip) {
  const parts = String(ip).split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return (((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0);
}

function maskPrefixLength(maskInt) {
  let bits = 0;
  let mask = maskInt >>> 0;
  while (mask & 0x80000000) {
    bits++;
    mask = (mask << 1) >>> 0;
  }
  return mask === 0 ? bits : -1;
}

function parseRoutePrintIpv4(output) {
  const routes = [];
  for (const line of String(output ?? '').split(/\r?\n/)) {
    const match = line.match(/^\s*(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(.+?)\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+)\s*$/);
    if (!match) continue;
    const dest = ipv4ToInt(match[1]);
    const mask = ipv4ToInt(match[2]);
    if (dest === null || mask === null) continue;
    const prefix = maskPrefixLength(mask);
    if (prefix < 0) continue;
    routes.push({ dest, mask, prefix, ifaceIp: match[4], metric: Number(match[5]) });
  }
  return routes;
}

function findBestRouteIp(routes, targetIp) {
  const target = ipv4ToInt(targetIp);
  if (target === null) return null;
  let best = null;
  for (const route of routes) {
    if (((target & route.mask) >>> 0) !== ((route.dest & route.mask) >>> 0)) continue;
    if (!best || route.prefix > best.prefix || (route.prefix === best.prefix && route.metric < best.metric)) {
      best = route;
    }
  }
  return best?.ifaceIp ?? null;
}

async function probeUdpRouteIp(remoteIp, { timeoutMs = 2000, createSocket = dgram.createSocket } = {}) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const socket = createSocket('udp4');
    const finish = (err, ip) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { socket.close(); } catch { /* ignore close race */ }
      if (err) reject(err);
      else resolve(ip);
    };
    const timer = setTimeout(() => {
      finish(Object.assign(new Error(`UDP 路由探测超时（${remoteIp}）`), { code: 'ETIMEDOUT' }));
    }, timeoutMs);
    timer.unref?.();
    socket.once('error', (err) => finish(err));
    try {
      socket.connect(53, remoteIp, () => {
        try {
          finish(null, socket.address().address);
        } catch (err) {
          finish(err);
        }
      });
    } catch (err) {
      finish(err);
    }
  });
}

async function readRouteIpsFromTable({ run, env, timeoutMs }) {
  const { stdout } = await run(
    windowsSystemExecutable('route.exe', env),
    ['print', '-4'],
    { windowsHide: true, encoding: 'latin1', timeout: timeoutMs, maxBuffer: 4 * 1024 * 1024 },
  );
  const routes = parseRoutePrintIpv4(stdout);
  if (!routes.length) throw new Error('route print 未返回有效 IPv4 路由条目');
  return PROBE_TARGETS.map((target) => findBestRouteIp(routes, target));
}

function activeIpv4Interfaces(interfaces) {
  const activeByIp = new Map();
  const internalIps = new Set();
  const pairs = [];
  for (const [name, entries] of Object.entries(interfaces ?? {})) {
    for (const entry of entries ?? []) {
      if (!entry || (entry.family !== 'IPv4' && entry.family !== 4) || !entry.address) continue;
      if (entry.internal) {
        internalIps.add(entry.address);
        continue;
      }
      if (!activeByIp.has(entry.address)) activeByIp.set(entry.address, { name, description: '', up: true });
      pairs.push(`${name}=${entry.address}`);
    }
  }
  pairs.sort();
  return { activeByIp, internalIps, signature: pairs.join('|') };
}

async function readAdapters({ run, env, timeoutMs }) {
  const { stdout } = await run(
    windowsSystemExecutable('WindowsPowerShell\\v1.0\\powershell.exe', env),
    ['-NoProfile', '-NonInteractive', '-Command', adapterScript],
    { windowsHide: true, encoding: 'utf8', timeout: timeoutMs },
  );
  const items = JSON.parse(String(stdout ?? '').trim().replace(/^\uFEFF/, ''));
  if (!Array.isArray(items)) throw new Error('网卡清单输出格式无效');
  const byIp = new Map();
  const byName = new Map();
  for (const item of items) {
    if (!item || typeof item !== 'object') continue;
    const adapter = { name: String(item.name ?? ''), description: String(item.description ?? ''), up: item.up === true };
    if (adapter.name && (!byName.has(adapter.name) || adapter.up)) byName.set(adapter.name, adapter);
    for (const ip of Array.isArray(item.ips) ? item.ips : []) {
      if (typeof ip === 'string' && ip && (!byIp.has(ip) || adapter.up)) byIp.set(ip, adapter);
    }
  }
  return { byIp, byName };
}

async function getAdapters({ signature, run, env, timeoutMs, adapterCache, now }) {
  if (adapterCache && adapterCache.signature === signature && (now() - adapterCache.updatedAt) < ADAPTER_CACHE_TTL_MS) {
    return { byIp: adapterCache.byIp, byName: adapterCache.byName };
  }
  const adapters = await readAdapters({ run, env, timeoutMs });
  if (adapterCache) {
    adapterCache.signature = signature;
    adapterCache.updatedAt = now();
    adapterCache.byIp = adapters.byIp;
    adapterCache.byName = adapters.byName;
  }
  return adapters;
}

/**
 * Verify that Windows IPv4 routes for public probes traverse an active TUN adapter.
 * Uses in-process UDP route binding + os.networkInterfaces() first (~1-20ms) and only
 * queries non-CIM NetworkInterface metadata or route.exe when needed.
 */
export async function readWindowsTunRoutes({
  env = process.env,
  run,
  probeRouteIp,
  listInterfaces,
  adapterCache = null,
  diagnostics = null,
  now = Date.now,
  timeoutMs = COMMAND_TIMEOUT_MS,
} = {}) {
  const exec = run ?? runCommand;
  // Support tests/callers injecting only a command runner returning [{ name, description, up }, ...].
  if (run && !probeRouteIp && !listInterfaces) {
    const { stdout } = await exec(
      windowsSystemExecutable('WindowsPowerShell\\v1.0\\powershell.exe', env),
      ['-NoProfile', '-NonInteractive', '-Command', adapterScript],
      { windowsHide: true, encoding: 'utf8', timeout: timeoutMs },
    );
    const routes = JSON.parse(String(stdout ?? '').trim().replace(/^\uFEFF/, ''));
    const ok = Array.isArray(routes) && routes.length === PROBE_TARGETS.length && routes.every(isTunAdapter);
    if (!ok && diagnostics) diagnostics.missingReason = 'route_fallback';
    return ok;
  }

  const probe = probeRouteIp ?? probeUdpRouteIp;
  let routeIps;
  try {
    routeIps = await Promise.all(PROBE_TARGETS.map((target) => probe(target)));
  } catch (error) {
    if (UNREACHABLE_CODES.has(error?.code)) {
      if (diagnostics) diagnostics.missingReason = 'network_offline';
      return false;
    }
    routeIps = await readRouteIpsFromTable({ run: exec, env, timeoutMs });
  }

  if (!Array.isArray(routeIps) || routeIps.length !== PROBE_TARGETS.length || routeIps.some((ip) => !ip || ip === '0.0.0.0')) {
    if (diagnostics) diagnostics.missingReason = 'network_offline';
    return false;
  }

  const { activeByIp, internalIps, signature } = activeIpv4Interfaces((listInterfaces ?? os.networkInterfaces)());
  if (routeIps.some((ip) => internalIps.has(ip))) {
    if (diagnostics) diagnostics.missingReason = 'route_fallback';
    return false;
  }

  const matched = routeIps.map((ip) => activeByIp.get(ip) ?? null);
  if (matched.every((iface) => iface && isTunAdapter(iface))) return true;

  // Fast-path on TUN drop: only short-circuit when routeIps fell back to a definitely
  // non-TUN physical adapter already cached (within TTL). Never short-circuit if a cached
  // TUN adapter was previously down (up: false) and is now reported up by os.networkInterfaces().
  if (adapterCache && (now() - adapterCache.updatedAt) < ADAPTER_CACHE_TTL_MS) {
    let anyKnownNonTun = false;
    for (let i = 0; i < routeIps.length; i++) {
      const ip = routeIps[i];
      const iface = matched[i];
      const cached = adapterCache.byIp?.get(ip) ?? (iface ? adapterCache.byName?.get(iface.name) : null);
      if (cached && (!iface || cached.name === iface.name) && !isTunAdapterNameOrDesc(cached)) {
        anyKnownNonTun = true;
        break;
      }
    }
    if (anyKnownNonTun) {
      if (diagnostics) diagnostics.missingReason = 'route_fallback';
      return false;
    }
  }

  const adapters = await getAdapters({ signature, run: exec, env, timeoutMs, adapterCache, now });
  const ready = routeIps.every((ip, index) => {
    const iface = matched[index];
    const adapter = adapters.byIp.get(ip) ?? (iface ? adapters.byName.get(iface.name) : null);
    if (!adapter) return false;
    return isTunAdapter(iface ? { ...adapter, up: adapter.up && iface.up } : adapter);
  });
  if (!ready && diagnostics) diagnostics.missingReason = 'route_fallback';
  return ready;
}

async function probeIpv6RouteIp(remoteIp = '2606:4700:4700::1111', { timeoutMs = 1500, createSocket = dgram.createSocket } = {}) {
  return new Promise((resolve) => {
    let settled = false;
    let socket;
    const finish = (ip) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { socket?.close(); } catch { /* ignore */ }
      resolve(ip);
    };
    const timer = setTimeout(() => finish(null), timeoutMs);
    timer.unref?.();
    try {
      socket = createSocket('udp6');
      socket.once('error', () => finish(null));
      socket.connect(53, remoteIp, () => {
        try { finish(socket.address().address); } catch { finish(null); }
      });
    } catch {
      finish(null);
    }
  });
}

function isGlobalUnicastIpv6(ip) {
  if (typeof ip !== 'string') return false;
  const clean = ip.trim().toLowerCase().split('%')[0];
  if (!clean || clean === '::' || clean === '::1') return false;
  // 2000::/3 starts with 2 or 3
  return /^[23][0-9a-f]{0,3}:/.test(clean);
}

export async function detectWindowsIpv6DirectRoute({
  probeIpv6 = probeIpv6RouteIp,
  listInterfaces = os.networkInterfaces,
  adapterCache = null,
} = {}) {
  const localIp = await probeIpv6();
  if (!isGlobalUnicastIpv6(localIp)) return { exposed: false, localIp: null, adapterName: null };
  const cleanLocal = localIp.toLowerCase().split('%')[0];
  const interfaces = listInterfaces() ?? {};
  for (const [name, entries] of Object.entries(interfaces)) {
    for (const entry of entries ?? []) {
      if (!entry || !entry.address) continue;
      if (entry.address.toLowerCase().split('%')[0] === cleanLocal) {
        const rawCached = adapterCache?.byIp?.get(entry.address.split('%')[0]) ?? adapterCache?.byName?.get(name) ?? null;
        const cached = rawCached && rawCached.name === name ? rawCached : null;
        const candidate = { name, description: cached?.description ?? '', up: true };
        if (isTunAdapter(candidate) || (cached && isTunAdapter(cached))) {
          return { exposed: false, localIp, adapterName: name };
        }
        return { exposed: true, localIp, adapterName: name };
      }
    }
  }
  return { exposed: true, localIp, adapterName: null };
}

function controllerUrl(env) {
  let url;
  try { url = new URL(env.CHECKCC_MIHOMO_CONTROLLER || 'http://127.0.0.1:9090'); } catch {}
  if (!url || !['http:', 'https:'].includes(url.protocol) || !['127.0.0.1', '[::1]'].includes(url.hostname)
    || url.username || url.password || url.pathname !== '/' || url.search || url.hash) {
    throw new Error('Mihomo 控制接口必须为本机回环地址。');
  }
  return url;
}

function hasKnownTunInterface(interfaces, adapterCache) {
  const { activeByIp } = activeIpv4Interfaces(interfaces);
  for (const [ip, iface] of activeByIp.entries()) {
    if (isTunAdapter(iface)) return true;
    const cached = adapterCache?.byIp?.get(ip);
    if (cached && isTunAdapter(cached)) return true;
  }
  return false;
}

function classifyFastRouteIps(routeIps, interfaces, adapterCache, now = Date.now) {
  if (!Array.isArray(routeIps) || routeIps.length !== PROBE_TARGETS.length || routeIps.some((ip) => !ip || ip === '0.0.0.0')) {
    return 'missing';
  }
  const { activeByIp, internalIps } = activeIpv4Interfaces(interfaces);
  if (routeIps.some((ip) => internalIps.has(ip))) return 'missing';
  const cacheFresh = Boolean(adapterCache && (now() - adapterCache.updatedAt) < ADAPTER_CACHE_TTL_MS);
  let needsMetadata = false;
  for (const ip of routeIps) {
    const iface = activeByIp.get(ip) ?? null;
    if (iface && isTunAdapter(iface)) continue;
    const cached = cacheFresh
      ? (adapterCache?.byIp?.get(ip) ?? (iface ? adapterCache?.byName?.get(iface.name) : null))
      : null;
    if (cached && (!iface || cached.name === iface.name)) {
      if (isTunAdapter(iface ? { ...cached, up: cached.up && iface.up } : cached)) continue;
      // If a TUN adapter was cached as down (up: false) but is now up in os.networkInterfaces(),
      // force a metadata refresh rather than locking state to 'missing'.
      if (isTunAdapterNameOrDesc(cached) && iface?.up === true) {
        needsMetadata = true;
        continue;
      }
      return 'missing';
    }
    needsMetadata = true;
  }
  return needsMetadata ? 'unknown' : 'ready';
}

export function createWindowsTun({
  env = process.env,
  readRoutes = readWindowsTunRoutes,
  probeRouteIp = probeUdpRouteIp,
  listInterfaces = os.networkInterfaces,
  run,
  request = fetch,
  wait = delay,
  now = Date.now,
  logger = console.error,
  maxRetries = DEFAULT_MAX_RETRIES,
  retryDelayMs = DEFAULT_RETRY_DELAY_MS,
  offlineConfirmMs = DEFAULT_OFFLINE_CONFIRM_MS,
  clockJumpThresholdMs = DEFAULT_CLOCK_JUMP_THRESHOLD_MS,
  wakeGraceMs = DEFAULT_WAKE_GRACE_MS,
} = {}) {
  let state = 'checking';
  let lastError = null;
  let missingReason = null;
  let wakeGraceUntil = 0;
  let offlineSince = null;
  let ipv6DirectRoute = null;
  let checking;
  let watchTimer = null;
  let watchGeneration = 0;
  let watchInFlight = false;
  const listeners = new Set();
  const adapterCache = { signature: null, updatedAt: 0, byIp: new Map(), byName: new Map() };
  const isInWakeTransition = () => now() < wakeGraceUntil;
  const status = () => ({
    state,
    ...(lastError ? { error: lastError } : {}),
    ...(state === 'missing' && missingReason ? { missingReason } : {}),
    ...(isInWakeTransition() ? { wakeTransition: true } : {}),
    ...(ipv6DirectRoute?.exposed ? { ipv6DirectRoute } : {}),
  });
  const usesCustomReadRoutes = readRoutes !== readWindowsTunRoutes;

  function notify(previousState, previousError, { force = false } = {}) {
    if (!force && state === previousState && lastError === previousError) return;
    const payload = { ...status(), previousState };
    for (const listener of [...listeners]) {
      try { listener(payload); } catch { /* listener errors must not break monitoring */ }
    }
  }

  function subscribe(listener) {
    if (typeof listener !== 'function') return () => {};
    listeners.add(listener);
    return () => { listeners.delete(listener); };
  }

  async function runReadRoutes(diagnostics) {
    if (usesCustomReadRoutes) return readRoutes({ env, adapterCache, diagnostics });
    return readRoutes({ env, adapterCache, diagnostics, now, probeRouteIp, listInterfaces, ...(run ? { run } : {}) });
  }

  async function probeWithRetries() {
    const startedAt = now();
    const previousState = state;
    const previousError = lastError;
    let failure;
    for (let attempt = 0; attempt <= maxRetries; attempt++) {
      try {
        const diagnostics = {};
        const ready = await runReadRoutes(diagnostics);
        lastError = null;
        state = ready ? 'ready' : 'missing';
        if (ready) {
          missingReason = null;
          offlineSince = null;
        } else {
          missingReason = diagnostics.missingReason || 'route_fallback';
        }
        if (ready && !usesCustomReadRoutes) {
          ipv6DirectRoute = await detectWindowsIpv6DirectRoute({ listInterfaces, adapterCache }).catch(() => null);
        } else {
          ipv6DirectRoute = null;
        }
        notify(previousState, previousError);
        return status();
      } catch (error) {
        failure = error;
        const detail = formatTunError(error);
        const elapsed = now() - startedAt;
        const canRetry = attempt < maxRetries && !(isTimeoutError(error) && elapsed >= MAX_TIMEOUT_RETRY_BUDGET_MS);
        logger(`[windows-tun] 虚拟网卡路由校验失败（第 ${attempt + 1}/${maxRetries + 1} 次）：${detail}`);
        if (!canRetry) break;
        await wait(retryDelayMs * (attempt + 1));
      }
    }
    lastError = formatTunError(failure);
    state = 'error';
    missingReason = null;
    notify(previousState, previousError);
    return status();
  }

  function refresh() {
    if (!checking) {
      checking = Promise.resolve().then(probeWithRetries).finally(() => { checking = undefined; });
    }
    return checking;
  }

  async function handlePureOfflineTick() {
    // 系统全网无路由（ENETUNREACH / 0.0.0.0）时不存在物理网卡直连泄露通道；
    // 息屏、Modern Standby 或 Wi-Fi 重连瞬间可能出现数百毫秒空窗，短确认后再转 missing。
    if (state === 'ready' && offlineConfirmMs > 0) {
      const currentMs = now();
      if (offlineSince === null) {
        offlineSince = currentMs;
        return;
      }
      if ((currentMs - offlineSince) < offlineConfirmMs) {
        return;
      }
    }
    if (state !== 'missing') await refresh();
  }

  async function watchTick() {
    if (watchInFlight || checking) return;
    watchInFlight = true;
    try {
      if (usesCustomReadRoutes) {
        await refresh();
        return;
      }
      const interfaces = listInterfaces();
      let routeIps;
      try {
        routeIps = await Promise.all(PROBE_TARGETS.map((target) => probeRouteIp(target)));
      } catch (error) {
        if (UNREACHABLE_CODES.has(error?.code)) {
          await handlePureOfflineTick();
          return;
        }
        // 严格防误杀：网络延迟抖动或单次探测超时，且 TUN 网卡仍在 Up 时不触发断网阻断
        if (state === 'ready' && hasKnownTunInterface(interfaces, adapterCache)) {
          return;
        }
        await refresh();
        return;
      }
      if (!Array.isArray(routeIps) || routeIps.length !== PROBE_TARGETS.length || routeIps.some((ip) => !ip || ip === '0.0.0.0')) {
        await handlePureOfflineTick();
        return;
      }
      offlineSince = null;
      const fast = classifyFastRouteIps(routeIps, interfaces, adapterCache, now);
      if (fast === 'ready') {
        if (state !== 'ready') await refresh();
        return;
      }
      if (fast === 'missing' && state !== 'missing') {
        await refresh();
        return;
      }
      if (fast === 'unknown') {
        await refresh();
      }
    } catch {
      // 监听轮次异常不中断后台监测
    } finally {
      watchInFlight = false;
    }
  }

  function startWatch({ intervalMs = 250, onStateChange } = {}) {
    stopWatch();
    const generation = ++watchGeneration;
    const unsubscribe = typeof onStateChange === 'function' ? subscribe(onStateChange) : null;
    const baseMs = Number.isFinite(intervalMs) && intervalMs >= 10 ? intervalMs : 250;
    const idleMs = baseMs >= 200 ? Math.max(baseMs, 350) : baseMs;
    let lastObservedState = state;
    let stableTicks = 0;
    const scheduleNext = () => {
      if (generation !== watchGeneration) return;
      const delayMs = stableTicks >= 8 ? idleMs : baseMs;
      const scheduledAt = now();
      watchTimer = setTimeout(async () => {
        if (generation !== watchGeneration) return;
        const tickNow = now();
        // 检测系统休眠 / Modern Standby 导致的事件循环冻结跳跃，即使未收到系统电源广播也能识别唤醒过渡期。
        if ((tickNow - scheduledAt) >= Math.max(delayMs + clockJumpThresholdMs, 5000)) {
          wakeGraceUntil = Math.max(wakeGraceUntil, tickNow + wakeGraceMs);
        }
        await watchTick();
        if (generation !== watchGeneration) return;
        if (state === lastObservedState) {
          stableTicks = Math.min(stableTicks + 1, 16);
        } else {
          lastObservedState = state;
          stableTicks = 0;
        }
        scheduleNext();
      }, delayMs);
      watchTimer.unref?.();
    };
    scheduleNext();
    return () => {
      unsubscribe?.();
      if (generation === watchGeneration) stopWatch();
    };
  }

  function stopWatch() {
    watchGeneration++;
    if (watchTimer) {
      clearTimeout(watchTimer);
      watchTimer = null;
    }
  }

  async function enable() {
    const current = await refresh();
    if (current.state === 'ready') return current;
    if (current.state === 'error') {
      throw new Error(`无法确认 Windows 虚拟网卡路由（${current.error || '路由校验失败'}），请检查系统网络状态或在代理客户端确认虚拟网卡已开启后重试。`);
    }
    const controller = controllerUrl(env);
    const headers = env.CHECKCC_MIHOMO_SECRET ? { Authorization: `Bearer ${env.CHECKCC_MIHOMO_SECRET}` } : {};
    async function call(path, method, body) {
      let response;
      try {
        response = await request(new URL(path, controller), {
          method, headers: { ...headers, ...(body ? { 'Content-Type': 'application/json' } : {}) },
          body: body && JSON.stringify(body), signal: AbortSignal.timeout(2500), redirect: 'error',
        });
      } catch (error) {
        logger(`[windows-tun] 连接本机控制接口失败（${controller.origin}${path}）：${formatTunError(error)}`);
        throw new Error(
          `无法连接代理本机控制接口（${controller.origin}）。若使用 FlClash、Clash Verge 或 sing-box 等默认未开启 9090 控制端口的客户端，请直接在代理客户端中开启「虚拟网卡 / TUN」并启用「自动路由」；若需一键开启，请先在客户端开启本机外部控制接口（可用 CHECKCC_MIHOMO_CONTROLLER / CHECKCC_MIHOMO_SECRET 配置）。`
        );
      }
      if (!response.ok) throw new Error(`Mihomo 控制接口（${controller.origin}）返回 HTTP ${response.status}，请检查接口密钥和代理客户端权限。`);
      return response;
    }
    const version = await (await call('/version', 'GET')).json().catch(() => null);
    if (version?.meta !== true || typeof version.version !== 'string') throw new Error(`本机接口（${controller.origin}）未识别为 Mihomo，请在代理客户端手动开启虚拟网卡并启用自动路由。`);
    await call('/configs', 'PATCH', { tun: { enable: true } });
    for (let attempt = 0; attempt < 3; attempt++) {
      if ((await refresh()).state === 'ready') return status();
      if (attempt < 2) await wait(400);
    }
    throw new Error('Windows 路由仍未确认由虚拟网卡接管，请检查代理客户端的管理员权限和自动路由设置。');
  }

  return { status, refresh, enable, subscribe, startWatch, stopWatch };
}
