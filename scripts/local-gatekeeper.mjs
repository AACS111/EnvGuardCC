// 本机回环域名门卫（纯 127.0.0.1 -> 上游代理 透明转发 + Claude 域名拦截）：
// 不包含任何翻墙协议、加密内核或大陆分流规则，仅用于在未开启 EnvGuardCC 保护时
// 拦截普通浏览器、Claude 桌面端与 Claude Code 对 Claude 域名的访问；其他网站原样透传。

import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import { execFileSync, spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { mkdir, rename, rm, writeFile } from 'node:fs/promises';
import { randomUUID } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { connectSocksProxy } from './socks-proxy.mjs';
import { restoreFromBackupFile } from './gatekeeper-watchdog.mjs';
import { DEFAULT_GUARD_SITES, readGuardSitesSync, resolveGuardSuffixes } from './guard-sites.mjs';
import { windowsSystemExecutable } from './windows-timezone.mjs';

const WIN_INET_KEY = 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings';
const WATCHDOG_SCRIPT = fileURLToPath(new URL('./gatekeeper-watchdog.mjs', import.meta.url));

export const DEFAULT_GATEKEEPER_PORT = 17839;
export const DEFAULT_DRIFT_CHECK_INTERVAL_MS = 15000;

export const GATEKEEPER_BLOCK_SUFFIXES = Object.freeze(resolveGuardSuffixes(DEFAULT_GUARD_SITES));

export function backupPathFor(stateDir) {
  return path.join(stateDir, 'gatekeeper-backup.json');
}

export function isBlockedHost(hostname, suffixes = GATEKEEPER_BLOCK_SUFFIXES) {
  if (!hostname || typeof hostname !== 'string') return false;
  const host = hostname.trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  return suffixes.some((suffix) => host === suffix || host.endsWith(`.${suffix}`));
}

export function readGatekeeperBackupSync(stateDir) {
  try {
    const raw = JSON.parse(readFileSync(backupPathFor(stateDir), 'utf8'));
    return raw && typeof raw === 'object' ? raw : null;
  } catch {
    return null;
  }
}

export function readWindowsSystemProxySnapshot({ run = execFileSync } = {}) {
  const regCmd = run === execFileSync ? windowsSystemExecutable('reg.exe') : 'reg';
  const query = (name) => run(regCmd, ['query', WIN_INET_KEY, '/v', name], { encoding: 'utf8', windowsHide: true, timeout: 3000 });
  let proxyEnable = false;
  let proxyServer = null;
  try {
    proxyEnable = /ProxyEnable\s+REG_DWORD\s+0x1\b/i.test(query('ProxyEnable'));
  } catch {
    proxyEnable = false;
  }
  try {
    proxyServer = query('ProxyServer').match(/ProxyServer\s+REG_SZ\s+(.+)/i)?.[1]?.trim() || null;
  } catch {
    proxyServer = null;
  }
  return { proxyEnable, proxyServer };
}

function setWindowsSystemProxy(hostPort, { run = execFileSync } = {}) {
  const regCmd = run === execFileSync ? windowsSystemExecutable('reg.exe') : 'reg';
  const psCmd = run === execFileSync ? windowsSystemExecutable('WindowsPowerShell\\v1.0\\powershell.exe') : 'powershell.exe';
  run(regCmd, ['add', WIN_INET_KEY, '/v', 'ProxyEnable', '/t', 'REG_DWORD', '/d', '1', '/f'], { windowsHide: true, timeout: 5000 });
  run(regCmd, ['add', WIN_INET_KEY, '/v', 'ProxyServer', '/t', 'REG_SZ', '/d', hostPort, '/f'], { windowsHide: true, timeout: 5000 });
  const psScript = [
    '$sig = \'[DllImport("wininet.dll", SetLastError=true)] public static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);\';',
    '$t = Add-Type -MemberDefinition $sig -Name WinInetRefresh -Namespace EnvGuard -PassThru;',
    '[void]$t::InternetSetOption([IntPtr]::Zero, 39, [IntPtr]::Zero, 0);',
    '[void]$t::InternetSetOption([IntPtr]::Zero, 37, [IntPtr]::Zero, 0);',
  ].join(' ');
  try {
    run(psCmd, ['-NoProfile', '-NonInteractive', '-Command', psScript], { windowsHide: true, timeout: 8000 });
  } catch {
    // 忽略刷新提示失败
  }
}

function parseAuthority(authority) {
  if (!authority || typeof authority !== 'string') return null;
  const trimmed = authority.trim();
  if (trimmed.startsWith('[')) {
    const end = trimmed.indexOf(']');
    if (end < 0) return null;
    const host = trimmed.slice(1, end);
    const port = Number(trimmed.slice(end + 2) || '443');
    return host && Number.isInteger(port) && port > 0 && port <= 65535 ? { host, port } : null;
  }
  const colon = trimmed.lastIndexOf(':');
  const host = colon > 0 ? trimmed.slice(0, colon) : trimmed;
  const port = Number(colon > 0 ? trimmed.slice(colon + 1) : '443');
  return host && Number.isInteger(port) && port > 0 && port <= 65535 ? { host, port } : null;
}

export function parseLoopbackProxyTarget(proxyServer) {
  if (!proxyServer || typeof proxyServer !== 'string') return null;
  const raw = proxyServer.trim();
  if (!raw) return null;
  let candidate = raw;
  if (raw.includes('=')) {
    const map = {};
    for (const part of raw.split(';')) {
      const idx = part.indexOf('=');
      if (idx <= 0) continue;
      const key = part.slice(0, idx).trim().toLowerCase();
      const value = part.slice(idx + 1).trim();
      if (key && value) map[key] = value;
    }
    candidate = map.https || map.http || map.socks || '';
  }
  if (!candidate) return null;
  try {
    const url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(candidate) ? candidate : `http://${candidate}`);
    const host = url.hostname.toLowerCase();
    const port = Number(url.port);
    if (!Number.isInteger(port) || port <= 0 || port > 65535) return null;
    if (host === '127.0.0.1' || host === 'localhost' || host === '::1' || host === '[::1]') {
      return { host: host === 'localhost' ? '127.0.0.1' : host.replace(/^\[|\]$/g, ''), port, raw };
    }
    return null;
  } catch {
    return null;
  }
}

export function isLoopbackPortAlive(host, port, timeoutMs = 500) {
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

function safeDecodeUriComponent(value) {
  try { return decodeURIComponent(value || ''); } catch { return value || ''; }
}

function parseIpv6Bytes(rawHost) {
  const host = String(rawHost || '').trim().toLowerCase().replace(/^\[|\]$/g, '').split('%')[0];
  if (!host.includes(':')) return null;
  const halves = host.split('::');
  if (halves.length > 2) return null;
  const parseSide = (part) => {
    if (!part) return [];
    const tokens = part.split(':');
    const words = [];
    for (let i = 0; i < tokens.length; i++) {
      const token = tokens[i];
      if (!token) return null;
      if (token.includes('.')) {
        if (i !== tokens.length - 1) return null;
        const octets = token.split('.');
        if (octets.length !== 4 || octets.some((o) => !/^\d{1,3}$/.test(o) || Number(o) > 255)) return null;
        words.push((Number(octets[0]) << 8) | Number(octets[1]), (Number(octets[2]) << 8) | Number(octets[3]));
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(token)) return null;
        words.push(Number.parseInt(token, 16));
      }
    }
    return words;
  };
  const left = parseSide(halves[0]);
  if (!left) return null;
  let words;
  if (halves.length === 1) {
    if (left.length !== 8) return null;
    words = left;
  } else {
    const right = parseSide(halves[1]);
    if (!right) return null;
    const fill = 8 - (left.length + right.length);
    if (fill < 1) return null;
    words = [...left, ...Array(fill).fill(0), ...right];
  }
  const bytes = new Uint8Array(16);
  for (let i = 0; i < 8; i++) {
    bytes[i * 2] = (words[i] >> 8) & 0xff;
    bytes[i * 2 + 1] = words[i] & 0xff;
  }
  return bytes;
}

function connectViaHttpProxy(proxyUrl, targetHost, targetPort, signal) {
  if (signal?.aborted) {
    return Promise.reject(Object.assign(new Error('Upstream proxy CONNECT aborted'), { code: 'ABORT_ERR' }));
  }
  return new Promise((resolve, reject) => {
    let settled = false;
    const formattedHost = net.isIPv6(targetHost) && !targetHost.startsWith('[') ? `[${targetHost}]` : targetHost;
    const authority = `${formattedHost}:${targetPort}`;
    const headers = { Host: authority };
    if (proxyUrl.username || proxyUrl.password) {
      headers['Proxy-Authorization'] = `Basic ${Buffer.from(`${safeDecodeUriComponent(proxyUrl.username)}:${safeDecodeUriComponent(proxyUrl.password)}`).toString('base64')}`;
    }
    const transport = proxyUrl.protocol === 'https:' ? https : http;
    const req = transport.request({
      host: proxyUrl.hostname.replace(/^\[|\]$/g, ''),
      port: Number(proxyUrl.port) || (proxyUrl.protocol === 'https:' ? 443 : 80),
      method: 'CONNECT',
      path: authority,
      headers,
      agent: false,
    });
    const cleanup = () => {
      signal?.removeEventListener('abort', onAbort);
    };
    const fail = (error) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(error);
    };
    const onAbort = () => {
      const error = Object.assign(new Error('Upstream proxy CONNECT aborted'), { code: 'ABORT_ERR' });
      req.destroy(error);
      fail(error);
    };
    req.setTimeout(10000, () => req.destroy(new Error('Upstream proxy CONNECT timed out')));
    req.once('error', fail);
    signal?.addEventListener('abort', onAbort, { once: true });
    if (signal?.aborted) {
      onAbort();
      return;
    }
    req.once('response', (res) => {
      res.resume();
      fail(new Error(`Upstream proxy CONNECT HTTP ${res.statusCode}`));
    });
    req.once('connect', (res, socket, head) => {
      if (settled) {
        socket.destroy();
        return;
      }
      if (res.statusCode !== 200) {
        socket.destroy();
        fail(new Error(`Upstream proxy CONNECT HTTP ${res.statusCode}`));
        return;
      }
      settled = true;
      cleanup();
      socket.setTimeout(0);
      socket.on('error', () => {
        socket.destroy();
      });
      resolve({ socket, head });
    });
    req.end();
  });
}

function connectDirect(targetHost, targetPort, signal) {
  if (signal?.aborted) {
    return Promise.reject(Object.assign(new Error('Direct connect aborted'), { code: 'ABORT_ERR' }));
  }
  return new Promise((resolve, reject) => {
    let settled = false;
    const socket = net.connect({ host: targetHost, port: targetPort });
    const cleanup = () => {
      signal?.removeEventListener('abort', onAbort);
    };
    const fail = (error) => {
      if (settled) return;
      settled = true;
      cleanup();
      socket.destroy();
      reject(error);
    };
    const onAbort = () => fail(Object.assign(new Error('Direct connect aborted'), { code: 'ABORT_ERR' }));
    socket.setTimeout(10000, () => socket.destroy(new Error('Direct connect timed out')));
    socket.once('error', fail);
    signal?.addEventListener('abort', onAbort, { once: true });
    if (signal?.aborted) {
      onAbort();
      return;
    }
    socket.once('connect', () => {
      if (settled) {
        socket.destroy();
        return;
      }
      settled = true;
      cleanup();
      socket.setTimeout(0);
      resolve({ socket, head: Buffer.alloc(0) });
    });
  });
}

export function createLocalGatekeeper({
  stateDir,
  resolveUpstream,
  resolveSuffixes = () => resolveGuardSuffixes(readGuardSitesSync(stateDir)),
  platform = process.platform,
  takeoverSystemProxy = platform === 'win32',
  preferredPort = DEFAULT_GATEKEEPER_PORT,
  driftCheckIntervalMs = DEFAULT_DRIFT_CHECK_INTERVAL_MS,
  probeLoopbackPort = isLoopbackPortAlive,
  onDriftRepair = null,
  onBlocked = null,
  run = execFileSync,
  spawnImpl = spawn,
} = {}) {
  const backupFile = backupPathFor(stateDir);
  let server = null;
  let stopping = null;
  const tunnels = new Map();
  const requests = new Map();
  let listenPort = null;
  let blocked = true;
  let watchdog = null;
  let systemProxyActive = false;
  let driftTimer = null;
  let driftChecking = false;
  let lastDriftRepair = null;

  const isLoopbackTargetHost = (rawHost) => {
    const host = String(rawHost || '').trim().toLowerCase().replace(/^\[|\]$/g, '').split('%')[0].replace(/\.+$/, '');
    if (!host) return true;
    if (host === 'localhost' || host.endsWith('.localhost')) return true;
    if (net.isIP(host) === 4 && (host.startsWith('127.') || host.startsWith('0.'))) return true;
    const v6 = parseIpv6Bytes(host);
    if (!v6) return false;
    const prefixZero10 = v6.slice(0, 10).every((b) => b === 0);
    if (!prefixZero10) return false;
    if (v6[10] === 0 && v6[11] === 0) {
      if (v6[12] === 0 && v6[13] === 0 && v6[14] === 0 && (v6[15] === 0 || v6[15] === 1)) return true;
      return v6[12] === 127 || v6[12] === 0;
    }
    if (v6[10] === 0xff && v6[11] === 0xff) {
      return v6[12] === 127 || v6[12] === 0;
    }
    return false;
  };

  const isSelfTarget = (rawHost, rawPort) => {
    if (!listenPort) return false;
    return Number(rawPort) === listenPort && isLoopbackTargetHost(rawHost);
  };

  const isSelfProxy = (proxyUrl) => {
    if (!proxyUrl || !listenPort) return false;
    const port = Number(proxyUrl.port || (proxyUrl.protocol === 'https:' ? 443 : 80));
    return isSelfTarget(proxyUrl.hostname, port);
  };

  const getUpstream = () => {
    try {
      const upstream = resolveUpstream?.();
      if (upstream?.url && !isSelfProxy(upstream.url)) return { ok: true, upstream };
      return { ok: true, upstream: null };
    } catch (error) {
      return { ok: false, upstream: null, error };
    }
  };

  function startWatchdog() {
    if (watchdog || !stateDir) return;
    try {
      const child = spawnImpl(process.execPath, [WATCHDOG_SCRIPT, '--backup', backupFile], {
        detached: true,
        stdio: ['pipe', 'ignore', 'ignore'],
        windowsHide: true,
      });
      child.on('error', () => {
        if (watchdog === child) watchdog = null;
      });
      child.stdin?.on('error', () => {});
      child.unref();
      child.once('exit', () => {
        if (watchdog === child) watchdog = null;
      });
      watchdog = child;
    } catch {
      watchdog = null;
    }
  }

  function stopWatchdog() {
    const child = watchdog;
    watchdog = null;
    if (!child) return;
    try {
      child.stdin?.end();
    } catch {
      // 忽略管道关闭异常
    }
  }

  async function saveBackupAtomic(data) {
    await mkdir(stateDir, { recursive: true });
    const tmp = `${backupFile}.${randomUUID()}.tmp`;
    try {
      await writeFile(tmp, JSON.stringify(data, null, 2), { mode: 0o600 });
      await rename(tmp, backupFile);
    } finally {
      await rm(tmp, { force: true }).catch(() => {});
    }
  }

  async function recoverOrphanBackup() {
    if (!stateDir) return { restored: false };
    return restoreFromBackupFile(backupFile, { platform, run });
  }

  function stopDriftMonitor() {
    if (driftTimer) {
      clearInterval(driftTimer);
      driftTimer = null;
    }
  }

  async function checkSystemProxyDrift() {
    if (!takeoverSystemProxy || !systemProxyActive || !listenPort || platform !== 'win32') {
      return { drifted: false, repaired: false, reason: 'inactive' };
    }
    if (driftChecking) {
      return { drifted: false, repaired: false, reason: 'busy' };
    }
    driftChecking = true;
    try {
      const gatekeeperHostPort = `127.0.0.1:${listenPort}`;
      const snapshot = readWindowsSystemProxySnapshot({ run });
      if (!snapshot.proxyEnable || !snapshot.proxyServer) {
        return { drifted: false, repaired: false, reason: 'proxy_disabled' };
      }
      const target = parseLoopbackProxyTarget(snapshot.proxyServer);
      if (!target) {
        return { drifted: false, repaired: false, reason: 'non_loopback', proxyServer: snapshot.proxyServer };
      }
      if (target.port === listenPort) {
        return { drifted: false, repaired: false, reason: 'healthy', proxyServer: snapshot.proxyServer };
      }
      const alive = await probeLoopbackPort(target.host, target.port);
      if (alive) {
        return { drifted: true, repaired: false, reason: 'target_alive', proxyServer: snapshot.proxyServer };
      }
      // 第三方软件（如 VPN/代理客户端）将系统代理回写为无人监听的本机死端口时，自动拉回当前存活门卫端口
      setWindowsSystemProxy(gatekeeperHostPort, { run });
      const repair = {
        at: new Date().toISOString(),
        deadProxy: snapshot.proxyServer,
        repairedTo: gatekeeperHostPort,
      };
      lastDriftRepair = repair;
      try {
        onDriftRepair?.(repair);
      } catch {
        // 回调异常不影响自愈结果
      }
      return {
        drifted: true,
        repaired: true,
        reason: 'dead_loopback_port',
        ...repair,
      };
    } catch (error) {
      return { drifted: false, repaired: false, reason: 'error', error: error.message };
    } finally {
      driftChecking = false;
    }
  }

  function startDriftMonitor() {
    if (driftTimer || !takeoverSystemProxy || platform !== 'win32') return;
    if (!Number.isFinite(driftCheckIntervalMs) || driftCheckIntervalMs <= 0) return;
    driftTimer = setInterval(() => {
      void checkSystemProxyDrift();
    }, driftCheckIntervalMs);
    driftTimer.unref?.();
  }

  async function applySystemProxyTakeover() {
    if (!takeoverSystemProxy || !listenPort || systemProxyActive || platform !== 'win32') return false;
    const gatekeeperHostPort = `127.0.0.1:${listenPort}`;
    const existingBackup = readGatekeeperBackupSync(stateDir);
    const snapshot = existingBackup?.original ?? readWindowsSystemProxySnapshot({ run });
    // 只有原本启用了系统代理（例如 FlClash 系统代理）或配置了自定义上游代理时才接管系统代理
    const upstreamResult = getUpstream();
    if (!snapshot.proxyEnable && (!upstreamResult.ok || !upstreamResult.upstream)) return false;
    // 防自环：若 snapshot 本身指向当前门卫且无有效原备份，拒绝把自身写入 original，但仍启用死端口漂移监测
    const snapshotTarget = parseLoopbackProxyTarget(snapshot.proxyServer);
    if (!existingBackup && snapshotTarget && snapshotTarget.port === listenPort) {
      systemProxyActive = true;
      startDriftMonitor();
      return true;
    }

    await saveBackupAtomic({
      version: 1,
      platform,
      gatekeeperAddress: `http://${gatekeeperHostPort}`,
      gatekeeperHostPort,
      original: snapshot,
      createdAt: new Date().toISOString(),
    });
    startWatchdog();
    try {
      setWindowsSystemProxy(gatekeeperHostPort, { run });
      systemProxyActive = true;
      startDriftMonitor();
      return true;
    } catch (error) {
      await rm(backupFile, { force: true }).catch(() => {});
      stopWatchdog();
      throw error;
    }
  }

  async function restoreSystemProxyTakeover() {
    stopDriftMonitor();
    if (!stateDir) {
      systemProxyActive = false;
      stopWatchdog();
      return;
    }
    try {
      restoreFromBackupFile(backupFile, { platform, run });
    } finally {
      systemProxyActive = false;
      stopWatchdog();
    }
  }

  function notifyBlocked(info) {
    if (typeof onBlocked !== 'function') return;
    try {
      onBlocked(info);
    } catch {
      // 回调异常不得影响代理请求处理
    }
  }

  function handleConnect(req, clientSocket, head) {
    clientSocket.on('error', () => {});
    const target = parseAuthority(req.url);
    if (!target) {
      clientSocket.end('HTTP/1.1 400 Bad Request\r\n\r\n');
      return;
    }
    if (isSelfTarget(target.host, target.port)) {
      clientSocket.end('HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\nForbidden target.');
      return;
    }
    if (blocked && isBlockedHost(target.host, resolveSuffixes())) {
      notifyBlocked({
        host: target.host,
        port: target.port,
        method: 'CONNECT',
        proto: 'TCP',
        reason: '本地门卫拦截（环境防护未开启或 TUN 未就绪）',
      });
      clientSocket.end('HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\nBlocked by EnvGuardCC local guard.');
      return;
    }
    tunnels.set(clientSocket, target.host);
    const dialAbort = new AbortController();
    const onClientClose = () => {
      tunnels.delete(clientSocket);
      dialAbort.abort();
    };
    clientSocket.once('close', onClientClose);
    const upstreamResult = getUpstream();
    if (!upstreamResult.ok) {
      if (!clientSocket.destroyed) {
        clientSocket.end('HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n');
      }
      return;
    }
    const upstream = upstreamResult.upstream;
    const connectPromise = upstream
      ? (upstream.url.protocol === 'socks5:'
        ? connectSocksProxy(upstream, target.host, target.port, dialAbort.signal).then((socket) => ({ socket, head: Buffer.alloc(0) }))
        : connectViaHttpProxy(upstream.url, target.host, target.port, dialAbort.signal))
      : connectDirect(target.host, target.port, dialAbort.signal);

    void connectPromise.then(({ socket: upstreamSocket, head: upstreamHead }) => {
      if (clientSocket.destroyed || upstreamSocket.destroyed) {
        upstreamSocket.destroy();
        if (!clientSocket.destroyed) clientSocket.destroy();
        return;
      }
      upstreamSocket.on('error', () => clientSocket.destroy());
      clientSocket.on('close', () => upstreamSocket.destroy());
      upstreamSocket.on('close', () => clientSocket.destroy());
      clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head?.length) upstreamSocket.write(head);
      if (upstreamHead?.length) clientSocket.write(upstreamHead);
      clientSocket.pipe(upstreamSocket);
      upstreamSocket.pipe(clientSocket);
    }).catch(() => {
      if (!clientSocket.destroyed) {
        clientSocket.end('HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n');
      }
    });
  }

  function handleHttpRequest(req, res) {
    let targetUrl;
    try {
      const isAbsolute = req.url.startsWith('http://') || req.url.startsWith('https://');
      if (!isAbsolute && !req.headers.host) {
        throw new Error('Missing Host header');
      }
      targetUrl = new URL(isAbsolute ? req.url : `http://${req.headers.host}${req.url}`);
    } catch {
      res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Bad Request');
      return;
    }
    const targetPort = Number(targetUrl.port) || (targetUrl.protocol === 'https:' ? 443 : 80);
    if (isSelfTarget(targetUrl.hostname, targetPort)) {
      res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8', Connection: 'close' });
      res.end('Forbidden target.');
      return;
    }
    if (blocked && isBlockedHost(targetUrl.hostname, resolveSuffixes())) {
      notifyBlocked({
        host: targetUrl.hostname,
        port: targetPort,
        method: req.method || 'GET',
        proto: 'TCP',
        reason: '本地门卫拦截（环境防护未开启或 TUN 未就绪）',
      });
      res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8', Connection: 'close' });
      res.end('Blocked by EnvGuardCC local guard.');
      return;
    }
    requests.set(res, targetUrl.hostname);
    res.once('close', () => requests.delete(res));
    const upstreamResult = getUpstream();
    if (!upstreamResult.ok) {
      res.writeHead(502, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Bad Gateway');
      return;
    }
    const upstream = upstreamResult.upstream;
    const isAbsolute = req.url.startsWith('http://') || req.url.startsWith('https://');
    const headers = { ...req.headers };
    delete headers['proxy-connection'];
    delete headers['proxy-authorization'];
    if (isAbsolute) {
      headers.host = targetUrl.host;
    }
    const isHttps = targetUrl.protocol === 'https:';
    let proxyReq;
    if (upstream && upstream.url.protocol === 'socks5:') {
      const targetHost = targetUrl.hostname.replace(/^\[|\]$/g, '');
      const agent = new (isHttps ? https.Agent : http.Agent)({ keepAlive: false });
      const socksAbort = new AbortController();
      agent.createConnection = (opts, callback) => {
        void connectSocksProxy(upstream, targetHost, targetPort, socksAbort.signal).then(
          (sock) => {
            if (!isHttps) {
              callback(null, sock);
              return;
            }
            if (socksAbort.signal.aborted) {
              sock.destroy();
              callback(Object.assign(new Error('SOCKS5 TLS aborted'), { code: 'ABORT_ERR' }));
              return;
            }
            let settled = false;
            const tlsSocket = tls.connect({
              ...opts,
              socket: sock,
              servername: net.isIP(targetHost) ? undefined : targetHost,
              rejectUnauthorized: true,
            });
            const tlsTimer = setTimeout(() => {
              finishTls(Object.assign(new Error('SOCKS5 TLS handshake timed out'), { code: 'PROXY_CONNECT_TIMEOUT' }));
            }, 10000);
            tlsTimer.unref?.();
            const finishTls = (err, connectedSock) => {
              if (settled) return;
              settled = true;
              clearTimeout(tlsTimer);
              socksAbort.signal.removeEventListener('abort', onAbort);
              if (err) {
                tlsSocket.destroy();
                sock.destroy();
                callback(err);
                return;
              }
              callback(null, connectedSock);
            };
            const onAbort = () => finishTls(Object.assign(new Error('SOCKS5 TLS aborted'), { code: 'ABORT_ERR' }));
            socksAbort.signal.addEventListener('abort', onAbort, { once: true });
            tlsSocket.once('error', (err) => finishTls(err));
            tlsSocket.once('secureConnect', () => finishTls(null, tlsSocket));
          },
          (err) => callback(err),
        );
      };
      proxyReq = (isHttps ? https : http).request({
        host: targetHost,
        port: targetPort,
        method: req.method,
        path: `${targetUrl.pathname}${targetUrl.search}`,
        headers,
        agent,
      }, (proxyRes) => {
        proxyRes.on('error', () => res.destroy());
        res.writeHead(proxyRes.statusCode || 502, proxyRes.headers);
        proxyRes.pipe(res);
      });
      proxyReq.once('close', () => {
        socksAbort.abort();
        agent.destroy();
      });
    } else if (upstream) {
      if (upstream.url.username || upstream.url.password) {
        headers['proxy-authorization'] = `Basic ${Buffer.from(`${safeDecodeUriComponent(upstream.url.username)}:${safeDecodeUriComponent(upstream.url.password)}`).toString('base64')}`;
      }
      const upstreamTransport = upstream.url.protocol === 'https:' ? https : http;
      proxyReq = upstreamTransport.request({
        host: upstream.url.hostname.replace(/^\[|\]$/g, ''),
        port: Number(upstream.url.port) || (upstream.url.protocol === 'https:' ? 443 : 80),
        method: req.method,
        path: targetUrl.href,
        headers,
        agent: false,
      }, (proxyRes) => {
        proxyRes.on('error', () => res.destroy());
        res.writeHead(proxyRes.statusCode || 502, proxyRes.headers);
        proxyRes.pipe(res);
      });
    } else {
      proxyReq = (isHttps ? https : http).request({
        host: targetUrl.hostname.replace(/^\[|\]$/g, ''),
        port: targetPort,
        method: req.method,
        path: `${targetUrl.pathname}${targetUrl.search}`,
        headers,
        agent: false,
      }, (proxyRes) => {
        proxyRes.on('error', () => res.destroy());
        res.writeHead(proxyRes.statusCode || 502, proxyRes.headers);
        proxyRes.pipe(res);
      });
    }
    proxyReq.setTimeout(30000, () => proxyReq.destroy(new Error('Upstream HTTP request timed out')));
    res.once('close', () => {
      if (!res.writableEnded) proxyReq.destroy();
    });
    proxyReq.on('error', () => {
      if (res.headersSent) {
        res.destroy();
        return;
      }
      res.writeHead(502, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Bad Gateway');
    });
    req.pipe(proxyReq);
  }

  function listenOnPort(created, targetPort) {
    return new Promise((resolve, reject) => {
      const onError = (error) => {
        created.off('listening', onListening);
        reject(error);
      };
      const onListening = () => {
        created.off('error', onError);
        resolve();
      };
      created.once('error', onError);
      created.once('listening', onListening);
      created.listen(targetPort, '127.0.0.1');
    });
  }

  async function start(port) {
    if (stopping) await stopping;
    if (server) return { port: listenPort, address: `http://127.0.0.1:${listenPort}` };
    await recoverOrphanBackup();
    const created = http.createServer(handleHttpRequest);
    created.on('connect', handleConnect);
    if (port !== undefined) {
      await listenOnPort(created, port);
    } else if (Number.isInteger(preferredPort) && preferredPort > 0 && preferredPort <= 65535) {
      try {
        await listenOnPort(created, preferredPort);
      } catch (error) {
        if (error?.code !== 'EADDRINUSE' && error?.code !== 'EACCES') throw error;
        await listenOnPort(created, 0);
      }
    } else {
      await listenOnPort(created, 0);
    }
    server = created;
    listenPort = created.address().port;
    if (blocked) {
      await applySystemProxyTakeover().catch(() => {});
    }
    return { port: listenPort, address: `http://127.0.0.1:${listenPort}` };
  }

  async function setBlocked(nextBlocked) {
    blocked = Boolean(nextBlocked);
    if (blocked && (tunnels.size || requests.size)) {
      const suffixes = resolveSuffixes();
      for (const [socket, host] of tunnels) if (isBlockedHost(host, suffixes)) socket.destroy();
      for (const [response, host] of requests) if (isBlockedHost(host, suffixes)) response.destroy();
    }
    if (blocked && server && !systemProxyActive) {
      await applySystemProxyTakeover().catch(() => {});
    } else if (server && systemProxyActive) {
      await checkSystemProxyDrift().catch(() => {});
    }
  }

  async function stop() {
    if (stopping) return stopping;
    stopping = (async () => {
      stopDriftMonitor();
      try {
        await restoreSystemProxyTakeover();
      } finally {
        const active = server;
        server = null;
        listenPort = null;
        if (active) {
          const closed = new Promise(resolve => active.close(resolve));
          active.closeAllConnections?.();
          for (const socket of tunnels.keys()) socket.destroy();
          await closed;
        }
      }
    })().finally(() => { stopping = null; });
    return stopping;
  }

  return {
    start,
    stop,
    setBlocked,
    recoverOrphanBackup,
    checkSystemProxyDrift,
    status: () => ({
      running: Boolean(server),
      port: listenPort,
      address: listenPort ? `http://127.0.0.1:${listenPort}` : null,
      blocked,
      systemProxyActive,
      lastDriftRepair,
    }),
  };
}
