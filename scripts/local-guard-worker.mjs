// Hosts and firewall operations for the Windows guard service.

import http from 'node:http';
import { execFile } from 'node:child_process';
import { timingSafeEqual } from 'node:crypto';
import { chmod, readFile, stat, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { applyHostsBlock, buildWindowsFirewallRules, GUARD_END_MARKER, GUARD_START_MARKER, stripHostsBlock, hasHostsBlock, runPowerShellScriptViaStdin } from './local-guard-core.mjs';
import { readWindowsFirewallDrops } from './windows-firewall-drops.mjs';
import { windowsSystemExecutable } from './windows-timezone.mjs';

const execFileAsync = promisify(execFile);

async function clearWindowsHostsAttributes(file, exec = execFileAsync) {
  let chmodOk = false;
  let attribOk = false;
  try {
    await chmod(file, 0o666);
    chmodOk = true;
  } catch {}
  try {
    await exec(windowsSystemExecutable('attrib.exe'), ['-r', '-h', '-s', file], {
      windowsHide: true,
      timeout: 5000,
    });
    attribOk = true;
  } catch {}
  return { chmodOk, attribOk };
}

export async function writeHostsFile(file, content, { platform = process.platform, exec = execFileAsync, attributesOnly = false } = {}) {
  if (attributesOnly) {
    if (platform === 'win32') {
      const { attribOk } = await clearWindowsHostsAttributes(file, exec);
      const info = await stat(file).catch(() => null);
      if (!attribOk || !info || (info.mode & 0o200) === 0) {
        throw Object.assign(new Error(`无法清除或核验 ${file} 的只读/隐藏/系统属性，可能被安全软件锁定。`), { code: 'EACCES', isHostsError: true });
      }
    }
    return;
  }
  try {
    await writeFile(file, content, 'utf8');
  } catch (error) {
    if (platform === 'win32' && (error?.code === 'EPERM' || error?.code === 'EACCES')) {
      const prevMode = await stat(file).then((s) => s.mode).catch(() => null);
      await clearWindowsHostsAttributes(file, exec);
      try {
        await writeFile(file, content, 'utf8');
        return;
      } catch (retryError) {
        if (prevMode !== null && (prevMode & 0o200) === 0) {
          await chmod(file, prevMode).catch(() => {});
        }
        throw retryError;
      }
    }
    throw error;
  }
}

const MAX_BODY_BYTES = 512 * 1024;
const PARENT_POLL_MS = 2000;
const DEFAULT_WINDOWS_HOSTS_PATH = path.win32.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'drivers', 'etc', 'hosts');
const SAFE_DOMAIN_PATTERN = /^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/i;

function validateServicePrograms(programs) {
  if (!Array.isArray(programs) || programs.length > 256 || programs.some(program =>
    typeof program !== 'string' || program.length >= 512 ||
    !/^[a-z]:\\[^<>:"|?*\u0000-\u001f\u2018-\u201b]+\.exe$/iu.test(program))) {
    throw new Error('防误连仅接受本地 Windows 可执行文件路径。');
  }
}

function extractValidatedGuardDomains(hostsContent) {
  if (typeof hostsContent !== 'string') return null;
  const startIdx = hostsContent.indexOf(GUARD_START_MARKER);
  const endIdx = hostsContent.indexOf(GUARD_END_MARKER);
  if (startIdx < 0 || endIdx <= startIdx) return null;
  const body = hostsContent.slice(startIdx + GUARD_START_MARKER.length, endIdx);
  const domains = new Set();
  for (const rawLine of body.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const match = /^(?:0\.0\.0\.0|::)\s+(\S+)$/.exec(line);
    if (!match || !SAFE_DOMAIN_PATTERN.test(match[1])) {
      throw new Error('hosts 受管区块包含非法条目，已拒绝写入。');
    }
    domains.add(match[1].toLowerCase());
  }
  return [...domains];
}

function sanitizePrograms(list) {
  return Array.isArray(list)
    ? list.filter((item) => typeof item === 'string' && item.length > 0 && item.length < 512 && !/[\r\n\0]/.test(item))
    : [];
}

export function buildFirewallOnlyScript({ action, programs = [], quicPrograms = [], tunPrograms = null, blockStunDnsUdp = true, blockIpv6 = true }) {
  return ['$ErrorActionPreference = "Stop"', ...buildWindowsFirewallRules({ action, programs, quicPrograms, tunPrograms, blockStunDnsUdp, blockIpv6 })].join('\r\n') + '\r\n';
}

function isProcessAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    // EPERM 表示进程存在但无权发信号（仍然存活）
    return error?.code === 'EPERM';
  }
}

function tokenMatches(actual, expected) {
  if (typeof actual !== 'string' || typeof expected !== 'string') return false;
  const a = Buffer.from(actual);
  const b = Buffer.from(expected);
  return a.length === b.length && timingSafeEqual(a, b);
}

async function readJsonBody(req) {
  let raw = '';
  for await (const chunk of req) {
    raw += chunk;
    if (Buffer.byteLength(raw) > MAX_BODY_BYTES) {
      throw new Error('请求内容过大。');
    }
  }
  return raw ? JSON.parse(raw) : {};
}

export function createGuardWorkerServer({
  token,
  hostsPath,
  parentPid = null,
  lockOnExit = false,
  readText = (file) => readFile(file, 'utf8'),
  writeText = (file, content, options) => writeHostsFile(file, content, options),
  runFirewall = async ({ action, programs, quicPrograms = [], tunPrograms = null, blockStunDnsUdp = true, blockIpv6 = true }) => {
    const script = buildFirewallOnlyScript({ action, programs, quicPrograms, tunPrograms, blockStunDnsUdp, blockIpv6 });
    await runPowerShellScriptViaStdin(script, {
      timeout: 30000,
      actionLabel: '更新 Windows 防火墙规则',
      timeoutMessage: '更新 Windows 防火墙规则超时，请重试。',
    });
  },
  isParentAlive = isProcessAlive,
  pollIntervalMs = PARENT_POLL_MS,
  readFirewallDrops = ({ sinceMs = 0 } = {}) => readWindowsFirewallDrops({ platform: 'win32', sinceMs }),
  onShutdown = null,
} = {}) {
  if (!token || !/^[a-f0-9]{64}$/.test(token)) {
    throw new Error('无效的工作进程令牌。');
  }
  if (!hostsPath || typeof hostsPath !== 'string') {
    throw new Error('缺少 hosts 路径。');
  }

  let busy = Promise.resolve();
  let closing = false;
  let parentTimer = null;
  let keepLockedOnParentExit = lockOnExit === true;
  let lastAction = null;
  let lastKnownPrograms = [];
  let pendingEngagePrograms = [];
  let lastKnownDomains = [];
  let lastBlockStunDnsUdp = true;
  let lastBlockIpv6 = true;

  const serialize = (task) => {
    const next = busy.then(task, task);
    busy = next.catch(() => {});
    return next;
  };

  async function applyOperation({ action, hostsContent = null, hostsDomains = null, programs = [], quicPrograms = [], tunPrograms = null, blockStunDnsUdp = true, blockIpv6 = true, lockOnExit: nextLockOnExit, forceHostsWrite = false, onMutated = null }) {
    if (action !== 'engage' && action !== 'release') {
      throw new Error('不支持的防误连操作。');
    }
    if (hostsContent !== null && hostsContent !== undefined && (typeof hostsContent !== 'string' || Buffer.byteLength(hostsContent) > MAX_BODY_BYTES)) {
      throw new Error('hosts 内容无效或超出大小限制。');
    }
    if (hostsDomains !== null && hostsDomains !== undefined && (!Array.isArray(hostsDomains) || hostsDomains.some((d) => typeof d !== 'string' || !SAFE_DOMAIN_PATTERN.test(d)))) {
      throw new Error('hosts 域名列表无效。');
    }
    const safePrograms = sanitizePrograms(programs);
    const safeQuicPrograms = sanitizePrograms(quicPrograms);
    const safeTunPrograms = tunPrograms === null ? null : sanitizePrograms(tunPrograms);
    if (tunPrograms !== null && (action !== 'release' || !Array.isArray(tunPrograms) || safeTunPrograms.length !== tunPrograms.length)) {
      throw new Error('TUN 防误连程序列表无效。');
    }
    const engageDomains = action === 'engage'
      ? (Array.isArray(hostsDomains) && hostsDomains.length > 0
          ? [...new Set(hostsDomains.map((d) => d.toLowerCase()))]
          : extractValidatedGuardDomains(hostsContent))
      : null;
    if (action === 'engage' && (!engageDomains || engageDomains.length === 0)) {
      throw new Error('hosts 内容缺少合法的 EnvGuardCC 受管区块。');
    }
    onMutated?.();
    const pendingTargets = action === 'engage' ? safePrograms : (safeTunPrograms ?? []);
    if (pendingTargets.length > 0) {
      pendingEngagePrograms = [...new Set([...pendingEngagePrograms, ...pendingTargets])];
    }
    if (typeof nextLockOnExit === 'boolean') {
      keepLockedOnParentExit = nextLockOnExit;
    }
    // 在修改任何系统规则之前先清除旧的“已完成合闸”标记，避免部分 release 失败后逃过崩溃兜底。
    lastAction = null;

    const applyFirewall = async () => {
      await runFirewall({
        action,
        programs: action === 'engage' ? safePrograms : [],
        quicPrograms: action === 'release' ? safeQuicPrograms : [],
        ...(safeTunPrograms === null ? {} : { tunPrograms: safeTunPrograms }),
        blockStunDnsUdp: blockStunDnsUdp !== false,
        blockIpv6: blockIpv6 !== false,
      });
      if (action === 'engage') {
        if (safePrograms.length > 0) {
          lastKnownPrograms = safePrograms;
        }
        pendingEngagePrograms = [];
      } else {
        if (safeTunPrograms !== null) {
          // 只追踪明确的 Claude 放行程序列表，绝不把浏览器 QUIC 列表当成退出全阻断目标。
          lastKnownPrograms = safeTunPrograms;
        }
        pendingEngagePrograms = [];
      }
      lastBlockStunDnsUdp = blockStunDnsUdp !== false;
      lastBlockIpv6 = blockIpv6 !== false;
    };
    // Keep the hosts block if the route cannot be verified or WFP rejects the policy.
    if (safeTunPrograms !== null) await applyFirewall();

    let nextHostsContent;
    let existingHosts = '';
    let hostsError = null;
    try {
      existingHosts = await readText(hostsPath);
    } catch (error) {
      if (error?.code !== 'ENOENT') hostsError = error;
    }

    if (!hostsError) {
      if (action === 'engage') {
        lastKnownDomains = engageDomains;
        nextHostsContent = applyHostsBlock(existingHosts, engageDomains);
      } else {
        nextHostsContent = stripHostsBlock(existingHosts);
      }
      if (nextHostsContent !== existingHosts) {
        try {
          await writeText(hostsPath, nextHostsContent);
        } catch (error) {
          hostsError = error;
        }
      } else if (forceHostsWrite === true) {
        try {
          await writeText(hostsPath, nextHostsContent, { attributesOnly: true });
        } catch (error) {
          hostsError = error;
        }
      }
    }

    // 即使 hosts 被安全软件（如火绒）锁定，也必须继续下发 Windows 防火墙规则，不能连带跳过网络层阻断。
    if (safeTunPrograms === null) await applyFirewall();
    lastAction = hostsError ? null : action;

    if (hostsError) {
      const errMsg = String(hostsError?.message || hostsError || '');
      const isAccessErr = hostsError?.code === 'EACCES'
        || hostsError?.code === 'EPERM'
        || /拒绝访问|访问被拒绝|Access(?: is)? Denied|UnauthorizedAccessException/i.test(errMsg);
      const prefix = isAccessErr
        ? 'Windows 防火墙规则已生效，但写入 hosts 失败（可能被安全软件锁定或拒绝访问）：'
        : 'Windows 防火墙规则已生效，但写入 hosts 失败：';
      throw Object.assign(new Error(`${prefix}${errMsg}`), {
        ...(hostsError?.code ? { code: hostsError.code } : {}),
        isHostsError: true,
      });
    }
  }

  async function engageOnParentCrash() {
    if (lastAction === 'engage') return;
    try {
      let existing = '';
      try {
        existing = await readText(hostsPath);
      } catch (error) {
        if (error?.code !== 'ENOENT') throw error;
      }
      if (!hasHostsBlock(existing)) {
        await writeText(hostsPath, applyHostsBlock(existing, lastKnownDomains.length ? lastKnownDomains : undefined));
      }
    } catch {
      // hosts 写入失败时仍继续下发防火墙全阻断规则
    }
    try {
      await runFirewall({
        action: 'engage',
        programs: [...new Set([...lastKnownPrograms, ...pendingEngagePrograms])],
        quicPrograms: [],
        blockStunDnsUdp: lastBlockStunDnsUdp,
        blockIpv6: lastBlockIpv6,
      });
    } catch {
      // 忽略异常确保工作进程能完成退出
    }
  }

  async function releaseAllSafe() {
    try {
      let existing = '';
      try {
        existing = await readText(hostsPath);
      } catch (error) {
        if (error?.code !== 'ENOENT') throw error;
      }
      if (hasHostsBlock(existing)) {
        await writeText(hostsPath, stripHostsBlock(existing));
      }
    } catch {
      // 尽量清理，不阻塞防火墙清理
    }
    try {
      await runFirewall({ action: 'release', programs: [], quicPrograms: [] });
    } catch {
      // 忽略清理异常
    }
  }

  function setExitLock(lockOnExit) {
    if (typeof lockOnExit !== 'boolean') throw new Error('退出锁定必须是布尔值。');
    return serialize(() => { keepLockedOnParentExit = lockOnExit; });
  }

  const server = http.createServer(async (req, res) => {
    const send = (status, data) => {
      if (res.destroyed || res.writableEnded) return;
      res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify(data));
    };

    if (req.socket.remoteAddress !== '127.0.0.1') {
      return send(403, { error: '仅允许本机回环访问。' });
    }
    if (!tokenMatches(req.headers['x-envguard-worker-token'], token)) {
      return send(403, { error: '认证失败。' });
    }

    if (req.method === 'GET' && req.url === '/health') {
      return send(200, { ok: true, pid: process.pid });
    }

    if (req.method === 'GET' && req.url?.startsWith('/firewall-drops')) {
      try {
        const parsedUrl = new URL(req.url, 'http://127.0.0.1');
        const sinceMs = Math.max(0, Math.floor(Number(parsedUrl.searchParams.get('since') || '0') || 0));
        const items = await readFirewallDrops({ sinceMs });
        return send(200, { ok: true, items: Array.isArray(items) ? items : [] });
      } catch {
        return send(200, { ok: true, items: [] });
      }
    }

    if (req.method === 'POST' && req.url === '/exit-lock') {
      if (closing) return send(503, { error: '工作进程正在关闭。' });
      try {
        const { lockOnExit } = await readJsonBody(req);
        if (typeof lockOnExit !== 'boolean') return send(400, { error: '退出锁定必须是布尔值。' });
        if (closing) return send(503, { error: '工作进程正在关闭。' });
        await setExitLock(lockOnExit);
        return send(200, { ok: true });
      } catch (error) {
        return send(error?.statusCode === 503 ? 503 : 400, { error: error?.message || '无法更新退出锁定。' });
      }
    }

    if (req.method === 'POST' && req.url === '/apply') {
      if (closing) return send(503, { error: '工作进程正在关闭。' });
      try {
        const body = await readJsonBody(req);
        if (closing) return send(503, { error: '工作进程正在关闭。' });
        await serialize(() => {
          if (closing) throw Object.assign(new Error('工作进程正在关闭。'), { statusCode: 503 });
          return applyOperation(body);
        });
        return send(200, { ok: true });
      } catch (error) {
        return send(error?.statusCode === 503 ? 503 : 400, {
          error: error?.message || '执行防误连操作失败。',
          ...(error?.code ? { code: error.code } : {}),
          ...(error?.isHostsError ? { isHostsError: true } : {}),
        });
      }
    }

    if (req.method === 'POST' && req.url === '/shutdown') {
      closing = true;
      try {
        const body = await readJsonBody(req).catch(() => ({}));
        if (body.release === true) {
          await serialize(() => releaseAllSafe());
        } else {
          await busy;
        }
        send(200, { ok: true });
      } finally {
        stopParentWatch();
        setImmediate(() => {
          server.closeAllConnections?.();
          server.close(() => {
            onShutdown?.();
          });
        });
      }
      return;
    }

    return send(404, { error: '未知接口。' });
  });

  function stopParentWatch() {
    if (parentTimer) {
      clearInterval(parentTimer);
      parentTimer = null;
    }
  }

  function startParentWatch() {
    if (!Number.isInteger(parentPid) || parentPid <= 0 || parentTimer) return;
    parentTimer = setInterval(() => {
      if (closing) return;
      if (!isParentAlive(parentPid)) {
        closing = true;
        stopParentWatch();
        void serialize(() => (keepLockedOnParentExit ? engageOnParentCrash() : releaseAllSafe())).finally(() => {
          server.closeAllConnections?.();
          server.close(() => {
            onShutdown?.();
          });
        });
      }
    }, pollIntervalMs);
    parentTimer.unref?.();
  }

  return {
    server,
    apply: (body, options) => serialize(() => applyOperation({ ...body, ...options })),
    setExitLock,
    readFirewallDrops,
    onClientExit: () => serialize(() => keepLockedOnParentExit ? engageOnParentCrash() : releaseAllSafe()),
    async listen(port = 0) {
      await new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(port, '127.0.0.1', resolve);
      });
      startParentWatch();
      return { port: server.address().port };
    },
    async close() {
      closing = true;
      stopParentWatch();
      server.closeAllConnections?.();
      await new Promise((resolve) => server.close(() => resolve()));
    },
  };
}

// SCM owns the privileged process. The native host connects this stream only
// after Windows has authenticated the client on a local named pipe.
export async function runGuardServiceSession({ input, send, guard }) {
  let pending = '';
  let touched = false;
  let detached = false;
  input.setEncoding('utf8');
  try {
    for await (const chunk of input) {
      pending += chunk;
      let newline;
      while ((newline = pending.indexOf('\n')) !== -1) {
        const line = pending.slice(0, newline);
        pending = pending.slice(newline + 1);
        if (Buffer.byteLength(line) > MAX_BODY_BYTES) throw new Error('防误连请求过大。');
        const { id, method, params } = JSON.parse(line);
        if (!Number.isSafeInteger(id)) throw new Error('无效的防误连请求编号。');
        try {
          let result = null;
          switch (method) {
            case 'health': result = { version: 1 }; break;
            case 'apply': {
              validateServicePrograms(params.programs);
              validateServicePrograms(params.quicPrograms);
              if (params.tunPrograms !== null) validateServicePrograms(params.tunPrograms);
              let notifiedMutation = false;
              await guard.apply(params, {
                onMutated: () => {
                  touched = true;
                  notifiedMutation = true;
                },
              });
              if (!notifiedMutation) touched = true;
              break;
            }
            case 'exit-lock': await guard.setExitLock(params.lockOnExit); break;
            case 'firewall-drops': {
              const sinceMs = Number.isSafeInteger(params?.sinceMs) ? Math.max(0, params.sinceMs) : 0;
              result = await guard.readFirewallDrops({ sinceMs });
              break;
            }
            case 'detach': detached = true; break;
            default: throw new Error('不支持的防误连服务操作。');
          }
          await send({ id, result });
          if (detached) return;
        } catch (error) {
          await send({ id, error: error.message });
        }
      }
      if (Buffer.byteLength(pending) > MAX_BODY_BYTES) throw new Error('防误连请求过大。');
    }
  } finally {
    if (touched && !detached) await guard.onClientExit();
  }
}

async function runCli() {
  if (process.argv[2] === '--service-cleanup') {
    const guard = createGuardWorkerServer({ token: '0'.repeat(64), hostsPath: DEFAULT_WINDOWS_HOSTS_PATH });
    await guard.apply({ action: 'release', hostsContent: '' });
    return;
  }
  if (process.argv[2] === '--service-session') {
    const guard = createGuardWorkerServer({ token: '0'.repeat(64), hostsPath: DEFAULT_WINDOWS_HOSTS_PATH });
    process.stdout.on('error', () => {});
    await runGuardServiceSession({
      input: process.stdin,
      guard,
      send: result => new Promise((resolve, reject) => {
        process.stdout.write(JSON.stringify(result) + '\n', error => error ? reject(error) : resolve());
      }),
    });
    return;
  }
  throw new Error('未知的 Windows 防误连服务操作。');
}

if (path.resolve(process.argv[1] ?? '') === fileURLToPath(import.meta.url)) {
  runCli().catch((error) => {
    process.stderr.write(`[local-guard-worker] ${error?.message || error}\n`);
    process.exit(1);
  });
}
