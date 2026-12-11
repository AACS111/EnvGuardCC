// 会话级提权本地防误连工作进程（Windows）：
// 通过一次 UAC 启动后常驻本机回环随机端口，仅接受经 256-bit 随机令牌认证的固定操作
// （写入受管 hosts 与更新 EnvGuardCC-LocalGuard-* 防火墙规则），避免每次启停保护重复弹窗；
// 同时监听父进程存活，父进程异常退出时自动清理 hosts 区块与防火墙规则并退出。

import http from 'node:http';
import { timingSafeEqual } from 'node:crypto';
import { readFile, rename, rm, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { applyHostsBlock, buildWindowsFirewallRules, GUARD_END_MARKER, GUARD_START_MARKER, stripHostsBlock, hasHostsBlock, runPowerShellScriptViaStdin } from './local-guard.mjs';
import { readWindowsFirewallDrops } from './session-monitor.mjs';

const MAX_BODY_BYTES = 512 * 1024;
const PARENT_POLL_MS = 2000;
const DEFAULT_WINDOWS_HOSTS_PATH = path.win32.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'drivers', 'etc', 'hosts');
const SAFE_INFO_FILE_PATTERN = /^guard-worker-[a-f0-9-]+\.info\.json$/i;
const SAFE_SERVICE_SESSION_PATTERN = /^S-1-\d+(?:-\d+)+\.json$/i;
const SAFE_DOMAIN_PATTERN = /^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/i;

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

export function isAllowedWorkerInfoFile(configPath, infoFile, { serviceMode = false } = {}) {
  if (typeof configPath !== 'string' || typeof infoFile !== 'string' || !infoFile) return false;
  const resolvedConfigDir = path.resolve(path.dirname(configPath));
  const resolvedInfo = path.resolve(infoFile);
  if (path.dirname(resolvedInfo) === resolvedConfigDir && SAFE_INFO_FILE_PATTERN.test(path.basename(resolvedInfo))) {
    return true;
  }
  if (serviceMode && path.basename(resolvedConfigDir).toLowerCase() === 'runtime') {
    const expectedSessionsDir = path.resolve(resolvedConfigDir, '..', 'sessions');
    return path.dirname(resolvedInfo) === expectedSessionsDir && SAFE_SERVICE_SESSION_PATTERN.test(path.basename(resolvedInfo));
  }
  return false;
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
  serviceMode = false,
  appVersion = null,
  bundleSha256 = null,
  ownerSid = null,
  readText = (file) => readFile(file, 'utf8'),
  writeText = (file, content) => writeFile(file, content, 'utf8'),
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
  let currentParentPid = Number.isInteger(parentPid) && parentPid > 0 ? parentPid : null;
  let clientEpoch = currentParentPid ? 1 : 0;
  let keepLockedOnParentExit = lockOnExit === true;
  let lastAction = null;
  let lastKnownPrograms = [];
  let lastKnownDomains = [];
  let lastBlockStunDnsUdp = true;
  let lastBlockIpv6 = true;

  const serialize = (task) => {
    const next = busy.then(task, task);
    busy = next.catch(() => {});
    return next;
  };

  async function applyOperation({ action, hostsContent, programs = [], quicPrograms = [], tunPrograms = null, blockStunDnsUdp = true, blockIpv6 = true, lockOnExit: nextLockOnExit }) {
    if (action !== 'engage' && action !== 'release') {
      throw new Error('不支持的防误连操作。');
    }
    if (typeof hostsContent !== 'string' || Buffer.byteLength(hostsContent) > MAX_BODY_BYTES) {
      throw new Error('hosts 内容无效或超出大小限制。');
    }
    const safePrograms = sanitizePrograms(programs);
    const safeQuicPrograms = sanitizePrograms(quicPrograms);
    const safeTunPrograms = tunPrograms === null ? null : sanitizePrograms(tunPrograms);
    if (tunPrograms !== null && (action !== 'release' || !Array.isArray(tunPrograms) || safeTunPrograms.length !== tunPrograms.length)) {
      throw new Error('TUN 防误连程序列表无效。');
    }
    if (typeof nextLockOnExit === 'boolean') {
      keepLockedOnParentExit = nextLockOnExit;
    }
    const trackedPrograms = action === 'engage'
      ? safePrograms
      : (Array.isArray(safeTunPrograms) && safeTunPrograms.length > 0 ? safeTunPrograms : safeQuicPrograms);
    if (trackedPrograms.length > 0) {
      lastKnownPrograms = trackedPrograms;
    }
    lastBlockStunDnsUdp = blockStunDnsUdp !== false;
    lastBlockIpv6 = blockIpv6 !== false;

    const applyFirewall = () => runFirewall({
      action,
      programs: action === 'engage' ? safePrograms : [],
      quicPrograms: action === 'release' ? safeQuicPrograms : [],
      ...(safeTunPrograms === null ? {} : { tunPrograms: safeTunPrograms }),
      blockStunDnsUdp: blockStunDnsUdp !== false,
      blockIpv6: blockIpv6 !== false,
    });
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
        const domains = extractValidatedGuardDomains(hostsContent);
        if (!domains || domains.length === 0) {
          throw new Error('hosts 内容缺少合法的 EnvGuardCC 受管区块。');
        }
        lastKnownDomains = domains;
        nextHostsContent = applyHostsBlock(existingHosts, domains);
      } else {
        nextHostsContent = stripHostsBlock(existingHosts);
      }
      if (nextHostsContent !== existingHosts) {
        try {
          await writeText(hostsPath, nextHostsContent);
        } catch (error) {
          hostsError = error;
        }
      }
    }

    // 即使 hosts 被安全软件（如火绒）锁定，也必须继续下发 Windows 防火墙规则，不能连带跳过网络层阻断。
    if (safeTunPrograms === null) await applyFirewall();
    lastAction = action;

    if (hostsError) {
      throw new Error(`Windows 防火墙规则已生效，但写入 hosts 失败（可能被安全软件锁定）：${hostsError?.message || hostsError}`);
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
        programs: lastKnownPrograms,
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
      return send(200, {
        ok: true,
        pid: process.pid,
        service: serviceMode === true,
        ...(appVersion ? { appVersion } : {}),
        ...(bundleSha256 ? { bundleSha256 } : {}),
        ...(ownerSid ? { ownerSid } : {}),
      });
    }

    if (serviceMode && req.method === 'POST' && req.url === '/client-attach') {
      if (closing) return send(503, { error: '工作进程正在关闭。' });
      try {
        const body = await readJsonBody(req);
        if (!Number.isInteger(body?.parentPid) || body.parentPid <= 0) {
          return send(400, { error: '无效的客户端进程标识。' });
        }
        clientEpoch += 1;
        currentParentPid = body.parentPid;
        const attachEpoch = clientEpoch;
        let superseded = false;
        await serialize(() => {
          if (attachEpoch !== clientEpoch) {
            superseded = true;
            return;
          }
          currentParentPid = body.parentPid;
          if (typeof body.lockOnExit === 'boolean') {
            keepLockedOnParentExit = body.lockOnExit;
          }
          startParentWatch();
        });
        if (superseded) {
          return send(409, { error: '已有更新的客户端会话接管。' });
        }
        return send(200, { ok: true, pid: process.pid });
      } catch (error) {
        return send(400, { error: error?.message || '无法绑定客户端会话。' });
      }
    }

    if (serviceMode && req.method === 'POST' && req.url === '/client-detach') {
      if (closing) return send(503, { error: '工作进程正在关闭。' });
      try {
        const body = await readJsonBody(req);
        const detachPid = body?.parentPid;
        if (!Number.isInteger(detachPid) || detachPid <= 0) {
          return send(400, { error: '服务模式下解绑必须提供有效 parentPid。' });
        }
        await serialize(async () => {
          if (currentParentPid === null || detachPid !== currentParentPid) return;
          clientEpoch += 1;
          currentParentPid = null;
          if (body?.release === true) {
            await releaseAllSafe();
          }
        });
        return send(200, { ok: true });
      } catch (error) {
        return send(400, { error: error?.message || '无法解绑客户端会话。' });
      }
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
        await serialize(() => { keepLockedOnParentExit = lockOnExit; });
        return send(200, { ok: true });
      } catch (error) {
        return send(400, { error: error?.message || '无法更新退出锁定。' });
      }
    }

    if (req.method === 'POST' && req.url === '/apply') {
      if (closing) return send(503, { error: '工作进程正在关闭。' });
      try {
        const body = await readJsonBody(req);
        await serialize(() => applyOperation(body));
        return send(200, { ok: true });
      } catch (error) {
        return send(400, { error: error?.message || '执行防误连操作失败。' });
      }
    }

    if (req.method === 'POST' && req.url === '/shutdown') {
      if (serviceMode) {
        try {
          const body = await readJsonBody(req);
          const detachPid = body?.parentPid;
          if (!Number.isInteger(detachPid) || detachPid <= 0) {
            return send(400, { error: '服务模式下退出必须提供有效 parentPid。' });
          }
          await serialize(async () => {
            if (currentParentPid === null || detachPid !== currentParentPid) return;
            clientEpoch += 1;
            currentParentPid = null;
            if (body.release === true) {
              await releaseAllSafe();
            }
          });
          return send(200, { ok: true });
        } catch (error) {
          return send(400, { error: error?.message || '无法处理客户端退出请求。' });
        }
      }
      closing = true;
      try {
        const body = await readJsonBody(req).catch(() => ({}));
        if (body.release === true) {
          await serialize(() => releaseAllSafe());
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
    if (!Number.isInteger(currentParentPid) || currentParentPid <= 0 || parentTimer) return;
    parentTimer = setInterval(() => {
      if (closing) return;
      const watchedPid = currentParentPid;
      const watchedEpoch = clientEpoch;
      if (!Number.isInteger(watchedPid) || watchedPid <= 0) return;
      if (!isParentAlive(watchedPid)) {
        if (serviceMode) {
          if (watchedEpoch !== clientEpoch) return;
          currentParentPid = null;
          void serialize(() => {
            if (watchedEpoch !== clientEpoch) return;
            return keepLockedOnParentExit ? engageOnParentCrash() : releaseAllSafe();
          });
          return;
        }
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

async function runCli() {
  const configIndex = process.argv.indexOf('--config');
  const configPath = configIndex >= 0 ? process.argv[configIndex + 1] : null;
  if (!configPath) {
    process.stderr.write('[local-guard-worker] 缺少 --config 参数。\n');
    process.exit(2);
  }
  const raw = await readFile(configPath, 'utf8');
  await rm(configPath, { force: true }).catch(() => {});
  const config = JSON.parse(raw);
  const { token, parentPid, infoFile } = config;
  const serviceMode = config.serviceMode === true;
  const appVersion = typeof config.appVersion === 'string' && config.appVersion.trim() ? config.appVersion.trim() : null;
  const bundleSha256 = typeof config.bundleSha256 === 'string' && /^[a-f0-9]{64}$/i.test(config.bundleSha256)
    ? config.bundleSha256.toLowerCase()
    : null;
  const ownerSid = typeof config.ownerSid === 'string' && /^S-1-\d+(?:-\d+)+$/.test(config.ownerSid)
    ? config.ownerSid
    : null;
  // 提权工作进程固定操作 Windows 系统 hosts，绝不信任非提权配置文件传入的任意路径。
  const worker = createGuardWorkerServer({
    token,
    hostsPath: DEFAULT_WINDOWS_HOSTS_PATH,
    parentPid,
    serviceMode,
    appVersion,
    bundleSha256,
    ownerSid,
    onShutdown: () => process.exit(0),
  });
  const { port } = await worker.listen(0);
  if (infoFile) {
    if (!isAllowedWorkerInfoFile(configPath, infoFile, { serviceMode })) {
      await worker.close();
      throw new Error('非法的 infoFile 路径，已拒绝写入。');
    }
    const payload = JSON.stringify({
      port,
      pid: process.pid,
      ...(serviceMode ? { token, appVersion, bundleSha256, ownerSid } : {}),
    });
    const temporary = `${infoFile}.${process.pid}.${Date.now()}.tmp`;
    try {
      await writeFile(temporary, payload, { mode: 0o600 });
      await rename(temporary, infoFile);
    } finally {
      await rm(temporary, { force: true }).catch(() => {});
    }
  }
  const shutdownNow = () => {
    void worker.close().finally(() => process.exit(0));
  };
  process.on('SIGINT', shutdownNow);
  process.on('SIGTERM', shutdownNow);
}

if (path.resolve(process.argv[1] ?? '') === fileURLToPath(import.meta.url)) {
  runCli().catch((error) => {
    process.stderr.write(`[local-guard-worker] ${error?.message || error}\n`);
    process.exit(1);
  });
}
