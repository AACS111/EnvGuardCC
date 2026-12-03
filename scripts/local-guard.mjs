// 轻量级本地防误连模块（无代理内核依赖）：
// 未开启环境防护时，通过受管 hosts 区块 + Windows 防火墙出站规则（按 Claude.exe 路径）
// 阻止本机直连或 TUN 下的 Claude 误连；开启保护或退出应用时自动放行。

import http from 'node:http';
import { execFile } from 'node:child_process';
import { randomBytes, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { mkdir, readFile, realpath, rename, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { windowsClaudeTargets } from './windows-claude-targets.mjs';
import { windowsSystemExecutable } from './windows-timezone.mjs';
import { DEFAULT_GUARD_SITES, readGuardSitesSync, resolveGuardHostsDomains } from './guard-sites.mjs';
import { detectInstalledBrowsers, loadBrowserPreference, pickBrowser } from './browser-catalog.mjs';

const execFileAsync = promisify(execFile);
const WORKER_SCRIPT = fileURLToPath(new URL('./local-guard-worker.mjs', import.meta.url));

export const GUARD_START_MARKER = '# >>> EnvGuardCC Local Guard START';
export const GUARD_END_MARKER = '# <<< EnvGuardCC Local Guard END';
export const FIREWALL_RULE_PREFIX = 'EnvGuardCC-LocalGuard-';
export const QUIC_FIREWALL_RULE_PREFIX = 'EnvGuardCC-QuicGuard-';
export const LEGACY_FIREWALL_GROUP = 'EnvGuardCC-Claude-Guard-*';

const localHostsBlock = /^# >>> EnvGuardCC Local Guard START[ \t]*\r?\n(?:(?!^# [<>]{3} EnvGuardCC )[^\n]*\n)*^# <<< EnvGuardCC Local Guard END[ \t]*(?:\r?\n|$)/gm;
const legacyHostsBlock = /^# >>> EnvGuardCC fail-closed \(([\w-]+)\) >>>[ \t]*\r?\n(?:(?!^# [<>]{3} EnvGuardCC )[^\n]*\n)*^# <<< EnvGuardCC fail-closed \(\1\) <<<[ \t]*(?:\r?\n|$)/gm;

export const GUARD_DOMAINS = Object.freeze(resolveGuardHostsDomains(DEFAULT_GUARD_SITES));

export function defaultHostsPath(platform = process.platform, env = process.env) {
  if (platform === 'win32') {
    const root = env.SystemRoot || 'C:\\Windows';
    return path.win32.join(root, 'System32', 'drivers', 'etc', 'hosts');
  }
  return '/etc/hosts';
}

export function renderHostsBlock(domains = GUARD_DOMAINS, eol = '\n') {
  const lines = [GUARD_START_MARKER];
  for (const domain of domains) {
    lines.push(`0.0.0.0 ${domain}`);
    lines.push(`:: ${domain}`);
  }
  lines.push(GUARD_END_MARKER);
  return lines.join(eol);
}

export function stripHostsBlock(content) {
  return content.replace(localHostsBlock, '').replace(legacyHostsBlock, '');
}

export function applyHostsBlock(content, domains = GUARD_DOMAINS) {
  const eol = content.includes('\r\n') ? '\r\n' : '\n';
  const cleaned = stripHostsBlock(content);
  const block = renderHostsBlock(domains, eol);
  const separator = cleaned && !cleaned.endsWith('\n') ? eol : '';
  return `${cleaned}${separator}${block}${eol}`;
}

export function hasHostsBlock(content) {
  return content.search(localHostsBlock) >= 0 || content.search(legacyHostsBlock) >= 0;
}

const settingsFile = (stateDir) => path.join(stateDir, 'local-guard.json');

export function readLocalGuardSettings(stateDir) {
  try {
    const raw = JSON.parse(readFileSync(settingsFile(stateDir), 'utf8'));
    return { enabled: raw?.enabled === true };
  } catch (error) {
    if (error.code === 'ENOENT') return { enabled: false };
    return { enabled: false };
  }
}

export async function saveLocalGuardSettings(stateDir, input) {
  const settings = { enabled: input?.enabled === true };
  const file = settingsFile(stateDir);
  const temporary = `${file}.${randomUUID()}.tmp`;
  await mkdir(stateDir, { recursive: true });
  try {
    await writeFile(temporary, JSON.stringify(settings), { mode: 0o600 });
    await rename(temporary, file);
  } finally {
    await rm(temporary, { force: true });
  }
  return settings;
}

function psSingleQuote(value) {
  return `'${String(value).replace(/'/g, "''")}'`;
}

function normalizeProgramList(programs, platform = process.platform) {
  if (!Array.isArray(programs)) return [];
  const seen = new Set();
  const result = [];
  for (const item of programs) {
    if (typeof item !== 'string') continue;
    const trimmed = item.trim();
    if (!trimmed || trimmed.length >= 512 || /[\r\n\0]/.test(trimmed)) continue;
    const isWindowsPath = platform === 'win32' || /^[a-z]:[\\/]|^\\\\/i.test(trimmed);
    const normalized = isWindowsPath ? path.win32.normalize(trimmed) : trimmed;
    const key = isWindowsPath ? normalized.toLowerCase() : normalized;
    if (!seen.has(key)) {
      seen.add(key);
      result.push(normalized);
    }
  }
  return result;
}

export function buildWindowsFirewallRules({ action, programs = [], quicPrograms = [] }) {
  const lines = [
    'Get-NetFirewallRule -DisplayName "EnvGuardCC-LocalGuard-*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue',
    'Get-NetFirewallRule -DisplayName "EnvGuardCC-QuicGuard-*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue',
    `Get-NetFirewallRule -Group '${LEGACY_FIREWALL_GROUP}' -ErrorAction SilentlyContinue | Remove-NetFirewallRule`,
  ];
  if (action === 'engage') {
    normalizeProgramList(programs, 'win32').forEach((program, index) => {
      const name = `${FIREWALL_RULE_PREFIX}Claude-${index + 1}`;
      lines.push(
        `New-NetFirewallRule -DisplayName ${psSingleQuote(name)} -Direction Outbound -Action Block -Program ${psSingleQuote(program)} -Profile Any -Description "EnvGuardCC Local Guard: block Claude outbound while protection is off" | Out-Null`
      );
    });
  } else if (action === 'release') {
    normalizeProgramList(quicPrograms, 'win32').forEach((program, index) => {
      const name = `${QUIC_FIREWALL_RULE_PREFIX}UDP443-${index + 1}`;
      lines.push(
        `New-NetFirewallRule -DisplayName ${psSingleQuote(name)} -Direction Outbound -Action Block -Protocol UDP -RemotePort 443 -Program ${psSingleQuote(program)} -Profile Any -Description "EnvGuardCC Quic Guard: block outbound UDP 443 (QUIC) while protection is active" | Out-Null`
      );
    });
  }
  lines.push('ipconfig /flushdns | Out-Null');
  return lines;
}

export function buildWindowsFirewallScript({ action, programs = [], quicPrograms = [], hostsPath, hostsContent }) {
  const lines = [
    '$ErrorActionPreference = "Stop"',
    `$hostsPath = ${psSingleQuote(hostsPath)}`,
    `$hostsB64 = ${psSingleQuote(Buffer.from(hostsContent, 'utf8').toString('base64'))}`,
    '$bytes = [Convert]::FromBase64String($hostsB64)',
    '[System.IO.File]::WriteAllBytes($hostsPath, $bytes)',
    ...buildWindowsFirewallRules({ action, programs, quicPrograms }),
  ];
  return lines.join('\r\n') + '\r\n';
}

async function isWindowsElevated(exec = execFileAsync) {
  try {
    const { stdout } = await exec(
      windowsSystemExecutable('WindowsPowerShell\\v1.0\\powershell.exe'),
      ['-NoProfile', '-NonInteractive', '-Command', '([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)'],
      { windowsHide: true, timeout: 8000 }
    );
    return stdout.trim().toLowerCase() === 'true';
  } catch {
    return false;
  }
}

async function runWindowsGuardScriptDirect(scriptContent, { exec = execFileAsync } = {}) {
  const scriptPath = path.join(tmpdir(), `envguard-local-guard-${randomUUID()}.ps1`);
  await writeFile(scriptPath, '\ufeff' + scriptContent, 'utf8');
  const psExe = windowsSystemExecutable('WindowsPowerShell\\v1.0\\powershell.exe');
  try {
    await exec(psExe, ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', scriptPath], {
      windowsHide: true,
      timeout: 30000,
    });
  } finally {
    await rm(scriptPath, { force: true }).catch(() => {});
  }
}

function loopbackRequest({ port, method = 'GET', urlPath, headers = {}, body = null, timeoutMs = 15000 }) {
  return new Promise((resolve, reject) => {
    const payload = body === null ? null : Buffer.from(JSON.stringify(body), 'utf8');
    const req = http.request(
      {
        host: '127.0.0.1',
        port,
        method,
        path: urlPath,
        headers: {
          ...headers,
          ...(payload ? { 'Content-Type': 'application/json', 'Content-Length': String(payload.length) } : {}),
        },
        agent: false,
      },
      (res) => {
        let text = '';
        res.setEncoding('utf8');
        res.on('data', (chunk) => { text += chunk; });
        res.on('end', () => {
          let json = null;
          try { json = text ? JSON.parse(text) : null; } catch { json = null; }
          resolve({ status: res.statusCode || 0, ok: (res.statusCode || 0) >= 200 && (res.statusCode || 0) < 300, json, text });
        });
      }
    );
    req.setTimeout(timeoutMs, () => req.destroy(new Error('Loopback request timed out')));
    req.once('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

function cleanPowerShellMessage(value) {
  return String(value ?? '')
    .replace(/<Objs[\s\S]*?<\/Objs>/g, ' ')
    .replace(/#<\s*CLIXML/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

export function createWindowsGuardWorkerClient({
  stateDir,
  hostsPath,
  nodePath = process.execPath,
  workerScript = WORKER_SCRIPT,
  exec = execFileAsync,
  checkElevated = () => isWindowsElevated(exec),
  requestImpl = loopbackRequest,
  parentPid = process.pid,
} = {}) {
  let session = null;
  let starting = null;
  let elevatedCached = null;

  async function isElevated() {
    if (elevatedCached === null) {
      elevatedCached = await checkElevated();
    }
    return elevatedCached;
  }

  async function ping(current) {
    if (!current) return false;
    try {
      const response = await requestImpl({
        port: current.port,
        method: 'GET',
        urlPath: '/health',
        headers: { 'X-EnvGuard-Worker-Token': current.token },
        timeoutMs: 1500,
      });
      return response.ok;
    } catch {
      return false;
    }
  }

  async function spawnWorker() {
    const workDir = stateDir || tmpdir();
    await mkdir(workDir, { recursive: true });
    const id = randomUUID();
    const token = randomBytes(32).toString('hex');
    const configPath = path.join(workDir, `guard-worker-${id}.config.json`);
    const infoFile = path.join(workDir, `guard-worker-${id}.info.json`);
    await writeFile(configPath, JSON.stringify({ token, hostsPath, parentPid, infoFile }), { mode: 0o600 });

    const psExe = windowsSystemExecutable('WindowsPowerShell\\v1.0\\powershell.exe');
    const resolvedNodePath = await realpath(nodePath).catch(() => nodePath);
    const quotedArgs = [workerScript, '--config', configPath]
      .map((arg) => `"${String(arg).replace(/"/g, '\\"')}"`)
      .join(' ');
    // 外层通过系统 powershell.exe 触发 UAC（避免 nvm 等符号链接目录上的 node.exe 触发 ERROR_NOT_SUPPORTED），
    // 内层提权后再拉起真实路径的 node.exe 后台工作进程。
    const inner = [
      '$ErrorActionPreference = "Stop"',
      '$ProgressPreference = "SilentlyContinue"',
      `Start-Process -FilePath ${psSingleQuote(resolvedNodePath)} -ArgumentList ${psSingleQuote(quotedArgs)} -WindowStyle Hidden`,
    ].join('\n');
    const encodedInner = Buffer.from(inner, 'utf16le').toString('base64');
    const launcher = [
      '$ErrorActionPreference = "Stop"',
      '$ProgressPreference = "SilentlyContinue"',
      '[Console]::OutputEncoding = [System.Text.Encoding]::UTF8',
      'try {',
      `  Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -ArgumentList @('-NoProfile','-NonInteractive','-EncodedCommand','${encodedInner}') -Verb RunAs -WindowStyle Hidden`,
      '} catch {',
      '  $code = $_.Exception.NativeErrorCode',
      '  if (-not $code -and $_.Exception.InnerException) { $code = $_.Exception.InnerException.NativeErrorCode }',
      '  if ($code -eq 1223) { [Console]::Error.WriteLine("ENVGUARD_UAC_CANCELLED"); exit 1223 }',
      '  [Console]::Error.WriteLine($_.Exception.Message)',
      '  exit 1',
      '}',
    ].join('\n');
    const encodedLauncher = Buffer.from(launcher, 'utf16le').toString('base64');

    try {
      await exec(psExe, ['-NoProfile', '-NonInteractive', '-EncodedCommand', encodedLauncher], {
        windowsHide: true,
        timeout: 60000,
      });
    } catch (error) {
      await rm(configPath, { force: true }).catch(() => {});
      await rm(infoFile, { force: true }).catch(() => {});
      const message = cleanPowerShellMessage(error.stderr || error.message || error);
      if (error.code === 1223 || /ENVGUARD_UAC_CANCELLED|canceled|cancelled|取消|1223/i.test(message)) {
        throw new Error('已取消管理员授权，本地防误连规则未变更。');
      }
      throw new Error(`启动本地防误连提权服务失败：${message}`);
    }

    const deadline = Date.now() + 15000;
    try {
      while (Date.now() < deadline) {
        try {
          const raw = await readFile(infoFile, 'utf8');
          const info = JSON.parse(raw);
          if (Number.isInteger(info?.port) && info.port > 0) {
            const candidate = { port: info.port, pid: info.pid, token };
            if (await ping(candidate)) {
              session = candidate;
              return candidate;
            }
          }
        } catch {
          // 工作进程仍在启动中
        }
        await new Promise((resolve) => setTimeout(resolve, 100));
      }
      throw new Error('本地防误连提权服务启动超时，未变更规则。');
    } finally {
      await rm(configPath, { force: true }).catch(() => {});
      await rm(infoFile, { force: true }).catch(() => {});
    }
  }

  async function ensureSession() {
    if (session && await ping(session)) return session;
    session = null;
    if (!starting) {
      starting = spawnWorker().finally(() => {
        starting = null;
      });
    }
    return starting;
  }

  async function apply({ action, programs = [], quicPrograms = [], hostsContent }) {
    if (await isElevated()) {
      const script = buildWindowsFirewallScript({ action, programs, quicPrograms, hostsPath, hostsContent });
      await runWindowsGuardScriptDirect(script, { exec });
      return;
    }
    const current = await ensureSession();
    const response = await requestImpl({
      port: current.port,
      method: 'POST',
      urlPath: '/apply',
      headers: { 'X-EnvGuard-Worker-Token': current.token },
      body: { action, programs, quicPrograms, hostsContent },
      timeoutMs: 45000,
    });
    if (!response.ok) {
      throw new Error(response.json?.error || `本地防误连执行失败（HTTP ${response.status}）`);
    }
  }

  async function shutdown({ release = false } = {}) {
    const current = session;
    session = null;
    if (!current) return;
    try {
      await requestImpl({
        port: current.port,
        method: 'POST',
        urlPath: '/shutdown',
        headers: { 'X-EnvGuard-Worker-Token': current.token },
        body: { release },
        timeoutMs: 10000,
      });
    } catch {
      // 工作进程已退出或不可达
    }
  }

  return {
    apply,
    shutdown,
    hasSession: () => Boolean(session),
  };
}

async function runWindowsGuardScript(scriptContent, { exec = execFileAsync } = {}) {
  const scriptPath = path.join(tmpdir(), `envguard-local-guard-${randomUUID()}.ps1`);
  await writeFile(scriptPath, '\ufeff' + scriptContent, 'utf8');
  const psExe = windowsSystemExecutable('WindowsPowerShell\\v1.0\\powershell.exe');
  try {
    if (await isWindowsElevated(exec)) {
      await exec(psExe, ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', scriptPath], {
        windowsHide: true,
        timeout: 30000,
      });
      return;
    }
    const launcher = `$p = Start-Process -FilePath ${psSingleQuote(psExe)} -ArgumentList @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',${psSingleQuote(scriptPath)}) -Verb RunAs -WindowStyle Hidden -Wait -PassThru; exit $p.ExitCode`;
    await exec(psExe, ['-NoProfile', '-NonInteractive', '-Command', launcher], {
      windowsHide: true,
      timeout: 60000,
    });
  } catch (error) {
    const message = String(error.stderr || error.message || error);
    if (/canceled|cancelled|取消|1223/i.test(message)) {
      throw new Error('已取消管理员授权，本地防误连规则未变更。');
    }
    throw new Error(`执行本地防误连系统操作失败：${message.trim()}`);
  } finally {
    await rm(scriptPath, { force: true }).catch(() => {});
  }
}

async function writeHostsPosix(hostsPath, content, { exec = execFileAsync } = {}) {
  try {
    await writeFile(hostsPath, content, 'utf8');
  } catch (error) {
    if (error.code !== 'EACCES' && error.code !== 'EPERM') throw error;
    if (process.platform === 'darwin') {
      const tempFile = path.join(tmpdir(), `envguard-hosts-${randomUUID()}`);
      await writeFile(tempFile, content, 'utf8');
      try {
        const escaped = (v) => v.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
        const cmd = `cp "${escaped(tempFile)}" "${escaped(hostsPath)}" && dscacheutil -flushcache`;
        await exec('/usr/bin/osascript', ['-e', `do shell script "${escaped(cmd)}" with administrator privileges`], {
          timeout: 60000,
        });
      } catch (authError) {
        if (/canceled|cancelled|-128/i.test(String(authError.stderr || authError.message))) {
          throw new Error('已取消系统授权，本地防误连规则未变更。');
        }
        throw authError;
      } finally {
        await rm(tempFile, { force: true }).catch(() => {});
      }
      return;
    }
    throw new Error(`需要管理员权限才能写入 ${hostsPath}。`);
  }
}

export function createLocalGuard({
  stateDir,
  platform = process.platform,
  hostsPath = defaultHostsPath(platform),
  findTargets = windowsClaudeTargets,
  findBrowserTarget = async () => {
    if (!stateDir || platform !== 'win32') return null;
    const choice = pickBrowser(
      await detectInstalledBrowsers({ platform }),
      await loadBrowserPreference(stateDir),
    );
    return choice?.path ?? null;
  },
  runWindowsScript = null,
  windowsWorker = null,
  writePosixHosts = writeHostsPosix,
  readText = (file) => readFile(file, 'utf8'),
  resolveDomains = () => (stateDir ? resolveGuardHostsDomains(readGuardSitesSync(stateDir)) : [...GUARD_DOMAINS]),
  gatekeeper = null,
} = {}) {
  let active = false;
  let lastError = null;
  let lastTargets = [];
  let lastQuicTargets = [];
  let windowsRulesApplied = false;
  const workerClient = platform === 'win32' && !runWindowsScript
    ? (windowsWorker ?? createWindowsGuardWorkerClient({ stateDir, hostsPath }))
    : null;

  async function resolveQuicPrograms() {
    const candidates = [];
    try {
      const found = await findTargets();
      if (Array.isArray(found?.programs)) candidates.push(...found.programs);
    } catch {
      // Claude 目标探测失败时不阻塞浏览器 QUIC 拦截规则
    }
    try {
      const browserPath = await findBrowserTarget?.();
      if (typeof browserPath === 'string' && browserPath) candidates.push(browserPath);
      else if (Array.isArray(browserPath)) candidates.push(...browserPath);
    } catch {
      // 浏览器目标探测失败时不阻塞 Claude QUIC 拦截规则
    }
    return normalizeProgramList(candidates, platform);
  }

  async function applyWindowsGuard({ action, programs = [], quicPrograms = [], hostsContent }) {
    if (runWindowsScript) {
      const script = buildWindowsFirewallScript({
        action,
        programs,
        quicPrograms,
        hostsPath,
        hostsContent,
      });
      await runWindowsScript(script);
      return;
    }
    if (workerClient) {
      await workerClient.apply({ action, programs, quicPrograms, hostsContent });
      return;
    }
    const script = buildWindowsFirewallScript({
      action,
      programs,
      quicPrograms,
      hostsPath,
      hostsContent,
    });
    await runWindowsGuardScript(script);
  }

  async function currentHostsContent() {
    try {
      return await readText(hostsPath);
    } catch (error) {
      if (error.code === 'ENOENT') return '';
      throw error;
    }
  }

  async function inspect() {
    let hostsActive = false;
    try {
      hostsActive = hasHostsBlock(await currentHostsContent());
    } catch {
      hostsActive = active;
    }
    const gatekeeperStatus = gatekeeper?.status?.() ?? null;
    active = hostsActive || Boolean(gatekeeperStatus?.running && gatekeeperStatus.blocked);
    return {
      enabled: true,
      active,
      platform,
      supportsFirewall: platform === 'win32',
      supportsHosts: platform === 'win32' || platform === 'darwin' || platform === 'linux',
      blockedPrograms: lastTargets.length,
      quicBlockedPrograms: lastQuicTargets.length,
      domains: resolveDomains().length,
      gatekeeper: gatekeeperStatus,
      lastError,
    };
  }

  async function engage() {
    if (gatekeeper) {
      await gatekeeper.setBlocked(true);
    }
    const existing = await currentHostsContent();
    const nextHosts = applyHostsBlock(existing, resolveDomains());
    try {
      if (platform === 'win32') {
        let programs = [];
        try {
          const found = await findTargets();
          programs = normalizeProgramList(found.programs ?? [], platform);
        } catch {
          programs = [];
        }
        await applyWindowsGuard({
          action: 'engage',
          programs,
          quicPrograms: [],
          hostsContent: nextHosts,
        });
        lastTargets = programs;
        lastQuicTargets = [];
        windowsRulesApplied = true;
      } else {
        await writePosixHosts(hostsPath, nextHosts);
      }
      active = true;
      lastError = null;
      return await inspect();
    } catch (error) {
      lastError = error.message;
      throw error;
    }
  }

  async function release({ quiet = false, force = false, canUnblock = () => true, blockQuic = false } = {}) {
    const unblock = async () => {
      if (!canUnblock()) throw new Error('虚拟网卡状态已变化，请重新检测后再启动保护。');
      await gatekeeper?.setBlocked(false);
    };
    const existing = await currentHostsContent();
    const hostsHadBlock = hasHostsBlock(existing);
    const shouldApplyQuic = platform === 'win32' && blockQuic === true;
    const needsSystemCleanup = platform === 'win32'
      ? (hostsHadBlock || windowsRulesApplied || lastTargets.length > 0 || lastQuicTargets.length > 0 || shouldApplyQuic)
      : (hostsHadBlock || active);
    if (!force && !needsSystemCleanup) {
      await unblock();
      active = false;
      lastError = null;
      return await inspect();
    }
    if (shouldApplyQuic && !canUnblock()) {
      throw new Error('虚拟网卡状态已变化，请重新检测后再启动保护。');
    }
    const nextHosts = stripHostsBlock(existing);
    try {
      if (platform === 'win32') {
        const quicPrograms = shouldApplyQuic ? await resolveQuicPrograms() : [];
        await applyWindowsGuard({
          action: 'release',
          programs: [],
          quicPrograms,
          hostsContent: nextHosts,
        });
        lastQuicTargets = quicPrograms;
        windowsRulesApplied = quicPrograms.length > 0;
      } else {
        await writePosixHosts(hostsPath, nextHosts);
      }
      if (hasHostsBlock(await currentHostsContent())) throw new Error('本机防误连 hosts 区块仍未清除。');
      await unblock();
      active = false;
      lastTargets = [];
      lastError = null;
      return await inspect();
    } catch (error) {
      lastError = error.message;
      if (quiet) return await inspect();
      throw error;
    }
  }

  async function shutdown() {
    try {
      await release();
    } finally {
      try {
        await gatekeeper?.stop();
      } finally {
        await workerClient?.shutdown({ release: false });
      }
    }
  }

  return {
    inspect,
    engage,
    release,
    syncQuicGuard: ({ canUnblock = () => true } = {}) => release({ force: true, canUnblock, blockQuic: true }),
    blockProxy: () => gatekeeper?.setBlocked(true),
    shutdown,
    isEnabled: () => true,
  };
}
