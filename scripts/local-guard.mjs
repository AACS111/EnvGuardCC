// 轻量级本地防误连模块（无代理内核依赖）：
// 未开启环境防护时，通过受管 hosts 区块 + Windows 防火墙出站规则（按 Claude.exe 路径）
// 阻止本机直连或 TUN 下的 Claude 误连；开启保护时仅允许经已验证的 TUN 出站。

import { createHash, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { mkdir, readFile, rename, rm, stat, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { windowsClaudeTargets } from './windows-claude-targets.mjs';
import { DEFAULT_GUARD_SITES, readGuardSitesSync, resolveGuardHostsDomains } from './guard-sites.mjs';
import { applyHostsGuardWithService } from './timezone-service.mjs';
import { detectInstalledBrowsers, loadBrowserPreference, pickBrowser } from './browser-catalog.mjs';
import { readWindowsFirewallDrops } from './windows-firewall-drops.mjs';
import { createWindowsGuardServiceClient, isWindowsGuardServiceAbsentOrStopped } from './windows-guard-service.mjs';
import {
  GUARD_START_MARKER,
  GUARD_END_MARKER,
  FIREWALL_RULE_PREFIX,
  QUIC_FIREWALL_RULE_PREFIX,
  UDP_LEAK_FIREWALL_RULE_PREFIX,
  IPV6_FIREWALL_RULE_PREFIX,
  STUN_DNS_UDP_PORTS,
  LEGACY_FIREWALL_GROUP,
  localHostsBlockPattern,
  legacyHostsBlockPattern,
  renderHostsBlock as renderGuardHostsBlock,
  stripHostsBlock,
  applyHostsBlock as applyGuardHostsBlock,
  hasHostsBlock,
  psSingleQuote,
  normalizeProgramList,
  buildWindowsFirewallRules,
  formatPowerShellExecError,
  runPowerShellScriptViaStdin,
} from './local-guard-core.mjs';

export {
  GUARD_START_MARKER,
  GUARD_END_MARKER,
  FIREWALL_RULE_PREFIX,
  QUIC_FIREWALL_RULE_PREFIX,
  UDP_LEAK_FIREWALL_RULE_PREFIX,
  IPV6_FIREWALL_RULE_PREFIX,
  STUN_DNS_UDP_PORTS,
  LEGACY_FIREWALL_GROUP,
  stripHostsBlock,
  hasHostsBlock,
  buildWindowsFirewallRules,
  formatPowerShellExecError,
  runPowerShellScriptViaStdin,
};

function hasDanglingGuardEntry(content, domains = GUARD_DOMAINS) {
  if (!content) return false;
  const domainSet = new Set(Array.isArray(domains) ? domains.map((d) => String(d).toLowerCase()) : []);
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    if (
      line.startsWith(GUARD_START_MARKER)
      || line.startsWith(GUARD_END_MARKER)
      || /^# [<>]{3} EnvGuardCC fail-closed \(/.test(line)
    ) {
      return true;
    }
    const stripped = line.replace(/\s+#.*$/, '').trim();
    const m = /^(?:0\.0\.0\.0|::)\s+(\S+)$/.exec(stripped);
    if (m && domainSet.has(m[1].toLowerCase())) return true;
  }
  return false;
}

function hasExpectedGuardEntries(content, domains = GUARD_DOMAINS) {
  if (!content || !Array.isArray(domains) || domains.length === 0) return false;
  const match = new RegExp(localHostsBlockPattern, 'm').exec(content);
  if (!match) return false;
  const entries = new Set();
  for (const rawLine of match[0].split(/\r?\n/)) {
    const line = rawLine.trim();
    const m = /^(?:0\.0\.0\.0|::)\s+(\S+)$/.exec(line);
    if (m) entries.add(line);
  }
  return domains.every((d) => entries.has(`0.0.0.0 ${d}`) && entries.has(`:: ${d}`));
}

export const GUARD_DOMAINS = Object.freeze(resolveGuardHostsDomains(DEFAULT_GUARD_SITES));

export function defaultHostsPath(platform = process.platform, env = process.env) {
  if (platform === 'win32') {
    const root = env.SystemRoot || 'C:\\Windows';
    return path.win32.join(root, 'System32', 'drivers', 'etc', 'hosts');
  }
  return '/etc/hosts';
}

export function renderHostsBlock(domains = GUARD_DOMAINS, eol = '\n') {
  return renderGuardHostsBlock(domains, eol);
}

export function applyHostsBlock(content, domains = GUARD_DOMAINS) {
  return applyGuardHostsBlock(content, domains);
}

function countHostsBlocks(content) {
  if (!content) return 0;
  const localMatches = content.match(new RegExp(localHostsBlockPattern, 'gm'))?.length ?? 0;
  const legacyMatches = content.match(new RegExp(legacyHostsBlockPattern, 'gm'))?.length ?? 0;
  return localMatches + legacyMatches;
}

const settingsFile = (stateDir) => path.join(stateDir, 'local-guard.json');

export function readLocalGuardSettings(stateDir) {
  try {
    const raw = JSON.parse(readFileSync(settingsFile(stateDir), 'utf8'));
    return {
      enabled: raw?.enabled === true,
      lockOnExit: raw?.lockOnExit !== false,
      blockIpv6: raw?.blockIpv6 !== false,
      blockStunDnsUdp: raw?.blockStunDnsUdp !== false,
    };
  } catch (error) {
    if (error.code === 'ENOENT') return { enabled: false, lockOnExit: true, blockIpv6: true, blockStunDnsUdp: true };
    return { enabled: false, lockOnExit: true, blockIpv6: true, blockStunDnsUdp: true };
  }
}

export async function saveLocalGuardSettings(stateDir, input) {
  const settings = {
    enabled: input?.enabled === true,
    lockOnExit: input?.lockOnExit !== false,
    blockIpv6: input?.blockIpv6 !== false,
    blockStunDnsUdp: input?.blockStunDnsUdp !== false,
  };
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

// 防火墙规则构造已抽离至 ./local-guard-core.mjs 并在顶部 re-export。

export function buildWindowsHostsWriteLines({ hostsPath, hostsContent, forceHostsWrite = false, prefixLines = [], suffixLines = [], failBeforeSuffix = false }) {
  const hostsBytes = Buffer.from(hostsContent, 'utf8');
  const expectedHostsHash = createHash('sha256').update(hostsBytes).digest('hex').toUpperCase();
  return [
    ...prefixLines,
    `$hostsPath = ${psSingleQuote(hostsPath)}`,
    `$hostsB64 = ${psSingleQuote(hostsBytes.toString('base64'))}`,
    '$bytes = [Convert]::FromBase64String($hostsB64)',
    '$egccHostsErr = $null',
    '$egccHostsAccessDenied = $false',
    'try {',
    '  $egccSame = $false',
    '  if ([System.IO.File]::Exists($hostsPath)) {',
    '    $egccSha = [System.Security.Cryptography.SHA256]::Create()',
    '    try {',
    '      $egccHash = [System.BitConverter]::ToString($egccSha.ComputeHash([System.IO.File]::ReadAllBytes($hostsPath))).Replace("-", "")',
    `      $egccSame = ($egccHash -eq '${expectedHostsHash}')`,
    '    } finally { $egccSha.Dispose() }',
    '  }',
    `  $egccForceWrite = ${forceHostsWrite ? '$true' : '$false'}`,
    '  if ((-not $egccSame) -or $egccForceWrite) {',
    '    if ([System.IO.File]::Exists($hostsPath)) {',
    '      $egccAttr = [System.IO.File]::GetAttributes($hostsPath)',
    '      $egccClear = [System.IO.FileAttributes]::ReadOnly -bor [System.IO.FileAttributes]::Hidden -bor [System.IO.FileAttributes]::System',
    '      if (($egccAttr -band $egccClear) -ne 0) {',
    '        [System.IO.File]::SetAttributes($hostsPath, ($egccAttr -band (-bnot $egccClear)))',
    '      }',
    '    }',
    '    if (-not $egccSame) {',
    '      [System.IO.File]::WriteAllBytes($hostsPath, $bytes)',
    '    }',
    '  }',
    '} catch {',
    '  $egccHostsErr = $_.Exception.Message',
    "  $egccInner = $_.Exception.InnerException",
    "  $egccHostsAccessDenied = ($_.Exception -is [System.UnauthorizedAccessException]) -or ($egccInner -is [System.UnauthorizedAccessException]) -or ($egccHostsErr -match '拒绝|denied')",
    '}',
    ...(failBeforeSuffix
      ? [
          'if ($egccHostsErr) {',
          '  if ($egccHostsAccessDenied) { throw "写入 hosts 失败，已中止放行（可能被安全软件锁定或拒绝访问）：$egccHostsErr" }',
          '  throw "写入 hosts 失败，已中止放行：$egccHostsErr"',
          '}',
          ...suffixLines,
        ]
      : [
          ...suffixLines,
          'if ($egccHostsErr) {',
          '  if ($egccHostsAccessDenied) { throw "Windows 防火墙规则已生效，但写入 hosts 失败（可能被安全软件锁定或拒绝访问）：$egccHostsErr" }',
          '  throw "Windows 防火墙规则已生效，但写入 hosts 失败：$egccHostsErr"',
          '}',
        ]),
  ];
}

export function buildWindowsHostsWriteScript({ hostsPath, hostsContent, forceHostsWrite = false }) {
  return buildWindowsHostsWriteLines({
    hostsPath,
    hostsContent,
    forceHostsWrite,
    prefixLines: ['$ErrorActionPreference = "Stop"'],
  }).join('\r\n') + '\r\n';
}

export function buildWindowsFirewallScript({
  action,
  programs = [],
  quicPrograms = [],
  tunPrograms = null,
  blockStunDnsUdp = true,
  blockIpv6 = true,
  hostsPath,
  hostsContent,
  forceHostsWrite = false,
}) {
  const firewall = buildWindowsFirewallRules({ action, programs, quicPrograms, tunPrograms, blockStunDnsUdp, blockIpv6 });
  if (typeof hostsContent !== 'string') {
    return ['$ErrorActionPreference = "Stop"', ...firewall].join('\r\n') + '\r\n';
  }
  const lines = buildWindowsHostsWriteLines({
    hostsPath,
    hostsContent,
    forceHostsWrite,
    prefixLines: ['$ErrorActionPreference = "Stop"', ...(tunPrograms !== null ? firewall : [])],
    suffixLines: tunPrograms === null ? firewall : [],
    failBeforeSuffix: action === 'release' && tunPrograms === null,
  });
  return lines.join('\r\n') + '\r\n';
}

// runPowerShellScriptViaStdin / formatPowerShellExecError 已抽离至 ./local-guard-core.mjs 并在顶部 re-export。

export function classifyHostsError(error, { readOnly = false, platform = process.platform, isHostsPhase = false } = {}) {
  if (!error) {
    return {
      code: null,
      reason: null,
      message: '',
    };
  }
  const msg = String(error?.message || error || '');
  if (error?.code === 1223 || /ENVGUARD_UAC_CANCELLED|已取消管理员授权/.test(msg)) {
    return {
      code: 'HOSTS_PERMISSION_DENIED',
      reason: 'permission',
      message: msg || '已取消管理员授权，本地防误连规则未变更。',
    };
  }
  const hostsScoped = Boolean(
    isHostsPhase
    || error?.isHostsError
    || error?.hostsCode === 'HOSTS_LOCKED_BY_SECURITY_SOFTWARE'
    || error?.code === 'HOSTS_LOCKED_BY_SECURITY_SOFTWARE'
    || /防火墙规则已生效|写入\s*hosts|hosts\s*写入|\bhosts\b/i.test(msg)
  );
  const isAccessDenied = error?.code === 'HOSTS_LOCKED_BY_SECURITY_SOFTWARE'
    || error?.code === 'EACCES'
    || error?.code === 'EPERM'
    || /EACCES|EPERM|拒绝访问|访问被拒绝|Access(?: is)? Denied|UnauthorizedAccessException|写入\s*hosts\s*被拒绝/i.test(msg);
  if (hostsScoped && isAccessDenied && platform === 'win32') {
    return {
      code: 'HOSTS_LOCKED_BY_SECURITY_SOFTWARE',
      reason: 'security_software',
      message: msg,
    };
  }
  if (hostsScoped && isAccessDenied) {
    return {
      code: 'HOSTS_PERMISSION_DENIED',
      reason: 'permission',
      message: msg,
    };
  }
  if (isAccessDenied) {
    return {
      code: 'GUARD_PERMISSION_DENIED',
      reason: 'permission',
      message: msg,
    };
  }
  if (readOnly && hostsScoped) {
    return {
      code: 'HOSTS_READONLY',
      reason: 'readonly',
      message: msg,
    };
  }
  return {
    code: hostsScoped ? 'HOSTS_WRITE_FAILED' : null,
    reason: null,
    message: msg,
  };
}

async function writeHostsPosix(hostsPath, content) {
  try {
    await writeFile(hostsPath, content, 'utf8');
  } catch (error) {
    if (error.code !== 'EACCES' && error.code !== 'EPERM') throw error;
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
  configureMacGuard = applyHostsGuardWithService,
  readText = (file) => readFile(file, 'utf8'),
  checkReadOnly = null,
  resolveDomains = () => (stateDir ? resolveGuardHostsDomains(readGuardSitesSync(stateDir)) : [...GUARD_DOMAINS]),
  gatekeeper = null,
} = {}) {
  let active = false;
  let lastError = null;
  let lastErrorCode = null;
  let lastLockReason = null;
  let lastTargets = [];
  const initialSettings = stateDir ? readLocalGuardSettings(stateDir) : { lockOnExit: true, blockIpv6: true, blockStunDnsUdp: true };
  let lockOnExit = initialSettings.lockOnExit;
  let blockIpv6 = initialSettings.blockIpv6;
  let blockStunDnsUdp = initialSettings.blockStunDnsUdp;
  const useMacService = platform === 'darwin' && hostsPath === defaultHostsPath('darwin') && writePosixHosts === writeHostsPosix;
  let macEverApplied = false;
  async function applyMacGuard(blocked) {
    if (!await configureMacGuard(blocked, blocked ? resolveDomains() : [])) {
      throw new Error('当前构建未包含本地防误连系统服务，请升级或重新构建桌面版。');
    }
    if (blocked) macEverApplied = true;
  }
  let lastQuicTargets = [];
  let cachedClaudePrograms = null;
  let cachedClaudeProgramsAt = 0;
  const CLAUDE_TARGETS_CACHE_TTL_MS = 120_000;
  let windowsRulesApplied = false;
  let windowsEverApplied = false;
  let guardOperation = Promise.resolve();
  const serializeGuard = (operation) => {
    const next = guardOperation.then(operation);
    guardOperation = next.catch(() => {});
    return next;
  };
  const workerClient = platform === 'win32' && !runWindowsScript
    ? (windowsWorker ?? createWindowsGuardServiceClient())
    : null;

  async function resolveClaudePrograms({ preferCache = false, allowStaleCache = false, requireCurrent = false } = {}) {
    if (preferCache && Array.isArray(cachedClaudePrograms)) {
      const withinTtl = (Date.now() - cachedClaudeProgramsAt) < CLAUDE_TARGETS_CACHE_TTL_MS;
      if (withinTtl || (allowStaleCache && cachedClaudePrograms.length > 0)) {
        return cachedClaudePrograms;
      }
    }
    try {
      const found = await findTargets();
      const programs = normalizeProgramList(found?.programs ?? [], platform);
      cachedClaudePrograms = programs;
      cachedClaudeProgramsAt = Date.now();
      return programs;
    } catch (error) {
      if (requireCurrent) throw error;
      return Array.isArray(cachedClaudePrograms) ? cachedClaudePrograms : [];
    }
  }

  async function resolveQuicPrograms(claudePrograms) {
    const candidates = [...claudePrograms];
    try {
      const browserPath = await findBrowserTarget?.();
      if (typeof browserPath === 'string' && browserPath) candidates.push(browserPath);
      else if (Array.isArray(browserPath)) candidates.push(...browserPath);
    } catch {
      // 浏览器目标探测失败时不阻塞 Claude QUIC 拦截规则
    }
    return normalizeProgramList(candidates, platform);
  }

  async function applyWindowsGuard({ action, programs = [], quicPrograms = [], tunPrograms = null, hostsContent, hostsDomains = null, forceHostsWrite = false, canApply = () => true }) {
    if (!canApply()) {
      throw new Error('虚拟网卡状态已变化，请重新检测后再启动保护。');
    }
    if (runWindowsScript) {
      const script = buildWindowsFirewallScript({
        action,
        programs,
        quicPrograms,
        tunPrograms,
        blockStunDnsUdp,
        blockIpv6,
        hostsPath,
        hostsContent,
        forceHostsWrite,
      });
      await runWindowsScript(script);
      windowsEverApplied = true;
      return;
    }
    await workerClient.apply({ action, programs, quicPrograms, tunPrograms, blockStunDnsUdp, blockIpv6, hostsContent, hostsDomains, lockOnExit, forceHostsWrite, canApply });
    windowsEverApplied = true;
  }

  async function currentHostsContent() {
    try {
      return await readText(hostsPath);
    } catch (error) {
      if (error.code === 'ENOENT') return '';
      throw error;
    }
  }

  async function isHostsReadOnly() {
    if (typeof checkReadOnly === 'function') {
      try { return Boolean(await checkReadOnly(hostsPath)); } catch { return null; }
    }
    if (platform !== 'win32') return false;
    try {
      const info = await stat(hostsPath);
      return (info.mode & 0o200) === 0;
    } catch {
      return null;
    }
  }

  async function inspectHostsHealth({ expectedBlocked = true } = {}) {
    let exists = true;
    let content = '';
    let readError = null;
    try {
      content = await readText(hostsPath);
    } catch (error) {
      if (error?.code === 'ENOENT') {
        exists = false;
      } else {
        exists = null;
        readError = error?.message || String(error);
      }
    }
    const domains = resolveDomains();
    const hasGuardBlock = exists === true ? hasHostsBlock(content) : (readError ? null : false);
    const guardBlockCount = exists === true ? countHostsBlocks(content) : 0;
    const hasExpectedEntries = exists === true ? hasExpectedGuardEntries(content, domains) : false;
    const hasOrphanEntry = exists === true ? hasDanglingGuardEntry(content, domains) : false;
    const readOnly = exists === true ? await isHostsReadOnly() : false;
    const hasResidualBlock = Boolean(!expectedBlocked && (hasGuardBlock === true || hasOrphanEntry));
    const hasDuplicateBlock = guardBlockCount > 1;
    const readDenied = Boolean(readError && platform === 'win32' && /EACCES|EPERM|拒绝访问|访问被拒绝|Access(?: is)? Denied/i.test(readError));
    const lockReason = readError ? (readDenied ? 'read_denied' : 'read_failed') : lastLockReason;
    const errorCode = readError ? (readDenied ? 'HOSTS_READ_DENIED' : 'HOSTS_READ_FAILED') : lastErrorCode;
    return {
      path: hostsPath,
      exists,
      hasGuardBlock,
      guardBlockCount,
      hasExpectedEntries,
      hasDuplicateBlock,
      hasResidualBlock,
      readOnly,
      readError,
      lockReason,
      errorCode,
    };
  }

  async function inspect({ expectedBlocked = true } = {}) {
    const hostsHealth = await inspectHostsHealth({ expectedBlocked });
    const hostsActive = hostsHealth.hasGuardBlock === null ? active : hostsHealth.hasGuardBlock;
    const gatekeeperStatus = gatekeeper?.status?.() ?? null;
    active = hostsActive || Boolean(gatekeeperStatus?.running && gatekeeperStatus.blocked);
    return {
      enabled: true,
      active,
      lockOnExit,
      blockIpv6,
      blockStunDnsUdp,
      platform,
      supportsFirewall: platform === 'win32',
      supportsHosts: platform === 'win32' || platform === 'darwin' || platform === 'linux',
      blockedPrograms: lastTargets.length,
      quicBlockedPrograms: lastQuicTargets.length,
      domains: resolveDomains().length,
      gatekeeper: gatekeeperStatus,
      lastError,
      lastErrorCode,
      hostsHealth,
    };
  }

  function engage(options) { return serializeGuard(() => engageGuard(options)); }

  async function engageGuard({ preferCachedTargets = true, allowStaleCache = false, canEngage = () => true, forceHostsWrite = false, skipGatekeeper = false } = {}) {
    if (!canEngage()) return await inspect();
    if (gatekeeper && !skipGatekeeper) {
      await gatekeeper.setBlocked(true);
    }
    let hostsReadErr = null;
    try {
      let existing = '';
      if (platform === 'win32') {
        try {
          existing = await currentHostsContent();
        } catch (error) {
          hostsReadErr = error;
        }
      } else {
        existing = await currentHostsContent();
      }
      const nextHosts = applyHostsBlock(existing, resolveDomains());
      if (platform === 'win32') {
        const programs = await resolveClaudePrograms({ preferCache: preferCachedTargets, allowStaleCache });
        if (!canEngage()) return await inspect();
        const useWorkerPath = Boolean(workerClient && !runWindowsScript);
        const hostsDomains = resolveDomains();
        const firewallHostsArg = hostsReadErr ? null : nextHosts;
        try {
          await applyWindowsGuard({
            action: 'engage',
            programs,
            quicPrograms: [],
            hostsContent: firewallHostsArg,
            hostsDomains,
            forceHostsWrite,
          });
        } catch (error) {
          if (/防火墙规则已生效/.test(String(error?.message || ''))) {
            lastTargets = programs;
            lastQuicTargets = [];
            windowsRulesApplied = true;
            windowsEverApplied = true;
          }
          throw error;
        }
        lastTargets = programs;
        lastQuicTargets = [];
        windowsRulesApplied = true;
        if (hostsReadErr && !useWorkerPath) {
          throw Object.assign(
            new Error(`Windows 防火墙规则已生效，但读取 hosts 失败：${hostsReadErr?.message || hostsReadErr}`, { cause: hostsReadErr }),
            {
              ...(hostsReadErr?.code ? { code: hostsReadErr.code } : {}),
              isHostsError: true,
            },
          );
        }
      } else if (useMacService) {
        if (!canEngage()) return await inspect();
        await applyMacGuard(true);
      } else {
        if (!canEngage()) return await inspect();
        await writePosixHosts(hostsPath, nextHosts);
      }
      active = true;
      lastError = null;
      lastErrorCode = null;
      lastLockReason = null;
      return await inspect();
    } catch (error) {
      const classified = classifyHostsError(error, { platform, isHostsPhase: Boolean(hostsReadErr && error === hostsReadErr) });
      lastError = classified.message || error.message;
      lastErrorCode = classified.code;
      lastLockReason = classified.reason;
      throw Object.assign(new Error(lastError, { cause: error }), {
        ...(error?.code ? { code: error.code } : {}),
        ...(classified.code ? { hostsCode: classified.code } : {}),
        ...(error?.serviceCode ? { serviceCode: error.serviceCode } : {}),
        ...(error?.servicePhase ? { servicePhase: error.servicePhase } : {}),
      });
    }
  }

  function release(options) { return serializeGuard(() => releaseGuard(options)); }

  async function releaseGuard({ quiet = false, force = false, canUnblock = () => true, blockQuic = false, tunOnly = false, forceHostsWrite = false } = {}) {
    let releasedSystemState = false;
    let rolledBackToBlocked = false;
    const assertCanUnblock = () => {
      if (!canUnblock()) {
        throw new Error('虚拟网卡状态已变化，请重新检测后再启动保护。');
      }
    };
    const unblock = async () => {
      assertCanUnblock();
      releasedSystemState = true;
      await gatekeeper?.setBlocked(false);
      assertCanUnblock();
    };
    let hostsReadErr = null;
    try {
      let existing = '';
      if (platform === 'win32') {
        try {
          existing = await currentHostsContent();
        } catch (error) {
          hostsReadErr = error;
        }
      } else {
        existing = await currentHostsContent();
      }
      const hostsHadBlock = hostsReadErr ? true : hasHostsBlock(existing);
      const shouldApplyQuic = platform === 'win32' && blockQuic === true;
      const needsSystemCleanup = platform === 'win32'
        ? (hostsHadBlock || windowsRulesApplied || lastTargets.length > 0 || lastQuicTargets.length > 0 || shouldApplyQuic)
        : (hostsHadBlock || active);
      if (!force && !needsSystemCleanup) {
        await unblock();
        active = false;
        lastTargets = [];
        lastError = null;
        lastErrorCode = null;
        lastLockReason = null;
        const report = await inspect({ expectedBlocked: false });
        assertCanUnblock();
        return report;
      }
      const nextHosts = stripHostsBlock(existing);
      if (platform === 'win32') {
        assertCanUnblock();
        const useWorkerPath = Boolean(workerClient && !runWindowsScript);
        if (hostsReadErr && !useWorkerPath) {
          throw Object.assign(
            new Error(`读取 hosts 失败，已中止放行操作：${hostsReadErr?.message || hostsReadErr}`, { cause: hostsReadErr }),
            {
              ...(hostsReadErr?.code ? { code: hostsReadErr.code } : {}),
              isHostsError: true,
            },
          );
        }
        const claudePrograms = shouldApplyQuic ? await resolveClaudePrograms({ requireCurrent: tunOnly }) : [];
        const quicPrograms = shouldApplyQuic ? await resolveQuicPrograms(claudePrograms) : [];
        assertCanUnblock();
        const firewallHostsArg = hostsReadErr ? null : nextHosts;
        releasedSystemState = true;
        try {
          await applyWindowsGuard({
            action: 'release',
            programs: [],
            quicPrograms,
            tunPrograms: tunOnly ? claudePrograms : null,
            hostsContent: firewallHostsArg,
            forceHostsWrite,
            canApply: canUnblock,
          });
        } catch (error) {
          if (/防火墙规则已生效/.test(String(error?.message || ''))) {
            lastQuicTargets = quicPrograms;
            windowsRulesApplied = quicPrograms.length > 0;
            windowsEverApplied = true;
          }
          throw error;
        }
        lastQuicTargets = quicPrograms;
        windowsRulesApplied = quicPrograms.length > 0;
      } else if (useMacService) {
        assertCanUnblock();
        releasedSystemState = true;
        await applyMacGuard(false);
      } else {
        assertCanUnblock();
        releasedSystemState = true;
        await writePosixHosts(hostsPath, nextHosts);
      }
      try {
        const verifiedContent = await currentHostsContent();
        if (hasHostsBlock(verifiedContent) || hasDanglingGuardEntry(verifiedContent, resolveDomains())) {
          throw new Error('本机防误连 hosts 区块仍未清除。');
        }
      } catch (verifyError) {
        if (verifyError?.message === '本机防误连 hosts 区块仍未清除。') throw Object.assign(verifyError, { isHostsError: true });
        const prefix = platform === 'win32' ? 'Windows 防火墙规则已生效，但核验 hosts 失败' : '核验 hosts 失败';
        throw Object.assign(
          new Error(`${prefix}：${verifyError?.message || verifyError}`, { cause: verifyError }),
          { ...(verifyError?.code ? { code: verifyError.code } : {}), isHostsError: true },
        );
      }
      await unblock();
      active = false;
      lastTargets = [];
      lastError = null;
      lastErrorCode = null;
      lastLockReason = null;
      const report = await inspect({ expectedBlocked: false });
      assertCanUnblock();
      return report;
    } catch (error) {
      let effectiveError = error;
      let rollbackFailed = false;
      const isUacCancelled = effectiveError?.code === 1223
        || /ENVGUARD_UAC_CANCELLED|已取消管理员授权/.test(String(effectiveError?.message || ''));
      if (releasedSystemState && !isUacCancelled && !canUnblock()) {
        const rbErrors = [];
        try {
          await gatekeeper?.setBlocked(true);
        } catch (gkErr) {
          rbErrors.push(gkErr);
        }
        try {
          await engageGuard({ preferCachedTargets: true, skipGatekeeper: true });
          rolledBackToBlocked = true;
        } catch (egErr) {
          rbErrors.push(egErr);
        }
        if (rbErrors.length > 0) {
          rollbackFailed = true;
          const rbMsg = rbErrors.map((e) => e?.message || String(e)).join('；');
          effectiveError = Object.assign(
            new Error(`${error?.message || error}；且重新合闸失败：${rbMsg}`, { cause: error }),
            {
              ...(rbErrors[0]?.code || error?.code ? { code: rbErrors[0]?.code || error?.code } : {}),
              rollbackFailed: true,
            },
          );
        }
      }
      const classified = classifyHostsError(effectiveError, { platform });
      lastError = classified.message || effectiveError.message;
      lastErrorCode = classified.code;
      lastLockReason = classified.reason;
      if (quiet) return await inspect({ expectedBlocked: rolledBackToBlocked || !canUnblock() });
      throw Object.assign(new Error(lastError, { cause: effectiveError }), {
        ...(effectiveError?.code ? { code: effectiveError.code } : {}),
        ...(classified.code ? { hostsCode: classified.code } : {}),
        ...(rollbackFailed ? { rollbackFailed: true } : {}),
      });
    }
  }

  async function shutdown({ keepEngaged = lockOnExit } = {}) {
    let finalStateApplied = false;
    try {
      if (keepEngaged) {
        const hadRuntimeSession = platform === 'win32'
          ? (windowsEverApplied || windowsRulesApplied || lastTargets.length > 0 || lastQuicTargets.length > 0 || Boolean(workerClient?.hasSession?.()))
          : (macEverApplied || active);
        let hostsBlocked = false;
        let hostsReadError = null;
        try {
          hostsBlocked = hasHostsBlock(await currentHostsContent());
        } catch (error) {
          if (error?.code !== 'ENOENT') hostsReadError = error;
        }
        const hasSystemSession = hadRuntimeSession || hostsBlocked || Boolean(hostsReadError);
        if (hasSystemSession) {
          try {
            // On app exit, reuse cached targets (even if TTL expired) to skip cold PowerShell Appx enumeration;
            // the firewall engage script still discovers any live claude.exe processes directly.
            await engage({ preferCachedTargets: true, allowStaleCache: true });
            finalStateApplied = true;
          } catch (error) {
            if (!(platform === 'win32' && !hadRuntimeSession && !hostsReadError && hostsBlocked
              && isWindowsGuardServiceAbsentOrStopped(error))) {
              throw error;
            }
          }
        } else {
          await gatekeeper?.setBlocked(false);
          finalStateApplied = true;
        }
      } else {
        await release();
        finalStateApplied = true;
      }
    } finally {
      try {
        await gatekeeper?.stop();
      } finally {
        await workerClient?.shutdown({ release: false, detach: finalStateApplied });
      }
    }
  }

  function setLockOnExit(value) {
    return serializeGuard(() => updateLockOnExit(value));
  }

  async function updateLockOnExit(value) {
    const next = value === true;
    const previous = lockOnExit;
    try {
      await workerClient?.syncExitLock?.(next);
      if (stateDir) {
        const current = readLocalGuardSettings(stateDir);
        await saveLocalGuardSettings(stateDir, { ...current, lockOnExit: next });
      }
    } catch (error) {
      try {
        await workerClient?.syncExitLock?.(previous);
      } catch {
        throw new Error('退出锁定同步失败，无法确认守护进程状态。请重试。', { cause: error });
      }
      throw error;
    }
    lockOnExit = next;
    return lockOnExit;
  }

  async function setBlockIpv6(value) {
    const next = value !== false;
    if (stateDir) {
      const current = readLocalGuardSettings(stateDir);
      await saveLocalGuardSettings(stateDir, { ...current, blockIpv6: next });
    }
    blockIpv6 = next;
    return blockIpv6;
  }

  async function setBlockStunDnsUdp(value) {
    const next = value !== false;
    if (stateDir) {
      const current = readLocalGuardSettings(stateDir);
      await saveLocalGuardSettings(stateDir, { ...current, blockStunDnsUdp: next });
    }
    blockStunDnsUdp = next;
    return blockStunDnsUdp;
  }

  async function readFirewallDrops(sinceMs = 0) {
    if (platform !== 'win32') return [];
    const safeSince = Number.isFinite(sinceMs) && sinceMs > 0 ? Math.floor(sinceMs) : 0;
    if (workerClient?.readFirewallDrops) {
      const items = await workerClient.readFirewallDrops(safeSince).catch(() => []);
      if (items.length > 0) return items;
    }
    return readWindowsFirewallDrops({ platform, sinceMs: safeSince }).catch(() => []);
  }

  function repairHosts({ expectedBlocked = true, canUnblock = () => !expectedBlocked, blockQuic = false, tunOnly = false } = {}) {
    return serializeGuard(async () => {
      if (expectedBlocked) {
        await engageGuard({ preferCachedTargets: false, forceHostsWrite: true });
        return inspect({ expectedBlocked: true });
      }
      return await releaseGuard({ force: true, canUnblock, blockQuic, tunOnly, forceHostsWrite: true });
    });
  }

  return {
    inspect,
    inspectHostsHealth,
    repairHosts,
    engage,
    release,
    syncQuicGuard: ({ canUnblock = () => true, tunOnly = false } = {}) => release({ force: true, canUnblock, blockQuic: true, tunOnly }),
    blockProxy: () => gatekeeper?.setBlocked(true),
    readFirewallDrops,
    resetWindowsSession: () => workerClient?.resetSession?.() ?? Promise.resolve(),
    shutdown,
    getLockOnExit: () => lockOnExit,
    setLockOnExit,
    getBlockIpv6: () => blockIpv6,
    setBlockIpv6,
    getBlockStunDnsUdp: () => blockStunDnsUdp,
    setBlockStunDnsUdp,
    isEnabled: () => true,
  };
}
