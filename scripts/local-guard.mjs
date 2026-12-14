// 轻量级本地防误连模块（无代理内核依赖）：
// 未开启环境防护时，通过受管 hosts 区块 + Windows 防火墙出站规则（按 Claude.exe 路径）
// 阻止本机直连或 TUN 下的 Claude 误连；开启保护时仅允许经已验证的 TUN 出站。

import { execFile, spawn } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { mkdir, readFile, rename, rm, stat, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { windowsClaudeTargets } from './windows-claude-targets.mjs';
import { windowsSystemExecutable } from './windows-timezone.mjs';
import { DEFAULT_GUARD_SITES, readGuardSitesSync, resolveGuardHostsDomains } from './guard-sites.mjs';
import { applyHostsGuardWithService } from './timezone-service.mjs';
import { detectInstalledBrowsers, loadBrowserPreference, pickBrowser } from './browser-catalog.mjs';
import { readWindowsFirewallDrops } from './session-monitor.mjs';
import { PROBE_TARGETS, TUN_PATTERN } from './windows-tun.mjs';
import { createWindowsGuardServiceClient, isWindowsGuardServiceAbsentOrStopped } from './windows-guard-service.mjs';


export const GUARD_START_MARKER = '# >>> EnvGuardCC Local Guard START';
export const GUARD_END_MARKER = '# <<< EnvGuardCC Local Guard END';
export const FIREWALL_RULE_PREFIX = 'EnvGuardCC-LocalGuard-';
export const QUIC_FIREWALL_RULE_PREFIX = 'EnvGuardCC-QuicGuard-';
export const UDP_LEAK_FIREWALL_RULE_PREFIX = 'EnvGuardCC-UdpLeakGuard-';
export const IPV6_FIREWALL_RULE_PREFIX = 'EnvGuardCC-Ipv6Guard-';
export const STUN_DNS_UDP_PORTS = Object.freeze([53, 3478, 3479, 5349, 19302]);
export const LEGACY_FIREWALL_GROUP = 'EnvGuardCC-Claude-Guard-*';

const localHostsBlockPattern = '^# >>> EnvGuardCC Local Guard START[ \\t]*\\r?\\n(?:(?!^# [<>]{3} EnvGuardCC )[^\\n]*\\n)*^# <<< EnvGuardCC Local Guard END[ \\t]*(?:\\r?\\n|$)';
const legacyHostsBlockPattern = '^# >>> EnvGuardCC fail-closed \\(([\\w-]+)\\) >>>[ \\t]*\\r?\\n(?:(?!^# [<>]{3} EnvGuardCC )[^\\n]*\\n)*^# <<< EnvGuardCC fail-closed \\(\\1\\) <<<[ \\t]*(?:\\r?\\n|$)';
const localHostsBlockTest = new RegExp(localHostsBlockPattern, 'm');
const legacyHostsBlockTest = new RegExp(legacyHostsBlockPattern, 'm');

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
  const lines = [GUARD_START_MARKER];
  for (const domain of domains) {
    lines.push(`0.0.0.0 ${domain}`);
    lines.push(`:: ${domain}`);
  }
  lines.push(GUARD_END_MARKER);
  return lines.join(eol);
}

export function stripHostsBlock(content) {
  return content
    .replace(new RegExp(localHostsBlockPattern, 'gm'), '')
    .replace(new RegExp(legacyHostsBlockPattern, 'gm'), '');
}

export function applyHostsBlock(content, domains = GUARD_DOMAINS) {
  const eol = content.includes('\r\n') ? '\r\n' : '\n';
  const cleaned = stripHostsBlock(content);
  const block = renderHostsBlock(domains, eol);
  const separator = cleaned && !cleaned.endsWith('\n') ? eol : '';
  return `${cleaned}${separator}${block}${eol}`;
}

export function hasHostsBlock(content) {
  return localHostsBlockTest.test(content) || legacyHostsBlockTest.test(content);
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

function psSingleQuote(value) {
  return `'${String(value).replace(/['\u2018-\u201b]/g, '$&$&')}'`;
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

const FIREWALL_LOG_ENABLE_LINES = [
  '$egccProgramData = if ($env:ProgramData) { $env:ProgramData } else { [Environment]::GetFolderPath("CommonApplicationData") }',
  '$egccLegacyLogBackup = Join-Path $egccProgramData "EnvGuardCC\\firewall-log-backup.json"',
  '$egccLogBackup = if ($env:ENVGUARD_GUARD_STATE) { Join-Path $env:ENVGUARD_GUARD_STATE "firewall-log-backup.json" } else { $egccLegacyLogBackup }',
  'if ((-not (Test-Path $egccLogBackup)) -and ($egccLogBackup -ne $egccLegacyLogBackup) -and (Test-Path $egccLegacyLogBackup)) {',
  '  try {',
  '    $egccItem = Get-Item -LiteralPath $egccLegacyLogBackup -Force -ErrorAction Stop',
  '    if (($egccItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -eq 0) {',
  '      $egccLegacyRaw = Get-Content -LiteralPath $egccLegacyLogBackup -Raw -Encoding UTF8',
  '      $egccLegacyParsed = @($egccLegacyRaw | ConvertFrom-Json)',
  '      if ($egccLegacyParsed.Count -gt 0 -and $egccLegacyParsed[0].Name -and $egccLegacyParsed[0].LogBlocked) {',
  '        New-Item -ItemType Directory -Force -Path (Split-Path $egccLogBackup) | Out-Null',
  '        Set-Content -LiteralPath $egccLogBackup -Value $egccLegacyRaw -Encoding UTF8',
  '      }',
  '    }',
  '  } catch {}',
  '}',
  'if (-not (Test-Path $egccLogBackup)) { try { New-Item -ItemType Directory -Force -Path (Split-Path $egccLogBackup) | Out-Null; $egccProfiles = @(Get-NetFirewallProfile -Profile Domain,Public,Private -ErrorAction SilentlyContinue | ForEach-Object { @{ Name = $_.Name; LogBlocked = $_.LogBlocked.ToString() } }); if ($egccProfiles.Count -gt 0) { ConvertTo-Json -InputObject $egccProfiles -Compress | Set-Content -LiteralPath $egccLogBackup -Encoding UTF8 } } catch {} }',
  'if (Test-Path $egccLogBackup) { Set-NetFirewallProfile -Profile Domain,Public,Private -LogBlocked True -ErrorAction SilentlyContinue }',
];

const FIREWALL_LOG_RESTORE_LINES = [
  '$egccProgramData = if ($env:ProgramData) { $env:ProgramData } else { [Environment]::GetFolderPath("CommonApplicationData") }',
  '$egccLegacyLogBackup = Join-Path $egccProgramData "EnvGuardCC\\firewall-log-backup.json"',
  '$egccLogBackup = if ($env:ENVGUARD_GUARD_STATE) { Join-Path $env:ENVGUARD_GUARD_STATE "firewall-log-backup.json" } else { $egccLegacyLogBackup }',
  '$egccRestoreSource = if (Test-Path $egccLogBackup) { $egccLogBackup } elseif (($egccLogBackup -ne $egccLegacyLogBackup) -and (Test-Path $egccLegacyLogBackup)) { $egccLegacyLogBackup } else { $null }',
  'if ($egccRestoreSource) {',
  '  $egccRestoreOk = $true',
  '  $egccRestoredCount = 0',
  '  try {',
  '    $egccSaved = Get-Content -LiteralPath $egccRestoreSource -Raw -Encoding UTF8 | ConvertFrom-Json',
  '    foreach ($p in @($egccSaved)) {',
  '      if ($p -and $p.Name -and $p.LogBlocked) {',
  '        try { Set-NetFirewallProfile -Name $p.Name -LogBlocked $p.LogBlocked -ErrorAction Stop; $egccRestoredCount++ } catch { $egccRestoreOk = $false }',
  '      } else { $egccRestoreOk = $false }',
  '    }',
  '    if ($egccRestoreOk -and $egccRestoredCount -gt 0) {',
  '      if (Test-Path $egccLogBackup) { Remove-Item -LiteralPath $egccLogBackup -Force -ErrorAction SilentlyContinue }',
  '      if (($egccLogBackup -ne $egccLegacyLogBackup) -and (Test-Path $egccLegacyLogBackup)) { Remove-Item -LiteralPath $egccLegacyLogBackup -Force -ErrorAction SilentlyContinue }',
  '    }',
  '  } catch { $egccRestoreOk = $false }',
  '}',
];

const FIREWALL_ENGAGE_LIVE_AND_RESET_LINES = [
  'try {',
  '  $egccProcs = @(Get-Process -Name "claude" -ErrorAction SilentlyContinue)',
  '  $egccExisting = @($egccListedPrograms)',
  '  $egccLiveIdx = 0',
  '  foreach ($egccProc in $egccProcs) {',
  '    $egccPath = $null; try { $egccPath = $egccProc.Path } catch {}',
  '    if ($egccPath -and ($egccExisting -notcontains $egccPath.ToLowerInvariant())) {',
  '      $egccExisting += $egccPath.ToLowerInvariant()',
  '      $egccLiveIdx++',
  '      try { New-NetFirewallRule -DisplayName ("EnvGuardCC-LocalGuard-Claude-Live-" + $egccLiveIdx) -Direction Outbound -Action Block -Program $egccPath -Profile Any -Description "EnvGuardCC Local Guard: block live Claude process outbound while protection is off" | Out-Null } catch {}',
  '    }',
  '  }',
  '} catch {}',
  'try {',
  '  $egccPids = @(Get-Process -Name "claude" -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Id)',
  '  try {',
  '    $egccCliPids = @(Get-CimInstance Win32_Process -Filter "Name=\'node.exe\' OR Name=\'bun.exe\'" -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -and ($_.CommandLine -match \'@anthropic-ai[\\\\/]claude-code|claude-code[\\\\/]cli|[\\\\/]claude\\.js\\b\') } | Select-Object -ExpandProperty ProcessId)',
  '    if ($egccCliPids.Count -gt 0) { $egccPids = @($egccPids + $egccCliPids | Sort-Object -Unique) }',
  '  } catch {}',
  '  if ($egccPids.Count -gt 0) {',
  '    $egccConns = @(Get-NetTCPConnection -OwningProcess $egccPids -ErrorAction SilentlyContinue | Where-Object { ($_.State -eq "Established" -or $_.State -eq "SynSent" -or $_.State -eq "CloseWait") -and $_.RemoteAddress -ne "127.0.0.1" -and $_.RemoteAddress -ne "::1" -and $_.RemoteAddress -ne "0.0.0.0" -and $_.RemoteAddress -ne "::" })',
  '    if ($egccConns.Count -gt 0) {',
  '      if (-not ([System.Management.Automation.PSTypeName]"EnvGuardTcpReset").Type) {',
  "        Add-Type -TypeDefinition @'",
  'using System;',
  'using System.Net;',
  'using System.Net.Sockets;',
  'using System.Runtime.InteropServices;',
  'public static class EnvGuardTcpReset {',
  '  [StructLayout(LayoutKind.Sequential)]',
  '  private struct MIB_TCPROW {',
  '    public uint dwState;',
  '    public uint dwLocalAddr;',
  '    public uint dwLocalPort;',
  '    public uint dwRemoteAddr;',
  '    public uint dwRemotePort;',
  '  }',
  '  [DllImport("iphlpapi.dll", SetLastError = true)]',
  '  private static extern uint SetTcpEntry(ref MIB_TCPROW pTcpRow);',
  '  private static uint SwapPort(int port) { uint p = (uint)port; return ((p & 0xFFu) << 8) | ((p >> 8) & 0xFFu); }',
  '  public static void CloseTcp(string localIp, int localPort, string remoteIp, int remotePort) {',
  '    IPAddress lip, rip;',
  '    if (!IPAddress.TryParse(localIp, out lip) || !IPAddress.TryParse(remoteIp, out rip)) return;',
  '    if (lip.AddressFamily != AddressFamily.InterNetwork || rip.AddressFamily != AddressFamily.InterNetwork) return;',
  '    MIB_TCPROW row = new MIB_TCPROW {',
  '      dwState = 12,',
  '      dwLocalAddr = BitConverter.ToUInt32(lip.GetAddressBytes(), 0),',
  '      dwLocalPort = SwapPort(localPort),',
  '      dwRemoteAddr = BitConverter.ToUInt32(rip.GetAddressBytes(), 0),',
  '      dwRemotePort = SwapPort(remotePort)',
  '    };',
  '    SetTcpEntry(ref row);',
  '  }',
  '}',
  "'@",
  '      }',
  '      foreach ($c in $egccConns) {',
  '        try { [EnvGuardTcpReset]::CloseTcp($c.LocalAddress, [int]$c.LocalPort, $c.RemoteAddress, [int]$c.RemotePort) } catch {}',
  '      }',
  '    }',
  '  }',
  '} catch {}',
];

export function buildWindowsFirewallRules({
  action,
  programs = [],
  quicPrograms = [],
  tunPrograms = null,
  blockStunDnsUdp = true,
  blockIpv6 = true,
}) {
  const lines = [
    'Get-NetFirewallRule -DisplayName "EnvGuardCC-LocalGuard-*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue',
    'Get-NetFirewallRule -DisplayName "EnvGuardCC-QuicGuard-*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue',
    'Get-NetFirewallRule -DisplayName "EnvGuardCC-UdpLeakGuard-*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue',
    'Get-NetFirewallRule -DisplayName "EnvGuardCC-Ipv6Guard-*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue',
    `Get-NetFirewallRule -Group '${LEGACY_FIREWALL_GROUP}' -ErrorAction SilentlyContinue | Remove-NetFirewallRule`,
  ];
  const buildTunWfpPolicy = (appsList) => {
    const source = readFileSync(new URL('./windows-tun-firewall.cs', import.meta.url), 'utf8');
    const apps = normalizeProgramList(appsList, 'win32').map(psSingleQuote).join(', ');
    const targets = PROBE_TARGETS.map(psSingleQuote).join(', ');
    return [
      "if (-not ([System.Management.Automation.PSTypeName]'EnvGuardTunFirewall').Type) {",
      "Add-Type -TypeDefinition @'",
      source.trimEnd(),
      "'@",
      '}',
      `[EnvGuardTunFirewall]::Update([string[]]@(${apps}), [string[]]@(${targets}), ${psSingleQuote(TUN_PATTERN.source)})`,
    ];
  };
  if (action === 'engage') {
    const normalizedPrograms = normalizeProgramList(programs, 'win32');
    normalizedPrograms.forEach((program, index) => {
      const name = `${FIREWALL_RULE_PREFIX}Claude-${index + 1}`;
      lines.push(
        `New-NetFirewallRule -DisplayName ${psSingleQuote(name)} -Direction Outbound -Action Block -Program ${psSingleQuote(program)} -Profile Any -Description "EnvGuardCC Local Guard: block Claude outbound while protection is off" | Out-Null`
      );
    });
    const listedLiteral = normalizedPrograms.map((p) => psSingleQuote(p.toLowerCase())).join(', ');
    lines.push(`$egccListedPrograms = @(${listedLiteral})`);
    lines.push(...FIREWALL_ENGAGE_LIVE_AND_RESET_LINES);
    lines.push(...FIREWALL_LOG_ENABLE_LINES);
    lines.push('try {', ...buildTunWfpPolicy([]), '} catch {}');
  } else if (action === 'release') {
    const normalizedQuic = normalizeProgramList(quicPrograms, 'win32');
    const udpPorts = STUN_DNS_UDP_PORTS.join(',');
    normalizedQuic.forEach((program, index) => {
      const name = `${QUIC_FIREWALL_RULE_PREFIX}UDP443-${index + 1}`;
      lines.push(
        `New-NetFirewallRule -DisplayName ${psSingleQuote(name)} -Direction Outbound -Action Block -Protocol UDP -RemotePort 443 -Program ${psSingleQuote(program)} -Profile Any -Description "EnvGuardCC Quic Guard: block outbound UDP 443 (QUIC) while protection is active" | Out-Null`
      );
      if (blockStunDnsUdp !== false) {
        const udpLeakName = `${UDP_LEAK_FIREWALL_RULE_PREFIX}STUNDNS-${index + 1}`;
        lines.push(
          `New-NetFirewallRule -DisplayName ${psSingleQuote(udpLeakName)} -Direction Outbound -Action Block -Protocol UDP -RemotePort ${udpPorts} -Program ${psSingleQuote(program)} -Profile Any -Description "EnvGuardCC UDP Leak Guard: block outbound STUN/DNS UDP ports (${udpPorts}) while protection is active" | Out-Null`
        );
      }
      if (blockIpv6 !== false) {
        const ipv6Name = `${IPV6_FIREWALL_RULE_PREFIX}PublicV6-${index + 1}`;
        lines.push(
          `New-NetFirewallRule -DisplayName ${psSingleQuote(ipv6Name)} -Direction Outbound -Action Block -RemoteAddress 2000::/3 -Program ${psSingleQuote(program)} -Profile Any -Description "EnvGuardCC IPv6 Guard: block public IPv6 outbound while protection is active" | Out-Null`
        );
      }
    });
    if (normalizedQuic.length > 0) {
      lines.push(...FIREWALL_LOG_ENABLE_LINES);
    } else {
      lines.push(...FIREWALL_LOG_RESTORE_LINES);
    }
    const tunPolicy = buildTunWfpPolicy(tunPrograms ?? []);
    if (tunPrograms === null) lines.push(...tunPolicy);
    else lines.unshift(...tunPolicy); // 先提交 TUN 限定策略，再移除全量阻断。
  }
  lines.push('ipconfig /flushdns | Out-Null');
  return lines;
}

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

const PS_STDIN_COMMAND = '[Console]::InputEncoding = [System.Text.Encoding]::UTF8; [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; & ([ScriptBlock]::Create([Console]::In.ReadToEnd()))';

export async function runPowerShellScriptViaStdin(
  scriptContent,
  {
    timeout = 30000,
    actionLabel = '执行本地防误连系统操作',
    timeoutMessage = `${actionLabel}超时，请重试。`,
    psExe = windowsSystemExecutable('WindowsPowerShell\\v1.0\\powershell.exe'),
  } = {},
) {
  const payload = String(scriptContent ?? '').replace(/^\uFEFF/, '');
  await new Promise((resolve, reject) => {
    let settled = false;
    let timedOut = false;
    const child = spawn(psExe, ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', PS_STDIN_COMMAND], {
      windowsHide: true,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout?.setEncoding('utf8');
    child.stderr?.setEncoding('utf8');
    child.stdout?.on('data', (chunk) => { stdout = (stdout + chunk).slice(-8192); });
    child.stderr?.on('data', (chunk) => { stderr = (stderr + chunk).slice(-8192); });
    child.stdin?.on('error', () => {});
    const timer = timeout > 0
      ? setTimeout(() => {
          timedOut = true;
          if (process.platform === 'win32' && child.pid) {
            try {
              execFile(windowsSystemExecutable('taskkill.exe'), ['/pid', String(child.pid), '/T', '/F'], { windowsHide: true }, () => {
                try { child.kill(); } catch {}
              });
            } catch {
              try { child.kill(); } catch {}
            }
          } else {
            try { child.kill(); } catch {}
          }
        }, timeout)
      : null;
    timer?.unref?.();
    const finish = (err) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      if (!err) resolve();
      else reject(err);
    };
    child.once('error', (error) => {
      finish(new Error(formatPowerShellExecError(error, { actionLabel, timeoutMessage })));
    });
    child.once('close', (code, signal) => {
      if (timedOut) {
        finish(new Error(formatPowerShellExecError(
          Object.assign(new Error(stderr || 'PowerShell script timed out'), { stderr, killed: true, signal: signal || 'SIGTERM', code: 'ETIMEDOUT' }),
          { actionLabel, timeoutMessage },
        )));
        return;
      }
      if (code === 0) {
        finish(null);
        return;
      }
      finish(new Error(formatPowerShellExecError(
        Object.assign(new Error(stderr || stdout || `PowerShell exited with code ${code}`), { code, signal, stderr, stdout }),
        { actionLabel, timeoutMessage },
      )));
    });
    child.stdin.end(payload, 'utf8');
  });
}

function cleanPowerShellMessage(value) {
  return String(value ?? '')
    .replace(/<Objs[\s\S]*?<\/Objs>/g, ' ')
    .replace(/#<\s*CLIXML/g, ' ')
    .replace(/\s*(?:所在位置|At)\s+(?:行|line):\s*\d+\s+(?:字符|char):\s*\d+[\s\S]*$/i, ' ')
    .replace(/\s*\+\s*CategoryInfo[\s\S]*$/i, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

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

function isExecTimeoutError(error) {
  return Boolean(
    error && (
      error.killed
      || error.signal === 'SIGTERM'
      || error.code === 'ETIMEDOUT'
      || error.name === 'TimeoutError'
    )
  );
}

export function formatPowerShellExecError(error, {
  actionLabel = '执行本地防误连系统操作',
  timeoutMessage = `${actionLabel}超时，请重试。`,
} = {}) {
  if (!error) return `${actionLabel}失败。`;
  const stderr = cleanPowerShellMessage(error.stderr);
  const rawMessage = cleanPowerShellMessage(error.message);
  const combined = stderr || rawMessage;
  if (error.code === 1223 || /ENVGUARD_UAC_CANCELLED|已取消管理员授权/.test(combined)) {
    return '已取消管理员授权，本地防误连规则未变更。';
  }
  if (isExecTimeoutError(error)) {
    return timeoutMessage;
  }
  let detail = stderr;
  if (!detail) {
    detail = rawMessage;
    if (error.cmd) {
      const prefix = `Command failed: ${cleanPowerShellMessage(error.cmd)}`;
      if (detail.startsWith(prefix)) {
        detail = cleanPowerShellMessage(detail.slice(prefix.length));
      }
    }
    // 绝不把 -EncodedCommand Base64 载荷或冗长命令行原样透出到界面告警中。
    detail = cleanPowerShellMessage(
      detail
        .replace(/^Command failed:\s*.*?(?:-EncodedCommand|-Command|-File)\s+\S+(?:\s+\S+)*/i, '')
        .replace(/-EncodedCommand\s+[A-Za-z0-9+/=]+/gi, '')
    );
  }
  if (detail.length > 200) {
    detail = `${detail.slice(0, 200)}…`;
  }
  if (detail) return `${actionLabel}失败：${detail}`;
  if (error.code !== undefined && error.code !== null) return `${actionLabel}失败（退出码 ${error.code}）。`;
  return `${actionLabel}失败。`;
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

  async function resolveClaudePrograms({ preferCache = false, requireCurrent = false } = {}) {
    if (preferCache && Array.isArray(cachedClaudePrograms) && (Date.now() - cachedClaudeProgramsAt) < CLAUDE_TARGETS_CACHE_TTL_MS) {
      return cachedClaudePrograms;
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

  async function engageGuard({ preferCachedTargets = true, canEngage = () => true, forceHostsWrite = false, skipGatekeeper = false } = {}) {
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
        const programs = await resolveClaudePrograms({ preferCache: preferCachedTargets });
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
            await engage();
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
