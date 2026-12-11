// 轻量级本地防误连模块（无代理内核依赖）：
// 未开启环境防护时，通过受管 hosts 区块 + Windows 防火墙出站规则（按 Claude.exe 路径）
// 阻止本机直连或 TUN 下的 Claude 误连；开启保护时仅允许经已验证的 TUN 出站。

import http from 'node:http';
import { execFile, spawn } from 'node:child_process';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { mkdir, readFile, realpath, rename, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { windowsClaudeTargets } from './windows-claude-targets.mjs';
import { windowsSystemExecutable } from './windows-timezone.mjs';
import { DEFAULT_GUARD_SITES, readGuardSitesSync, resolveGuardHostsDomains } from './guard-sites.mjs';
import { applyHostsGuardWithService } from './timezone-service.mjs';
import { createWindowsGuardServiceClient } from './windows-guard-service.mjs';
import { detectInstalledBrowsers, loadBrowserPreference, pickBrowser } from './browser-catalog.mjs';
import { readWindowsFirewallDrops } from './session-monitor.mjs';
import { PROBE_TARGETS, TUN_PATTERN } from './windows-tun.mjs';

const execFileAsync = promisify(execFile);
const WORKER_SCRIPT = fileURLToPath(new URL('./local-guard-worker.mjs', import.meta.url));

export const GUARD_START_MARKER = '# >>> EnvGuardCC Local Guard START';
export const GUARD_END_MARKER = '# <<< EnvGuardCC Local Guard END';
export const FIREWALL_RULE_PREFIX = 'EnvGuardCC-LocalGuard-';
export const QUIC_FIREWALL_RULE_PREFIX = 'EnvGuardCC-QuicGuard-';
export const UDP_LEAK_FIREWALL_RULE_PREFIX = 'EnvGuardCC-UdpLeakGuard-';
export const IPV6_FIREWALL_RULE_PREFIX = 'EnvGuardCC-Ipv6Guard-';
export const STUN_DNS_UDP_PORTS = Object.freeze([53, 3478, 3479, 5349, 19302]);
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

const FIREWALL_LOG_ENABLE_LINES = [
  '$egccLogBackup = Join-Path $env:ProgramData "EnvGuardCC\\firewall-log-backup.json"',
  'if (-not (Test-Path $egccLogBackup)) { try { New-Item -ItemType Directory -Force -Path (Split-Path $egccLogBackup) | Out-Null; $egccProfiles = @(Get-NetFirewallProfile -Profile Domain,Public,Private -ErrorAction SilentlyContinue | ForEach-Object { @{ Name = $_.Name; LogBlocked = $_.LogBlocked.ToString() } }); if ($egccProfiles.Count -gt 0) { ConvertTo-Json -InputObject $egccProfiles -Compress | Set-Content -Path $egccLogBackup -Encoding UTF8 } } catch {} }',
  'Set-NetFirewallProfile -Profile Domain,Public,Private -LogBlocked True -ErrorAction SilentlyContinue',
];

const FIREWALL_LOG_RESTORE_LINES = [
  '$egccLogBackup = Join-Path $env:ProgramData "EnvGuardCC\\firewall-log-backup.json"',
  'if (Test-Path $egccLogBackup) { try { $egccSaved = Get-Content -Path $egccLogBackup -Raw -Encoding UTF8 | ConvertFrom-Json; foreach ($p in @($egccSaved)) { if ($p.Name -and $p.LogBlocked) { Set-NetFirewallProfile -Name $p.Name -LogBlocked $p.LogBlocked -ErrorAction SilentlyContinue } }; Remove-Item -Path $egccLogBackup -Force -ErrorAction SilentlyContinue } catch {} }',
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

export function buildWindowsFirewallScript({
  action,
  programs = [],
  quicPrograms = [],
  tunPrograms = null,
  blockStunDnsUdp = true,
  blockIpv6 = true,
  hostsPath,
  hostsContent,
}) {
  const firewall = buildWindowsFirewallRules({ action, programs, quicPrograms, tunPrograms, blockStunDnsUdp, blockIpv6 });
  const hostsBytes = Buffer.from(hostsContent, 'utf8');
  const expectedHostsHash = createHash('sha256').update(hostsBytes).digest('hex').toUpperCase();
  const lines = [
    '$ErrorActionPreference = "Stop"',
    ...(tunPrograms !== null ? firewall : []),
    `$hostsPath = ${psSingleQuote(hostsPath)}`,
    `$hostsB64 = ${psSingleQuote(hostsBytes.toString('base64'))}`,
    '$bytes = [Convert]::FromBase64String($hostsB64)',
    '$egccHostsErr = $null',
    'try {',
    '  $egccSame = $false',
    '  if ([System.IO.File]::Exists($hostsPath)) {',
    '    $egccSha = [System.Security.Cryptography.SHA256]::Create()',
    '    try {',
    '      $egccHash = [System.BitConverter]::ToString($egccSha.ComputeHash([System.IO.File]::ReadAllBytes($hostsPath))).Replace("-", "")',
    `      $egccSame = ($egccHash -eq '${expectedHostsHash}')`,
    '    } finally { $egccSha.Dispose() }',
    '  }',
    '  if (-not $egccSame) { [System.IO.File]::WriteAllBytes($hostsPath, $bytes) }',
    '} catch { $egccHostsErr = $_.Exception.Message }',
    ...(tunPrograms === null ? firewall : []),
    'if ($egccHostsErr) { throw "Windows 防火墙规则已生效，但写入 hosts 失败（可能被安全软件锁定）：$egccHostsErr" }',
  ];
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
            execFile('taskkill', ['/pid', String(child.pid), '/T', '/F'], { windowsHide: true }, () => {
              try { child.kill(); } catch {}
            });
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

async function checkWindowsElevationState(exec = execFileAsync) {
  try {
    const { stdout } = await exec(
      windowsSystemExecutable('WindowsPowerShell\\v1.0\\powershell.exe'),
      ['-NoProfile', '-NonInteractive', '-Command', '([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)'],
      { windowsHide: true, timeout: 8000 }
    );
    const text = String(stdout ?? '').trim().toLowerCase();
    if (text === 'true') return { elevated: true, verified: true };
    if (text === 'false') return { elevated: false, verified: true };
    return { elevated: false, verified: false };
  } catch {
    return { elevated: false, verified: false };
  }
}

async function isWindowsElevated(exec = execFileAsync) {
  const result = await checkWindowsElevationState(exec);
  return result.elevated;
}

async function runWindowsGuardScriptDirect(scriptContent, { exec = execFileAsync } = {}) {
  if (exec === execFileAsync) {
    await runPowerShellScriptViaStdin(scriptContent, {
      timeout: 30000,
      actionLabel: '执行本地防误连系统操作',
      timeoutMessage: '执行本地防误连系统操作超时，请重试。',
    });
    return;
  }
  const scriptPath = path.join(tmpdir(), `envguard-local-guard-${randomUUID()}.ps1`);
  await writeFile(scriptPath, '\ufeff' + scriptContent, 'utf8');
  const psExe = windowsSystemExecutable('WindowsPowerShell\\v1.0\\powershell.exe');
  try {
    await exec(psExe, ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', scriptPath], {
      windowsHide: true,
      timeout: 30000,
    });
  } catch (error) {
    throw new Error(formatPowerShellExecError(error, {
      actionLabel: '执行本地防误连系统操作',
      timeoutMessage: '执行本地防误连系统操作超时，请重试。',
    }));
  } finally {
    await rm(scriptPath, { force: true }).catch(() => {});
  }
}

export function loopbackRequest({ port, method = 'GET', urlPath, headers = {}, body = null, timeoutMs = 15000 }) {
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
  if (error.code === 1223 || /ENVGUARD_UAC_CANCELLED|canceled|cancelled|取消|1223/i.test(combined)) {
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

function hasWindowsDotNetCompiler(env = process.env) {
  const root = env.SystemRoot || env.windir || 'C:\\Windows';
  return existsSync(path.win32.join(root, 'Microsoft.NET', 'Framework64', 'v4.0.30319', 'csc.exe'))
    || existsSync(path.win32.join(root, 'Microsoft.NET', 'Framework', 'v4.0.30319', 'csc.exe'));
}

function isUacFailureMessage(message) {
  return /已取消管理员授权|等待管理员授权.*超时|ENVGUARD_UAC_CANCELLED|1223/i.test(String(message || ''));
}

export function createWindowsGuardWorkerClient({
  stateDir,
  hostsPath,
  nodePath = process.execPath,
  workerScript = WORKER_SCRIPT,
  exec = execFileAsync,
  checkElevated = null,
  requestImpl = loopbackRequest,
  parentPid = process.pid,
  serviceClient = undefined,
} = {}) {
  let session = null;
  let sessionQueue = Promise.resolve();
  let elevatedCached = null;
  let authBlockedError = null;
  let authBlockedAt = 0;
  let serviceFallbackToSession = false;
  const AUTH_COOLDOWN_MS = 120_000;
  const runSerializedSession = (task) => {
    const next = sessionQueue.then(task, task);
    sessionQueue = next.catch(() => {});
    return next;
  };
  const resolvedServiceClient = serviceClient !== undefined
    ? serviceClient
    : (process.platform === 'win32' && exec === execFileAsync && requestImpl === loopbackRequest && checkElevated === null
      ? createWindowsGuardServiceClient({ nodePath })
      : null);

  function resetAuthorization() {
    authBlockedError = null;
    authBlockedAt = 0;
  }

  function isAuthCooldownActive() {
    if (!authBlockedError) return false;
    if (Date.now() - authBlockedAt >= AUTH_COOLDOWN_MS) {
      authBlockedError = null;
      authBlockedAt = 0;
      return false;
    }
    return true;
  }

  function recordAuthFailure(error) {
    const message = error?.message || String(error || '');
    if (isUacFailureMessage(message)) {
      authBlockedError = message;
      authBlockedAt = Date.now();
    }
  }

  async function isElevated() {
    if (elevatedCached !== null) return elevatedCached;
    if (typeof checkElevated === 'function') {
      const result = await checkElevated();
      if (typeof result === 'boolean') {
        if (result) elevatedCached = true;
        return result;
      }
      if (result?.verified) elevatedCached = Boolean(result.elevated);
      return Boolean(result?.elevated);
    }
    const result = await checkWindowsElevationState(exec);
    if (result.verified) {
      elevatedCached = result.elevated;
    }
    return result.elevated;
  }

  async function ping(current, { retries = 3, timeoutMs = 3000 } = {}) {
    if (!current) return false;
    for (let attempt = 0; attempt < retries; attempt += 1) {
      try {
        const response = await requestImpl({
          port: current.port,
          method: 'GET',
          urlPath: '/health',
          headers: { 'X-EnvGuard-Worker-Token': current.token },
          timeoutMs,
        });
        if (response.ok) {
          if (current.service) {
            const h = response.json;
            const runtimeMatches = h?.service === true
              && h?.appVersion === current.appVersion
              && h?.bundleSha256 === current.bundleSha256
              && h?.ownerSid === current.ownerSid;
            if (!runtimeMatches) {
              console.error(`[local-guard] cached service runtime mismatch (${h?.appVersion ?? 'unknown'} vs ${current.appVersion ?? 'unknown'})`);
              return false;
            }
          }
          if (attempt > 0) {
            console.error(`[local-guard] worker health check recovered on retry ${attempt + 1}/${retries}`);
          }
          return true;
        }
      } catch {
        // 瞬时超时/忙碌时重试，避免休眠唤醒或短时负载触发重弹 UAC
      }
      if (attempt + 1 < retries) {
        await new Promise((resolve) => setTimeout(resolve, requestImpl === loopbackRequest ? 150 : 25));
      }
    }
    return false;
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
      const err = new Error(formatPowerShellExecError(error, {
        actionLabel: '启动本地防误连提权服务',
        timeoutMessage: '等待管理员授权超时，本地防误连规则暂未生效；确认授权或开启保护后将自动重试。',
      }));
      recordAuthFailure(err);
      throw err;
    }

    const deadline = Date.now() + 30000;
    try {
      while (Date.now() < deadline) {
        try {
          const raw = await readFile(infoFile, 'utf8');
          const info = JSON.parse(raw);
          if (Number.isInteger(info?.port) && info.port > 0) {
            const candidate = { port: info.port, pid: info.pid, token };
            if (await ping(candidate, { retries: 1, timeoutMs: 1500 })) {
              resetAuthorization();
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

  async function attachPersistentSession(candidate, lockOnExitValue) {
    const res = await requestImpl({
      port: candidate.port,
      method: 'POST',
      urlPath: '/client-attach',
      headers: { 'X-EnvGuard-Worker-Token': candidate.token },
      body: {
        parentPid,
        ...(typeof lockOnExitValue === 'boolean' ? { lockOnExit: lockOnExitValue } : {}),
      },
      timeoutMs: 4000,
    });
    if (!res?.ok) {
      throw new Error(res?.json?.error || `绑定持久化防误连服务失败（HTTP ${res?.status ?? 0}）`);
    }
    resetAuthorization();
    session = { ...candidate, service: true };
    return session;
  }

  async function ensureSession({ interactive = true, lockOnExit } = {}) {
    return runSerializedSession(async () => {
      if (interactive) resetAuthorization();
      if (session) {
        let valid = await ping(session);
        if (valid && session.service && resolvedServiceClient) {
          // 即使磁盘被原地更新，也必须复核应用版本/文件摘要与当前清单一致，绝不静默复用旧会话。
          const probe = await resolvedServiceClient.connectIfReady().catch(() => null);
          if (!probe?.session || probe.session.token !== session.token) {
            valid = false;
          }
        }
        if (valid) return session;
      }
      const stale = session;
      session = null;
      if (stale && !stale.service) {
        void requestImpl({
          port: stale.port,
          method: 'POST',
          urlPath: '/shutdown',
          headers: { 'X-EnvGuard-Worker-Token': stale.token },
          body: { release: false },
          timeoutMs: 3000,
        }).catch(() => {});
      }
      let installPromptAttempted = false;
      if (resolvedServiceClient) {
        const probe = await resolvedServiceClient.connectIfReady().catch(() => null);
        if (probe?.session) {
          try {
            return await attachPersistentSession(probe.session, lockOnExit);
          } catch {
            // 若通道瞬时断开则进入下方安装/降级分支
          }
        }
        const svcState = probe?.status?.state;
        if (svcState === 'updateRequired') {
          console.error(`[local-guard] persistent service requires re-authorization (${probe.status.installedVersion ?? 'unknown'} -> ${probe.status.currentVersion ?? 'unknown'})`);
        }
        if (svcState === 'updateRequired' || (svcState === 'notInstalled' && !serviceFallbackToSession && hasWindowsDotNetCompiler())) {
          if (!interactive && isAuthCooldownActive()) {
            console.error('[local-guard] skipping background UAC service authorization during cooldown');
            throw new Error(authBlockedError);
          }
          installPromptAttempted = true;
          try {
            await resolvedServiceClient.install();
            const refreshed = await resolvedServiceClient.connectIfReady().catch(() => null);
            if (refreshed?.session) {
              return await attachPersistentSession(refreshed.session, lockOnExit);
            }
          } catch (error) {
            recordAuthFailure(error);
            if (isUacFailureMessage(error?.message) || !interactive) {
              throw error;
            }
            console.error(`[local-guard] persistent service setup unavailable (${error?.message || error}), falling back to session worker`);
            if (svcState === 'notInstalled') {
              serviceFallbackToSession = true;
            }
          }
        }
      }
      if (installPromptAttempted && !interactive) {
        throw new Error('持久化防误连服务安装未就绪，后台操作已跳过重复授权提示。');
      }
      if (!interactive && isAuthCooldownActive()) {
        console.error('[local-guard] skipping background session UAC prompt during cooldown');
        throw new Error(authBlockedError);
      }
      return spawnWorker();
    });
  }

  async function apply({ action, programs = [], quicPrograms = [], tunPrograms = null, blockStunDnsUdp = true, blockIpv6 = true, hostsContent, lockOnExit, interactive = true }) {
    if (await isElevated()) {
      const script = buildWindowsFirewallScript({ action, programs, quicPrograms, tunPrograms, blockStunDnsUdp, blockIpv6, hostsPath, hostsContent });
      await runWindowsGuardScriptDirect(script, { exec });
      return;
    }
    const current = await ensureSession({ interactive, lockOnExit });
    const response = await requestImpl({
      port: current.port,
      method: 'POST',
      urlPath: '/apply',
      headers: { 'X-EnvGuard-Worker-Token': current.token },
      body: {
        action,
        programs,
        quicPrograms,
        tunPrograms,
        blockStunDnsUdp,
        blockIpv6,
        hostsContent,
        ...(typeof lockOnExit === 'boolean' ? { lockOnExit } : {}),
      },
      timeoutMs: 45000,
    });
    if (!response.ok) {
      throw new Error(response.json?.error || `本地防误连执行失败（HTTP ${response.status}）`);
    }
  }

  async function syncExitLock(lockOnExit) {
    const current = session;
    if (!current) return;
    const response = await requestImpl({
      port: current.port,
      method: 'POST',
      urlPath: '/exit-lock',
      headers: { 'X-EnvGuard-Worker-Token': current.token },
      body: { lockOnExit },
      timeoutMs: 4000,
    });
    if (!response.ok) {
      throw new Error(response.json?.error || `无法同步退出锁定（HTTP ${response.status}）`);
    }
  }

  async function shutdown({ release = false } = {}) {
    return runSerializedSession(async () => {
      const current = session;
      session = null;
      if (!current) return;
      try {
        await requestImpl({
          port: current.port,
          method: 'POST',
          urlPath: current.service ? '/client-detach' : '/shutdown',
          headers: { 'X-EnvGuard-Worker-Token': current.token },
          body: current.service ? { parentPid, release } : { release },
          timeoutMs: 10000,
        });
      } catch {
        // 工作进程或系统服务已退出/不可达
      }
    });
  }

  async function readFirewallDrops(sinceMs = 0) {
    const safeSince = Number.isFinite(sinceMs) && sinceMs > 0 ? Math.floor(sinceMs) : 0;
    if (session) {
      try {
        const response = await requestImpl({
          port: session.port,
          method: 'GET',
          urlPath: `/firewall-drops?since=${safeSince}`,
          headers: { 'X-EnvGuard-Worker-Token': session.token },
          timeoutMs: 4000,
        });
        if (response.ok && Array.isArray(response.json?.items)) {
          return response.json.items;
        }
      } catch {
        // 忽略读取失败，回退本进程读取
      }
    }
    return readWindowsFirewallDrops({ platform: 'win32', sinceMs: safeSince }).catch(() => []);
  }

  async function getServiceStatus() {
    if (!resolvedServiceClient) {
      return {
        supported: false,
        state: 'unsupported',
        installedVersion: null,
        currentVersion: null,
        bundleMatches: false,
        serviceRunning: false,
        detail: '当前环境未启用持久化服务客户端。',
      };
    }
    return resolvedServiceClient.status();
  }

  async function installService({ lockOnExit } = {}) {
    if (!resolvedServiceClient) {
      throw new Error('当前平台不支持持久化防误连系统服务。');
    }
    return runSerializedSession(async () => {
      resetAuthorization();
      const previous = session;
      try {
        const report = await resolvedServiceClient.install();
        const probe = await resolvedServiceClient.connectIfReady().catch(() => null);
        if (probe?.session) {
          await attachPersistentSession(probe.session, lockOnExit).catch(() => {});
          if (previous && !previous.service) {
            await requestImpl({
              port: previous.port,
              method: 'POST',
              urlPath: '/shutdown',
              headers: { 'X-EnvGuard-Worker-Token': previous.token },
              body: { release: false },
              timeoutMs: 3000,
            }).catch(() => {});
          }
        }
        return report;
      } catch (error) {
        recordAuthFailure(error);
        throw error;
      }
    });
  }

  async function uninstallService() {
    if (!resolvedServiceClient) return getServiceStatus();
    return runSerializedSession(async () => {
      const current = session;
      session = null;
      if (current?.service) {
        await requestImpl({
          port: current.port,
          method: 'POST',
          urlPath: '/client-detach',
          headers: { 'X-EnvGuard-Worker-Token': current.token },
          body: { parentPid, release: false },
          timeoutMs: 5000,
        }).catch(() => {});
      }
      try {
        return await resolvedServiceClient.uninstall();
      } catch (error) {
        recordAuthFailure(error);
        throw error;
      }
    });
  }

  return {
    apply,
    syncExitLock,
    shutdown,
    readFirewallDrops,
    resetAuthorization,
    getServiceStatus,
    installService,
    uninstallService,
    hasSession: () => Boolean(session),
  };
}

export function buildVerifiedElevatedLauncher(scriptPath, expectedHash) {
  const pathB64 = Buffer.from(String(scriptPath ?? ''), 'utf8').toString('base64');
  const inner = [
    '$ErrorActionPreference = "Stop"',
    '[Console]::InputEncoding = [System.Text.Encoding]::UTF8',
    '[Console]::OutputEncoding = [System.Text.Encoding]::UTF8',
    `$p = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${pathB64}'))`,
    '$b = [System.IO.File]::ReadAllBytes($p)',
    '$sha = [System.Security.Cryptography.SHA256]::Create()',
    'try { $h = ([System.BitConverter]::ToString($sha.ComputeHash($b)) -replace "-", "").ToUpperInvariant() } finally { $sha.Dispose() }',
    `if ($h -ne ${psSingleQuote(expectedHash)}) { throw "EnvGuardCC script integrity check failed." }`,
    '$text = [System.Text.Encoding]::UTF8.GetString($b)',
    'if ($text.Length -gt 0 -and $text[0] -eq [char]0xFEFF) { $text = $text.Substring(1) }',
    '& ([ScriptBlock]::Create($text))',
  ].join('\n');
  const encodedInner = Buffer.from(inner, 'utf16le').toString('base64');
  return [
    '$ErrorActionPreference = "Stop"',
    '[Console]::OutputEncoding = [System.Text.Encoding]::UTF8',
    'try {',
    `  $p = Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -ArgumentList @('-NoProfile','-NonInteractive','-EncodedCommand','${encodedInner}') -Verb RunAs -WindowStyle Hidden -Wait -PassThru`,
    '  exit $p.ExitCode',
    '} catch {',
    '  $code = $_.Exception.NativeErrorCode',
    '  if (-not $code -and $_.Exception.InnerException) { $code = $_.Exception.InnerException.NativeErrorCode }',
    '  if ($code -eq 1223) { [Console]::Error.WriteLine("ENVGUARD_UAC_CANCELLED"); exit 1223 }',
    '  [Console]::Error.WriteLine($_.Exception.Message)',
    '  exit 1',
    '}',
  ].join('\n');
}

export async function runWindowsElevatedScript(
  scriptContent,
  {
    exec = execFileAsync,
    actionLabel = '执行本地防误连系统操作',
    timeoutMessage = '等待管理员授权或执行防误连脚本超时，本地防误连规则暂未生效。',
  } = {},
) {
  if (exec === execFileAsync && await isWindowsElevated(exec)) {
    await runPowerShellScriptViaStdin(scriptContent, {
      timeout: 45000,
      actionLabel,
      timeoutMessage,
    });
    return;
  }
  const utf8Payload = /^\[Console\]::OutputEncoding/m.test(String(scriptContent ?? ''))
    ? String(scriptContent ?? '')
    : `[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\r\n${String(scriptContent ?? '')}`;
  const scriptBytes = Buffer.from('\ufeff' + utf8Payload, 'utf8');
  const expectedHash = createHash('sha256').update(scriptBytes).digest('hex').toUpperCase();
  const scriptPath = path.join(tmpdir(), `envguard-local-guard-${randomUUID()}.ps1`);
  await writeFile(scriptPath, scriptBytes);
  const psExe = windowsSystemExecutable('WindowsPowerShell\\v1.0\\powershell.exe');
  try {
    if (await isWindowsElevated(exec)) {
      await exec(psExe, ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', scriptPath], {
        windowsHide: true,
        timeout: 45000,
      });
      return;
    }
    const encodedLauncher = Buffer.from(buildVerifiedElevatedLauncher(scriptPath, expectedHash), 'utf16le').toString('base64');
    await exec(psExe, ['-NoProfile', '-NonInteractive', '-EncodedCommand', encodedLauncher], {
      windowsHide: true,
      timeout: 60000,
    });
  } catch (error) {
    throw new Error(formatPowerShellExecError(error, {
      actionLabel,
      timeoutMessage,
    }));
  } finally {
    await rm(scriptPath, { force: true }).catch(() => {});
  }
}

async function runWindowsGuardScript(scriptContent, { exec = execFileAsync } = {}) {
  return runWindowsElevatedScript(scriptContent, { exec });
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
  resolveDomains = () => (stateDir ? resolveGuardHostsDomains(readGuardSitesSync(stateDir)) : [...GUARD_DOMAINS]),
  gatekeeper = null,
} = {}) {
  let active = false;
  let lastError = null;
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
    ? (windowsWorker ?? createWindowsGuardWorkerClient({ stateDir, hostsPath }))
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

  async function applyWindowsGuard({ action, programs = [], quicPrograms = [], tunPrograms = null, hostsContent, interactive = true }) {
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
      });
      await runWindowsScript(script);
      windowsEverApplied = true;
      return;
    }
    if (workerClient) {
      await workerClient.apply({ action, programs, quicPrograms, tunPrograms, blockStunDnsUdp, blockIpv6, hostsContent, lockOnExit, interactive });
      windowsEverApplied = true;
      return;
    }
    const script = buildWindowsFirewallScript({
      action,
      programs,
      quicPrograms,
      tunPrograms,
      blockStunDnsUdp,
      blockIpv6,
      hostsPath,
      hostsContent,
    });
    await runWindowsGuardScript(script);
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
    };
  }

  function engage(options) { return serializeGuard(() => engageGuard(options)); }

  async function engageGuard({ preferCachedTargets = true, canEngage = () => true, interactive = true } = {}) {
    if (!canEngage()) return await inspect();
    if (gatekeeper) {
      await gatekeeper.setBlocked(true);
    }
    const existing = await currentHostsContent();
    const nextHosts = applyHostsBlock(existing, resolveDomains());
    try {
      if (platform === 'win32') {
        const programs = await resolveClaudePrograms({ preferCache: preferCachedTargets });
        if (!canEngage()) return await inspect();
        try {
          await applyWindowsGuard({
            action: 'engage',
            programs,
            quicPrograms: [],
            hostsContent: nextHosts,
            interactive,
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
      } else if (useMacService) {
        if (!canEngage()) return await inspect();
        await applyMacGuard(true);
      } else {
        if (!canEngage()) return await inspect();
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

  function release(options) { return serializeGuard(() => releaseGuard(options)); }

  async function releaseGuard({ quiet = false, force = false, canUnblock = () => true, blockQuic = false, tunOnly = false, interactive = true } = {}) {
    const assertCanUnblock = () => {
      if (!canUnblock()) throw new Error('虚拟网卡状态已变化，请重新检测后再启动保护。');
    };
    const unblock = async () => {
      assertCanUnblock();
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
    const nextHosts = stripHostsBlock(existing);
    try {
      if (platform === 'win32') {
        assertCanUnblock();
        const claudePrograms = shouldApplyQuic ? await resolveClaudePrograms({ requireCurrent: tunOnly }) : [];
        const quicPrograms = shouldApplyQuic ? await resolveQuicPrograms(claudePrograms) : [];
        assertCanUnblock();
        try {
          await applyWindowsGuard({
            action: 'release',
            programs: [],
            quicPrograms,
            tunPrograms: tunOnly ? claudePrograms : null,
            hostsContent: nextHosts,
            interactive,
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
        await applyMacGuard(false);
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

  async function shutdown({ keepEngaged = lockOnExit } = {}) {
    try {
      if (keepEngaged) {
        const hasSystemSession = platform === 'win32'
          ? (windowsEverApplied || hasHostsBlock(await currentHostsContent()) || windowsRulesApplied || lastTargets.length > 0 || lastQuicTargets.length > 0 || Boolean(workerClient?.hasSession?.()))
          : (macEverApplied || active || hasHostsBlock(await currentHostsContent()));
        if (hasSystemSession) {
          await engage();
        } else {
          await gatekeeper?.setBlocked(false);
        }
      } else {
        await release();
      }
    } finally {
      try {
        await gatekeeper?.stop();
      } finally {
        await workerClient?.shutdown({ release: false });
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

  return {
    inspect,
    engage,
    release,
    syncQuicGuard: ({ canUnblock = () => true, tunOnly = false, interactive = true } = {}) => release({ force: true, canUnblock, blockQuic: true, tunOnly, interactive }),
    blockProxy: () => gatekeeper?.setBlocked(true),
    readFirewallDrops,
    shutdown,
    resetAuthorization: () => workerClient?.resetAuthorization?.(),
    getServiceStatus: async () => (workerClient?.getServiceStatus
      ? workerClient.getServiceStatus()
      : {
          supported: false,
          state: 'unsupported',
          installedVersion: null,
          currentVersion: null,
          bundleMatches: false,
          serviceRunning: false,
          detail: '当前平台或测试模式未使用 Windows 持久化防误连服务。',
        }),
    installService: () => serializeGuard(() => {
      if (!workerClient?.installService) throw new Error('当前环境不支持安装 Windows 持久化防误连服务。');
      return workerClient.installService({ lockOnExit });
    }),
    uninstallService: () => serializeGuard(async () => (workerClient?.uninstallService
      ? workerClient.uninstallService()
      : {
          supported: false,
          state: 'unsupported',
          installedVersion: null,
          currentVersion: null,
          bundleMatches: false,
          serviceRunning: false,
          detail: '当前环境不支持卸载 Windows 持久化防误连服务。',
        })),
    getLockOnExit: () => lockOnExit,
    setLockOnExit,
    getBlockIpv6: () => blockIpv6,
    setBlockIpv6,
    getBlockStunDnsUdp: () => blockStunDnsUdp,
    setBlockStunDnsUdp,
    isEnabled: () => true,
  };
}
