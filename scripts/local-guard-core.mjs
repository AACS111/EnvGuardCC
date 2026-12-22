// Windows 防误连服务共享内核原语（零业务依赖）：
// 供独立特权服务进程（local-guard-worker.mjs）与上层宿主（local-guard.mjs）共用，
// 避免无关业务脚本改动导致 Windows 防误连服务频繁触发版本过期校验。

import { execFile, spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { windowsSystemExecutable } from './windows-timezone.mjs';

export const PROBE_TARGETS = Object.freeze(['1.1.1.1', '208.67.222.222']);
export const TUN_PATTERN = /\b(?:wintun|u?tun\d*|mihomo|flclash|clash|sing-box|meta\s+tunnel)\b/i;

export const DEFAULT_CLAUDE_GUARD_HOSTS_DOMAINS = Object.freeze([
  'claude.ai',
  'www.claude.ai',
  'assets.claude.ai',
  'downloads.claude.ai',
  'claude.com',
  'www.claude.com',
  'a.claude.com',
  'anthropic.com',
  'www.anthropic.com',
  'api.anthropic.com',
  'console.anthropic.com',
  'auth.anthropic.com',
  'statsig.anthropic.com',
  's-cdn.anthropic.com',
  'assets-proxy.anthropic.com',
  'bridge.claudeusercontent.com',
  'www.claudeusercontent.com',
  'o1158394.ingest.us.sentry.io',
]);

export const GUARD_START_MARKER = '# >>> EnvGuardCC Local Guard START';
export const GUARD_END_MARKER = '# <<< EnvGuardCC Local Guard END';
export const FIREWALL_RULE_PREFIX = 'EnvGuardCC-LocalGuard-';
export const QUIC_FIREWALL_RULE_PREFIX = 'EnvGuardCC-QuicGuard-';
export const UDP_LEAK_FIREWALL_RULE_PREFIX = 'EnvGuardCC-UdpLeakGuard-';
export const IPV6_FIREWALL_RULE_PREFIX = 'EnvGuardCC-Ipv6Guard-';
export const STUN_DNS_UDP_PORTS = Object.freeze([53, 3478, 3479, 5349, 19302]);
export const LEGACY_FIREWALL_GROUP = 'EnvGuardCC-Claude-Guard-*';

export const localHostsBlockPattern = '^# >>> EnvGuardCC Local Guard START[ \\t]*\\r?\\n(?:(?!^# [<>]{3} EnvGuardCC )[^\\n]*\\n)*^# <<< EnvGuardCC Local Guard END[ \\t]*(?:\\r?\\n|$)';
export const legacyHostsBlockPattern = '^# >>> EnvGuardCC fail-closed \\(([\\w-]+)\\) >>>[ \\t]*\\r?\\n(?:(?!^# [<>]{3} EnvGuardCC )[^\\n]*\\n)*^# <<< EnvGuardCC fail-closed \\(\\1\\) <<<[ \\t]*(?:\\r?\\n|$)';
export const localHostsBlockTest = new RegExp(localHostsBlockPattern, 'm');
export const legacyHostsBlockTest = new RegExp(legacyHostsBlockPattern, 'm');

export function renderHostsBlock(domains = DEFAULT_CLAUDE_GUARD_HOSTS_DOMAINS, eol = '\n') {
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

export function applyHostsBlock(content, domains = DEFAULT_CLAUDE_GUARD_HOSTS_DOMAINS) {
  const eol = content.includes('\r\n') ? '\r\n' : '\n';
  const cleaned = stripHostsBlock(content);
  const block = renderHostsBlock(domains, eol);
  const separator = cleaned && !cleaned.endsWith('\n') ? eol : '';
  return `${cleaned}${separator}${block}${eol}`;
}

export function hasHostsBlock(content) {
  return localHostsBlockTest.test(content) || legacyHostsBlockTest.test(content);
}

export function psSingleQuote(value) {
  return `'${String(value).replace(/['\u2018-\u201b]/g, '$&$&')}'`;
}

export function normalizeProgramList(programs, platform = process.platform) {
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

function cleanPowerShellMessage(value) {
  return String(value ?? '')
    .replace(/<Objs[\s\S]*?<\/Objs>/g, ' ')
    .replace(/#<\s*CLIXML/g, ' ')
    .replace(/\s*(?:所在位置|At)\s+(?:行|line):\s*\d+\s+(?:字符|char):\s*\d+[\s\S]*$/i, ' ')
    .replace(/\s*\+\s*CategoryInfo[\s\S]*$/i, ' ')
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
              const killer = execFile(windowsSystemExecutable('taskkill.exe'), ['/pid', String(child.pid), '/T', '/F'], { windowsHide: true, timeout: 3000 }, () => {
                try { child.kill(); } catch {}
              });
              killer.unref?.();
            } catch {
              try { child.kill(); } catch {}
            }
            try { child.kill(); } catch {}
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
