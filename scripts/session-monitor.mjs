import { execFile } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { lookup as dnsLookup } from 'node:dns/promises';
import { appendFile, mkdir, open, readdir, readFile, rename, rm, stat, writeFile } from 'node:fs/promises';
import { homedir, networkInterfaces } from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { windowsSystemExecutable } from './windows-timezone.mjs';
import { parseWindowsFirewallDrops, readWindowsFirewallDrops } from './windows-firewall-drops.mjs';
export { parseWindowsFirewallDrops, readWindowsFirewallDrops };

const winPowerShellExe = () => windowsSystemExecutable('WindowsPowerShell\\v1.0\\powershell.exe');

const execFileAsync = promisify(execFile);

const DEFAULT_INTERVAL_MS = 15000;
const DEFAULT_MAX_EVENTS = 500;
const RECENT_EVENT_LIMIT = 30;
const MAX_INTERCEPTIONS = 100;
const HIGH_CONCURRENCY_THRESHOLD = 5;
const DIRECT_BYPASS_DEDUP_MS = 60000;
const GATEKEEPER_DEDUP_MS = 3000;

const VALID_TUN_STATES = new Set(['ready', 'missing', 'error', 'checking', 'unknown']);
const VALID_LEVELS = new Set(['info', 'warning', 'risk']);
const VALID_INTERCEPTION_TYPES = new Set(['gatekeeper', 'firewall_quic', 'firewall_guard', 'direct_bypass']);

const CATEGORY_META = Object.freeze({
  network: { label: '网络出口', labelEn: 'Network & Exit' },
  tun: { label: '虚拟网卡', labelEn: 'TUN Routing' },
  firewall: { label: '防火墙拦截', labelEn: 'Firewall & Guard' },
  process: { label: '进程并发', labelEn: 'Process Concurrency' },
  desktop: { label: '桌面端环境', labelEn: 'Desktop Environment' },
  fingerprint: { label: '账号指纹', labelEn: 'Account Fingerprint' },
  account: { label: '账号状态', labelEn: 'Account Status' },
  history: { label: '历史溯源', labelEn: 'Claude History' },
  power: { label: '开机与唤醒', labelEn: 'Boot & Wake' },
});

function emptyInterceptionCounts() {
  return {
    total: 0,
    gatekeeper: 0,
    firewall_quic: 0,
    firewall_guard: 0,
    direct_bypass: 0,
  };
}

function normalizeInterceptionCounts(raw) {
  const base = emptyInterceptionCounts();
  if (!raw || typeof raw !== 'object') return base;
  const gatekeeper = Math.max(0, Math.floor(Number(raw.gatekeeper) || 0));
  const firewall_quic = Math.max(0, Math.floor(Number(raw.firewall_quic) || 0));
  const firewall_guard = Math.max(0, Math.floor(Number(raw.firewall_guard) || 0));
  const direct_bypass = Math.max(0, Math.floor(Number(raw.direct_bypass) || 0));
  const computedTotal = gatekeeper + firewall_quic + firewall_guard + direct_bypass;
  const rawTotal = Math.max(0, Math.floor(Number(raw.total) || 0));
  return {
    total: Math.max(rawTotal, computedTotal),
    gatekeeper,
    firewall_quic,
    firewall_guard,
    direct_bypass,
  };
}

function normalizeInterceptionItem(item) {
  if (!item || typeof item !== 'object') return null;
  if (!VALID_INTERCEPTION_TYPES.has(item.type)) return null;
  const target = safeString(item.target, 256);
  if (!target) return null;
  return {
    id: safeString(item.id, 64) || randomUUID(),
    at: safeString(item.at, 64) || new Date().toISOString(),
    type: item.type,
    proto: safeString(item.proto, 16) || 'TCP',
    target,
    ...(safeString(item.local, 128) ? { local: safeString(item.local, 128) } : {}),
    detail: safeString(item.detail, 400) || '',
  };
}

function stripIpDecoration(raw) {
  if (typeof raw !== 'string') return '';
  return raw.trim().toLowerCase().replace(/^\[|\]$/g, '').split('%')[0];
}

export function isPublicIpAddress(rawIp) {
  let ip = stripIpDecoration(rawIp);
  if (!ip) return false;
  if (ip === '0.0.0.0' || ip === '::' || ip === '127.0.0.1' || ip === '::1' || ip === '*' || ip === 'localhost') {
    return false;
  }
  if (ip.startsWith('::ffff:')) {
    ip = ip.slice(7);
  }
  const v4 = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (v4) {
    const a = Number(v4[1]);
    const b = Number(v4[2]);
    const c = Number(v4[3]);
    const d = Number(v4[4]);
    if (a > 255 || b > 255 || c > 255 || d > 255) return false;
    if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
    if (a === 100 && b >= 64 && b <= 127) return false; // CGNAT 100.64.0.0/10
    if (a === 169 && b === 254) return false;
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && b === 168) return false;
    if (a === 198 && (b === 18 || b === 19)) return false; // 198.18.0.0/15 Fake-IP
    return true;
  }
  if (ip.includes(':')) {
    if (ip === '0:0:0:0:0:0:0:0' || ip === '0:0:0:0:0:0:0:1') return false;
    if (/^fe[89ab][0-9a-f]:/i.test(ip) || ip.startsWith('fe80:')) return false;
    if (/^f[cd][0-9a-f]{2}:/i.test(ip) || ip.startsWith('fc00:') || ip.startsWith('fd00:')) return false;
    if (/^ff[0-9a-f]{2}:/i.test(ip)) return false; // IPv6 multicast ff00::/8
    return true;
  }
  return false;
}

function isSuspiciousUdpLocalAddress(rawIp) {
  let ip = stripIpDecoration(rawIp);
  if (!ip) return false;
  if (ip.startsWith('::ffff:')) ip = ip.slice(7);
  if (ip === '0.0.0.0' || ip === '::' || ip === '*' || ip === '127.0.0.1' || ip === '::1' || isTunLocalIp(ip)) {
    return false;
  }
  if (ip.startsWith('127.')) return false;
  return true;
}

const TUN_INTERFACE_PATTERN = /\b(?:wintun|u?tun\d*|mihomo|flclash|clash|sing-box|meta\s+tunnel)\b/i;

function isTunLocalIp(ip) {
  if (typeof ip !== 'string') return false;
  const trimmed = ip.trim();
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(trimmed);
  if (!m) return false;
  const a = Number(m[1]), b = Number(m[2]);
  // 198.18.0.0/15 (Mihomo/Clash/sing-box TUN)
  return a === 198 && (b === 18 || b === 19);
}

function collectActiveTunLocalIps(listInterfaces = networkInterfaces) {
  const ips = new Set();
  try {
    const interfaces = listInterfaces?.() ?? {};
    for (const [name, entries] of Object.entries(interfaces)) {
      if (!TUN_INTERFACE_PATTERN.test(name)) continue;
      for (const entry of entries ?? []) {
        if (!entry || entry.internal || !entry.address) continue;
        if (entry.family === 'IPv4' || entry.family === 4 || entry.family === 'IPv6' || entry.family === 6) {
          const normalized = stripIpDecoration(entry.address);
          if (normalized) ips.add(normalized);
        }
      }
    }
  } catch {
    // 网卡枚举失败时回退仅按 198.18.0.0/15 判断
  }
  return ips;
}

/**
 * Layer 2: Detect active claude.exe sockets bypassing TUN/local proxy (Windows).
 * Flags TCP connections directly to public IPs (outside 198.18.0.0/15 TUN Fake-IP & local/RFC1918)
 * excluding sockets whose local address belongs to the TUN adapter (198.18.0.0/15 or active TUN NIC IP),
 * and UDP endpoints bound to non-loopback, non-TUN, non-wildcard local IPs.
 */
export async function detectBypassSockets({
  platform = process.platform,
  run = defaultRun,
  listInterfaces = networkInterfaces,
} = {}) {
  if (platform !== 'win32') return [];
  try {
    const activeTunIps = collectActiveTunLocalIps(listInterfaces);
    const psScript = [
      '[Console]::OutputEncoding = [System.Text.Encoding]::UTF8',
      '$ErrorActionPreference = "SilentlyContinue"',
      '$pids = @(Get-Process -Name "claude" | Select-Object -ExpandProperty Id)',
      'try { $cliPids = @(Get-CimInstance Win32_Process -Filter "Name=\'node.exe\' OR Name=\'bun.exe\'" | Where-Object { $_.CommandLine -and ($_.CommandLine -match \'@anthropic-ai[\\\\/]claude-code|claude-code[\\\\/]cli|[\\\\/]claude\\.js\\b\') } | Select-Object -ExpandProperty ProcessId); if ($cliPids.Count -gt 0) { $pids = @($pids + $cliPids | Sort-Object -Unique) } } catch {}',
      'if ($pids.Count -eq 0) { "[]"; exit 0 }',
      '$tcp = @(Get-NetTCPConnection -OwningProcess $pids | Where-Object { $_.State -ne "Listen" -and $_.State -ne "Bound" } | ForEach-Object { @{ proto = "TCP"; local = "$($_.LocalAddress):$($_.LocalPort)"; localIp = $_.LocalAddress; remote = $_.RemoteAddress; port = $_.RemotePort; pid = $_.OwningProcess } })',
      '$udp = @(Get-NetUDPEndpoint -OwningProcess $pids | ForEach-Object { @{ proto = "UDP"; local = "$($_.LocalAddress):$($_.LocalPort)"; localIp = $_.LocalAddress; port = $_.LocalPort; pid = $_.OwningProcess } })',
      '$tunIps = @([System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | Where-Object { $_.OperationalStatus -eq "Up" -and ("$($_.Name) $($_.Description)" -match "(?i)\\b(?:wintun|u?tun\\d*|mihomo|flclash|clash|sing-box|meta\\s+tunnel)\\b") } | ForEach-Object { $_.GetIPProperties().UnicastAddresses } | ForEach-Object { $_.Address.IPAddressToString })',
      'ConvertTo-Json -InputObject @{ sockets = @($tcp + $udp); tunIps = $tunIps } -Compress',
    ].join('; ');
    const result = await run(winPowerShellExe(), ['-NoProfile', '-NonInteractive', '-Command', psScript]);
    const stdout = String(result?.stdout ?? result ?? '').trim();
    if (!stdout) return [];
    const parsed = JSON.parse(stdout);
    let rows = [];
    if (Array.isArray(parsed)) {
      rows = parsed;
    } else if (parsed && typeof parsed === 'object') {
      if (Array.isArray(parsed.sockets)) {
        rows = parsed.sockets;
        for (const tip of Array.isArray(parsed.tunIps) ? parsed.tunIps : []) {
          const normalized = stripIpDecoration(safeString(tip, 128) || '');
          if (normalized) activeTunIps.add(normalized);
        }
      } else {
        rows = [parsed];
      }
    }
    const findings = [];
    for (const row of rows) {
      const proto = String(row?.proto || '').toUpperCase();
      if (proto === 'TCP') {
        const remote = safeString(row?.remote, 128);
        const port = Number(row?.port) || 0;
        const localIp = stripIpDecoration(safeString(row?.localIp, 128) || '');
        if (!remote || port <= 0 || !isPublicIpAddress(remote)) continue;
        // 本端地址属于 TUN 虚拟网卡网段（如 198.18.0.1 或当前活跃 TUN 网卡 IP）说明该连接经由 TUN 转发，并非直连绕行。
        if (isTunLocalIp(localIp) || activeTunIps.has(localIp)) continue;
        const local = safeString(row?.local, 128) || '';
        findings.push({
          type: 'direct_bypass',
          proto: 'TCP',
          local,
          remote,
          port,
          process: 'claude.exe',
          detail: `claude.exe (${local || localIp}) 直接连接公网地址 ${remote}:${port}（未经过 TUN 虚拟网卡或本机代理）`,
        });
      } else if (proto === 'UDP') {
        const localIp = stripIpDecoration(safeString(row?.localIp, 128) || '');
        const local = safeString(row?.local, 128) || localIp;
        const port = Number(row?.port) || 0;
        if (!isSuspiciousUdpLocalAddress(localIp) || activeTunIps.has(localIp)) continue;
        findings.push({
          type: 'direct_bypass',
          proto: 'UDP',
          local,
          remote: localIp,
          port,
          process: 'claude.exe',
          detail: `claude.exe UDP 端点直接绑定非 TUN 网卡地址 ${local}`,
        });
      }
    }
    return findings;
  } catch {
    return [];
  }
}

// parseWindowsFirewallDrops / readWindowsFirewallDrops 已抽离至 ./windows-firewall-drops.mjs 并在顶部 re-export。

function safeString(value, maxLen = 256) {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  return trimmed ? trimmed.slice(0, maxLen) : null;
}

function normalizeExit(exit) {
  if (!exit || typeof exit !== 'object') return null;
  const ip = safeString(exit.ip, 64);
  if (!ip) return null;
  const countryCode = safeString(exit.countryCode, 16);
  const city = safeString(exit.city, 64);
  const org = safeString(exit.org ?? exit.asn ?? exit.isp, 128);
  const networkType = ['residential', 'datacenter', 'unknown'].includes(exit.networkType)
    ? exit.networkType
    : exit.hosting === true
      ? 'datacenter'
      : 'unknown';
  return { ip, countryCode, city, org, networkType };
}

function normalizeTunState(state) {
  return VALID_TUN_STATES.has(state) ? state : 'unknown';
}

function normalizeHashPrefix(raw) {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (/^[a-f0-9]{8}$/i.test(trimmed)) return trimmed.toLowerCase();
  return createHash('sha256').update(trimmed).digest('hex').slice(0, 8);
}

function hashIdentifier(raw) {
  if (typeof raw !== 'string' || !raw.trim()) return null;
  return createHash('sha256').update(raw.trim()).digest('hex').slice(0, 8);
}

async function atomicWriteJson(file, data) {
  await mkdir(path.dirname(file), { recursive: true });
  const tmp = `${file}.${randomUUID()}.tmp`;
  try {
    await writeFile(tmp, JSON.stringify(data, null, 2), { mode: 0o600 });
    await rename(tmp, file);
  } finally {
    await rm(tmp, { force: true }).catch(() => {});
  }
}

async function readOptionalText(file) {
  try {
    return await readFile(file, 'utf8');
  } catch (error) {
    if (error?.code === 'ENOENT') return null;
    throw error;
  }
}

async function defaultRun(command, args) {
  return execFileAsync(command, args, {
    windowsHide: true,
    timeout: 6000,
    maxBuffer: 2 * 1024 * 1024,
  });
}

/**
 * Count active Claude instances across all 3 surfaces (lightweight, read-only):
 * 1) Claude Desktop main processes (excluding Electron gpu/renderer/utility/crashpad helpers)
 * 2) Claude Code sessions (both Desktop-embedded claude-code binaries and standalone Node/Bun CLI)
 * 3) Managed Web pages (passed via `webPages` from BrowserCloak / EnvironmentRuntime)
 */
export async function countClaudeInstances({
  platform = process.platform,
  run = defaultRun,
  webPages = 0,
} = {}) {
  const web = Math.max(0, Math.trunc(Number(webPages) || 0));
  let desktop = 0;
  let claudeCode = 0;
  try {
    if (platform === 'win32') {
      const psScript = [
        '[Console]::OutputEncoding = [System.Text.Encoding]::UTF8',
        '$ErrorActionPreference = "SilentlyContinue"',
        '$items = @(Get-CimInstance Win32_Process -Filter "Name=\'claude.exe\' OR Name=\'node.exe\' OR Name=\'bun.exe\'" | ForEach-Object { @{ name = $_.Name; exe = $_.ExecutablePath; cmd = $_.CommandLine } })',
        'ConvertTo-Json -InputObject $items -Compress',
      ].join('; ');
      const result = await run(winPowerShellExe(), ['-NoProfile', '-NonInteractive', '-Command', psScript]);
      const stdout = String(result?.stdout ?? result ?? '').trim();
      if (!stdout) return { total: web, desktop: 0, claudeCode: 0, web };
      // Backward compatibility for tests returning legacy tasklist CSV
      if (/^"claude\.exe"/im.test(stdout) && !stdout.startsWith('[') && !stdout.startsWith('{')) {
        const csvLines = stdout
          .split(/\r?\n/)
          .map((line) => line.trim())
          .filter((line) => /^"claude\.exe"/i.test(line));
        desktop = csvLines.length;
        return { total: desktop + web, desktop, claudeCode: 0, web };
      }
      const parsed = JSON.parse(stdout);
      const rows = Array.isArray(parsed) ? parsed : (parsed && typeof parsed === 'object' ? [parsed] : []);
      for (const row of rows) {
        const name = String(row?.name || '').toLowerCase();
        const exe = String(row?.exe || '');
        const cmd = String(row?.cmd || '');
        if (name === 'claude.exe') {
          if (/[\\/]claude-code[\\/]/i.test(exe) || /[\\/]claude-code[\\/]/i.test(cmd)) {
            claudeCode += 1;
          } else if (!/--type=/i.test(cmd) && !/--squirrel-/i.test(cmd)) {
            desktop += 1;
          }
        } else if ((name === 'node.exe' || name === 'bun.exe')
          && /@anthropic-ai[\\/]claude-code|[\\/]claude(?:\.cmd|\.js)?(?:\s|"|$)/i.test(cmd)
          && !/EnvGuardCC|claude-reset|check-claude|session-monitor/i.test(cmd)) {
          claudeCode += 1;
        }
      }
      return { total: desktop + claudeCode + web, desktop, claudeCode, web };
    }
    const result = await run('/bin/ps', ['-axo', 'args=']);
    const stdout = String(result?.stdout ?? result ?? '');
    for (const rawLine of stdout.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || /EnvGuardCC|claude-reset|check-claude|session-monitor/i.test(line)) continue;
      if (/Claude\.app\/Contents\/MacOS\/Claude(?:\s|$)/.test(line) && !/--type=/.test(line)) {
        desktop += 1;
      } else if (/(?:@anthropic-ai\/claude-code|(?:^|\/)claude(?:\s|$))/.test(line) && !/Claude\.app|Claude Helper/i.test(line)) {
        claudeCode += 1;
      }
    }
    return { total: desktop + claudeCode + web, desktop, claudeCode, web };
  } catch {
    return { total: web, desktop: 0, claudeCode: 0, web };
  }
}

export async function countClaudeProcesses(options = {}) {
  const counts = await countClaudeInstances(options);
  return counts.total;
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function decodeAntDid(rawValue) {
  const raw = safeString(rawValue, 512);
  if (!raw) return null;
  if (UUID_RE.test(raw)) {
    return { value: raw, rawValue: null };
  }
  try {
    const decoded = Buffer.from(raw, 'base64').toString('utf8').trim();
    const normalizedInput = raw.replace(/=+$/, '');
    const roundTrip = Buffer.from(decoded, 'utf8').toString('base64').replace(/=+$/, '');
    if (decoded && roundTrip === normalizedInput && /^[\x21-\x7e]{8,128}$/.test(decoded)) {
      return { value: decoded, rawValue: raw };
    }
  } catch {
    // Keep raw value if not valid base64
  }
  return { value: raw, rawValue: null };
}

function maskEmailForMarkdown(email) {
  if (typeof email !== 'string' || !email.includes('@')) return '';
  const [local, domain] = email.split('@');
  if (!local || !domain) return '';
  const visible = local.length <= 2 ? local[0] : local.slice(0, 2);
  return `${visible}***@${domain}`;
}

async function listClaudeDesktopDirs({
  homeDir = homedir(),
  appDataDir = process.env.APPDATA || '',
  localAppDataDir = process.env.LOCALAPPDATA || '',
  stateDir = '',
  platform = process.platform,
} = {}) {
  const dirs = [];
  const seen = new Set();
  const pushDir = (dirPath, label) => {
    if (!dirPath) return;
    const key = path.resolve(dirPath).toLowerCase();
    if (seen.has(key)) return;
    seen.add(key);
    dirs.push({ dirPath, label });
  };

  if (localAppDataDir) {
    const claudeDataRoot = path.join(localAppDataDir, 'Claude-Data');
    try {
      const entries = await readdir(claudeDataRoot, { withFileTypes: true });
      const pkgDirs = entries
        .filter((entry) => entry.isDirectory() && /^claude/i.test(entry.name))
        .map((entry) => entry.name)
        .sort();
      for (const name of pkgDirs) {
        pushDir(path.join(claudeDataRoot, name), `Claude Desktop (${name})`);
      }
    } catch {
      // Ignore if Claude-Data does not exist
    }
    pushDir(path.join(claudeDataRoot, 'claude_pzs8sxrjxfjjc'), 'Claude Desktop (MSIX)');
  }

  if (appDataDir) {
    pushDir(path.join(appDataDir, 'Claude'), 'Claude Desktop (Roaming)');
  }
  if (platform === 'darwin' && homeDir) {
    pushDir(path.join(homeDir, 'Library', 'Application Support', 'Claude'), 'Claude Desktop (macOS)');
  }
  if (platform === 'linux' && homeDir) {
    pushDir(path.join(homeDir, '.config', 'Claude'), 'Claude Desktop (Linux)');
  }
  if (stateDir) {
    pushDir(path.join(stateDir, 'managed-claude-desktop'), '受管桌面端 (EnvGuardCC)');
  }
  return dirs;
}

const WSL_PROBE_CACHE_TTL_MS = 5 * 60 * 1000;
const WSL_PROBE_IDLE_TTL_MS = 10 * 60 * 1000;
let wslProbeCache = { checkedAt: 0, ttlMs: 0, found: [] };
let wslProbeInFlight = null;

function decodeWslListOutput(raw) {
  if (!raw) return '';
  const buf = Buffer.isBuffer(raw) ? raw : Buffer.from(String(raw), 'utf8');
  // wsl.exe --list 默认输出 UTF-16LE（带 \0 字节），兼容 UTF-8
  if (buf.includes(0)) {
    return buf.toString('utf16le').replace(/\0/g, '');
  }
  return buf.toString('utf8');
}

async function probeWslClaudeStateCached() {
  const now = Date.now();
  if (wslProbeCache.checkedAt > 0 && now - wslProbeCache.checkedAt < wslProbeCache.ttlMs) {
    return wslProbeCache.found;
  }
  if (wslProbeInFlight) return wslProbeInFlight;
  wslProbeInFlight = (async () => {
    try {
      // 先查当前正在运行的 WSL 发行版：不会拉起 wslhost.exe，也不会冷启动 vmmemWSL。
      const running = await execFileAsync(
        'wsl.exe',
        ['--list', '--running', '--quiet'],
        { windowsHide: true, timeout: 3000, maxBuffer: 64 * 1024, encoding: 'buffer' },
      );
      const distros = decodeWslListOutput(running?.stdout)
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter((s) => s && !/^docker-desktop/i.test(s));
      if (distros.length === 0) {
        wslProbeCache = { checkedAt: Date.now(), ttlMs: WSL_PROBE_IDLE_TTL_MS, found: [] };
        return [];
      }
      const wslProbe = await execFileAsync(
        'wsl.exe',
        ['-d', distros[0], '--', 'sh', '-c', 'for f in "$HOME/.claude.json" "$HOME/.claude"; do [ -e "$f" ] && echo "$f"; done'],
        { windowsHide: true, timeout: 5000, maxBuffer: 64 * 1024 },
      );
      const found = String(wslProbe?.stdout || '').split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
      wslProbeCache = { checkedAt: Date.now(), ttlMs: WSL_PROBE_CACHE_TTL_MS, found };
      return found;
    } catch {
      // WSL 未安装、未运行或超时，进入 10 分钟冷却，避免反复拉起僵尸 wslhost.exe
      wslProbeCache = { checkedAt: Date.now(), ttlMs: WSL_PROBE_IDLE_TTL_MS, found: [] };
      return [];
    } finally {
      wslProbeInFlight = null;
    }
  })();
  return wslProbeInFlight;
}

/**
 * Inspect local Claude account metadata and outbound device identifiers (ant-did,
 * ant-device-registry, machineID, userID, salts) for local UI verification.
 * Strictly read-only; NEVER reads or returns OAuth tokens, API keys, cookies, or prompts.
 */
export async function inspectClaudeIdentities({
  homeDir = homedir(),
  appDataDir = process.env.APPDATA || '',
  localAppDataDir = process.env.LOCALAPPDATA || '',
  stateDir = '',
  platform = process.platform,
} = {}) {
  const scannedAt = new Date().toISOString();
  const accountMap = new Map();
  const deviceIds = [];
  const seenDeviceKey = new Set();

  const upsertAccount = (rawUuid, info = {}) => {
    const uuid = safeString(rawUuid, 128);
    if (!uuid || uuid.length < 8) return null;
    const key = uuid.toLowerCase();
    const existing = accountMap.get(key) || {
      accountUuid: uuid,
      organizationUuid: null,
      email: null,
      displayName: null,
      billingType: null,
      seatTier: null,
      boundDeviceId: null,
      sources: [],
    };
    if (info.organizationUuid && !existing.organizationUuid) {
      existing.organizationUuid = safeString(info.organizationUuid, 128);
    }
    if (info.email && !existing.email) {
      existing.email = safeString(info.email, 160);
    }
    if (info.displayName && !existing.displayName) {
      existing.displayName = safeString(info.displayName, 120);
    }
    if (info.billingType && !existing.billingType) {
      existing.billingType = safeString(info.billingType, 64);
    }
    if (info.seatTier && !existing.seatTier) {
      existing.seatTier = safeString(info.seatTier, 64);
    }
    if (info.boundDeviceId && !existing.boundDeviceId) {
      existing.boundDeviceId = safeString(info.boundDeviceId, 128);
    }
    if (info.source && !existing.sources.includes(info.source)) {
      existing.sources.push(info.source);
    }
    accountMap.set(key, existing);
    return existing;
  };

  const addDeviceId = (item) => {
    if (!item || !item.value) return;
    const dedup = `${item.key}|${item.value}|${item.accountUuid || ''}`;
    if (seenDeviceKey.has(dedup)) return;
    seenDeviceKey.add(dedup);
    deviceIds.push({
      id: `${item.key}-${createHash('sha256').update(dedup).digest('hex').slice(0, 10)}`,
      key: item.key,
      label: item.label,
      labelEn: item.labelEn,
      value: item.value,
      rawValue: item.rawValue || null,
      sentTo: item.sentTo,
      sentToEn: item.sentToEn,
      source: item.source,
      accountUuid: item.accountUuid || null,
    });
  };

  // 1. ~/.claude.json (Claude Code CLI / IDE)
  if (homeDir) {
    try {
      const raw = await readOptionalText(path.join(homeDir, '.claude.json'));
      if (raw) {
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed === 'object') {
          const oauth = parsed.oauthAccount && typeof parsed.oauthAccount === 'object' ? parsed.oauthAccount : null;
          if (oauth?.accountUuid) {
            upsertAccount(oauth.accountUuid, {
              organizationUuid: oauth.organizationUuid,
              email: oauth.emailAddress,
              displayName: oauth.displayName,
              billingType: oauth.billingType,
              seatTier: oauth.seatTier,
              source: 'Claude Code (~/.claude.json)',
            });
          } else if (parsed.accountUuid) {
            upsertAccount(parsed.accountUuid, { source: 'Claude Code (~/.claude.json)' });
          }

          const machineId = safeString(parsed.machineID, 128);
          if (machineId) {
            addDeviceId({
              key: 'machine_id',
              label: 'machineID (Claude Code 机器指纹)',
              labelEn: 'machineID (Claude Code machine fingerprint)',
              value: machineId,
              sentTo: 'Claude Code 启动与遥测请求中上报的持久化设备标识',
              sentToEn: 'Persistent machine identifier sent by Claude Code telemetry',
              source: '~/.claude.json',
            });
          }

          const userId = safeString(parsed.userID, 128);
          if (userId) {
            addDeviceId({
              key: 'user_id',
              label: 'userID (Claude Code 用户标识)',
              labelEn: 'userID (Claude Code user identifier)',
              value: userId,
              sentTo: 'Claude Code 统计与会话事件关联的匿名用户哈希标识',
              sentToEn: 'Anonymous user identifier sent with Claude Code session events',
              source: '~/.claude.json',
              accountUuid: oauth?.accountUuid || null,
            });
          }
        }
      }
    } catch {
      // Ignore missing or unreadable ~/.claude.json
    }
  }

  // 2. Claude Desktop profile directories (MSIX, Roaming, macOS, Linux, Managed)
  const desktopDirs = await listClaudeDesktopDirs({ homeDir, appDataDir, localAppDataDir, stateDir, platform });
  for (const { dirPath, label } of desktopDirs) {
    // 2a. ant-did
    try {
      const rawDid = await readOptionalText(path.join(dirPath, 'ant-did'));
      const decoded = decodeAntDid(rawDid);
      if (decoded?.value) {
        addDeviceId({
          key: 'ant_did',
          label: 'ant-did (桌面端设备 ID)',
          labelEn: 'ant-did (Desktop Device ID)',
          value: decoded.value,
          rawValue: decoded.rawValue,
          sentTo: '作为 device_id 发送至 bridge.claudeusercontent.com 与 Claude 桌面端遥测',
          sentToEn: 'Sent as device_id to bridge.claudeusercontent.com and Claude Desktop telemetry',
          source: `${label} / ant-did`,
        });
      }
    } catch {
      // Ignore missing ant-did
    }

    // 2b. ant-device-registry.json (maps accountUuid -> pk1:<pubKey>:<deviceUuid>)
    try {
      const rawReg = await readOptionalText(path.join(dirPath, 'ant-device-registry.json'));
      if (rawReg) {
        const parsed = JSON.parse(rawReg);
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          for (const [acctUuid, binding] of Object.entries(parsed)) {
            const bindingStr = safeString(binding, 512);
            let deviceUuid = null;
            let pubPrefix = null;
            if (bindingStr) {
              const parts = bindingStr.split(':');
              if (parts.length >= 3 && parts[0] === 'pk1') {
                deviceUuid = safeString(parts[parts.length - 1], 128);
                pubPrefix = parts[1] ? `pk1:${parts[1].slice(0, 12)}…` : null;
              } else {
                deviceUuid = bindingStr;
              }
            }
            upsertAccount(acctUuid, {
              boundDeviceId: deviceUuid,
              source: `${label} · 设备注册表`,
            });
            if (deviceUuid) {
              addDeviceId({
                key: 'device_registry',
                label: '设备公钥绑定 (ant-device-registry)',
                labelEn: 'Public-key device binding (ant-device-registry)',
                value: deviceUuid,
                rawValue: pubPrefix,
                sentTo: '按账号绑定的桌面端公钥设备标识，随账号会话同步给 Claude',
                sentToEn: 'Per-account public-key device binding sent with Claude Desktop sessions',
                source: `${label} / ant-device-registry.json`,
                accountUuid: acctUuid,
              });
            }
          }
        }
      }
    } catch {
      // Ignore missing or unreadable ant-device-registry.json
    }

    // 2c. config.json (only lastKnownAccountUuid / accountUuid; NEVER read tokens)
    try {
      const rawCfg = await readOptionalText(path.join(dirPath, 'config.json'));
      if (rawCfg) {
        const parsed = JSON.parse(rawCfg);
        if (parsed && typeof parsed === 'object') {
          const uuid = parsed.lastKnownAccountUuid || parsed.accountUuid || parsed?.oauthAccount?.accountUuid;
          if (uuid) {
            upsertAccount(uuid, {
              organizationUuid: parsed?.oauthAccount?.organizationUuid,
              email: parsed?.oauthAccount?.emailAddress,
              displayName: parsed?.oauthAccount?.displayName,
              source: `${label} · config.json`,
            });
          }
        }
      }
    } catch {
      // Ignore missing or unreadable config.json
    }

    // 2d. claude-code-sessions/<accountUuid>/<orgUuid>
    try {
      const sessionsRoot = path.join(dirPath, 'claude-code-sessions');
      const acctEntries = await readdir(sessionsRoot, { withFileTypes: true });
      for (const entry of acctEntries) {
        if (!entry.isDirectory() || !UUID_RE.test(entry.name)) continue;
        let orgUuid = null;
        try {
          const orgEntries = await readdir(path.join(sessionsRoot, entry.name), { withFileTypes: true });
          const firstOrg = orgEntries.find((item) => item.isDirectory() && UUID_RE.test(item.name));
          if (firstOrg) orgUuid = firstOrg.name;
        } catch {
          // Ignore unreadable org subdir
        }
        upsertAccount(entry.name, {
          organizationUuid: orgUuid,
          source: `${label} · 会话目录`,
        });
      }
    } catch {
      // Ignore missing claude-code-sessions
    }

    // 2e. ccd-ids.json (salt)
    try {
      const rawCcd = await readOptionalText(path.join(dirPath, 'ccd-ids.json'));
      if (rawCcd) {
        const parsed = JSON.parse(rawCcd);
        const salt = safeString(parsed?.salt, 128);
        if (salt) {
          addDeviceId({
            key: 'ccd_salt',
            label: 'ccd-ids.json 派生盐值',
            labelEn: 'ccd-ids.json derivation salt',
            value: salt,
            sentTo: '用于派生桌面端本地设备与会话标识的持久化盐值',
            sentToEn: 'Persistent salt used to derive local desktop device/session identifiers',
            source: `${label} / ccd-ids.json`,
          });
        }
      }
    } catch {
      // Ignore missing ccd-ids.json
    }

    // 2f. remote-control-state.json (telemetrySalt)
    try {
      const rawRc = await readOptionalText(path.join(dirPath, 'remote-control-state.json'));
      if (rawRc) {
        const parsed = JSON.parse(rawRc);
        const telemetrySalt = safeString(parsed?.telemetrySalt, 128);
        if (telemetrySalt) {
          addDeviceId({
            key: 'telemetry_salt',
            label: 'telemetrySalt (远程控制遥测盐值)',
            labelEn: 'telemetrySalt (remote-control telemetry salt)',
            value: telemetrySalt,
            sentTo: '桌面端远程控制与桥接遥测上报使用的持久化盐值',
            sentToEn: 'Persistent salt used for desktop remote-control bridge telemetry',
            source: `${label} / remote-control-state.json`,
          });
        }
      }
    } catch {
      // Ignore missing remote-control-state.json
    }
  }

  // 3. Windows MSIX Helium container & WSL ~/.claude markers (read-only, fast, non-blocking)
  if (platform === 'win32' && localAppDataDir) {
    try {
      const packagesRoot = path.join(localAppDataDir, 'Packages');
      const pkgEntries = await readdir(packagesRoot, { withFileTypes: true }).catch(() => []);
      const claudePkgs = pkgEntries
        .filter((entry) => entry.isDirectory() && /^Claude_/i.test(entry.name))
        .map((entry) => entry.name)
        .sort();
      for (const pkgName of claudePkgs) {
        const heliumDir = path.join(packagesRoot, pkgName, 'SystemAppData', 'Helium');
        const items = await readdir(heliumDir).catch(() => []);
        if (items.length > 0) {
          addDeviceId({
            key: 'msix_helium',
            label: 'MSIX Helium 应用沙箱容器',
            labelEn: 'MSIX Helium sandbox container',
            value: `${pkgName} (${items.length} 项容器文件)`,
            sentTo: 'Windows MSIX 应用沙箱注册表与设备状态缓存，换新号时建议在初始化清理中勾选重置 MSIX',
            sentToEn: 'Windows MSIX app sandbox registry/state cache; reset MSIX when switching accounts',
            source: `Packages/${pkgName}/SystemAppData/Helium`,
          });
        }
      }
    } catch {
      // Ignore if Packages dir is absent
    }

    // Check WSL ~/.claude or ~/.claude.json only when explicitly inspecting live Windows host
    // (skip in isolated unit test dirs; cached & running-only so we never spawn zombie wslhost.exe or cold-start WSL2 VM)
    if (!homeDir || path.resolve(homeDir).toLowerCase() === path.resolve(homedir()).toLowerCase()) {
      const found = await probeWslClaudeStateCached();
      if (found.length > 0) {
        addDeviceId({
          key: 'wsl_claude',
          label: 'WSL 内 Claude Code 残留',
          labelEn: 'WSL Claude Code state',
          value: found.join(', '),
          sentTo: 'WSL Linux 子系统中的 Claude Code 登录配置与机器指纹，换号时建议一并清理',
          sentToEn: 'Claude Code credentials/config inside WSL; wipe when switching accounts',
          source: 'WSL (~/.claude)',
        });
      }
    }
  }

  const accounts = [...accountMap.values()];
  return {
    scannedAt,
    accounts,
    deviceIds,
    totalAccounts: accounts.length,
    totalDeviceIds: deviceIds.length,
    clean: accounts.length === 0 && deviceIds.length === 0,
  };
}

const HISTORY_DEFAULT_WINDOW_DAYS = 14;
const HISTORY_MAX_LOG_FILES = 16;
const HISTORY_MAX_LOG_TAIL_BYTES = 256 * 1024;
const HISTORY_MAX_SESSION_FILES = 200;
const HISTORY_MAX_SESSION_TAIL_BYTES = 512 * 1024;
const HISTORY_MAX_BACKUP_FILES = 60;
const HISTORY_HIGH_CONCURRENCY_THRESHOLD = 5;
const HISTORY_HOURLY_BURST_THRESHOLD = 600;

async function readBoundedTailText(filePath, maxBytes = HISTORY_MAX_LOG_TAIL_BYTES) {
  let handle = null;
  try {
    const info = await stat(filePath);
    if (!info.isFile() || info.size === 0) return { text: '', mtimeMs: info.mtimeMs, size: info.size };
    const readSize = Math.min(info.size, maxBytes);
    const startOffset = Math.max(0, info.size - readSize);
    handle = await open(filePath, 'r');
    const buf = Buffer.allocUnsafe(readSize);
    const { bytesRead } = await handle.read(buf, 0, readSize, startOffset);
    let text = buf.subarray(0, bytesRead).toString('utf8');
    if (startOffset > 0) {
      const firstNewline = text.indexOf('\n');
      if (firstNewline >= 0 && firstNewline < 512) {
        text = text.slice(firstNewline + 1);
      }
    }
    return { text, mtimeMs: info.mtimeMs, size: info.size };
  } catch {
    return null;
  } finally {
    if (handle) await handle.close().catch(() => {});
  }
}

function extractLineTimestampMs(line, fallbackMs) {
  const iso = line.match(/(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?(?:Z|[+-]\d{2}:?\d{2})?)/);
  if (iso) {
    const normalized = iso[1].includes('T') ? iso[1] : iso[1].replace(' ', 'T');
    const parsed = Date.parse(normalized);
    if (Number.isFinite(parsed)) return parsed;
  }
  return fallbackMs;
}

const HISTORY_RISK_RULES = [
  {
    kind: 'account_hold',
    label: '账号受限 / 冻结 / 封禁提示',
    labelEn: 'Account hold / disabled / suspended signal',
    re: /\b(account is on hold|account[_\s-]?disabled|organization[_\s-]?disabled|account[_\s-]?suspended|unusual activity|account[_\s-]?banned)\b/i,
  },
  {
    kind: 'region_blocked',
    label: '地区不支持 / 地理围栏拦截',
    labelEn: 'Unsupported region / geo-block rejection',
    re: /\b(region[_\s-]?not[_\s-]?supported|unsupported[_\s-]?(country|region)|country[_\s-]?not[_\s-]?supported|not available in your (country|region))\b/i,
  },
  {
    kind: 'waf_challenge',
    label: 'Cloudflare / WAF 风控质询',
    labelEn: 'Cloudflare / WAF challenge signal',
    re: /\b(cf-mitigated|cloudflare challenge|attention required!\s*\|\s*cloudflare)\b/i,
  },
  {
    kind: 'http_403',
    label: 'API / 服务端返回 HTTP 403 拒绝',
    labelEn: 'HTTP 403 Forbidden from Claude/Anthropic endpoint',
    re: /(?:anthropic|claude|bridge\.claudeusercontent|oauth|api).{0,120}\b(?:status(?:\s*code)?[:=\s]+403|HTTP\/?\d?(?:\.\d)?\s+403|403\s+Forbidden|permission_error)\b|\b(?:status(?:\s*code)?[:=\s]+403|403\s+Forbidden|permission_error)\b.{0,120}(?:anthropic|claude|oauth)/i,
  },
  {
    kind: 'http_429',
    label: '高频限流 (HTTP 429 / rate_limit)',
    labelEn: 'Rate limit rejection (HTTP 429)',
    re: /\b(rate[_\s-]?limit[_\s-]?error|too many requests|status(?:\s*code)?[:=\s]+429|HTTP\/?\d?(?:\.\d)?\s+429|429\s+Too Many Requests)\b/i,
  },
];

const HISTORY_NETWORK_ERROR_RE = /\b(ERR_PROXY_CONNECTION_FAILED|ERR_TUNNEL_CONNECTION_FAILED|ERR_QUIC_PROTOCOL_ERROR|ERR_NETWORK_CHANGED|ERR_CONNECTION_RESET|ERR_TIMED_OUT|ERR_CONNECTION_CLOSED|ECONNREFUSED|ECONNRESET|ETIMEDOUT|ENOTFOUND|socket hang up)\b/i;
const HISTORY_ZH_LOCALE_RE = /(?:--lang=zh[-_]CN|\baccept-language\b[^\n]{0,40}\bzh(?:[-_](?:CN|Hans|SG))?\b|\blocale\b[^\n]{0,24}["'=:\s]zh[-_]CN\b)/i;

/**
 * Retrospectively inspect local Claude Desktop & Claude Code historical files
 * (logs, backups, Preferences, session timestamps) without requiring EnvGuardCC
 * to have been installed prior to an incident.
 * Strictly read-only metadata analysis; NEVER reads or retains prompts, responses,
 * API keys, cookies, or OAuth tokens.
 */
export async function inspectClaudeHistory({
  homeDir = homedir(),
  appDataDir = process.env.APPDATA || '',
  localAppDataDir = process.env.LOCALAPPDATA || '',
  stateDir = '',
  platform = process.platform,
  now = () => Date.now(),
  windowDays = HISTORY_DEFAULT_WINDOW_DAYS,
} = {}) {
  const nowMs = Number(now()) || Date.now();
  const scannedAt = new Date(nowMs).toISOString();
  const safeWindowDays = Math.max(1, Math.min(60, Number(windowDays) || HISTORY_DEFAULT_WINDOW_DAYS));
  const cutoffMs = nowMs - safeWindowDays * 24 * 60 * 60 * 1000;

  const desktopDirs = await listClaudeDesktopDirs({ homeDir, appDataDir, localAppDataDir, stateDir, platform });
  // Also discover Windows MSIX LocalCache/Roaming/Claude directories for logs & Preferences
  if (platform === 'win32' && localAppDataDir) {
    try {
      const packagesRoot = path.join(localAppDataDir, 'Packages');
      const pkgEntries = await readdir(packagesRoot, { withFileTypes: true }).catch(() => []);
      const seenDesktop = new Set(desktopDirs.map((d) => path.resolve(d.dirPath).toLowerCase()));
      for (const entry of pkgEntries) {
        if (!entry.isDirectory() || !/^Claude_/i.test(entry.name)) continue;
        const candidate = path.join(packagesRoot, entry.name, 'LocalCache', 'Roaming', 'Claude');
        const key = path.resolve(candidate).toLowerCase();
        if (!seenDesktop.has(key)) {
          seenDesktop.add(key);
          desktopDirs.push({ dirPath: candidate, label: `Claude Desktop (MSIX ${entry.name})` });
        }
      }
    } catch {
      // Ignore if Packages dir is unavailable
    }
  }

  const sourcesScanned = {
    desktopLogFiles: 0,
    codeDebugFiles: 0,
    codeSessionFiles: 0,
    codeBackupFiles: 0,
    desktopProfiles: 0,
  };

  let earliestMs = Infinity;
  let latestMs = 0;
  const activeDaySet = new Set();
  let numStartups = null;

  const trackActivity = (tsMs) => {
    if (!Number.isFinite(tsMs) || tsMs <= 0) return;
    if (tsMs < earliestMs) earliestMs = tsMs;
    if (tsMs > latestMs) latestMs = tsMs;
    activeDaySet.add(new Date(tsMs).toISOString().slice(0, 10));
  };

  const riskEvents = [];
  const seenRiskKey = new Set();
  const networkErrors = [];
  const networkErrorCounts = new Map();
  const seenNetErrorKey = new Set();
  const zhLocaleTraces = [];
  const seenZhKey = new Set();

  const pushRiskEvent = (atMs, rule, source) => {
    if (atMs < cutoffMs) return;
    const bucket = Math.floor(atMs / 60_000);
    const dedup = `${rule.kind}|${bucket}|${source}`;
    if (seenRiskKey.has(dedup)) return;
    seenRiskKey.add(dedup);
    trackActivity(atMs);
    riskEvents.push({
      at: new Date(atMs).toISOString(),
      kind: rule.kind,
      label: rule.label,
      labelEn: rule.labelEn,
      source,
    });
  };

  const pushNetworkError = (atMs, code, source) => {
    if (atMs < cutoffMs) return;
    const normCode = String(code).toUpperCase();
    const bucket = Math.floor(atMs / 60_000);
    const dedup = `${normCode}|${bucket}`;
    if (seenNetErrorKey.has(dedup)) return;
    seenNetErrorKey.add(dedup);
    networkErrorCounts.set(normCode, (networkErrorCounts.get(normCode) || 0) + 1);
    trackActivity(atMs);
    if (networkErrors.length < 40) {
      networkErrors.push({
        at: new Date(atMs).toISOString(),
        code: normCode,
        source,
      });
    }
  };

  const pushZhTrace = (atMs, source, detail) => {
    const key = `${source}|${detail}`;
    if (seenZhKey.has(key)) return;
    seenZhKey.add(key);
    zhLocaleTraces.push({
      at: new Date(atMs || nowMs).toISOString(),
      source,
      detail,
    });
  };

  const scanLogFile = async (filePath, sourceLabel) => {
    const data = await readBoundedTailText(filePath, HISTORY_MAX_LOG_TAIL_BYTES);
    if (!data || !data.text) return false;
    if (data.mtimeMs < cutoffMs) return false;
    trackActivity(data.mtimeMs);
    for (const rawLine of data.text.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line) continue;
      // Check risk/ban/403/429/region rules
      for (const rule of HISTORY_RISK_RULES) {
        if (rule.re.test(line)) {
          const tsMs = extractLineTimestampMs(line, data.mtimeMs);
          pushRiskEvent(tsMs, rule, sourceLabel);
        }
      }
      // Check proxy/network/QUIC errors
      const netMatch = line.match(HISTORY_NETWORK_ERROR_RE);
      if (netMatch) {
        const tsMs = extractLineTimestampMs(line, data.mtimeMs);
        pushNetworkError(tsMs, netMatch[1], sourceLabel);
      }
      // Check zh-CN locale launch/header clues
      if (HISTORY_ZH_LOCALE_RE.test(line)) {
        const tsMs = extractLineTimestampMs(line, data.mtimeMs);
        if (tsMs >= cutoffMs) {
          pushZhTrace(tsMs, sourceLabel, '日志中出现 zh-CN 语言参数或区域配置');
        }
      }
    }
    return true;
  };

  // 1. Scan Claude Desktop profiles (Preferences, active profiles, logs)
  const activeDesktopProfiles = [];
  const seenProfileGroups = new Set();
  const profileGroupKey = (dirPath) => {
    const normalized = path.resolve(dirPath).replace(/\\/g, '/').toLowerCase();
    const claudeDataMatch = normalized.match(/\/claude-data\/(claude_[^/]+)$/);
    if (claudeDataMatch) return `msix:${claudeDataMatch[1]}`;
    const packagesMatch = normalized.match(/\/packages\/(claude_[^/]+)\/localcache\/roaming\/claude$/);
    if (packagesMatch) return `msix:${packagesMatch[1]}`;
    return normalized;
  };
  const logCandidates = [];
  const seenLogFiles = new Set();
  const managedPrefix = stateDir ? path.resolve(path.join(stateDir, 'managed-claude-desktop')).toLowerCase() : '';

  const collectLogDir = async (logsDir, sourcePrefix, kind) => {
    try {
      const entries = await readdir(logsDir, { withFileTypes: true });
      for (const entry of entries) {
        const full = path.join(logsDir, entry.name);
        if (entry.isFile() && /\.(log|txt)$/i.test(entry.name)) {
          const key = path.resolve(full).toLowerCase();
          if (seenLogFiles.has(key)) continue;
          const st = await stat(full).catch(() => null);
          if (st && st.mtimeMs >= cutoffMs) {
            seenLogFiles.add(key);
            logCandidates.push({ full, mtimeMs: st.mtimeMs, source: `${sourcePrefix}/${entry.name}`, kind });
          }
        } else if (entry.isDirectory()) {
          // Scan 1-level nested log subdirectories (e.g. logs/mcp/*.log, logs/renderer/*.log)
          const subEntries = await readdir(full, { withFileTypes: true }).catch(() => []);
          for (const sub of subEntries) {
            if (!sub.isFile() || !/\.(log|txt)$/i.test(sub.name)) continue;
            const subFull = path.join(full, sub.name);
            const key = path.resolve(subFull).toLowerCase();
            if (seenLogFiles.has(key)) continue;
            const st = await stat(subFull).catch(() => null);
            if (st && st.mtimeMs >= cutoffMs) {
              seenLogFiles.add(key);
              logCandidates.push({ full: subFull, mtimeMs: st.mtimeMs, source: `${sourcePrefix}/${entry.name}/${sub.name}`, kind });
            }
          }
        }
      }
    } catch {
      // Ignore missing logs dir
    }
  };

  for (const { dirPath, label } of desktopDirs) {
    let dirExists = false;
    const isManaged = Boolean(managedPrefix) && path.resolve(dirPath).toLowerCase() === managedPrefix;
    // Check if this profile has active Claude artifacts
    for (const marker of ['config.json', 'ant-did', 'Preferences']) {
      try {
        const st = await stat(path.join(dirPath, marker));
        if (st.isFile()) {
          dirExists = true;
          if (st.mtimeMs >= cutoffMs) trackActivity(st.mtimeMs);
          break;
        }
      } catch {
        // Marker not present
      }
    }
    if (dirExists) {
      sourcesScanned.desktopProfiles += 1;
      if (!isManaged) {
        const groupKey = profileGroupKey(dirPath);
        if (!seenProfileGroups.has(groupKey)) {
          seenProfileGroups.add(groupKey);
          activeDesktopProfiles.push({ label, dirPath });
        }
      }
    }

    // Check Desktop Preferences for zh-CN accept_languages or spellcheck
    try {
      const prefPath = path.join(dirPath, 'Preferences');
      const prefRaw = await readOptionalText(prefPath);
      if (prefRaw) {
        const prefStat = await stat(prefPath).catch(() => null);
        const pref = JSON.parse(prefRaw);
        const acceptLang = safeString(pref?.intl?.accept_languages, 160);
        if (acceptLang && /\bzh(?:[-_](?:CN|Hans|SG))?\b/i.test(acceptLang)) {
          pushZhTrace(prefStat?.mtimeMs || nowMs, `${label} / Preferences`, `accept_languages 包含中文 (${acceptLang})`);
        }
        const dicts = Array.isArray(pref?.spellcheck?.dictionaries) ? pref.spellcheck.dictionaries : [];
        const zhDicts = dicts.filter((d) => typeof d === 'string' && /^zh/i.test(d));
        if (zhDicts.length > 0) {
          pushZhTrace(prefStat?.mtimeMs || nowMs, `${label} / Preferences`, `拼写字典包含中文 (${zhDicts.join(', ')})`);
        }
      }
    } catch {
      // Ignore missing/invalid Preferences
    }

    // Collect log files from <desktopDir>/logs
    await collectLogDir(path.join(dirPath, 'logs'), `${label} / logs`, 'desktop');
  }

  // Windows extra Desktop log directories (LocalAppData\Claude\logs & MSIX LocalCache/Local + LocalState)
  if (platform === 'win32' && localAppDataDir) {
    await collectLogDir(path.join(localAppDataDir, 'Claude', 'logs'), 'Claude Desktop (Local) / logs', 'desktop');
    try {
      const packagesRoot = path.join(localAppDataDir, 'Packages');
      const pkgEntries = await readdir(packagesRoot, { withFileTypes: true }).catch(() => []);
      for (const entry of pkgEntries) {
        if (!entry.isDirectory() || !/^Claude_/i.test(entry.name)) continue;
        await collectLogDir(
          path.join(packagesRoot, entry.name, 'LocalCache', 'Local', 'Claude', 'logs'),
          `Claude Desktop (MSIX ${entry.name} Local) / logs`,
          'desktop',
        );
        await collectLogDir(
          path.join(packagesRoot, entry.name, 'LocalState', 'logs'),
          `Claude Desktop (MSIX ${entry.name} LocalState) / logs`,
          'desktop',
        );
      }
    } catch {
      // Ignore if Packages dir is unavailable
    }
  }

  // macOS Desktop logs live in ~/Library/Logs/Claude
  if (platform === 'darwin' && homeDir) {
    await collectLogDir(path.join(homeDir, 'Library', 'Logs', 'Claude'), 'Claude Desktop (macOS)', 'desktop');
  }

  // Claude Code debug logs live in ~/.claude/debug
  if (homeDir) {
    await collectLogDir(path.join(homeDir, '.claude', 'debug'), 'Claude Code / debug', 'code_debug');
  }

  // Sort by most recent and scan bounded subset
  logCandidates.sort((a, b) => b.mtimeMs - a.mtimeMs);
  for (const item of logCandidates.slice(0, HISTORY_MAX_LOG_FILES)) {
    const scanned = await scanLogFile(item.full, item.source);
    if (scanned) {
      if (item.kind === 'desktop') sourcesScanned.desktopLogFiles += 1;
      else sourcesScanned.codeDebugFiles += 1;
    }
  }

  // 2. Scan ~/.claude.json + ~/.claude/backups/.claude.json.backup* + Desktop config.json for historical account switching & shared machineID
  const histAccountMap = new Map();
  const machineToAccounts = new Map();
  let codeCurrentUuid = null;
  const desktopCurrentUuids = new Set();

  const recordHistAccount = (uuid, { email = null, atMs = nowMs, source = '', machineId = null } = {}) => {
    const cleanUuid = safeString(uuid, 128);
    if (!cleanUuid || cleanUuid.length < 8) return;
    const key = cleanUuid.toLowerCase();
    const existing = histAccountMap.get(key) || {
      accountUuid: cleanUuid,
      maskedEmail: null,
      firstSeenAt: new Date(atMs).toISOString(),
      lastSeenAt: new Date(atMs).toISOString(),
      firstSeenMs: atMs,
      lastSeenMs: atMs,
      sources: [],
    };
    if (email && !existing.maskedEmail) {
      existing.maskedEmail = maskEmailForMarkdown(safeString(email, 160));
    }
    if (atMs < existing.firstSeenMs) {
      existing.firstSeenMs = atMs;
      existing.firstSeenAt = new Date(atMs).toISOString();
    }
    if (atMs > existing.lastSeenMs) {
      existing.lastSeenMs = atMs;
      existing.lastSeenAt = new Date(atMs).toISOString();
    }
    if (source && !existing.sources.includes(source)) {
      existing.sources.push(source);
    }
    histAccountMap.set(key, existing);

    const cleanMachine = safeString(machineId, 128);
    if (cleanMachine) {
      const mEntry = machineToAccounts.get(cleanMachine) || { machineId: cleanMachine, accounts: new Set(), sources: new Set() };
      mEntry.accounts.add(cleanUuid);
      if (source) mEntry.sources.add(source);
      machineToAccounts.set(cleanMachine, mEntry);
    }
  };

  if (homeDir) {
    // Current ~/.claude.json
    const claudeJsonPath = path.join(homeDir, '.claude.json');
    try {
      const raw = await readOptionalText(claudeJsonPath);
      if (raw) {
        const st = await stat(claudeJsonPath).catch(() => null);
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed === 'object') {
          if (Number.isFinite(Number(parsed.numStartups))) {
            numStartups = Number(parsed.numStartups);
          }
          if (typeof parsed.firstStartTime === 'string') {
            const firstMs = Date.parse(parsed.firstStartTime);
            if (Number.isFinite(firstMs)) trackActivity(firstMs);
          }
          const acctUuid = parsed?.oauthAccount?.accountUuid || parsed?.accountUuid;
          if (acctUuid) {
            codeCurrentUuid = String(acctUuid).toLowerCase();
            recordHistAccount(acctUuid, {
              email: parsed?.oauthAccount?.emailAddress,
              atMs: st?.mtimeMs || nowMs,
              source: '~/.claude.json',
              machineId: parsed?.machineID || parsed?.userID,
            });
          }
        }
      }
    } catch {
      // Ignore missing ~/.claude.json
    }

    // Backups ~/.claude/backups/.claude.json.backup*
    const backupsDir = path.join(homeDir, '.claude', 'backups');
    try {
      const entries = await readdir(backupsDir, { withFileTypes: true });
      const backupFiles = [];
      for (const entry of entries) {
        if (!entry.isFile() || !entry.name.startsWith('.claude.json.backup')) continue;
        const full = path.join(backupsDir, entry.name);
        const st = await stat(full).catch(() => null);
        if (st) backupFiles.push({ full, name: entry.name, mtimeMs: st.mtimeMs });
      }
      backupFiles.sort((a, b) => b.mtimeMs - a.mtimeMs);
      for (const bk of backupFiles.slice(0, HISTORY_MAX_BACKUP_FILES)) {
        try {
          const raw = await readOptionalText(bk.full);
          if (!raw) continue;
          sourcesScanned.codeBackupFiles += 1;
          const parsed = JSON.parse(raw);
          const acctUuid = parsed?.oauthAccount?.accountUuid || parsed?.accountUuid;
          if (acctUuid) {
            recordHistAccount(acctUuid, {
              email: parsed?.oauthAccount?.emailAddress,
              atMs: bk.mtimeMs,
              source: `Claude Code 历史备份 (${bk.name})`,
              machineId: parsed?.machineID || parsed?.userID,
            });
          }
        } catch {
          // Ignore malformed backup file
        }
      }
    } catch {
      // Ignore missing backups dir
    }
  }

  // Desktop config.json & ant-device-registry.json for cross-client account comparison
  for (const { dirPath, label } of desktopDirs) {
    try {
      const cfgPath = path.join(dirPath, 'config.json');
      const raw = await readOptionalText(cfgPath);
      if (raw) {
        const st = await stat(cfgPath).catch(() => null);
        const parsed = JSON.parse(raw);
        const uuid = parsed?.lastKnownAccountUuid || parsed?.accountUuid || parsed?.oauthAccount?.accountUuid;
        if (uuid) {
          desktopCurrentUuids.add(String(uuid).toLowerCase());
          recordHistAccount(uuid, {
            email: parsed?.oauthAccount?.emailAddress,
            atMs: st?.mtimeMs || nowMs,
            source: `${label} / config.json`,
          });
        }
      }
    } catch {
      // Ignore missing config.json
    }
    try {
      const regPath = path.join(dirPath, 'ant-device-registry.json');
      const raw = await readOptionalText(regPath);
      if (raw) {
        const st = await stat(regPath).catch(() => null);
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          for (const [acctUuid, binding] of Object.entries(parsed)) {
            const parts = typeof binding === 'string' ? binding.split(':') : [];
            const deviceUuid = parts.length >= 3 && parts[0] === 'pk1' ? parts[parts.length - 1] : null;
            recordHistAccount(acctUuid, {
              atMs: st?.mtimeMs || nowMs,
              source: `${label} / ant-device-registry.json`,
              machineId: deviceUuid,
            });
          }
        }
      }
    } catch {
      // Ignore missing ant-device-registry.json
    }
    // Also scan claude-code-sessions/<accountUuid> so historicalAccounts stays 100% consistent with inspectClaudeIdentities
    let desktopAntDid = null;
    try {
      const rawDid = await readOptionalText(path.join(dirPath, 'ant-did'));
      desktopAntDid = decodeAntDid(rawDid)?.value || null;
    } catch {
      // Ignore missing ant-did
    }
    try {
      const sessionsRoot = path.join(dirPath, 'claude-code-sessions');
      const acctEntries = await readdir(sessionsRoot, { withFileTypes: true });
      for (const entry of acctEntries) {
        if (!entry.isDirectory() || !UUID_RE.test(entry.name)) continue;
        const acctDir = path.join(sessionsRoot, entry.name);
        const st = await stat(acctDir).catch(() => null);
        const atMs = st?.mtimeMs || nowMs;
        if (st && st.mtimeMs >= cutoffMs) trackActivity(st.mtimeMs);
        recordHistAccount(entry.name, {
          atMs,
          source: `${label} · 会话目录`,
          machineId: desktopAntDid,
        });
      }
    } catch {
      // Ignore missing claude-code-sessions
    }
  }

  const crossClientMismatch = Boolean(
    codeCurrentUuid
    && desktopCurrentUuids.size > 0
    && ![...desktopCurrentUuids].includes(codeCurrentUuid),
  );

  // 3. Scan ~/.claude/projects/**/*.jsonl (ONLY timestamps & file mtimes — NEVER read prompt/message text)
  const fiveMinSessionBuckets = new Map(); // bucket -> Set(sessionFile)
  const hourlyEventBuckets = new Map();    // hourBucket -> count
  if (homeDir) {
    const projectsDir = path.join(homeDir, '.claude', 'projects');
    const sessionFiles = [];
    try {
      const projectEntries = await readdir(projectsDir, { withFileTypes: true });
      for (const proj of projectEntries) {
        if (!proj.isDirectory()) continue;
        const projPath = path.join(projectsDir, proj.name);
        const files = await readdir(projPath, { withFileTypes: true }).catch(() => []);
        for (const f of files) {
          if (!f.isFile() || !f.name.endsWith('.jsonl')) continue;
          const full = path.join(projPath, f.name);
          const st = await stat(full).catch(() => null);
          if (st && st.mtimeMs >= cutoffMs) {
            sessionFiles.push({ full, mtimeMs: st.mtimeMs });
          }
        }
      }
    } catch {
      // Ignore missing projects dir
    }

    sessionFiles.sort((a, b) => b.mtimeMs - a.mtimeMs);
    const tsRegex = /"timestamp"\s*:\s*"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?(?:Z|[+-]\d{2}:?\d{2}))"/;
    const hasTypeRegex = /"type"\s*:\s*"[a-zA-Z0-9_-]+"/;
    const turnTypeRegex = /"type"\s*:\s*"(?:user|assistant)"/;
    for (const sf of sessionFiles.slice(0, HISTORY_MAX_SESSION_FILES)) {
      const data = await readBoundedTailText(sf.full, HISTORY_MAX_SESSION_TAIL_BYTES);
      if (!data) continue;
      sourcesScanned.codeSessionFiles += 1;
      trackActivity(sf.mtimeMs);
      for (const rawLine of data.text.split(/\r?\n/)) {
        const line = rawLine.trim();
        if (!line) continue;
        const match = line.match(tsRegex);
        if (!match) continue;
        const tsMs = Date.parse(match[1]);
        if (!Number.isFinite(tsMs) || tsMs < cutoffMs) continue;
        trackActivity(tsMs);
        // Only count actual user/assistant turns (or minimal timestamp-only lines without a type field);
        // skip Claude Code internal bookkeeping lines (progress, cost-state, file-history-snapshot, etc.)
        if (hasTypeRegex.test(line) && !turnTypeRegex.test(line)) continue;
        const fiveMinKey = Math.floor(tsMs / 300_000);
        let sessSet = fiveMinSessionBuckets.get(fiveMinKey);
        if (!sessSet) {
          sessSet = new Set();
          fiveMinSessionBuckets.set(fiveMinKey, sessSet);
        }
        sessSet.add(sf.full);
        const hourKey = Math.floor(tsMs / 3_600_000);
        hourlyEventBuckets.set(hourKey, (hourlyEventBuckets.get(hourKey) || 0) + 1);
      }
    }
  }

  let peakConcurrentSessions = 0;
  let peakConcurrentAt = null;
  for (const [bucket, set] of fiveMinSessionBuckets.entries()) {
    if (set.size > peakConcurrentSessions) {
      peakConcurrentSessions = set.size;
      peakConcurrentAt = new Date(bucket * 300_000).toISOString();
    }
  }

  let peakHourlyEvents = 0;
  let peakHourlyAt = null;
  for (const [bucket, count] of hourlyEventBuckets.entries()) {
    if (count > peakHourlyEvents) {
      peakHourlyEvents = count;
      peakHourlyAt = new Date(bucket * 3_600_000).toISOString();
    }
  }

  const historicalAccounts = [...histAccountMap.values()].map((entry) => {
    const rest = { ...entry };
    delete rest.firstSeenMs;
    delete rest.lastSeenMs;
    return rest;
  });
  const sharedMachineIds = [...machineToAccounts.values()]
    .filter((item) => item.accounts.size > 1)
    .map((item) => ({
      machineId: item.machineId,
      accountUuids: [...item.accounts],
      sources: [...item.sources],
    }));

  riskEvents.sort((a, b) => Date.parse(b.at) - Date.parse(a.at));
  networkErrors.sort((a, b) => Date.parse(b.at) - Date.parse(a.at));

  const totalNetworkErrorCount = [...networkErrorCounts.values()].reduce((acc, n) => acc + n, 0);
  const hasClaudeData = Boolean(
    sourcesScanned.desktopLogFiles > 0
    || sourcesScanned.codeDebugFiles > 0
    || sourcesScanned.codeSessionFiles > 0
    || sourcesScanned.codeBackupFiles > 0
    || sourcesScanned.desktopProfiles > 0
    || historicalAccounts.length > 0,
  );

  return {
    scannedAt,
    windowDays: safeWindowDays,
    hasClaudeData,
    sourcesScanned,
    activitySpan: {
      earliestAt: Number.isFinite(earliestMs) ? new Date(earliestMs).toISOString() : null,
      latestAt: latestMs > 0 ? new Date(latestMs).toISOString() : null,
      activeDays: activeDaySet.size,
      numStartups,
    },
    riskEvents: riskEvents.slice(0, 30),
    networkErrorSummary: {
      total: totalNetworkErrorCount,
      byCode: Object.fromEntries(networkErrorCounts.entries()),
      samples: networkErrors.slice(0, 20),
    },
    zhLocaleTraces: zhLocaleTraces.slice(0, 20),
    historicalAccounts,
    sharedMachineIds,
    crossClientMismatch,
    sessionStats: {
      totalSessions: sourcesScanned.codeSessionFiles,
      peakConcurrentSessions,
      peakConcurrentAt,
      peakHourlyEvents,
      peakHourlyAt,
    },
    activeDesktopProfiles,
  };
}

/**
 * Inspect boot auto-start race conditions and sleep/screen-wake leak windows.
 * Detects:
 *  1) Claude Desktop configured for OS login/boot auto-start (fires requests before proxy/EGCC start);
 *  2) Running Claude processes started earlier than EnvGuardCC protection;
 *  3) Recent 7-day Windows sleep/Modern-Standby wake timestamps for correlation against TUN/network drops.
 */
export async function inspectBootWakeRisks({
  platform = process.platform,
  homeDir = homedir(),
  protectionStartedAt = null,
  now = () => Date.now(),
  run = defaultRun,
} = {}) {
  const nowMs = Number(now()) || Date.now();
  const scannedAt = new Date(nowMs).toISOString();
  const protStartMs = protectionStartedAt ? Date.parse(protectionStartedAt) : NaN;

  let lastBootAt = null;
  const autostartEntries = [];
  const claudeProcesses = [];
  const wakeEvents = [];

  if (platform === 'win32') {
    try {
      const psScript = [
        '[Console]::OutputEncoding = [System.Text.Encoding]::UTF8',
        '$ErrorActionPreference = "SilentlyContinue"',
        '$boot = (Get-CimInstance Win32_OperatingSystem | Select-Object -First 1).LastBootUpTime',
        '$bootIso = if ($boot) { $boot.ToUniversalTime().ToString("o") } else { $null }',
        '$auto = @()',
        '$runKey = Get-ItemProperty -Path "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"',
        'if ($runKey) { $runKey.PSObject.Properties | Where-Object { $_.Name -notlike "PS*" -and ($_.Name -match "claude" -or "$($_.Value)" -match "claude") } | ForEach-Object { $auto += @{ source = "HKCU Run"; name = $_.Name; value = "$($_.Value)" } } }',
        '$msixRoot = "HKCU:\\Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppModel\\SystemAppData"',
        'Get-ChildItem -Path $msixRoot | Where-Object { $_.PSChildName -like "Claude_*" } | ForEach-Object { Get-ChildItem -Path $_.PSPath | ForEach-Object { $st = (Get-ItemProperty -Path $_.PSPath).State; if ($st -eq 2) { $auto += @{ source = "MSIX StartupTask"; name = $_.PSChildName; value = "Enabled (State=2)" } } } }',
        '$procs = @(Get-Process -Name "claude" | ForEach-Object { try { @{ pid = $_.Id; name = $_.ProcessName; startedAt = $_.StartTime.ToUniversalTime().ToString("o") } } catch {} })',
        '$wakes = @(Get-WinEvent -FilterHashtable @{ LogName = "System"; ProviderName = "Microsoft-Windows-Power-Troubleshooter","Microsoft-Windows-Kernel-Power"; Id = 1,107,507; StartTime = (Get-Date).AddDays(-7) } -MaxEvents 30 | Where-Object { ($_.Id -eq 1 -and $_.ProviderName -eq "Microsoft-Windows-Power-Troubleshooter") -or (($_.Id -eq 107 -or $_.Id -eq 507) -and $_.ProviderName -eq "Microsoft-Windows-Kernel-Power") } | Select-Object -First 15 | ForEach-Object { @{ at = $_.TimeCreated.ToUniversalTime().ToString("o"); id = $_.Id } })',
        '@{ lastBootAt = $bootIso; autostartEntries = $auto; claudeProcesses = $procs; wakeEvents = $wakes } | ConvertTo-Json -Depth 4 -Compress',
      ].join('; ');
      const result = await run(winPowerShellExe(), ['-NoProfile', '-NonInteractive', '-Command', psScript]);
      const stdout = String(result?.stdout ?? result ?? '').trim();
      if (stdout) {
        const parsed = JSON.parse(stdout);
        if (typeof parsed?.lastBootAt === 'string' && parsed.lastBootAt) {
          lastBootAt = parsed.lastBootAt;
        }
        const rawAuto = Array.isArray(parsed?.autostartEntries)
          ? parsed.autostartEntries
          : (parsed?.autostartEntries && typeof parsed.autostartEntries === 'object' ? [parsed.autostartEntries] : []);
        for (const item of rawAuto) {
          if (item && (item.name || item.value)) {
            autostartEntries.push({
              source: safeString(item.source, 64) || 'Startup',
              name: safeString(item.name, 128) || 'Claude',
              value: safeString(item.value, 256) || '',
            });
          }
        }
        const rawProcs = Array.isArray(parsed?.claudeProcesses)
          ? parsed.claudeProcesses
          : (parsed?.claudeProcesses && typeof parsed.claudeProcesses === 'object' ? [parsed.claudeProcesses] : []);
        for (const p of rawProcs) {
          if (p && typeof p.startedAt === 'string' && Number.isFinite(Date.parse(p.startedAt))) {
            claudeProcesses.push({
              pid: Number(p.pid) || 0,
              name: safeString(p.name, 64) || 'claude',
              startedAt: p.startedAt,
            });
          }
        }
        const rawWakes = Array.isArray(parsed?.wakeEvents)
          ? parsed.wakeEvents
          : (parsed?.wakeEvents && typeof parsed.wakeEvents === 'object' ? [parsed.wakeEvents] : []);
        for (const w of rawWakes) {
          if (w && typeof w.at === 'string' && Number.isFinite(Date.parse(w.at))) {
            wakeEvents.push({
              at: w.at,
              id: Number(w.id) || 0,
            });
          }
        }
      }
    } catch {
      // Ignore PowerShell/EventLog permission failures cleanly
    }
  } else if (platform === 'darwin' && homeDir) {
    try {
      const agentsDir = path.join(homeDir, 'Library', 'LaunchAgents');
      const entries = await readdir(agentsDir, { withFileTypes: true }).catch(() => []);
      for (const entry of entries) {
        if (entry.isFile() && /claude/i.test(entry.name) && entry.name.endsWith('.plist')) {
          autostartEntries.push({
            source: 'macOS LaunchAgents',
            name: entry.name,
            value: path.join(agentsDir, entry.name),
          });
        }
      }
    } catch {
      // Ignore missing LaunchAgents
    }
  }

  let earliestClaudeMs = Infinity;
  for (const p of claudeProcesses) {
    const ms = Date.parse(p.startedAt);
    if (Number.isFinite(ms) && ms < earliestClaudeMs) earliestClaudeMs = ms;
  }

  let claudeStartedBeforeGuard = false;
  let leadSeconds = 0;
  if (Number.isFinite(earliestClaudeMs) && Number.isFinite(protStartMs) && earliestClaudeMs < protStartMs - 3000) {
    claudeStartedBeforeGuard = true;
    leadSeconds = Math.max(1, Math.round((protStartMs - earliestClaudeMs) / 1000));
  }

  return {
    scannedAt,
    lastBootAt,
    claudeAutostartEnabled: autostartEntries.length > 0,
    autostartEntries,
    claudeStartedBeforeGuard,
    earliestClaudeStartedAt: Number.isFinite(earliestClaudeMs) ? new Date(earliestClaudeMs).toISOString() : null,
    protectionStartedAt: Number.isFinite(protStartMs) ? new Date(protStartMs).toISOString() : null,
    leadSeconds,
    wakeEvents: wakeEvents.slice(0, 15),
  };
}

const RISK_DOMAINS = Object.freeze([
  'api.anthropic.com',
  'bridge.claudeusercontent.com',
  'challenges.cloudflare.com',
  'm.stripe.network',
  'sentry.io',
]);

function isFakeIpAddress(rawIp) {
  const ip = stripIpDecoration(rawIp);
  const m = ip.match(/^198\.(18|19)\.\d{1,3}\.\d{1,3}$/);
  return Boolean(m);
}

/**
 * Detect multi-NIC / corporate VPN / stray proxy core / system-proxy+TUN conflicts (read-only).
 */
export async function detectEnvironmentConflicts({
  platform = process.platform,
  run = defaultRun,
  tunState = 'unknown',
} = {}) {
  const conflicts = [];
  if (platform !== 'win32') return conflicts;
  try {
    const psScript = [
      '[Console]::OutputEncoding = [System.Text.Encoding]::UTF8',
      '$ErrorActionPreference = "SilentlyContinue"',
      '$adapters = @(Get-NetAdapter | Where-Object { $_.Status -eq "Up" } | Select-Object Name, InterfaceDescription, InterfaceIndex)',
      '$defaultIfs = @(Get-NetRoute -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue | Select-Object -ExpandProperty InterfaceIndex -Unique)',
      '$procs = @(Get-Process | Where-Object { $_.ProcessName -match "^(clash-core-service|clash|mihomo|v2ray|xray|sing-box|FlClashCore)$" } | Select-Object -ExpandProperty ProcessName -Unique)',
      '$ie = Get-ItemProperty "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings" -ErrorAction SilentlyContinue',
      '$proxyOn = ($ie.ProxyEnable -eq 1)',
      '$proxyServer = [string]$ie.ProxyServer',
      'ConvertTo-Json -InputObject @{ adapters = $adapters; defaultRouteIfIndexes = $defaultIfs; procs = $procs; proxyOn = $proxyOn; proxyServer = $proxyServer } -Compress -Depth 3',
    ].join('; ');
    const result = await run(winPowerShellExe(), ['-NoProfile', '-NonInteractive', '-Command', psScript]);
    const stdout = String(result?.stdout ?? result ?? '').trim();
    if (!stdout) return conflicts;
    const data = JSON.parse(stdout);

    const adapters = Array.isArray(data?.adapters) ? data.adapters : (data?.adapters ? [data.adapters] : []);
    const hasDefaultRouteInfo = Array.isArray(data?.defaultRouteIfIndexes);
    const defaultRouteIfSet = new Set(
      (hasDefaultRouteInfo ? data.defaultRouteIfIndexes : [])
        .map((idx) => Number(idx))
        .filter((idx) => Number.isFinite(idx)),
    );
    const corpVpnRe = /\b(SVN|SecoClient|Sangfor|EasyConnect|AnyConnect|GlobalProtect|Fortinet|FortiSSLVPN|Pulse Secure|Juniper|OpenVPN|TAP-Windows|ZeroTier|Tailscale)\b/i;
    const matchedVpns = [];
    for (const adapter of adapters) {
      const name = safeString(adapter?.Name, 80) || '';
      const desc = safeString(adapter?.InterfaceDescription, 120) || '';
      const ifIndex = Number(adapter?.InterfaceIndex);
      const combined = `${name} ${desc}`;
      if (corpVpnRe.test(combined) && !/FlClash|Mihomo|Clash/i.test(combined)) {
        const label = name && desc && desc.toLowerCase() !== name.toLowerCase()
          ? `${name} (${desc})`
          : (name || desc);
        matchedVpns.push({
          label,
          hasDefaultRoute: hasDefaultRouteInfo && Number.isFinite(ifIndex)
            ? defaultRouteIfSet.has(ifIndex)
            : null,
        });
      }
    }
    if (matchedVpns.length > 0) {
      const labels = matchedVpns.map((item) => item.label);
      const allSplitTunnel = matchedVpns.every((item) => item.hasDefaultRoute === false);
      if (allSplitTunnel) {
        conflicts.push({
          id: 'corp_vpn_adapter',
          level: 'info',
          title: '检测到并行的内网 VPN / 虚拟网卡（未抢占默认路由）',
          titleEn: 'Concurrent intranet VPN / virtual adapter detected (split-tunnel)',
          detail: `发现已启用的额外虚拟网卡：${labels.join('、')}。该网卡当前未接管系统默认路由 (0.0.0.0/0)，可与代理 TUN 共存；如遇域名异常可用下方分流自检确认 5 个核心风控域均命中 TUN。`,
          detailEn: `Active extra virtual adapter(s): ${labels.join(', ')}. No default route (0.0.0.0/0) is bound to it, so split-tunnel coexistence with proxy TUN is safe; verify all 5 core risk domains resolve via TUN below.`,
        });
      } else {
        conflicts.push({
          id: 'corp_vpn_adapter',
          level: 'warning',
          title: '检测到并行的企业 VPN / 虚拟网卡',
          titleEn: 'Concurrent corporate VPN / virtual adapter detected',
          detail: `发现已启用的额外虚拟网卡：${labels.join('、')}，可能与代理 TUN 路由争抢默认出口或 DNS。`,
          detailEn: `Active extra virtual adapter(s): ${labels.join(', ')}, which may compete with proxy TUN routing or DNS.`,
        });
      }
    }

    const procs = Array.isArray(data?.procs) ? data.procs.map((p) => String(p).toLowerCase()) : [];
    const strayCores = procs.filter((p) => p !== 'flclashcore' && p !== 'mihomo' && /^(clash-core-service|clash|v2ray|xray|sing-box)$/i.test(p));
    if (strayCores.length > 0 && procs.length > 1) {
      conflicts.push({
        id: 'stray_proxy_core',
        level: 'warning',
        title: '检测到多个代理内核同时运行',
        titleEn: 'Multiple proxy core processes detected',
        detail: `同时运行中的内核进程：${procs.join('、')}（含疑似残留 ${strayCores.join('、')}），建议仅保留一个主代理客户端。`,
        detailEn: `Concurrent proxy cores running: ${procs.join(', ')} (stray: ${strayCores.join(', ')}). Keep only one active proxy client.`,
      });
    }

    if (data?.proxyOn === true && tunState === 'ready') {
      const serverNote = safeString(data?.proxyServer, 120);
      conflicts.push({
        id: 'system_proxy_with_tun',
        level: 'info',
        title: '系统代理与 TUN 同时开启',
        titleEn: 'System proxy and TUN enabled together',
        detail: `当前同时开启了系统代理${serverNote ? ` (${serverNote})` : ''} 与 TUN 模式：hosts 防误连对走系统代理的普通浏览器不生效，建议纯 TUN 模式或使用受管浏览器。`,
        detailEn: `System proxy${serverNote ? ` (${serverNote})` : ''} and TUN are both active; hosts blocking does not apply to normal browsers using system proxy. Prefer pure TUN or managed browser.`,
      });
    }
  } catch {
    // Ignore non-fatal inspection errors
  }
  return conflicts;
}

/**
 * Lightweight self-check verifying whether key Claude & risk-control domains resolve
 * through TUN Fake-IP (198.18.0.0/15) or active proxy rather than leaking direct.
 */
export async function checkRiskDomainRouting({
  domains = RISK_DOMAINS,
  lookup = (host) => dnsLookup(host, { all: true }),
  tunState = 'unknown',
  proxyAddress = null,
} = {}) {
  const checkedAt = new Date().toISOString();
  const items = await Promise.all(
    domains.map(async (domain) => {
      let timer;
      try {
        const records = await Promise.race([
          lookup(domain),
          new Promise((_, reject) => {
            timer = setTimeout(() => reject(new Error('DNS timeout')), 3500);
            timer.unref?.();
          }),
        ]);
        const ips = (Array.isArray(records) ? records : [records])
          .map((r) => (typeof r === 'string' ? r : r?.address))
          .filter(Boolean);
        if (ips.length === 0) {
          return {
            domain,
            status: 'unreachable',
            resolvedIps: [],
            detail: '未返回 DNS 解析结果',
            detailEn: 'No DNS records returned',
          };
        }
        if (ips.some(isFakeIpAddress)) {
          return {
            domain,
            status: 'tun_fakeip',
            resolvedIps: ips.slice(0, 3),
            detail: `已命中 TUN Fake-IP (${ips[0]})，走虚拟网卡代理出网`,
            detailEn: `Resolved to TUN Fake-IP (${ips[0]}), routed via proxy TUN`,
          };
        }
        if (proxyAddress) {
          return {
            domain,
            status: 'proxy_configured',
            resolvedIps: ips.slice(0, 3),
            detail: `DNS 返回公网 IP (${ips[0]})，当前已配置显式代理 (${proxyAddress})，建议同时确认代理规则覆盖该域名`,
            detailEn: `DNS returned public IP (${ips[0]}) with explicit proxy (${proxyAddress}); verify proxy rules cover this domain`,
          };
        }
        return {
          domain,
          status: tunState === 'ready' ? 'direct_risk' : 'unreachable',
          resolvedIps: ips.slice(0, 3),
          detail: tunState === 'ready'
            ? `解析为真实公网 IP (${ips[0]})，未命中 TUN Fake-IP，可能绕过分流规则直连`
            : `解析为 ${ips[0]}（当前 TUN 未就绪）`,
          detailEn: tunState === 'ready'
            ? `Resolved to public IP (${ips[0]}) outside TUN Fake-IP; may bypass proxy rules`
            : `Resolved to ${ips[0]} (TUN not ready)`,
        };
      } catch (err) {
        return {
          domain,
          status: 'unreachable',
          resolvedIps: [],
          detail: `探测失败：${err?.message || '超时'}`,
          detailEn: `Probe failed: ${err?.message || 'timeout'}`,
        };
      } finally {
        clearTimeout(timer);
      }
    }),
  );

  const directRiskCount = items.filter((item) => item.status === 'direct_risk').length;
  const unreachableCount = items.filter((item) => item.status === 'unreachable').length;
  const allProxied = directRiskCount === 0 && unreachableCount === 0;
  return { checkedAt, allProxied, directRiskCount, unreachableCount, items };
}

/**
 * Scan local Claude config files for distinct account UUIDs and return ONLY 8-char SHA-256 prefixes.
 * Never reads or returns emails, OAuth tokens, API keys, or conversation content.
 */
export async function scanFingerprintAccounts({
  homeDir = homedir(),
  appDataDir = process.env.APPDATA || '',
  localAppDataDir = process.env.LOCALAPPDATA || '',
  stateDir = '',
  platform = process.platform,
} = {}) {
  const identities = await inspectClaudeIdentities({
    homeDir,
    appDataDir,
    localAppDataDir,
    stateDir,
    platform,
  });
  const prefixes = new Set();
  for (const account of identities.accounts) {
    const hashed = hashIdentifier(account.accountUuid);
    if (hashed) prefixes.add(hashed);
  }
  if (prefixes.size === 0) {
    for (const dev of identities.deviceIds) {
      if (dev.key === 'user_id' && dev.value) {
        const hashed = hashIdentifier(dev.value);
        if (hashed) prefixes.add(hashed);
      }
    }
  }
  return [...prefixes];
}

function defaultState() {
  return {
    active: false,
    startedAt: null,
    protectionStartedAt: null,
    stoppedAt: null,
    updatedAt: null,
    currentExit: null,
    exitTrail: [],
    exitChangeCount: 0,
    tunDropCount: 0,
    tunState: 'unknown',
    guardActive: false,
    quicBlockedPrograms: 0,
    timezoneSynced: null,
    unmanagedDesktopCount: 0,
    unmanagedDesktopActive: false,
    unmanagedDesktopHasZhCn: false,
    claudeProcessCount: 0,
    claudeProcessPeak: 0,
    claudeInstances: { desktop: 0, claudeCode: 0, web: 0 },
    claudePeakInstances: null,
    claudePeakAt: null,
    seenAccountHashes: [],
    warningCount: 0,
    riskCount: 0,
    quicUnblockedLogged: false,
    timezoneMismatchLogged: false,
    highConcurrencyLogged: false,
    interceptionCounts: emptyInterceptionCounts(),
    interceptions: [],
  };
}

function formatDurationText(durationMs, zh) {
  const totalSeconds = Math.max(0, Math.floor((durationMs || 0) / 1000));
  const hours = Math.floor(totalSeconds / 3600);
  const minutes = Math.floor((totalSeconds % 3600) / 60);
  const seconds = totalSeconds % 60;
  if (hours > 0) return zh ? `${hours} 小时 ${minutes} 分钟` : `${hours}h ${minutes}m`;
  if (minutes > 0) return zh ? `${minutes} 分钟 ${seconds} 秒` : `${minutes}m ${seconds}s`;
  return zh ? `${seconds} 秒` : `${seconds}s`;
}

function categoryFields(category) {
  const meta = CATEGORY_META[category] || CATEGORY_META.network;
  return {
    category,
    categoryLabel: meta.label,
    categoryLabelEn: meta.labelEn,
  };
}

export function formatLocalTimestamp(iso, fallback = '') {
  if (typeof iso !== 'string' || !iso) return fallback;
  const ms = Date.parse(iso);
  if (!Number.isFinite(ms)) return iso.replace('T', ' ').slice(0, 19);
  const d = new Date(ms);
  const pad = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

function formatEventEvidence(event) {
  const timeText = formatLocalTimestamp(event?.at);
  const title = event?.title || event?.kind || '';
  const detail = event?.detail ? ` · ${event.detail}` : '';
  return `${timeText ? `[${timeText}] ` : ''}${title}${detail}`;
}

function formatInterceptionEvidence(item) {
  const timeText = formatLocalTimestamp(item?.at);
  const typeLabel = item?.type === 'direct_bypass'
    ? '绕过代理直连'
    : item?.type === 'firewall_quic'
      ? '防火墙 QUIC 拦截'
      : item?.type === 'firewall_guard'
        ? '防火墙防误连拦截'
        : '本地门卫拦截';
  return `${timeText ? `[${timeText}] ` : ''}${typeLabel} · ${item?.proto || 'TCP'} ${item?.target || ''}${item?.detail ? ` · ${item.detail}` : ''}`;
}

/**
 * Pure, deterministic, evidence-based postmortem & environment health report builder.
 */
export function buildHealthReport(snapshot, events = []) {
  const safeSnapshot = snapshot && typeof snapshot === 'object' ? snapshot : defaultState();
  const eventList = Array.isArray(events) ? events : [];
  const generatedAt = new Date().toISOString();

  const rawInterceptions = safeSnapshot.interceptions && typeof safeSnapshot.interceptions === 'object' && !Array.isArray(safeSnapshot.interceptions)
    ? safeSnapshot.interceptions
    : { counts: safeSnapshot.interceptionCounts, items: safeSnapshot.interceptions };
  const interceptionItems = Array.isArray(rawInterceptions?.items)
    ? rawInterceptions.items.map(normalizeInterceptionItem).filter(Boolean).slice(0, MAX_INTERCEPTIONS)
    : [];
  const interceptionCounts = normalizeInterceptionCounts(rawInterceptions?.counts);
  if (interceptionCounts.total === 0 && interceptionItems.length > 0) {
    for (const item of interceptionItems) {
      interceptionCounts[item.type] += 1;
      interceptionCounts.total += 1;
    }
  }
  const interceptions = {
    counts: interceptionCounts,
    items: interceptionItems,
  };

  const localFindings = [];
  const passedChecks = [];

  // 0. Direct Bypass (non-TUN / public IP direct socket)
  const directBypassItems = interceptionItems.filter((item) => item.type === 'direct_bypass');
  const directBypassEvents = eventList.filter((event) => event?.kind === 'direct_bypass');
  const directBypassCount = Math.max(interceptionCounts.direct_bypass, directBypassItems.length);
  if (directBypassCount > 0) {
    const latest = directBypassItems[0];
    localFindings.push({
      id: 'direct_bypass',
      severity: 'high',
      ...categoryFields('firewall'),
      title: '检测到 Claude 进程绕过代理/TUN 直连公网',
      titleEn: 'Detected Claude process bypassing proxy/TUN directly to public IP',
      evidence: `监测期间共捕获 ${directBypassCount} 次绕过代理直连行为${latest ? `（最近：${latest.proto} ${latest.target}）` : ''}，真实本机出口可能已暴露。`,
      evidenceEn: `Captured ${directBypassCount} direct-bypass socket(s) outside TUN Fake-IP/local proxy${latest ? ` (latest: ${latest.proto} ${latest.target})` : ''}.`,
      suggestion: '请立即确认代理客户端 TUN 虚拟网卡已接管系统全部流量，并保持 EnvGuardCC 防火墙 QUIC (UDP/443) 拦截规则开启，避免直连泄露。',
      suggestionEn: 'Verify that proxy TUN mode captures all system traffic and keep EnvGuardCC firewall QUIC/guard rules active.',
      evidenceList: directBypassItems.length > 0
        ? directBypassItems.slice(0, 20).map(formatInterceptionEvidence)
        : directBypassEvents.slice(0, 20).map(formatEventEvidence),
    });
  } else {
    passedChecks.push({
      id: 'no_direct_bypass',
      ...categoryFields('firewall'),
      title: '未检测到绕过代理的直连公网连接',
      titleEn: 'No direct-bypass public sockets detected',
      detail: '监测期间未发现 claude.exe 绕过 TUN Fake-IP 或本机代理直连公网 IP。',
      detailEn: 'No claude.exe sockets bypassed TUN Fake-IP or local proxy directly to public IPs.',
      evidenceList: interceptionItems.length > 0
        ? interceptionItems.slice(0, 10).map(formatInterceptionEvidence)
        : ['监测期间绕过代理直连计数为 0。'],
    });
  }

  // 1. Exit IP Drift
  const exitDriftEvents = eventList.filter((event) => event?.kind === 'exit_changed');
  const exitChangeCount = Number(safeSnapshot.exitChangeCount) || 0;
  if (exitChangeCount > 0 || exitDriftEvents.length > 0) {
    const count = Math.max(exitChangeCount, exitDriftEvents.length);
    const hasCountryChange = exitDriftEvents.some((event) => event?.level === 'risk');
    const latestDetail = exitDriftEvents[0]?.detail || '';
    localFindings.push({
      id: 'exit_drift',
      severity: hasCountryChange || count >= 2 ? 'high' : 'medium',
      ...categoryFields('network'),
      title: '监测期间出口 IP 发生漂移',
      titleEn: 'Exit IP drifted during monitoring',
      evidence: `监测期间共记录 ${count} 次出口切换${latestDetail ? `（最近：${latestDetail}）` : ''}。`,
      evidenceEn: `Observed ${count} exit change(s) during monitoring${latestDetail ? ` (latest: ${latestDetail})` : ''}.`,
      suggestion: '请在代理客户端中为 Claude 固定单一住宅/ISP 静态节点，关闭自动测速切换或负载均衡策略。',
      suggestionEn: 'Pin a single static residential/ISP node for Claude and disable auto-failover or load-balancing groups.',
      evidenceList: exitDriftEvents.slice(0, 20).map(formatEventEvidence),
    });
  } else if (safeSnapshot.currentExit?.ip) {
    passedChecks.push({
      id: 'exit_stable',
      ...categoryFields('network'),
      title: '出口 IP 保持稳定',
      titleEn: 'Exit IP remained stable',
      detail: `当前出口 ${safeSnapshot.currentExit.ip}${safeSnapshot.currentExit.countryCode ? ` (${safeSnapshot.currentExit.countryCode})` : ''}，监测期间未发生漂移。`,
      detailEn: `Current exit ${safeSnapshot.currentExit.ip}${safeSnapshot.currentExit.countryCode ? ` (${safeSnapshot.currentExit.countryCode})` : ''} with 0 drift events.`,
      evidenceList: [
        `当前出口：${safeSnapshot.currentExit.ip}${safeSnapshot.currentExit.countryCode ? ` (${safeSnapshot.currentExit.countryCode})` : ''}${safeSnapshot.currentExit.org ? ` · ${safeSnapshot.currentExit.org}` : ''}`,
      ],
    });
  }

  // 2. TUN Drops (only flag when TUN is currently missing, or a drop coincided with a real direct bypass)
  const tunDropCount = Number(safeSnapshot.tunDropCount) || 0;
  const tunDropEvents = eventList.filter((event) => event?.kind === 'tun_dropped' || event?.kind === 'tun_recovered');
  const tunPriorDropTotal = Math.max(tunDropCount, tunDropEvents.filter((e) => e.kind === 'tun_dropped').length);
  if (safeSnapshot.tunState === 'missing' || (directBypassCount > 0 && tunPriorDropTotal > 0)) {
    localFindings.push({
      id: 'tun_drops',
      severity: 'high',
      ...categoryFields('tun'),
      title: '虚拟网卡 (TUN) 路由发生掉线或不可用',
      titleEn: 'TUN routing dropped or unavailable',
      evidence: `共记录 ${tunPriorDropTotal} 次 TUN 掉线，当前 TUN 状态：${safeSnapshot.tunState || 'unknown'}。`,
      evidenceEn: `Recorded ${tunPriorDropTotal} TUN drop(s); current TUN state is ${safeSnapshot.tunState || 'unknown'}.`,
      suggestion: '检查代理客户端虚拟网卡与自动路由是否稳定运行；使用 Claude 期间避免重启或关闭代理客户端。',
      suggestionEn: 'Ensure proxy client TUN mode and auto-route stay active; avoid restarting the proxy client during Claude sessions.',
      evidenceList: tunDropEvents.slice(0, 20).map(formatEventEvidence),
    });
  } else if (safeSnapshot.tunState === 'ready') {
    passedChecks.push({
      id: 'tun_stable',
      ...categoryFields('tun'),
      title: '虚拟网卡路由当前就绪',
      titleEn: 'TUN routing ready',
      detail: tunPriorDropTotal > 0
        ? `当前虚拟网卡路由处于就绪状态（历史曾自动重连 ${tunPriorDropTotal} 次，期间由防误连兜底未发生直连泄露）。`
        : '监测期间未发生 TUN 掉线，当前虚拟网卡路由处于就绪状态。',
      detailEn: tunPriorDropTotal > 0
        ? `TUN routing is currently ready (${tunPriorDropTotal} prior reconnect(s) safely guarded with 0 direct leaks).`
        : 'No TUN drops observed; TUN routing is currently ready.',
      evidenceList: [`当前 TUN 状态：ready，绕过直连次数：0。`],
    });
  }

  // 3. Unmanaged Claude Desktop (only flag when currently running; past launches when none is running are noise)
  const unmanagedCount = Number(safeSnapshot.unmanagedDesktopCount) || 0;
  const unmanagedActive = Boolean(safeSnapshot.unmanagedDesktopActive);
  const unmanagedEvents = eventList.filter((event) => event?.kind === 'unmanaged_desktop_detected');
  const hasZhCn = Boolean(safeSnapshot.unmanagedDesktopHasZhCn) || unmanagedEvents.some((event) => /zh[-_]cn/i.test(String(event?.detail || '')));
  if (unmanagedActive) {
    const count = Math.max(unmanagedCount, unmanagedEvents.length, 1);
    localFindings.push({
      id: 'unmanaged_desktop',
      severity: 'medium',
      ...categoryFields('desktop'),
      title: hasZhCn ? '当前正在运行含中文参数 (--lang=zh-CN) 的非受管 Claude Desktop' : '当前正在运行非受管 Claude Desktop 进程',
      titleEn: hasZhCn ? 'Unmanaged Claude Desktop currently running with --lang=zh-CN' : 'Unmanaged Claude Desktop currently running',
      evidence: `当前检测到非受管桌面端正在运行${hasZhCn ? '（含 --lang=zh-CN 语言参数）' : ''}，历史累计 ${count} 次。`,
      evidenceEn: `An unmanaged desktop instance is currently running${hasZhCn ? ' (with --lang=zh-CN flag)' : ''} (${count} total).`,
      suggestion: '建议退出当前桌面端后通过 EnvGuardCC 的「Claude启动」打开，以对齐出口地区语言（仅作环境一致性提醒，不会单独导致封号）。',
      suggestionEn: 'Exit Claude Desktop and relaunch through EnvGuardCC to align locale with exit region (consistency reminder only).',
      evidenceList: unmanagedEvents.slice(0, 20).map(formatEventEvidence),
    });
  } else {
    passedChecks.push({
      id: 'managed_desktop',
      ...categoryFields('desktop'),
      title: '当前未运行非受管 Claude 桌面端',
      titleEn: 'No unmanaged Claude Desktop running',
      detail: '当前未发现绕过 EnvGuardCC 启动或携带 --lang=zh-CN 的桌面客户端进程。',
      detailEn: 'No unmanaged or --lang=zh-CN Claude Desktop instances are currently running.',
      evidenceList: ['当前非受管桌面端运行数为 0。'],
    });
  }

  // 4. Timezone Sync (only flag when currently mismatched; shutdown/boot transient transitions are normal)
  const tzMismatchEvents = eventList.filter((event) => event?.kind === 'timezone_mismatch');
  if (safeSnapshot.timezoneSynced === false) {
    localFindings.push({
      id: 'timezone_mismatch',
      severity: 'high',
      ...categoryFields('network'),
      title: '系统时区与出口目标地区不一致',
      titleEn: 'System timezone mismatched exit target',
      evidence: '当前系统时区与目标出口地区不匹配，可能暴露本机真实地理位置。',
      evidenceEn: 'Current system timezone does not match the target exit region.',
      suggestion: '请点击「重新应用并修复」或重新启动环境防护，并确认当前账户具备修改系统时区的权限。',
      suggestionEn: 'Reapply or restart environment protection and verify OS timezone write permissions.',
      evidenceList: tzMismatchEvents.slice(0, 20).map(formatEventEvidence),
    });
  } else if (safeSnapshot.timezoneSynced === true) {
    passedChecks.push({
      id: 'timezone_synced',
      ...categoryFields('network'),
      title: '系统时区与出口地区一致',
      titleEn: 'System timezone matches exit region',
      detail: '已核验系统时区与当前出口目标地区保持同步。',
      detailEn: 'Verified that system timezone matches the target exit region.',
      evidenceList: ['当前系统时区与目标出口一致。'],
    });
  }

  // 5. QUIC Firewall Protection (only flag when protection is actively releasing traffic without QUIC block)
  const quicBlocked = Number(safeSnapshot.quicBlockedPrograms) || 0;
  const guardActiveNow = Boolean(safeSnapshot.guardActive);
  const firewallQuicItems = interceptionItems.filter((item) => item.type === 'firewall_quic');
  if (safeSnapshot.active && quicBlocked === 0 && !guardActiveNow) {
    localFindings.push({
      id: 'quic_unblocked',
      severity: 'medium',
      ...categoryFields('firewall'),
      title: 'QUIC (UDP/443) 防火墙拦截规则未生效',
      titleEn: 'QUIC (UDP/443) firewall blocking not active',
      evidence: '当前保护处于放行状态但未检测到 UDP/443 QUIC 拦截规则，HTTP/3 / UDP 流量可能绕过代理隧道。',
      evidenceEn: '0 program(s) have outbound UDP/443 QUIC block rules while protection is active; HTTP/3 traffic may bypass the proxy.',
      suggestion: '请重新启动环境防护并允许管理员权限，阻止浏览器和 Claude 走 UDP 443 直连。',
      suggestionEn: 'Restart environment protection so browsers and Claude cannot bypass via UDP 443 QUIC.',
      evidenceList: ['当前已拦截 QUIC 的程序数为 0。'],
    });
  } else if (quicBlocked > 0 || guardActiveNow) {
    passedChecks.push({
      id: 'quic_blocked',
      ...categoryFields('firewall'),
      title: guardActiveNow ? '本地防误连全端口拦截已生效' : 'QUIC (UDP/443) 拦截已生效',
      titleEn: guardActiveNow ? 'Full local guard blocking active' : 'QUIC (UDP/443) blocking active',
      detail: guardActiveNow
        ? '当前本地防误连处于全端口拦截状态，已阻断所有出站直连（含 UDP/443 QUIC）。'
        : `已为 ${quicBlocked} 个浏览器/客户端程序配置 UDP 443 拦截规则${interceptionCounts.firewall_quic > 0 ? `（已记录 ${interceptionCounts.firewall_quic} 次 QUIC 拦截）` : ''}。`,
      detailEn: guardActiveNow
        ? 'Local guard is actively blocking all outbound traffic including UDP/443 QUIC.'
        : `UDP/443 QUIC block rules are active for ${quicBlocked} program(s)${interceptionCounts.firewall_quic > 0 ? ` (${interceptionCounts.firewall_quic} QUIC drops logged)` : ''}.`,
      evidenceList: firewallQuicItems.length > 0
        ? firewallQuicItems.slice(0, 20).map(formatInterceptionEvidence)
        : [guardActiveNow ? '当前处于全端口防误连锁定状态。' : `当前已配置 ${quicBlocked} 个程序的 UDP/443 出站阻断规则。`],
    });
  }

  // 6. High Concurrency Process Peak
  const peak = Number(safeSnapshot.claudeProcessPeak) || 0;
  const peakInst = safeSnapshot.claudePeakInstances && typeof safeSnapshot.claudePeakInstances === 'object'
    ? safeSnapshot.claudePeakInstances
    : null;
  const peakBreakdownZh = peakInst
    ? `（峰值构成：桌面 ${Number(peakInst.desktop) || 0} / Code ${Number(peakInst.claudeCode) || 0} / 网页 ${Number(peakInst.web) || 0}）`
    : '';
  const peakBreakdownEn = peakInst
    ? ` (peak split: Desk ${Number(peakInst.desktop) || 0} / Code ${Number(peakInst.claudeCode) || 0} / Web ${Number(peakInst.web) || 0})`
    : '';
  const concurrencyEvents = eventList.filter((event) => event?.kind === 'high_concurrency');
  if (peak >= HIGH_CONCURRENCY_THRESHOLD) {
    localFindings.push({
      id: 'high_concurrency',
      severity: 'medium',
      ...categoryFields('process'),
      title: '检测到高并发 Claude 进程峰值',
      titleEn: 'High concurrent Claude process peak detected',
      evidence: `监测期间观察到最高 ${peak} 个并发 Claude 进程${peakBreakdownZh}（阈值 >= ${HIGH_CONCURRENCY_THRESHOLD}），容易触发频率或自动化风控。`,
      evidenceEn: `Observed a peak of ${peak} concurrent Claude processes${peakBreakdownEn} (threshold >= ${HIGH_CONCURRENCY_THRESHOLD}).`,
      suggestion: '控制同时运行的 Claude Desktop / 内嵌及终端 Claude Code 会话与子任务数量（建议 <= 3~4 个并行），避免高频并发请求集中从同一账号与 IP 发出。',
      suggestionEn: 'Limit simultaneous Claude Desktop / Code sessions and subagents (keep <= 3-4 parallel) to avoid automated-abuse rate triggers.',
      evidenceList: concurrencyEvents.slice(0, 20).map(formatEventEvidence),
    });
  } else {
    passedChecks.push({
      id: 'normal_concurrency',
      ...categoryFields('process'),
      title: 'Claude 进程并发处于正常范围',
      titleEn: 'Claude process concurrency within normal range',
      detail: `监测期间并发进程峰值为 ${peak}${peakBreakdownZh}（当前 ${Number(safeSnapshot.claudeProcessCount) || 0}），低于高并发警戒线 (${HIGH_CONCURRENCY_THRESHOLD})。`,
      detailEn: `Peak concurrent Claude processes: ${peak}${peakBreakdownEn} (current ${Number(safeSnapshot.claudeProcessCount) || 0}), below threshold (${HIGH_CONCURRENCY_THRESHOLD}).`,
      evidenceList: [`当前并发 ${Number(safeSnapshot.claudeProcessCount) || 0}，历史峰值 ${peak}${peakBreakdownZh}（阈值 ${HIGH_CONCURRENCY_THRESHOLD}）。`],
    });
  }

  // 7. Multi-Account Shared Fingerprint & Local Identity Summary
  const identities = safeSnapshot.identities && typeof safeSnapshot.identities === 'object'
    ? safeSnapshot.identities
    : null;
  const liveAccountCount = Number(identities?.totalAccounts ?? identities?.accounts?.length ?? 0) || 0;
  const accountsSeen = Math.max(Number(safeSnapshot.fingerprintAccountsSeen) || 0, liveAccountCount);
  const fingerprintEvents = eventList.filter((event) => event?.kind === 'multi_account_fingerprint');
  const identityEvidence = [];
  if (identities && Array.isArray(identities.accounts)) {
    for (const acct of identities.accounts) {
      const label = [acct.email ? maskEmailForMarkdown(acct.email) : null, acct.displayName].filter(Boolean).join(' / ');
      const sources = Array.isArray(acct.sources) && acct.sources.length > 0 ? `（来源：${acct.sources.join('、')}）` : '';
      identityEvidence.push(`账号 ${acct.accountUuid}${label ? ` · ${label}` : ''}${sources}`);
    }
  }
  if (identities && Array.isArray(identities.deviceIds)) {
    for (const dev of identities.deviceIds) {
      identityEvidence.push(`${dev.label}：${dev.value}（${dev.source}）`);
    }
  }
  if (accountsSeen > 1) {
    localFindings.push({
      id: 'multi_account_fingerprint',
      severity: 'high',
      ...categoryFields('fingerprint'),
      title: '本机检测到多个账号共享同一环境指纹',
      titleEn: 'Multiple accounts detected on shared machine fingerprint',
      evidence: `在本机配置文件中累计观察到 ${accountsSeen} 个不同账号标识，存在账号关联风险。`,
      evidenceEn: `Observed ${accountsSeen} distinct account identifiers on this machine, creating cross-account linkage risk.`,
      suggestion: '切换 Claude 账号前，请务必使用 EnvGuardCC「重置本地 Claude 数据」清理本地凭据、ant-did 与设备注册表，并配合更换独立出口 IP。',
      suggestionEn: 'Run EnvGuardCC Claude Reset to wipe local credentials, ant-did, and device registry before switching accounts, and pair with a separate exit IP.',
      evidenceList: [
        ...identityEvidence,
        ...fingerprintEvents.slice(0, 20).map(formatEventEvidence),
      ],
    });
  } else {
    passedChecks.push({
      id: 'single_account_fingerprint',
      ...categoryFields('fingerprint'),
      title: '未发现多账号混用本机指纹',
      titleEn: 'No multi-account fingerprint mixing detected',
      detail: accountsSeen === 1
        ? '本机仅观察到 1 个账号标识，未检测到同机多号切换痕迹。'
        : identities?.clean
          ? '本机未检测到本地 Claude 账号与设备标识（已清理干净）。'
          : '本机未检测到多个账号标识混用。',
      detailEn: accountsSeen === 1
        ? 'Only 1 account identifier observed on this machine.'
        : identities?.clean
          ? 'No local Claude accounts or device identifiers detected (clean).'
          : 'No multi-account identifiers observed on this machine.',
      evidenceList: identityEvidence.length > 0
        ? identityEvidence
        : [`本机累计观察到 ${accountsSeen} 个账号哈希前缀。`],
    });
  }

  // 8. Datacenter / Hosting Exit IP
  if (safeSnapshot.currentExit?.networkType === 'datacenter') {
    localFindings.push({
      id: 'datacenter_exit',
      severity: 'medium',
      ...categoryFields('network'),
      title: '当前出口 IP 属于机房/托管网络',
      titleEn: 'Current exit IP is classified as datacenter/hosting',
      evidence: `出口 ${safeSnapshot.currentExit.ip}${safeSnapshot.currentExit.org ? ` (${safeSnapshot.currentExit.org})` : ''} 被归类为机房/云托管网络。`,
      evidenceEn: `Exit ${safeSnapshot.currentExit.ip}${safeSnapshot.currentExit.org ? ` (${safeSnapshot.currentExit.org})` : ''} is classified as datacenter/hosting.`,
      suggestion: '机房 IP 往往伴随较高共享度与风控权重，建议优先切换至独享住宅或双 ISP 节点。',
      suggestionEn: 'Datacenter IPs carry higher risk scores; prefer a dedicated residential or dual-ISP exit node.',
      evidenceList: [`当前出口：${safeSnapshot.currentExit.ip}${safeSnapshot.currentExit.org ? ` (${safeSnapshot.currentExit.org})` : ''} · 类型 datacenter`],
    });
  }

  // 9. Retrospective Claude Local File History Audit (works even if EnvGuardCC was NOT installed before!)
  const claudeHistory = safeSnapshot.claudeHistory && typeof safeSnapshot.claudeHistory === 'object'
    ? safeSnapshot.claudeHistory
    : null;
  if (claudeHistory?.hasClaudeData) {
    const winDays = Number(claudeHistory.windowDays) || HISTORY_DEFAULT_WINDOW_DAYS;
    const riskEvents = Array.isArray(claudeHistory.riskEvents) ? claudeHistory.riskEvents : [];
    const netSummary = claudeHistory.networkErrorSummary || { total: 0, byCode: {}, samples: [] };
    const zhTraces = Array.isArray(claudeHistory.zhLocaleTraces) ? claudeHistory.zhLocaleTraces : [];
    const histAccounts = Array.isArray(claudeHistory.historicalAccounts) ? claudeHistory.historicalAccounts : [];
    const sharedMachines = Array.isArray(claudeHistory.sharedMachineIds) ? claudeHistory.sharedMachineIds : [];
    const sessStats = claudeHistory.sessionStats || { totalSessions: 0, peakConcurrentSessions: 0, peakConcurrentAt: null, peakHourlyEvents: 0, peakHourlyAt: null };
    const activeProfiles = Array.isArray(claudeHistory.activeDesktopProfiles) ? claudeHistory.activeDesktopProfiles : [];
    const formatTs = (iso) => formatLocalTimestamp(iso);

    // 9a. Historical ban/risk/region/403/429 records in Claude logs
    if (riskEvents.length > 0) {
      const hasSevere = riskEvents.some((e) => e.kind === 'account_hold' || e.kind === 'region_blocked' || e.kind === 'http_403' || e.kind === 'waf_challenge');
      const latest = riskEvents[0];
      localFindings.push({
        id: 'history_risk_events',
        severity: hasSevere ? 'high' : 'medium',
        ...categoryFields('history'),
        title: `Claude 历史日志中发现 ${riskEvents.length} 条风控/拒绝或限流记录`,
        titleEn: `Found ${riskEvents.length} historical risk/rejection record(s) in Claude logs`,
        evidence: `近 ${winDays} 天 Claude 本地日志中捕获 ${riskEvents.length} 条异常记录（最近：[${formatTs(latest.at)}] ${latest.label} · ${latest.source}），无需提前安装 EnvGuardCC 即可溯源。`,
        evidenceEn: `Found ${riskEvents.length} risk/rejection event(s) in Claude local logs over the past ${winDays} days (latest: [${formatTs(latest.at)}] ${latest.labelEn || latest.label}).`,
        suggestion: '对照下方首次触发时间戳，重点排查该时间点前后的出口 IP、节点切换、支付/登录操作或高频调用，并优先使用独立住宅出口与干净指纹环境。',
        suggestionEn: 'Correlate the earliest timestamp below with exit IP changes, node switches, billing/login events, or high-frequency runs around that time.',
        evidenceList: riskEvents.slice(0, 20).map((e) => `[${formatTs(e.at)}] ${e.label}（${e.source}）`),
      });
    } else if ((claudeHistory.sourcesScanned?.desktopLogFiles || 0) + (claudeHistory.sourcesScanned?.codeDebugFiles || 0) > 0) {
      passedChecks.push({
        id: 'history_no_risk_events',
        ...categoryFields('history'),
        title: 'Claude 历史日志未见风控/地区拦截或 403 拒绝',
        titleEn: 'No risk/region/403 rejections found in Claude local logs',
        detail: `已扫描近 ${winDays} 天共 ${(claudeHistory.sourcesScanned?.desktopLogFiles || 0) + (claudeHistory.sourcesScanned?.codeDebugFiles || 0)} 份 Claude 客户端日志，未发现封号/地区不支持/403/429 记录。`,
        detailEn: `Scanned ${(claudeHistory.sourcesScanned?.desktopLogFiles || 0) + (claudeHistory.sourcesScanned?.codeDebugFiles || 0)} Claude log file(s) from the past ${winDays} days with no risk/region/403/429 hits.`,
        evidenceList: [
          `Desktop 日志：${claudeHistory.sourcesScanned?.desktopLogFiles || 0} 份 · Claude Code 调试日志：${claudeHistory.sourcesScanned?.codeDebugFiles || 0} 份`,
        ],
      });
    }

    // 9b. Historical multi-account switching / shared machineID in backups & configs
    if (histAccounts.length > 1 || sharedMachines.length > 0 || claudeHistory.crossClientMismatch) {
      const reasons = [];
      if (histAccounts.length > 1) reasons.push(`历史配置/备份中共出现 ${histAccounts.length} 个不同账号 UUID`);
      if (sharedMachines.length > 0) reasons.push(`${sharedMachines.length} 个设备/机器标识曾关联多个账号`);
      if (claudeHistory.crossClientMismatch) reasons.push('Claude Code 与 Claude Desktop 当前登录了不同账号');
      const evidenceLines = [];
      for (const acct of histAccounts.slice(0, 12)) {
        evidenceLines.push(`账号 ${acct.accountUuid}${acct.maskedEmail ? ` (${acct.maskedEmail})` : ''} · 首次 ${formatTs(acct.firstSeenAt)} · 最近 ${formatTs(acct.lastSeenAt)}（${acct.sources.join('、')}）`);
      }
      for (const sm of sharedMachines.slice(0, 8)) {
        evidenceLines.push(`共享指纹 ${sm.machineId} 关联了 ${sm.accountUuids.length} 个账号：${sm.accountUuids.join(', ')}`);
      }
      localFindings.push({
        id: 'history_multi_account',
        severity: 'high',
        ...categoryFields('history'),
        title: 'Claude 历史备份或跨端配置存在多账号切换/串号痕迹',
        titleEn: 'Historical multi-account switching or shared fingerprint found in Claude files',
        evidence: `${reasons.join('；')}。即使当前只剩单号，历史残留与备份也说明本机曾发生跨账号复用同一设备指纹。`,
        evidenceEn: `Detected ${histAccounts.length} historical account(s), ${sharedMachines.length} shared machine ID(s)${claudeHistory.crossClientMismatch ? ', and cross-client account mismatch' : ''} across Claude configs/backups.`,
        suggestion: '更换账号前务必使用 EnvGuardCC「重置本地 Claude 数据」（同时清理 ~/.claude/backups 与桌面端设备注册表），并配合独立出口 IP，避免新号连坐。',
        suggestionEn: 'Run EnvGuardCC Claude Reset (including backups and desktop device registry) before switching accounts, and pair with a separate exit IP.',
        evidenceList: evidenceLines,
      });
    } else if (histAccounts.length === 1 && (claudeHistory.sourcesScanned?.codeBackupFiles || 0) > 0) {
      passedChecks.push({
        id: 'history_single_account',
        ...categoryFields('history'),
        title: 'Claude 历史备份未发现多账号串号切换',
        titleEn: 'No historical multi-account switching in Claude backups',
        detail: `已核验 ${claudeHistory.sourcesScanned.codeBackupFiles} 份 ~/.claude/backups 历史备份与当前配置，始终为同一账号。`,
        detailEn: `Verified ${claudeHistory.sourcesScanned.codeBackupFiles} Claude Code backup file(s); consistent single account across history.`,
        evidenceList: histAccounts.map((a) => `账号 ${a.accountUuid}${a.maskedEmail ? ` (${a.maskedEmail})` : ''} · 来源：${a.sources.join('、')}`),
      });
    }

    // 9c. Historical proxy/network/QUIC failures in Claude logs (filter out occasional normal Wi-Fi/reconnect blips)
    const netTotal = Number(netSummary.total) || 0;
    const byCode = netSummary.byCode || {};
    const severeProxyOrQuicTotal = ['ERR_QUIC_PROTOCOL_ERROR', 'ERR_PROXY_CONNECTION_FAILED', 'ERR_TUNNEL_CONNECTION_FAILED']
      .reduce((acc, code) => acc + (Number(byCode[code]) || 0), 0);
    if (netTotal >= 10 || severeProxyOrQuicTotal >= 3) {
      const topCodes = Object.entries(byCode)
        .sort((a, b) => b[1] - a[1])
        .slice(0, 5)
        .map(([code, count]) => `${code}×${count}`)
        .join('、');
      localFindings.push({
        id: 'history_network_errors',
        severity: netTotal >= 25 || severeProxyOrQuicTotal >= 10 ? 'high' : 'medium',
        ...categoryFields('history'),
        title: `Claude 历史日志中记录到 ${netTotal} 次代理/网络断连或 QUIC 异常`,
        titleEn: `Recorded ${netTotal} historical proxy/network/QUIC errors in Claude logs`,
        evidence: `近 ${winDays} 天客户端日志（按分钟去重后）出现 ${netTotal} 次独立网络/代理错误（${topCodes}），说明使用期间代理隧道不稳定或存在 QUIC 异常。`,
        evidenceEn: `Found ${netTotal} deduplicated network/proxy error(s) in Claude logs over the past ${winDays} days (${topCodes}).`,
        suggestion: '检查代理客户端是否开启了自动测速切节点（url-test/fallback），建议固定单一稳定节点并启用 EnvGuardCC TUN + QUIC 防护。',
        suggestionEn: 'Pin a single stable exit node (disable auto url-test/fallback) and keep EnvGuardCC TUN + QUIC protection active.',
        evidenceList: (netSummary.samples || []).slice(0, 20).map((s) => `[${formatTs(s.at)}] ${s.code}（${s.source}）`),
      });
    }

    // 9d. Historical Claude Code concurrent sessions & hourly burst
    const histPeak = Number(sessStats.peakConcurrentSessions) || 0;
    const hourlyPeak = Number(sessStats.peakHourlyEvents) || 0;
    if (histPeak >= HISTORY_HIGH_CONCURRENCY_THRESHOLD || hourlyPeak >= HISTORY_HOURLY_BURST_THRESHOLD) {
      const parts = [];
      if (histPeak >= HISTORY_HIGH_CONCURRENCY_THRESHOLD) {
        parts.push(`5 分钟窗口内并发会话峰值达 ${histPeak} 个（阈值 ${HISTORY_HIGH_CONCURRENCY_THRESHOLD}，时间 ${formatTs(sessStats.peakConcurrentAt)}）`);
      }
      if (hourlyPeak >= HISTORY_HOURLY_BURST_THRESHOLD) {
        parts.push(`单小时会话事件尖峰达 ${hourlyPeak} 次（阈值 ${HISTORY_HOURLY_BURST_THRESHOLD}，时间 ${formatTs(sessStats.peakHourlyAt)}）`);
      }
      localFindings.push({
        id: 'history_high_concurrency',
        severity: histPeak >= 8 || hourlyPeak >= 1200 ? 'high' : 'medium',
        ...categoryFields('history'),
        title: 'Claude Code 历史会话存在高并发或高频调用尖峰',
        titleEn: 'Historical high concurrency or burst activity detected in Claude Code sessions',
        evidence: `扫描近 ${winDays} 天共 ${sessStats.totalSessions} 个 Claude Code 会话时间元数据（不读对话正文）：${parts.join('；')}，容易触发自动化/频率风控。`,
        evidenceEn: `Scanned ${sessStats.totalSessions} Claude Code session metadata file(s) over ${winDays} days: peak ${histPeak} concurrent sessions, peak ${hourlyPeak} events/hour.`,
        suggestion: '避免同时开启多个 Claude Code 终端/子代理高频并发跑任务，也避免在循环脚本中无节流调用。',
        suggestionEn: 'Avoid running many concurrent Claude Code terminals/subagents or unthrottled automated loops simultaneously.',
        evidenceList: [
          `扫描会话数：${sessStats.totalSessions} 个（近 ${winDays} 天活跃 ${claudeHistory.activitySpan?.activeDays || 0} 天）`,
          `5 分钟并发会话峰值：${histPeak} 个${sessStats.peakConcurrentAt ? `（${formatTs(sessStats.peakConcurrentAt)}）` : ''}`,
          `单小时事件峰值：${hourlyPeak} 次${sessStats.peakHourlyAt ? `（${formatTs(sessStats.peakHourlyAt)}）` : ''}`,
        ],
      });
    } else if (sessStats.totalSessions > 0) {
      passedChecks.push({
        id: 'history_normal_concurrency',
        ...categoryFields('history'),
        title: 'Claude Code 历史会话并发与调用密度正常',
        titleEn: 'Historical Claude Code session concurrency within normal range',
        detail: `已分析近 ${winDays} 天共 ${sessStats.totalSessions} 个会话元数据，5 分钟并发峰值 ${histPeak} 个，单小时峰值 ${hourlyPeak} 次。`,
        detailEn: `Analyzed ${sessStats.totalSessions} session file(s) over ${winDays} days: peak ${histPeak} concurrent sessions, peak ${hourlyPeak} events/hour.`,
        evidenceList: [
          `活跃天数：${claudeHistory.activitySpan?.activeDays || 0} 天 · 会话数：${sessStats.totalSessions} 个`,
          `并发峰值：${histPeak}（阈值 ${HISTORY_HIGH_CONCURRENCY_THRESHOLD}） · 单小时峰值：${hourlyPeak}（阈值 ${HISTORY_HOURLY_BURST_THRESHOLD}）`,
        ],
      });
    }

    // 9e. Historical zh-CN locale traces in Claude Desktop Preferences or logs
    if (zhTraces.length > 0) {
      localFindings.push({
        id: 'history_zh_locale',
        severity: 'medium',
        ...categoryFields('history'),
        title: 'Claude 历史配置或日志中存在中文语言环境 (zh-CN) 痕迹',
        titleEn: 'Historical zh-CN locale traces found in Claude config or logs',
        evidence: `在 Claude 桌面端配置或历史日志中发现 ${zhTraces.length} 处中文语言痕迹（如 ${zhTraces[0].detail}），与海外出口地区不一致。`,
        evidenceEn: `Found ${zhTraces.length} zh-CN locale trace(s) in Claude Desktop Preferences or historical logs.`,
        suggestion: '通过 EnvGuardCC 启动受管 Claude 桌面端并对齐目标地区语言，或在清理本地数据后重新登录。',
        suggestionEn: 'Launch Claude Desktop through EnvGuardCC to align locale with the exit region.',
        evidenceList: zhTraces.slice(0, 20).map((t) => `[${formatTs(t.at)}] ${t.source}：${t.detail}`),
      });
    }

    // 9f. Multiple active non-managed Claude Desktop profile directories
    if (activeProfiles.length > 1) {
      localFindings.push({
        id: 'history_multi_profile',
        severity: 'medium',
        ...categoryFields('history'),
        title: '本机同时存在多个活跃的 Claude Desktop 数据目录',
        titleEn: 'Multiple active Claude Desktop profile directories detected',
        evidence: `检测到 ${activeProfiles.length} 个独立的 Claude 桌面端配置目录（${activeProfiles.map((p) => p.label).join('、')}），可能因普通版与商店 MSIX 版混装导致设备 ID 与登录态分裂。`,
        evidenceEn: `Detected ${activeProfiles.length} active Claude Desktop profile directories (${activeProfiles.map((p) => p.label).join(', ')}), which can split device IDs and login state.`,
        suggestion: '建议只保留一种 Claude Desktop 安装方式，并使用 EnvGuardCC 清理旧目录残留。',
        suggestionEn: 'Keep a single Claude Desktop installation type and clean residual profile directories.',
        evidenceList: activeProfiles.map((p) => `${p.label}：${p.dirPath}`),
      });
    }
  }

  // 10. Boot Auto-Start Race & Sleep/Screen-Wake Leak Window Audit
  const bootWake = safeSnapshot.bootWake && typeof safeSnapshot.bootWake === 'object'
    ? safeSnapshot.bootWake
    : null;
  if (bootWake) {
    const formatTs = (iso) => formatLocalTimestamp(iso);
    let bootWakeHasRisk = false;

    if (bootWake.claudeAutostartEnabled) {
      bootWakeHasRisk = true;
      localFindings.push({
        id: 'boot_autostart_race',
        severity: 'high',
        ...categoryFields('power'),
        title: 'Claude Desktop 已开启开机自启，存在抢跑直连风险',
        titleEn: 'Claude Desktop boot auto-start is enabled (pre-proxy leak risk)',
        evidence: `检测到 ${bootWake.autostartEntries.length} 项 Claude 开机自启配置；电脑重启或开机时，Claude 很可能在代理客户端与 EnvGuardCC 防护就绪前抢先发出网络请求。`,
        evidenceEn: `Detected ${bootWake.autostartEntries.length} Claude startup entry(s); Claude may send direct requests on boot before proxy/EnvGuardCC starts.`,
        suggestion: '请在任务管理器「启动应用」或 Claude 设置中关闭 Claude 开机自启；开机后先启动代理 TUN 和 EnvGuardCC，再手动打开 Claude。',
        suggestionEn: 'Disable Claude auto-start in Task Manager / Claude Settings; always start proxy TUN and EnvGuardCC before launching Claude.',
        evidenceList: bootWake.autostartEntries.map((e) => `${e.source} · ${e.name}${e.value ? ` (${e.value})` : ''}`),
      });
    }

    if (bootWake.claudeStartedBeforeGuard) {
      bootWakeHasRisk = true;
      localFindings.push({
        id: 'claude_started_before_guard',
        severity: 'high',
        ...categoryFields('power'),
        title: `Claude 进程比 EnvGuardCC 防护早启动了 ${bootWake.leadSeconds} 秒`,
        titleEn: `Claude process started ${bootWake.leadSeconds}s before EnvGuardCC protection`,
        evidence: `检测到当前运行的 Claude 启动于 ${formatTs(bootWake.earliestClaudeStartedAt)}，早于 EnvGuardCC 防护启动时间 ${formatTs(bootWake.protectionStartedAt)}（提前 ${bootWake.leadSeconds} 秒），空窗期内可能已产生未受保护请求。`,
        evidenceEn: `Running Claude started at ${formatTs(bootWake.earliestClaudeStartedAt)}, ${bootWake.leadSeconds}s earlier than protection (${formatTs(bootWake.protectionStartedAt)}).`,
        suggestion: '请养成「先开代理 TUN + EnvGuardCC，再开 Claude」的启动顺序，避免开机或息屏唤醒后 Claude 抢跑。',
        suggestionEn: 'Always launch proxy TUN and EnvGuardCC before starting Claude to avoid unprotected startup windows.',
        evidenceList: [
          `Claude 最早启动时间：${formatTs(bootWake.earliestClaudeStartedAt)}`,
          `EnvGuardCC 防护启动时间：${formatTs(bootWake.protectionStartedAt)}`,
          ...(bootWake.lastBootAt ? [`系统最近开机时间：${formatTs(bootWake.lastBootAt)}`] : []),
        ],
      });
    }

    // Correlate 7-day wake events ONLY with actual leak/risk signals within ±90 seconds
    // (Exclude routine wake reconnect noise like ERR_NETWORK_CHANGED or guard-protected TUN/timezone transitions)
    const wakeEvents = Array.isArray(bootWake.wakeEvents) ? bootWake.wakeEvents : [];
    const wakeOverlaps = [];
    if (wakeEvents.length > 0) {
      const candidateSignals = [
        ...eventList
          .filter((ev) => ev?.kind === 'direct_bypass')
          .map((ev) => ({ atMs: Date.parse(ev.at), label: ev.title || ev.kind, severe: true })),
        ...(Array.isArray(claudeHistory?.riskEvents)
          ? claudeHistory.riskEvents.map((e) => ({ atMs: Date.parse(e.at), label: `Claude 日志: ${e.label}`, severe: true }))
          : []),
      ].filter((s) => Number.isFinite(s.atMs));

      const seenSignalOverlap = new Set();
      for (const w of wakeEvents) {
        const wMs = Date.parse(w.at);
        if (!Number.isFinite(wMs)) continue;
        for (const sig of candidateSignals) {
          const deltaSec = Math.round((sig.atMs - wMs) / 1000);
          if (deltaSec >= -30 && deltaSec <= 90) {
            // Deduplicate the same signal when Power-Troubleshooter (1) & Kernel-Power (107/507) fire within seconds
            const sigKey = `${sig.atMs}|${sig.label}`;
            if (seenSignalOverlap.has(sigKey)) continue;
            seenSignalOverlap.add(sigKey);
            wakeOverlaps.push({
              wakeAt: w.at,
              deltaSec,
              label: sig.label,
              severe: sig.severe,
            });
          }
        }
      }
    }

    if (wakeOverlaps.length > 0) {
      bootWakeHasRisk = true;
      const hasSevere = wakeOverlaps.some((o) => o.severe);
      localFindings.push({
        id: 'wake_window_leak',
        severity: hasSevere ? 'high' : 'medium',
        ...categoryFields('power'),
        title: `息屏/睡眠唤醒空窗期内检测到 ${wakeOverlaps.length} 次连接或防护异常`,
        titleEn: `Detected ${wakeOverlaps.length} anomaly(s) during sleep/screen-wake window`,
        evidence: `近 7 天共捕获 ${wakeEvents.length} 次系统唤醒事件，其中 ${wakeOverlaps.length} 次在唤醒后 90 秒内伴随绕过代理直连或 Claude 风控拦截记录——说明息屏唤醒瞬间代理尚未恢复时 Claude 可能已触发异常请求。`,
        evidenceEn: `Correlated ${wakeOverlaps.length} direct-bypass or Claude risk event(s) within 90s of OS sleep/screen wake events over the past 7 days.`,
        suggestion: '息屏或合盖长时间离开前，建议先完全退出 Claude Desktop / Code；并在代理客户端中开启「休眠唤醒自动重连」与 TUN 持久接管。',
        suggestionEn: 'Exit Claude Desktop/Code before sleeping/hibernating the computer, and enable auto-reconnect on wake in your proxy client.',
        evidenceList: wakeOverlaps.slice(0, 15).map(
          (o) => `[唤醒 ${formatTs(o.wakeAt)}] ${o.deltaSec >= 0 ? `+${o.deltaSec}s` : `${o.deltaSec}s`} 触发：${o.label}`,
        ),
      });
    }

    if (!bootWakeHasRisk) {
      passedChecks.push({
        id: 'boot_wake_clean',
        ...categoryFields('power'),
        title: '未检测到 Claude 开机自启抢跑或唤醒空窗期异常',
        titleEn: 'No Claude boot auto-start race or wake-window leak detected',
        detail: `Claude 未配置开机自启，且未发现早于防护启动的进程（近 7 天核验 ${wakeEvents.length} 次系统唤醒记录无叠加异常）。`,
        detailEn: `Claude boot auto-start is disabled and no pre-guard launch or wake-window overlap was found (${wakeEvents.length} wake event(s) checked).`,
        evidenceList: [
          ...(bootWake.lastBootAt ? [`系统最近开机：${formatTs(bootWake.lastBootAt)}`] : []),
          `Claude 开机自启项：0 · 唤醒重叠异常：0`,
        ],
      });
    }
  }

  // 11. On-Demand Claude Account Self-Check (ONLY evaluated when user manually triggered it)
  const accountCheck = safeSnapshot.accountCheck && typeof safeSnapshot.accountCheck === 'object'
    ? safeSnapshot.accountCheck
    : null;
  if (accountCheck) {
    let accountHasRisk = false;
    const maskedEmail = accountCheck.email ? maskEmailForMarkdown(accountCheck.email) : null;
    const ageDays = accountCheck.accountAgeDays !== null && accountCheck.accountAgeDays !== undefined && accountCheck.accountAgeDays !== '' && Number.isFinite(Number(accountCheck.accountAgeDays))
      ? Number(accountCheck.accountAgeDays)
      : null;
    const kycStatus = typeof accountCheck.kycStatus === 'string' ? accountCheck.kycStatus : 'unavailable';
    const hasHold = Boolean(accountCheck.holdNotice || accountCheck.accessBlock);
    const missingChat = accountCheck.hasChatCapability === false;
    const kycFailed = ['denied', 'failed', 'expired'].includes(kycStatus);
    const kycPending = ['created', 'pending', 'required'].includes(kycStatus);
    const accountSummaryBits = [
      maskedEmail ? `邮箱 ${maskedEmail}` : null,
      accountCheck.plan ? `套餐 ${accountCheck.plan}` : null,
      ageDays !== null ? `注册约 ${ageDays} 天` : null,
      `KYC: ${kycStatus}`,
      accountCheck.proxyAddress ? `经代理 ${accountCheck.proxyAddress}` : null,
    ].filter(Boolean);

    if (accountCheck.httpStatus === 403 || hasHold || missingChat) {
      accountHasRisk = true;
      const reasons = [];
      if (accountCheck.httpStatus === 403) reasons.push('账号接口返回 HTTP 403 拒绝');
      if (accountCheck.holdNotice) reasons.push(`存在账号限制通知 (hold_notice: ${accountCheck.holdNotice})`);
      if (accountCheck.accessBlock) reasons.push(`存在访问阻断 (access_block: ${accountCheck.accessBlock})`);
      if (missingChat) reasons.push('主组织缺少 chat 聊天权限');
      localFindings.push({
        id: 'account_restricted_or_hold',
        severity: 'high',
        ...categoryFields('account'),
        title: 'Claude 线上账号存在封禁、挂起或权限受限状态',
        titleEn: 'Claude account shows restriction, hold notice, or missing chat access',
        evidence: `经代理核验当前账号状态异常：${reasons.join('；')}。`,
        evidenceEn: `Proxied account self-check detected restriction: ${reasons.join('; ')}.`,
        suggestion: '请前往 Claude 官方页面查看具体限制说明或提交申诉；切勿在受限状态下继续高频切换节点或向第三方代充平台提交账号凭据。',
        suggestionEn: 'Inspect the official Claude notice or submit an appeal; avoid switching nodes frequently or sharing credentials with third-party sites.',
        evidenceList: [
          ...reasons,
          ...(accountSummaryBits.length > 0 ? [`账号摘要：${accountSummaryBits.join(' · ')}`] : []),
        ],
      });
    }

    if (kycFailed) {
      accountHasRisk = true;
      localFindings.push({
        id: 'account_kyc_failed',
        severity: 'high',
        ...categoryFields('account'),
        title: `Claude 身份认证（KYC）状态异常：${kycStatus}`,
        titleEn: `Claude identity verification (KYC) failed or expired (${kycStatus})`,
        evidence: `官方 /kyc_status 接口返回 ${kycStatus}，说明身份认证曾被拒绝、失败或过期。`,
        evidenceEn: `Official /kyc_status returned "${kycStatus}", indicating a denied, failed, or expired verification.`,
        suggestion: '建议在稳定且干净的独享住宅出口环境下通过官方通道重新核验或联系 Anthropic 支持，避免在此期间进行订阅变更。',
        suggestionEn: 'Resolve KYC via official Anthropic support on a clean dedicated residential exit before modifying subscriptions.',
        evidenceList: [
          `KYC 状态：${kycStatus}`,
          ...(accountCheck.kycCreatedAt ? [`KYC 创建时间：${accountCheck.kycCreatedAt}`] : []),
        ],
      });
    } else if (kycPending) {
      accountHasRisk = true;
      localFindings.push({
        id: 'account_kyc_pending',
        severity: 'medium',
        ...categoryFields('account'),
        title: `Claude 账号需要完成或正在审核身份认证（KYC：${kycStatus}）`,
        titleEn: `Claude identity verification (KYC) requires action or is pending (${kycStatus})`,
        evidence: `官方 /kyc_status 接口返回 ${kycStatus}，账号当前尚未完成最终身份验证。`,
        evidenceEn: `Official /kyc_status returned "${kycStatus}".`,
        suggestion: '建议尽快通过官方入口完成 Persona 身份认证；未完成认证前请保持单一稳定出口 IP，避免频繁换区或尝试第三方代充。',
        suggestionEn: 'Complete Persona verification through the official Claude UI and keep a single stable exit IP.',
        evidenceList: [
          `KYC 状态：${kycStatus}`,
          ...(accountCheck.kycCreatedAt ? [`KYC 创建时间：${accountCheck.kycCreatedAt}`] : []),
        ],
      });
    }

    // Cross-signal analysis: New account (< 30 days) on Datacenter IP
    if (ageDays !== null && ageDays < 30 && safeSnapshot.currentExit?.networkType === 'datacenter') {
      accountHasRisk = true;
      localFindings.push({
        id: 'account_new_on_datacenter',
        severity: 'high',
        ...categoryFields('account'),
        title: `新注册账号（约 ${ageDays} 天）正运行在机房/托管出口 IP 上`,
        titleEn: `Newly registered account (~${ageDays} days old) is using a datacenter exit IP`,
        evidence: `账号创建时间距今仅 ${ageDays} 天（${accountCheck.createdAt || '—'}），而当前出口 ${safeSnapshot.currentExit.ip}${safeSnapshot.currentExit.org ? ` (${safeSnapshot.currentExit.org})` : ''} 属于机房网络；新号在机房 IP 下的风控权重显著高于老号。`,
        evidenceEn: `Account age is only ${ageDays} day(s) while current exit ${safeSnapshot.currentExit.ip} is classified as datacenter/hosting, elevating ban/KYC risk.`,
        suggestion: '强烈建议立即切换为独享住宅或双 ISP 出口节点，并保持单一地区稳定使用，避免短时间内触发 KYC 或封禁。',
        suggestionEn: 'Switch to a dedicated residential or dual-ISP exit node and avoid changing regions while the account is new.',
        evidenceList: [
          `账号创建时间：${accountCheck.createdAt || '—'}（约 ${ageDays} 天）`,
          `当前出口：${safeSnapshot.currentExit.ip}${safeSnapshot.currentExit.org ? ` (${safeSnapshot.currentExit.org})` : ''} · datacenter`,
        ],
      });
    }

    // Cross-signal analysis: Web account org UUID vs local Desktop/Code identities mismatch
    const webOrgUuid = typeof accountCheck.organizationUuid === 'string' ? accountCheck.organizationUuid.trim().toLowerCase() : '';
    const localOrgUuids = Array.isArray(identities?.accounts)
      ? identities.accounts
        .map((a) => (typeof a?.organizationUuid === 'string' ? a.organizationUuid.trim().toLowerCase() : ''))
        .filter(Boolean)
      : [];
    if (webOrgUuid && localOrgUuids.length > 0 && !localOrgUuids.includes(webOrgUuid)) {
      accountHasRisk = true;
      localFindings.push({
        id: 'account_web_local_mismatch',
        severity: 'high',
        ...categoryFields('account'),
        title: '受管浏览器登录的 Claude 账号与本机客户端账号不一致',
        titleEn: 'Managed browser Claude account differs from local Desktop/Code account',
        evidence: `受管浏览器当前主组织为 ${accountCheck.organizationUuid}，但本机 Claude Desktop / Code 配置中记录的组织为 ${localOrgUuids.join(', ')}，存在同机多号串号风险。`,
        evidenceEn: `Managed browser org (${accountCheck.organizationUuid}) does not match local client org(s) (${localOrgUuids.join(', ')}).`,
        suggestion: '同一台设备与同一出口 IP 下建议只使用同一个 Claude 账号；如需切换账号，请使用 EnvGuardCC「账号配置隔离」或执行「重置本地 Claude 数据」。',
        suggestionEn: 'Use a single Claude account per machine/exit IP, or isolate via EnvGuardCC Account Profiles / Claude Reset.',
        evidenceList: [
          `受管浏览器组织：${accountCheck.organizationUuid}${maskedEmail ? ` (${maskedEmail})` : ''}`,
          `本机客户端组织：${localOrgUuids.join(', ')}`,
        ],
      });
    }

    if (!accountHasRisk) {
      passedChecks.push({
        id: 'account_self_check_clean',
        ...categoryFields('account'),
        title: 'Claude 账号自检通过（状态正常、未见风控限制）',
        titleEn: 'Claude account self-check clean (active, no hold notice)',
        detail: `账号存活且具备聊天权限${accountCheck.plan ? `（${accountCheck.plan}）` : ''}${ageDays !== null ? `，注册约 ${ageDays} 天` : ''}，${accountCheck.holdNoticeChecked ? 'hold_notice 为 null' : '未见封禁限制'}，KYC 状态为 ${kycStatus}。`,
        detailEn: `Account is active with chat access (${accountCheck.plan || 'Unknown'})${ageDays !== null ? `, ~${ageDays} days old` : ''}, no hold notice, KYC status: ${kycStatus}.`,
        evidenceList: accountSummaryBits.length > 0 ? accountSummaryBits : ['受管浏览器经代理只读核验通过。'],
      });
    }
  }

  // 12. Desktop Client Exposure Surface & Anti-Tamper Baseline Audit (Strictly Read-Only)
  const rawDesktopExposure = safeSnapshot.desktopExposure;
  const desktopExposure = rawDesktopExposure
    && typeof rawDesktopExposure === 'object'
    && !Array.isArray(rawDesktopExposure)
    && (typeof rawDesktopExposure.scannedAt === 'string' || typeof rawDesktopExposure.platform === 'string')
    ? rawDesktopExposure
    : null;
  if (desktopExposure) {
    let exposureHasRisk = false;
    const mitmMatches = Array.isArray(desktopExposure.mitmCerts?.matches) ? desktopExposure.mitmCerts.matches : [];
    const suspiciousHosts = Array.isArray(desktopExposure.customHosts?.suspiciousEntries) ? desktopExposure.customHosts.suspiciousEntries : [];
    const apiOverrides = Array.isArray(desktopExposure.apiBase?.overrides) ? desktopExposure.apiBase.overrides : [];
    const osLocale = desktopExposure.osLocale && typeof desktopExposure.osLocale === 'object' ? desktopExposure.osLocale : {};
    const posture = desktopExposure.posture && typeof desktopExposure.posture === 'object' ? desktopExposure.posture : {};
    const proxyExposure = desktopExposure.proxyExposure && typeof desktopExposure.proxyExposure === 'object' ? desktopExposure.proxyExposure : {};
    const ntpHosts = Array.isArray(osLocale.ntpHosts) ? osLocale.ntpHosts : [];
    const cnNtpHosts = Array.isArray(osLocale.cnNtpHosts) ? osLocale.cnNtpHosts : [];
    const exposedProxyPorts = Array.isArray(proxyExposure.ports) ? proxyExposure.ports : [];
    const exposedProxyAddresses = Array.isArray(proxyExposure.addresses) ? proxyExposure.addresses : [];
    const isWinExposure = desktopExposure.platform === 'win32';
    const checkedFlags = desktopExposure.checked && typeof desktopExposure.checked === 'object'
      ? desktopExposure.checked
      : {
          hosts: Boolean(desktopExposure.customHosts),
          apiBase: Boolean(desktopExposure.apiBase),
          osLocale: Boolean(desktopExposure.osLocale),
          ntp: Boolean(desktopExposure.osLocale),
          proxyPorts: Boolean(desktopExposure.proxyExposure),
          mitmCerts: isWinExposure && Boolean(desktopExposure.mitmCerts),
          posture: isWinExposure && Boolean(desktopExposure.posture),
        };

    if (mitmMatches.length > 0) {
      exposureHasRisk = true;
      const tools = [...new Set(mitmMatches.map((m) => m.tool))];
      localFindings.push({
        id: 'desktop_mitm_root_cert',
        severity: 'high',
        ...categoryFields('firewall'),
        title: `系统根证书库检测到 ${mitmMatches.length} 项本地抓包/MITM 代理证书`,
        titleEn: `Detected ${mitmMatches.length} local MITM/proxy debugging root CA certificate(s)`,
        evidence: `在系统受信任根证书中匹配到抓包/代理调试 CA（${tools.join('、')}），桌面端 TLS 证书环境检查会将其识别为中间人拦截特征。`,
        evidenceEn: `Found trusted root CA(s) associated with proxy/MITM tools (${tools.join(', ')}), which desktop TLS posture checks flag as interception risk.`,
        suggestion: '如不再调试抓包，请从系统受信任根证书存储中移除该抓包 CA；或改用受管浏览器并在干净的系统证书环境下使用 Claude。',
        suggestionEn: 'Remove unused proxy debugging root CAs from the system trust store, or access Claude in a clean certificate environment.',
        evidenceList: mitmMatches.slice(0, 15).map((m) => `${m.tool} · ${m.subject}（${m.store}）`),
      });
    }

    if (suspiciousHosts.length > 0 || apiOverrides.length > 0) {
      exposureHasRisk = true;
      const parts = [];
      if (suspiciousHosts.length > 0) parts.push(`非 EnvGuardCC 受管 hosts 中存在 ${suspiciousHosts.length} 条指向 Claude/风控域的自定义映射`);
      if (apiOverrides.length > 0) parts.push(`检测到 ${apiOverrides.length} 处非官方 ANTHROPIC_BASE_URL 端点覆盖`);
      const evidenceLines = [
        ...suspiciousHosts.slice(0, 15).map((e) => `hosts 第 ${e.line} 行：${e.ip} ${e.host}`),
        ...apiOverrides.slice(0, 10).map((o) => `${o.source} · ${o.key}=${o.maskedValue}`),
      ];
      localFindings.push({
        id: 'desktop_custom_hosts_or_api_base',
        severity: 'high',
        ...categoryFields('network'),
        title: '检测到非受管自定义 hosts 或非官方 API 端点覆盖',
        titleEn: 'Detected unmanaged custom hosts entries or non-official API base override',
        evidence: `${parts.join('；')}。桌面端与 CLI 风控模块会检查 hosts 修改痕迹及非官方中转端点（ANTHROPIC_BASE_URL）。`,
        evidenceEn: `${suspiciousHosts.length} unmanaged Claude/risk-domain hosts entry(s) and ${apiOverrides.length} non-official API base override(s) found.`,
        suggestion: '请清理 hosts 中手动添加或第三方工具残留的 Claude/Anthropic 映射，并移除指向第三方中转站的 ANTHROPIC_BASE_URL 环境变量。',
        suggestionEn: 'Remove third-party Claude/Anthropic entries from hosts and unset any non-official ANTHROPIC_BASE_URL overrides.',
        evidenceList: evidenceLines,
      });
    }

    if (osLocale.osRegionMismatch) {
      exposureHasRisk = true;
      const signals = Array.isArray(osLocale.regionSignals) ? osLocale.regionSignals : [];
      localFindings.push({
        id: 'desktop_os_region_locale',
        severity: 'medium',
        ...categoryFields('desktop'),
        title: '操作系统级地区/语言设置与海外出口不一致（影响桌面客户端）',
        titleEn: 'OS-level region/language settings conflict with non-CN exit (affects Desktop client)',
        evidence: `检测到 OS 级地区/语言包含中国大陆特征（${signals.slice(0, 3).join('；') || 'CN / zh-CN'}）。受管浏览器可通过沙箱隔离，但 Claude Desktop 等原生桌面客户端可直接读取系统级 GeoID 与首选语言列表。`,
        evidenceEn: `OS-level region or preferred language list still carries CN/zh-CN signals (${signals.slice(0, 3).join('; ') || 'CN / zh-CN'}). Native desktop clients can query OS locale directly outside browser sandbox.`,
        suggestion: '若需使用 Claude Desktop，可在系统「时间与语言 → 国家或地区」调整区域设置并移除中文首选语言；若不想修改整机系统语言，建议优先使用 EnvGuardCC 受管浏览器访问网页版 Claude。',
        suggestionEn: 'Align OS region/preferred languages if using Claude Desktop, or prefer accessing Claude Web via the EnvGuardCC managed browser.',
        evidenceList: signals.length > 0 ? signals : ['OS 地区/首选语言与当前海外出口地区不一致。'],
      });
    }

    if (cnNtpHosts.length > 0) {
      exposureHasRisk = true;
      localFindings.push({
        id: 'desktop_cn_ntp',
        severity: 'medium',
        ...categoryFields('network'),
        title: `系统 NTP 时间服务器指向中国大陆源（${cnNtpHosts[0]}）`,
        titleEn: `System NTP time server points to a China mainland host (${cnNtpHosts[0]})`,
        evidence: `检测到系统时间同步源包含国内 NTP 服务器：${cnNtpHosts.join('、')}。桌面客户端的环境检查可能读取 NTP 配置以交叉核验地区一致性。`,
        evidenceEn: `System NTP configuration includes mainland China server(s): ${cnNtpHosts.join(', ')}.`,
        suggestion: '建议在系统时间设置中将 NTP 服务器切换为 time.windows.com、time.cloudflare.com 或 pool.ntp.org。',
        suggestionEn: 'Switch the system NTP server to time.windows.com, time.cloudflare.com, or pool.ntp.org.',
        evidenceList: [`当前系统 NTP 配置：${(ntpHosts.length > 0 ? ntpHosts : cnNtpHosts).join('、')}`],
      });
    }

    if (exposedProxyPorts.length > 0) {
      exposureHasRisk = true;
      const tunRedundant = Boolean(proxyExposure.redundantSystemProxy);
      localFindings.push({
        id: 'desktop_default_proxy_port',
        severity: 'medium',
        ...categoryFields('network'),
        title: tunRedundant
          ? `TUN 已就绪但本机仍监听常见代理端口（${exposedProxyPorts.join('、')}）且开启了系统代理`
          : `本机 127.0.0.1 正在监听常见默认代理端口（${exposedProxyPorts.join('、')}）`,
        titleEn: tunRedundant
          ? `Default proxy port(s) (${exposedProxyPorts.join(', ')}) and system proxy remain active while TUN is ready`
          : `Common default proxy port(s) listening on 127.0.0.1 (${exposedProxyPorts.join(', ')})`,
        evidence: `扫描到回环常见默认代理端口：${(exposedProxyAddresses.length > 0 ? exposedProxyAddresses : exposedProxyPorts).join('、')}${tunRedundant ? `，且系统代理 (${proxyExposure.systemProxyServer || 'enabled'}) 仍处于开启状态` : ''}。桌面端可能扫描 7890 等默认端口以识别 Clash / Sing-box 等代理特征。`,
        evidenceEn: `Loopback default proxy port(s) active: ${(exposedProxyAddresses.length > 0 ? exposedProxyAddresses : exposedProxyPorts).join(', ')}${tunRedundant ? ' alongside an active system proxy' : ''}. Desktop checks may inspect ports like 7890 for proxy signatures.`,
        suggestion: tunRedundant
          ? '当前已走 TUN 透明路由，建议关闭代理客户端的「系统代理」开关，并将混合监听端口改离 7890/7897/10808 等常见默认端口（如改为 27890）；网页版受管浏览器不受本地端口扫描影响。'
          : '可在代理客户端中将混合监听端口改为非默认端口（如 27890），EnvGuardCC 会自动跟随系统代理或虚拟网卡路由；或优先使用网页版受管浏览器。',
        suggestionEn: tunRedundant
          ? 'With TUN active, disable the redundant system proxy toggle and change the mixed listen port away from defaults like 7890 (e.g. 27890).'
          : 'Change your proxy client port away from common defaults like 7890 (e.g. 27890); EnvGuardCC follows system proxy/TUN automatically.',
        evidenceList: [
          ...exposedProxyAddresses.map((addr) => `监听地址：${addr}`),
          ...(proxyExposure.systemProxyEnabled ? [`系统代理已开启：${proxyExposure.systemProxyServer || 'ProxyEnable=1'}`] : []),
        ],
      });
    }

    if (posture.rdpDetected || posture.vmDetected) {
      exposureHasRisk = true;
      const flags = [];
      if (posture.rdpDetected) flags.push('当前处于 RDP 远程桌面会话');
      if (posture.vmDetected) flags.push(`检测到虚拟化硬件特征（${posture.vmHint}）`);
      if (posture.sshdRunning) flags.push('本机 OpenSSH 服务 (sshd) 运行中');
      localFindings.push({
        id: 'desktop_remote_or_vm',
        severity: 'medium',
        ...categoryFields('desktop'),
        title: posture.rdpDetected && posture.vmDetected
          ? '当前处于远程桌面 (RDP) 且运行在虚拟机环境中'
          : posture.rdpDetected
            ? '当前正通过远程桌面 (RDP) 会话运行'
            : '当前运行在虚拟机/云主机硬件环境中',
        titleEn: posture.rdpDetected && posture.vmDetected
          ? 'Running inside a virtual machine over a Remote Desktop (RDP) session'
          : posture.rdpDetected
            ? 'Running inside a Remote Desktop (RDP) session'
            : 'Running inside a virtual machine / virtualized hardware environment',
        evidence: `${flags.join('；')}。桌面端反欺诈模块会采集 RDP/远程会话与虚拟化硬件标记，在云桌面/批量虚拟机环境中风控权重明显偏高。`,
        evidenceEn: `${flags.join('; ')}. Desktop anti-fraud checks inspect remote session and virtualization indicators.`,
        suggestion: '如非必要，尽量避免在云主机 RDP 或共享虚拟机中直接登录 Claude Desktop；优先在物理机本地会话或受管浏览器中使用。',
        suggestionEn: 'Avoid logging into Claude Desktop inside cloud RDP or shared VMs when possible; prefer a local physical session or managed web browser.',
        evidenceList: flags,
      });
    }

    if (posture.testSigning || posture.kernelDebug) {
      exposureHasRisk = true;
      const flags = [];
      if (posture.testSigning) flags.push('Windows 内核测试签名模式 (TESTSIGNING) 已开启');
      if (posture.kernelDebug) flags.push('Windows 内核调试模式 (DEBUG) 已开启');
      localFindings.push({
        id: 'desktop_security_posture',
        severity: 'medium',
        ...categoryFields('desktop'),
        title: '系统处于测试签名或内核调试模式（易触发桌面端防篡改信号）',
        titleEn: 'OS test-signing or kernel debugging mode is enabled (anti-tamper signal)',
        evidence: `在系统启动参数中检测到：${flags.join('；')}。桌面端完整性/防篡改检查会将其归类为高风险调试或非受信任环境。`,
        evidenceEn: `Detected in OS boot options: ${flags.join('; ')}, which desktop integrity/anti-tamper checks flag.`,
        suggestion: '如非驱动开发需要，建议恢复正常签名启动模式（bcdedit /set testsigning off 并重启）；切勿使用注入/Hook Claude 客户端的第三方修改器。',
        suggestionEn: 'Disable test-signing/kernel debugging if not needed for driver development, and avoid client-injection mods.',
        evidenceList: [
          ...flags,
          ...(posture.secureBootEnabled === false ? ['参考：UEFI Secure Boot 当前未开启'] : []),
        ],
      });
    }

    const verifiedScopeZh = [
      checkedFlags.mitmCerts ? '系统根证书' : null,
      checkedFlags.hosts ? '非受管 hosts' : null,
      checkedFlags.apiBase ? 'ANTHROPIC_BASE_URL' : null,
      checkedFlags.osLocale ? 'OS 地区/语言' : null,
      checkedFlags.ntp ? 'NTP 源' : null,
      checkedFlags.proxyPorts ? '常见默认代理端口' : null,
      checkedFlags.posture ? 'RDP/VM/内核启动基线' : null,
    ].filter(Boolean);
    const verifiedScopeEn = [
      checkedFlags.mitmCerts ? 'trusted root CAs' : null,
      checkedFlags.hosts ? 'unmanaged hosts' : null,
      checkedFlags.apiBase ? 'ANTHROPIC_BASE_URL' : null,
      checkedFlags.osLocale ? 'OS locale' : null,
      checkedFlags.ntp ? 'NTP' : null,
      checkedFlags.proxyPorts ? 'default proxy ports' : null,
      checkedFlags.posture ? 'RDP/VM/boot flags' : null,
    ].filter(Boolean);

    if (!exposureHasRisk && verifiedScopeZh.length > 0) {
      const cleanEvidence = [
        `${checkedFlags.mitmCerts ? '抓包/MITM 根证书：0' : '抓包/MITM 根证书：当前平台未检测'} · ${checkedFlags.hosts ? '非受管 Claude hosts：0' : 'hosts：未读取'} · 非官方 API 端点覆盖：0`,
        `${checkedFlags.ntp ? `系统 NTP 源：${ntpHosts.join('、') || '默认'}` : '系统 NTP 源：当前平台未检测'} · 常见默认代理端口监听：0`,
        checkedFlags.posture
          ? 'RDP 会话：否 · 虚拟机硬件：否 · 内核测试签名/调试：否'
          : 'RDP / 虚拟机 / 内核启动基线：当前平台未检测（不作通过宣称）',
      ];
      passedChecks.push({
        id: 'desktop_exposure_clean',
        ...categoryFields('desktop'),
        title: checkedFlags.mitmCerts && checkedFlags.posture
          ? '桌面端暴露面自查通过（无抓包根证书、异常 hosts、默认代理端口或调试基线冲突）'
          : '桌面端暴露面已检项通过（未检项不作通过宣称）',
        titleEn: checkedFlags.mitmCerts && checkedFlags.posture
          ? 'Desktop exposure audit clean (no MITM CA, custom hosts, default proxy ports, or tamper flags)'
          : 'Desktop exposure checked items clean (uninspected platform items omitted)',
        detail: `已只读核验 ${verifiedScopeZh.join('、')}，未发现明显桌面端暴露信号。`,
        detailEn: `Read-only audit of ${verifiedScopeEn.join(', ')} found no exposure risks.`,
        evidenceList: cleanEvidence,
      });
    }
  }

  // 13. Hardware Fingerprint Persistence Boundary Advisory (Informational only, never inflates verdict)
  const hasHardwareLinkageTrigger = accountsSeen > 1
    || localFindings.some((f) => [
      'multi_account_fingerprint',
      'history_multi_account',
      'history_risk_events',
      'account_restricted_or_hold',
      'account_web_local_mismatch',
    ].includes(f.id));
  if (hasHardwareLinkageTrigger) {
    localFindings.push({
      id: 'desktop_hardware_fingerprint_boundary',
      severity: 'info',
      ...categoryFields('fingerprint'),
      title: '硬件指纹边界提醒：封号或多号隔离场景建议优先使用受管 Web 浏览器',
      titleEn: 'Hardware fingerprint boundary: prefer managed Web browser after bans or for multi-account isolation',
      evidence: '本报告已检测到多账号切换、跨端账号不一致或历史风控/封禁记录。Claude Desktop 可读取操作系统级硬件标识（如 Windows MachineGuid、TPM 公钥、主板/BIOS 与磁盘特征），此类标识不会随「重置本地 Claude 数据」而改变。',
      evidenceEn: 'Multi-account or historical risk/ban signals are present. Claude Desktop can read OS-level hardware IDs (MachineGuid, TPM keys, BIOS/disk) that cannot be cleared by wiping app directories.',
      suggestion: '清理本地数据并更换独立出口 IP 后，建议优先通过 EnvGuardCC「受管浏览器」使用网页版 Claude（浏览器沙箱天然隔离本地硬件标识、7890 端口与 hosts 扫描）；不建议使用修改/注入 Claude Desktop 的第三方插件强行伪造硬件指纹，以免触发防篡改反制或带来主进程安全风险。',
      suggestionEn: 'After resetting local data and switching to a clean exit IP, prefer Claude Web inside the EnvGuardCC managed browser (sandboxed from hardware IDs, local ports, and hosts). Avoid client-injection mods that spoof hardware fingerprints.',
      evidenceList: [
        '浏览器沙箱（Web 版）：无法读取 MachineGuid、TPM、磁盘型号、本地监听端口及 hosts 文件。',
        '桌面客户端（Desktop）：具备宿主级原生查询权限；仅在确需本地 MCP/Cowork 时启用受管启动。',
      ],
    });
  }

  const highCount = localFindings.filter((item) => item.severity === 'high').length;
  const mediumCount = localFindings.filter((item) => item.severity === 'medium').length;
  const verdict = highCount > 0 ? 'high_risk' : mediumCount > 0 ? 'attention' : 'clean';

  const summary = verdict === 'high_risk'
    ? `发现 ${highCount} 项高风险本地环境异常${mediumCount ? `与 ${mediumCount} 项中风险提醒` : ''}，建议优先按下方证据逐项修复。`
    : verdict === 'attention'
      ? `未发现高风险本地异常，但存在 ${mediumCount} 项需要关注的环境提醒，建议结合场景优化。`
      : `本地环境核验全部通过（已核验 ${passedChecks.length} 项），未观察到明显本机环境泄露或漂移证据。`;

  const summaryEn = verdict === 'high_risk'
    ? `Found ${highCount} high-risk local issue(s)${mediumCount ? ` and ${mediumCount} medium warning(s)` : ''}. Address the evidence-backed items below first.`
    : verdict === 'attention'
      ? `No high-risk local issues found, with ${mediumCount} medium-severity item(s) to review.`
      : `All ${passedChecks.length} verified local environment checks are clean with no local drift or leak evidence.`;

  const externalFactorsNote =
    '若本机环境核验已全部通过，账号仍遭遇封禁或风控验证，通常源于本机环境之外的外部因素：1) 出口 IP 历史信誉或 ASN 被污染（多人共用/黑名单段）；2) Stripe 支付卡 BIN、账单地址与发卡地区不匹配或虚拟卡风控；3) 手机号、Google SSO 关联账号的历史记录；4) 使用行为或内容触发 Anthropic AUP / 自动化频率策略。';
  const externalFactorsNoteEn =
    'When all local environment checks are clean, bans or verification challenges typically stem from external factors: (1) exit IP/ASN reputation or shared-pool history; (2) Stripe billing card BIN/AVS mismatch or prepaid/virtual card risk; (3) phone number or Google SSO account history; (4) usage patterns or content triggering Anthropic AUP / automated rate policies.';

  const verdictLabel = verdict === 'high_risk' ? '高风险 (High Risk)' : verdict === 'attention' ? '需关注 (Attention)' : '本地清洁 (Clean)';
  const exitText = safeSnapshot.currentExit?.ip
    ? `${safeSnapshot.currentExit.ip}${safeSnapshot.currentExit.countryCode ? ` (${safeSnapshot.currentExit.countryCode}${safeSnapshot.currentExit.city ? ` / ${safeSnapshot.currentExit.city}` : ''})` : ''}${safeSnapshot.currentExit.org ? ` · ${safeSnapshot.currentExit.org}` : ''}`
    : '未采样';

  const mdLines = [
    '# EnvGuardCC 环境健康检测与封号复盘报告',
    '',
    `- **生成时间**: ${formatLocalTimestamp(generatedAt, generatedAt)}`,
    `- **综合结论**: ${verdictLabel}`,
    `- **结论摘要**: ${summary}`,
    '',
    '## 实时监测快照',
    '',
    '| 指标 | 观测值 |',
    '| --- | --- |',
    `| 监测状态 | ${safeSnapshot.active ? '实时监测中' : '已停止（历史快照）'} |`,
    `| 监测时长 | ${formatDurationText(safeSnapshot.durationMs, true)} |`,
    `| 当前出口 | ${exitText} |`,
    `| 出口漂移次数 | ${exitChangeCount} |`,
    `| TUN 状态 / 掉线次数 | ${safeSnapshot.tunState || 'unknown'} / ${tunDropCount} |`,
    `| QUIC 拦截程序数 | ${quicBlocked} |`,
    `| 网络拦截 / 绕行统计 | 总计 ${interceptionCounts.total}（门卫 ${interceptionCounts.gatekeeper} / QUIC ${interceptionCounts.firewall_quic} / 防误连 ${interceptionCounts.firewall_guard} / 绕行直连 ${interceptionCounts.direct_bypass}） |`,
    `| 系统时区同步 | ${safeSnapshot.timezoneSynced === true ? '一致' : safeSnapshot.timezoneSynced === false ? '不一致' : '未判定'} |`,
    `| 非受管桌面端 | ${unmanagedActive ? '运行中' : '未运行'}（累计检测 ${unmanagedCount} 次） |`,
    `| Claude 并发进程 | 当前 ${Number(safeSnapshot.claudeProcessCount) || 0} / 峰值 ${peak} |`,
    `| 本机账号指纹数 | ${accountsSeen} |`,
    '',
    '## 网络拦截与绕行明细',
    '',
    `- 全部: ${interceptionCounts.total} · 本地门卫拦截: ${interceptionCounts.gatekeeper} · 防火墙 QUIC 拦截: ${interceptionCounts.firewall_quic} · 防火墙防误连拦截: ${interceptionCounts.firewall_guard} · 绕过代理直连: ${interceptionCounts.direct_bypass}`,
  ];

  if (interceptionItems.length === 0) {
    mdLines.push('- 监测期间暂无网络拦截或绕行记录。');
  } else {
    for (const item of interceptionItems.slice(0, 20)) {
      mdLines.push(`- ${formatInterceptionEvidence(item)}`);
    }
  }

  const exitTrail = Array.isArray(safeSnapshot.exitTrail) ? safeSnapshot.exitTrail.slice(0, 50) : [];
  const environmentConflicts = Array.isArray(safeSnapshot.environmentConflicts) ? safeSnapshot.environmentConflicts : [];

  mdLines.push(
    '',
    '## 出口 IP 稳定轨迹',
    '',
  );
  if (exitTrail.length === 0) {
    mdLines.push('- 暂无出口采样轨迹。');
  } else {
    for (const point of exitTrail.slice(0, 20)) {
      const t = formatLocalTimestamp(point?.at);
      const loc = [point?.countryCode, point?.city].filter(Boolean).join(' / ');
      const netType = point?.networkType === 'datacenter' ? '机房' : point?.networkType === 'residential' ? '住宅' : '未知类型';
      mdLines.push(`- [${t}] ${point?.ip || '—'}${loc ? ` (${loc})` : ''} · ${netType}${point?.org ? ` · ${point.org}` : ''}`);
    }
  }

  if (environmentConflicts.length > 0) {
    mdLines.push('', '## 多网卡 / 代理环境冲突提醒', '');
    for (const conflict of environmentConflicts) {
      mdLines.push(`- **${conflict.title}**：${conflict.detail}`);
    }
  }

  mdLines.push(
    '',
    '## 本机账号与发送给 Claude 的设备标识',
    '',
  );
  if (!identities) {
    mdLines.push('- 尚未采集本机账号与设备标识。');
  } else if (identities.clean) {
    mdLines.push('- 未检测到本地 Claude 账号与设备标识（已清理干净）。');
  } else {
    if (Array.isArray(identities.accounts) && identities.accounts.length > 0) {
      mdLines.push(`- **当前本机账号（${identities.accounts.length} 个）**:`);
      for (const acct of identities.accounts) {
        const masked = acct.email ? maskEmailForMarkdown(acct.email) : '';
        const sources = Array.isArray(acct.sources) && acct.sources.length > 0 ? ` · 来源: ${acct.sources.join('、')}` : '';
        mdLines.push(`  - \`${acct.accountUuid}\`${masked ? ` (${masked})` : ''}${acct.organizationUuid ? ` · Org: \`${acct.organizationUuid}\`` : ''}${sources}`);
      }
    } else {
      mdLines.push('- **当前本机账号**: 未检测到登录账号');
    }
    if (Array.isArray(identities.deviceIds) && identities.deviceIds.length > 0) {
      mdLines.push(`- **发送给 Claude 的设备标识（${identities.deviceIds.length} 项）**:`);
      for (const dev of identities.deviceIds) {
        mdLines.push(`  - **${dev.label}**: \`${dev.value}\` · ${dev.sentTo} (${dev.source})`);
      }
    } else {
      mdLines.push('- **发送给 Claude 的设备标识**: 未检测到（已清理）');
    }
  }

  mdLines.push(
    '',
    '## Claude 本地历史溯源（无需提前安装 EnvGuardCC）',
    '',
  );
  if (!claudeHistory) {
    mdLines.push('- 本次未执行 Claude 本地历史文件扫描。');
  } else if (!claudeHistory.hasClaudeData) {
    mdLines.push(`- 近 ${claudeHistory.windowDays || HISTORY_DEFAULT_WINDOW_DAYS} 天未检测到本地 Claude 客户端日志、历史备份或会话文件。`);
  } else {
    const s = claudeHistory.sourcesScanned || {};
    const span = claudeHistory.activitySpan || {};
    mdLines.push(`- **扫描范围**: 近 ${claudeHistory.windowDays || HISTORY_DEFAULT_WINDOW_DAYS} 天 · Desktop 日志 ${s.desktopLogFiles || 0} 份 · Code 调试日志 ${s.codeDebugFiles || 0} 份 · Code 会话 ${s.codeSessionFiles || 0} 个 · 历史备份 ${s.codeBackupFiles || 0} 份 · 桌面配置目录 ${s.desktopProfiles || 0} 个`);
    if (span.earliestAt || span.latestAt) {
      mdLines.push(`- **活跃时间线**: ${formatLocalTimestamp(span.earliestAt, '—')} 至 ${formatLocalTimestamp(span.latestAt, '—')}（活跃 ${span.activeDays || 0} 天${span.numStartups != null ? ` · 累计启动 ${span.numStartups} 次` : ''}）`);
    }
    mdLines.push(`- **历史风险汇总**: 风控/403/429 日志 ${claudeHistory.riskEvents?.length || 0} 条 · 网络/代理错误 ${claudeHistory.networkErrorSummary?.total || 0} 次 · 历史账号数 ${claudeHistory.historicalAccounts?.length || 0} 个 · Code 并发峰值 ${claudeHistory.sessionStats?.peakConcurrentSessions || 0} · 中文语言痕迹 ${claudeHistory.zhLocaleTraces?.length || 0} 处`);
  }

  if (bootWake) {
    const fmt = (iso) => formatLocalTimestamp(iso, '—');
    mdLines.push(
      '',
      '## 开机自启与息屏唤醒核验',
      '',
      `- **系统最近开机**: ${fmt(bootWake.lastBootAt)}`,
      `- **Claude 开机自启**: ${bootWake.claudeAutostartEnabled ? `已开启（${bootWake.autostartEntries.map((e) => `${e.source}/${e.name}`).join('、')}）` : '未开启'}`,
      `- **早于防护启动检测**: ${bootWake.claudeStartedBeforeGuard ? `是（提前 ${bootWake.leadSeconds} 秒）` : '否'}`,
      `- **近 7 天系统唤醒记录**: ${Array.isArray(bootWake.wakeEvents) ? bootWake.wakeEvents.length : 0} 次`,
    );
  }

  if (accountCheck) {
    const maskedEmail = accountCheck.email ? maskEmailForMarkdown(accountCheck.email) : '—';
    mdLines.push(
      '',
      '## Claude 账号自检（手动触发 · 仅经代理）',
      '',
      `- **检测时间**: ${formatLocalTimestamp(accountCheck.checkedAt, '—')}`,
      `- **使用代理**: ${accountCheck.proxyAddress || '—'}`,
      `- **账号状态**: ${accountCheck.alive ? '存活' : '异常/受限'} (HTTP ${accountCheck.httpStatus ?? '—'})`,
      `- **邮箱（已脱敏）**: ${maskedEmail}`,
      `- **套餐 / 计费**: ${accountCheck.plan || '—'} · 计费类型 ${accountCheck.billingType || 'none'}${accountCheck.subscriptionChannel ? ` · 渠道 ${accountCheck.subscriptionChannel}` : ''}`,
      `- **注册时间 / 年龄**: ${formatLocalTimestamp(accountCheck.createdAt, '—')}${accountCheck.accountAgeDays != null ? `（约 ${accountCheck.accountAgeDays} 天）` : ''}`,
      `- **KYC 状态**: ${accountCheck.kycStatus || 'unavailable'}`,
      `- **风控挂起 (hold_notice)**: ${accountCheck.holdNotice ? accountCheck.holdNotice : accountCheck.holdNoticeChecked ? '未见限制 (null)' : '未获取'}`,
    );
  }

  if (desktopExposure) {
    const mitmCount = Array.isArray(desktopExposure.mitmCerts?.matches) ? desktopExposure.mitmCerts.matches.length : 0;
    const hostCount = Array.isArray(desktopExposure.customHosts?.suspiciousEntries) ? desktopExposure.customHosts.suspiciousEntries.length : 0;
    const apiCount = Array.isArray(desktopExposure.apiBase?.overrides) ? desktopExposure.apiBase.overrides.length : 0;
    const portsList = Array.isArray(desktopExposure.proxyExposure?.ports) ? desktopExposure.proxyExposure.ports : [];
    const ntpList = Array.isArray(desktopExposure.osLocale?.ntpHosts) ? desktopExposure.osLocale.ntpHosts : [];
    const cnNtpList = Array.isArray(desktopExposure.osLocale?.cnNtpHosts) ? desktopExposure.osLocale.cnNtpHosts : [];
    const postureObj = desktopExposure.posture && typeof desktopExposure.posture === 'object' ? desktopExposure.posture : {};
    const checkedObj = desktopExposure.checked && typeof desktopExposure.checked === 'object'
      ? desktopExposure.checked
      : { mitmCerts: desktopExposure.platform === 'win32', posture: desktopExposure.platform === 'win32' };
    mdLines.push(
      '',
      '## 桌面端暴露面核验（纯只读）',
      '',
      `- **系统地区 / 语言**: ${desktopExposure.osLocale?.geoName || desktopExposure.osLocale?.geoCountry || '—'} · Locale ${desktopExposure.osLocale?.systemLocale || '—'}${desktopExposure.osLocale?.osRegionMismatch ? '（与海外出口不一致）' : ''}`,
      `- **系统 NTP 服务器**: ${ntpList.length > 0 ? ntpList.join('、') : '默认'}${cnNtpList.length > 0 ? '（含中国大陆 NTP 源）' : ''}`,
      `- **抓包/MITM 根证书**: ${checkedObj.mitmCerts ? `${mitmCount} 项` : '当前平台未检测'} · **非受管 Claude hosts**: ${hostCount} 条 · **非官方 API 端点覆盖**: ${apiCount} 处`,
      `- **本地默认代理端口监听**: ${portsList.length > 0 ? portsList.join('、') : '无'}${desktopExposure.proxyExposure?.redundantSystemProxy ? '（TUN 就绪且系统代理同时开启）' : ''}`,
      `- **远程 / 虚拟化 / 启动基线**: ${checkedObj.posture ? `RDP=${postureObj.rdpDetected ? '是' : '否'} · VM=${postureObj.vmDetected ? `是 (${postureObj.vmHint || ''})` : '否'} · 测试签名/内核调试=${(postureObj.testSigning || postureObj.kernelDebug) ? '是' : '否'}` : '当前平台未检测'}`,
    );
  }

  mdLines.push(
    '',
    '## 本地已确认发现',
    '',
  );

  if (localFindings.length === 0) {
    mdLines.push('- 无本地高/中风险异常发现。');
  } else {
    for (const finding of localFindings) {
      const sev = finding.severity === 'high' ? '高风险' : finding.severity === 'medium' ? '中风险' : '提示';
      mdLines.push(`- **[${sev}][${finding.categoryLabel}] ${finding.title}**`);
      mdLines.push(`  - 证据：${finding.evidence}`);
      mdLines.push(`  - 建议：${finding.suggestion}`);
    }
  }

  mdLines.push('', '## 已通过本地核验', '');
  if (passedChecks.length === 0) {
    mdLines.push('- 暂无已核验通过项。');
  } else {
    for (const check of passedChecks) {
      mdLines.push(`- **[${check.categoryLabel}] ${check.title}**：${check.detail}`);
    }
  }

  mdLines.push(
    '',
    '## 外部因素排查说明',
    '',
    externalFactorsNote,
    '',
    '> 隐私说明：本报告仅基于本地网络、进程与设备标识元数据生成，邮箱已脱敏，不包含任何对话内容、Prompt、API Key 或 OAuth Token。',
  );

  return {
    generatedAt,
    verdict,
    summary,
    summaryEn,
    interceptions,
    exitTrail,
    environmentConflicts,
    ...(identities ? { identities } : {}),
    ...(claudeHistory ? { claudeHistory } : {}),
    ...(bootWake ? { bootWake } : {}),
    ...(accountCheck ? { accountCheck } : {}),
    ...(desktopExposure ? { desktopExposure } : {}),
    localFindings,
    passedChecks,
    externalFactorsNote,
    externalFactorsNoteEn,
    markdown: mdLines.join('\n'),
  };
}

export function createSessionMonitor({
  stateDir,
  sampleSnapshot,
  inspectIdentities,
  inspectHistory,
  inspectBootWake,
  inspectDesktopExposure,
  now = () => Date.now(),
  intervalMs = DEFAULT_INTERVAL_MS,
  maxEvents = DEFAULT_MAX_EVENTS,
  startupGraceMs = 0,
} = {}) {
  const stateFile = stateDir ? path.join(stateDir, 'session-monitor-state.json') : null;
  const eventsFile = stateDir ? path.join(stateDir, 'session-monitor.jsonl') : null;

  let state = defaultState();
  let events = [];
  let timer = null;
  let loadPromise = null;
  let persistQueue = Promise.resolve();
  let sampling = null;
  let sessionEpoch = 0;
  let persistedLineCount = 0;
  let latestIdentities = null;
  let latestHistory = null;
  let latestBootWake = null;
  let latestAccountCheck = null;
  let latestDesktopExposure = null;
  let latestConflicts = [];
  let tunPausedByPower = false;
  const seenInterceptionIds = new Set();
  const recentInterceptionKeys = new Map();

  const isoNow = () => new Date(now()).toISOString();

  function recordExitTrailPoint(exitObj, timestamp) {
    if (!exitObj?.ip) return;
    if (!Array.isArray(state.exitTrail)) state.exitTrail = [];
    const last = state.exitTrail[state.exitTrail.length - 1];
    const lastMs = last?.at ? Date.parse(last.at) : 0;
    const nowMs = Date.parse(timestamp) || now();
    const changed = !last || last.ip !== exitObj.ip || last.countryCode !== exitObj.countryCode;
    if (changed || (nowMs - lastMs >= 3600_000)) {
      state.exitTrail.push({
        at: timestamp,
        ip: exitObj.ip,
        countryCode: exitObj.countryCode || null,
        city: exitObj.city || null,
        org: exitObj.org || null,
        networkType: exitObj.networkType || 'unknown',
      });
      if (state.exitTrail.length > 50) {
        state.exitTrail = state.exitTrail.slice(-50);
      }
    }
  }

  const serializePersist = (task) => {
    const next = persistQueue.then(task, task);
    persistQueue = next.catch(() => {});
    return next;
  };

  async function persistState() {
    if (!stateFile) return;
    const stateSnapshot = structuredClone(state);
    await serializePersist(() => atomicWriteJson(stateFile, stateSnapshot));
  }

  async function persistEventAppend(event) {
    if (!eventsFile) return;
    const shouldCompact = persistedLineCount + 1 > maxEvents + 50;
    const compactSnapshot = shouldCompact ? events.map((item) => JSON.stringify(item)).join('\n') + (events.length ? '\n' : '') : null;
    const compactCount = events.length;
    await serializePersist(async () => {
      await mkdir(path.dirname(eventsFile), { recursive: true });
      persistedLineCount += 1;
      if (shouldCompact && compactSnapshot !== null) {
        const tmp = `${eventsFile}.${randomUUID()}.tmp`;
        try {
          await writeFile(tmp, compactSnapshot, { mode: 0o600 });
          await rename(tmp, eventsFile);
          persistedLineCount = compactCount;
        } finally {
          await rm(tmp, { force: true }).catch(() => {});
        }
        return;
      }
      await appendFile(eventsFile, `${JSON.stringify(event)}\n`, { mode: 0o600 });
    });
  }

  async function readEventLog() {
    const raw = eventsFile ? await readOptionalText(eventsFile) : null;
    return (raw ?? '')
      .split(/\r?\n/)
      .filter((line) => line.trim())
      .map((line) => {
        try { return JSON.parse(line); } catch { return null; }
      })
      .filter((item) => item && typeof item === 'object' && typeof item.kind === 'string');
  }

  async function load() {
    if (!loadPromise) {
      loadPromise = (async () => {
        if (stateFile) {
          try {
            const raw = await readOptionalText(stateFile);
            if (raw) {
              const parsed = JSON.parse(raw);
              if (parsed && typeof parsed === 'object') {
                state = {
                  ...defaultState(),
                  ...parsed,
                  // Never claim a timer is actively running after process restart until startSession() is called.
                  active: false,
                  currentExit: normalizeExit(parsed.currentExit),
                  tunState: normalizeTunState(parsed.tunState),
                  seenAccountHashes: Array.isArray(parsed.seenAccountHashes)
                    ? [...new Set(parsed.seenAccountHashes.map(normalizeHashPrefix).filter(Boolean))]
                    : [],
                  interceptionCounts: normalizeInterceptionCounts(parsed.interceptionCounts),
                  interceptions: Array.isArray(parsed.interceptions)
                    ? parsed.interceptions.map(normalizeInterceptionItem).filter(Boolean).slice(-MAX_INTERCEPTIONS)
                    : [],
                };
                seenInterceptionIds.clear();
                for (const item of state.interceptions) {
                  if (item?.id) seenInterceptionIds.add(item.id);
                }
              }
            }
          } catch {
            state = defaultState();
          }
        }
        if (eventsFile) {
          try {
            const parsed = await readEventLog();
            persistedLineCount = parsed.length;
            events = parsed.slice(-maxEvents);
          } catch {
            events = [];
          }
        }
      })();
    }
    await loadPromise;
    return snapshot();
  }

  async function recordEvent({ level = 'info', kind = 'note', title = '', detail = '', at } = {}) {
    await load();
    const safeLevel = VALID_LEVELS.has(level) ? level : 'info';
    const entry = {
      id: randomUUID(),
      at: typeof at === 'string' && at ? at : isoNow(),
      level: safeLevel,
      kind: safeString(kind, 64) || 'note',
      title: safeString(title, 160) || kind,
      detail: safeString(detail, 400) || '',
    };
    events.push(entry);
    if (events.length > maxEvents) {
      events = events.slice(-maxEvents);
    }
    if (safeLevel === 'warning') state.warningCount += 1;
    if (safeLevel === 'risk') state.riskCount += 1;
    state.updatedAt = entry.at;
    await persistEventAppend(entry).catch(() => {});
    await persistState().catch(() => {});
    return entry;
  }

  async function recordNetworkInterception({
    type,
    host,
    remote,
    port,
    target,
    proto = 'TCP',
    local,
    method,
    reason,
    detail,
    id,
    at,
  } = {}) {
    await load();
    if (!VALID_INTERCEPTION_TYPES.has(type)) return null;
    const resolvedTarget = safeString(
      target
        || (host ? (port ? `${host}:${port}` : String(host)) : '')
        || (remote ? (port ? `${remote}:${port}` : String(remote)) : ''),
      256,
    );
    if (!resolvedTarget) return null;

    const cleanId = safeString(id, 64);
    if (cleanId && seenInterceptionIds.has(cleanId)) {
      return null;
    }

    const currentMs = now();
    const safeProto = safeString(String(proto || 'TCP').toUpperCase(), 16) || 'TCP';
    const safeLocal = safeString(local, 128);
    const dedupWindowMs = type === 'direct_bypass'
      ? DIRECT_BYPASS_DEDUP_MS
      : type === 'gatekeeper'
        ? GATEKEEPER_DEDUP_MS
        : 0;
    if (dedupWindowMs > 0) {
      const key = `${type}|${safeProto}|${resolvedTarget}|${safeLocal || ''}`;
      const lastSeen = recentInterceptionKeys.get(key) || 0;
      if (currentMs - lastSeen < dedupWindowMs) {
        return null;
      }
      recentInterceptionKeys.set(key, currentMs);
      if (recentInterceptionKeys.size > 400) {
        for (const [k, ts] of recentInterceptionKeys) {
          if (currentMs - ts > DIRECT_BYPASS_DEDUP_MS * 2) recentInterceptionKeys.delete(k);
        }
      }
    }

    const defaultDetail = type === 'gatekeeper'
      ? '本地门卫拦截（环境防护未开启或 TUN 未就绪）'
      : type === 'firewall_quic'
        ? '防火墙 QUIC (UDP/443) 拦截'
        : type === 'firewall_guard'
          ? '防火墙防误连拦截'
          : `检测到绕过代理直连 ${resolvedTarget}`;
    const resolvedDetail = safeString(detail || reason, 400) || defaultDetail;
    const entry = {
      id: cleanId || randomUUID(),
      at: typeof at === 'string' && at ? at : new Date(currentMs).toISOString(),
      type,
      proto: safeProto,
      target: resolvedTarget,
      ...(safeLocal ? { local: safeLocal } : {}),
      detail: method && type === 'gatekeeper' ? `${method} · ${resolvedDetail}` : resolvedDetail,
    };

    seenInterceptionIds.add(entry.id);
    if (seenInterceptionIds.size > 1000) {
      const oldest = seenInterceptionIds.values().next().value;
      if (oldest) seenInterceptionIds.delete(oldest);
    }

    state.interceptionCounts[type] = (state.interceptionCounts[type] || 0) + 1;
    state.interceptionCounts.total = (state.interceptionCounts.total || 0) + 1;
    state.interceptions.push(entry);
    if (state.interceptions.length > MAX_INTERCEPTIONS) {
      state.interceptions = state.interceptions.slice(-MAX_INTERCEPTIONS);
    }
    state.updatedAt = entry.at;

    if (type === 'direct_bypass') {
      await recordEvent({
        at: entry.at,
        level: 'risk',
        kind: 'direct_bypass',
        title: '检测到 Claude 绕过代理直连公网',
        detail: `${entry.proto} ${entry.target} · ${entry.detail}`,
      });
    } else {
      await persistState().catch(() => {});
    }

    return entry;
  }

  async function applyContext(ctx, { isBaseline = false } = {}) {
    if (!ctx || typeof ctx !== 'object') return;
    const timestamp = isoNow();

    // 1. Exit IP & drift
    if (ctx.currentExit !== undefined) {
      const nextExit = normalizeExit(ctx.currentExit);
      if (nextExit) {
        const prevExit = state.currentExit;
        if (prevExit && (prevExit.ip !== nextExit.ip || (prevExit.countryCode && nextExit.countryCode && prevExit.countryCode !== nextExit.countryCode))) {
          state.exitChangeCount += 1;
          const countryChanged = Boolean(prevExit.countryCode && nextExit.countryCode && prevExit.countryCode !== nextExit.countryCode);
          await recordEvent({
            at: timestamp,
            level: countryChanged ? 'risk' : 'warning',
            kind: 'exit_changed',
            title: countryChanged ? '出口国家与 IP 发生切换' : '出口 IP 发生变更',
            detail: `${prevExit.ip} (${prevExit.countryCode || '?'}) -> ${nextExit.ip} (${nextExit.countryCode || '?'})`,
          });
        }
        state.currentExit = nextExit;
        recordExitTrailPoint(nextExit, timestamp);
      }
    }

    // 2. TUN state transitions
    if (ctx.tunState !== undefined) {
      const nextTun = normalizeTunState(ctx.tunState);
      const prevTun = state.tunState;
      if (prevTun === 'ready' && nextTun === 'missing') {
        if (ctx.tunPowerTransition) {
          tunPausedByPower = true;
          await recordEvent({
            at: timestamp,
            level: 'info',
            kind: 'tun_power_paused',
            title: '息屏/休眠期间虚拟网卡暂停',
            detail: '系统息屏、休眠或网络切换期间虚拟网卡暂不可用，防误连门禁已锁定，恢复后将自动重连。',
          });
        } else {
          tunPausedByPower = false;
          state.tunDropCount += 1;
          await recordEvent({
            at: timestamp,
            level: 'risk',
            kind: 'tun_dropped',
            title: '虚拟网卡路由掉线',
            detail: '检测到 TUN 虚拟网卡路由不可用，保护已暂停放行。',
          });
        }
      } else if (prevTun === 'missing' && nextTun === 'ready') {
        const wasPowerPaused = tunPausedByPower;
        tunPausedByPower = false;
        await recordEvent({
          at: timestamp,
          level: 'info',
          kind: 'tun_recovered',
          title: wasPowerPaused ? '息屏/休眠后虚拟网卡已自动恢复' : '虚拟网卡路由已恢复',
          detail: wasPowerPaused
            ? '系统唤醒后 TUN 虚拟网卡路由已重新就绪，保护已自动恢复。'
            : 'TUN 虚拟网卡路由重新进入就绪状态。',
        });
      } else if (nextTun === 'ready') {
        tunPausedByPower = false;
      }
      state.tunState = nextTun;
    }

    // 3. QUIC blocked programs
    const startMs = state.startedAt ? Date.parse(state.startedAt) : NaN;
    const inStartupGrace = startupGraceMs > 0
      && Number.isFinite(startMs)
      && (now() - startMs) < startupGraceMs;

    if (typeof ctx.guardActive === 'boolean') {
      state.guardActive = ctx.guardActive;
    }

    if (typeof ctx.quicBlockedPrograms === 'number' && Number.isFinite(ctx.quicBlockedPrograms)) {
      state.quicBlockedPrograms = Math.max(0, Math.floor(ctx.quicBlockedPrograms));
      const fullGuardBlocking = Boolean(ctx.guardActive ?? state.guardActive);
      if (state.active && !inStartupGrace && !fullGuardBlocking && state.quicBlockedPrograms === 0 && ctx.platform === 'win32' && !state.quicUnblockedLogged) {
        state.quicUnblockedLogged = true;
        await recordEvent({
          at: timestamp,
          level: 'warning',
          kind: 'quic_unblocked',
          title: 'QUIC (UDP/443) 未配置拦截规则',
          detail: '当前未检测到有效的 UDP/443 QUIC 拦截规则。',
        });
      } else if (state.quicBlockedPrograms > 0 || fullGuardBlocking) {
        state.quicUnblockedLogged = false;
      }
    }

    // 4. Timezone sync
    if (ctx.timezoneSynced === true || ctx.timezoneSynced === false || ctx.timezoneSynced === null) {
      state.timezoneSynced = ctx.timezoneSynced;
      if (ctx.timezoneSynced === false && !inStartupGrace && !state.timezoneMismatchLogged) {
        state.timezoneMismatchLogged = true;
        await recordEvent({
          at: timestamp,
          level: 'risk',
          kind: 'timezone_mismatch',
          title: '系统时区与目标出口不一致',
          detail: ctx.timezoneDetail || '检测到本机系统时区与当前出口地区不匹配。',
        });
      } else if (ctx.timezoneSynced === true) {
        state.timezoneMismatchLogged = false;
      }
    }

    // 5. Unmanaged Claude Desktop
    if (ctx.unmanagedDesktop && typeof ctx.unmanagedDesktop === 'object') {
      // Transient tasklist/PowerShell timeouts mark probeFailed=true; keep previous state instead of flapping.
      if (!ctx.unmanagedDesktop.probeFailed) {
        const detected = Boolean(ctx.unmanagedDesktop.detected);
        const hasZhCn = Boolean(ctx.unmanagedDesktop.hasZhCnLang);
        const wasActive = state.unmanagedDesktopActive;
        state.unmanagedDesktopActive = detected;
        if (detected) state.unmanagedDesktopHasZhCn = state.unmanagedDesktopHasZhCn || hasZhCn;
        if (detected && (!wasActive || isBaseline)) {
          state.unmanagedDesktopCount += 1;
          await recordEvent({
            at: timestamp,
            level: 'warning',
            kind: 'unmanaged_desktop_detected',
            title: hasZhCn ? '检测到含 --lang=zh-CN 的非受管 Claude 桌面端' : '检测到非受管 Claude 桌面端',
            detail: safeString(ctx.unmanagedDesktop.message, 320) || (hasZhCn ? '非受管进程携带 --lang=zh-CN 参数。' : '发现未使用受管数据目录的 Claude Desktop。'),
          });
        }
      }
    } else if (typeof ctx.unmanagedDesktopActive === 'boolean') {
      const wasActive = state.unmanagedDesktopActive;
      state.unmanagedDesktopActive = ctx.unmanagedDesktopActive;
      if (ctx.unmanagedDesktopActive && (!wasActive || isBaseline)) {
        state.unmanagedDesktopCount += 1;
        await recordEvent({
          at: timestamp,
          level: 'warning',
          kind: 'unmanaged_desktop_detected',
          title: '检测到非受管 Claude 桌面端',
          detail: '发现未使用受管数据目录的 Claude Desktop。',
        });
      }
    }

    // 6. Claude process concurrency (with 3-surface split when available)
    if (ctx.claudeInstances && typeof ctx.claudeInstances === 'object') {
      state.claudeInstances = {
        desktop: Math.max(0, Math.floor(Number(ctx.claudeInstances.desktop) || 0)),
        claudeCode: Math.max(0, Math.floor(Number(ctx.claudeInstances.claudeCode) || 0)),
        web: Math.max(0, Math.floor(Number(ctx.claudeInstances.web) || 0)),
      };
    }
    if (typeof ctx.claudeProcessCount === 'number' && Number.isFinite(ctx.claudeProcessCount)) {
      const count = Math.max(0, Math.floor(ctx.claudeProcessCount));
      state.claudeProcessCount = count;
      if (count > state.claudeProcessPeak) {
        state.claudeProcessPeak = count;
        state.claudePeakInstances = ctx.claudeInstances && typeof ctx.claudeInstances === 'object'
          ? { ...state.claudeInstances }
          : null;
        state.claudePeakAt = timestamp;
      }
      if (count >= HIGH_CONCURRENCY_THRESHOLD && !state.highConcurrencyLogged) {
        state.highConcurrencyLogged = true;
        const breakdownNote = ctx.claudeInstances && typeof ctx.claudeInstances === 'object'
          ? `：桌面 ${state.claudeInstances.desktop} / Code ${state.claudeInstances.claudeCode} / 网页 ${state.claudeInstances.web}`
          : '';
        await recordEvent({
          at: timestamp,
          level: 'warning',
          kind: 'high_concurrency',
          title: '检测到高并发 Claude 进程',
          detail: `当前观察到 ${count} 个并发 Claude 进程${breakdownNote}（峰值 ${state.claudeProcessPeak}）。`,
        });
      } else if (count < HIGH_CONCURRENCY_THRESHOLD) {
        state.highConcurrencyLogged = false;
      }
    }

    // 7. Distinct hashed account UUID prefixes & in-memory local identities (never persisted to disk)
    if (ctx.identities && typeof ctx.identities === 'object') {
      latestIdentities = ctx.identities;
    }
    const rawAccountHashes = Array.isArray(ctx.accountHashes)
      ? ctx.accountHashes
      : (Array.isArray(ctx.identities?.accounts)
          ? ctx.identities.accounts.map((a) => a?.accountUuid).filter(Boolean)
          : null);
    if (Array.isArray(rawAccountHashes)) {
      const beforeCount = state.seenAccountHashes.length;
      const set = new Set(state.seenAccountHashes);
      for (const item of rawAccountHashes) {
        const prefix = normalizeHashPrefix(item);
        if (prefix) set.add(prefix);
      }
      state.seenAccountHashes = [...set];
      if (state.seenAccountHashes.length > 1 && state.seenAccountHashes.length > beforeCount) {
        await recordEvent({
          at: timestamp,
          level: 'risk',
          kind: 'multi_account_fingerprint',
          title: '检测到多账号共享本机指纹',
          detail: `本机累计观察到 ${state.seenAccountHashes.length} 个不同账号标识（仅记录 8 位哈希前缀）。`,
        });
      }
    }

    // 8. Layer 2: Direct bypass sockets
    if (Array.isArray(ctx.bypassEvents)) {
      for (const ev of ctx.bypassEvents) {
        if (!ev || typeof ev !== 'object') continue;
        await recordNetworkInterception({ ...ev, type: 'direct_bypass' });
      }
    }

    // 9. Layer 3: Windows Firewall dropped packets
    if (Array.isArray(ctx.firewallDrops)) {
      for (const drop of ctx.firewallDrops) {
        if (!drop || typeof drop !== 'object') continue;
        await recordNetworkInterception(drop);
      }
    }

    // 10. Multi-NIC / proxy environment conflicts (in-memory)
    if (Array.isArray(ctx.environmentConflicts)) {
      latestConflicts = ctx.environmentConflicts;
    }

    state.updatedAt = timestamp;
    await persistState().catch(() => {});
  }

  async function sampleNow(overrideContext = null, { isBaseline = false } = {}) {
    if (sampling) return sampling;
    const sampleEpoch = sessionEpoch;
    let currentSampling;
    currentSampling = (async () => {
      await load();
      let sampled = null;
      if (typeof sampleSnapshot === 'function') {
        try {
          sampled = await sampleSnapshot();
        } catch {
          sampled = null;
        }
      }
      if (sampleEpoch !== sessionEpoch) return snapshot();
      const merged = sampled && overrideContext
        ? { ...sampled, ...overrideContext }
        : (overrideContext || sampled);
      if (merged && sampleEpoch === sessionEpoch) {
        await applyContext(merged, { isBaseline });
      }
      return snapshot();
    })().finally(() => {
      if (sampling === currentSampling) sampling = null;
    });
    sampling = currentSampling;
    return currentSampling;
  }

  async function startSession(initialContext = null) {
    const epoch = ++sessionEpoch;
    await load();
    clearInterval(timer);
    timer = null;
    if (epoch !== sessionEpoch) return snapshot();

    const startedAt = isoNow();
    const preservedAccounts = [...state.seenAccountHashes];
    seenInterceptionIds.clear();
    recentInterceptionKeys.clear();
    tunPausedByPower = false;
    state = {
      ...defaultState(),
      active: true,
      startedAt,
      protectionStartedAt: startedAt,
      stoppedAt: null,
      updatedAt: startedAt,
      seenAccountHashes: preservedAccounts,
    };

    const initialExit = normalizeExit(initialContext?.currentExit);
    if (initialExit) state.currentExit = initialExit;
    if (initialContext?.tunState) state.tunState = normalizeTunState(initialContext.tunState);

    await recordEvent({
      at: startedAt,
      level: 'info',
      kind: 'protection_started',
      title: '环境防护已启动，开始实时监测',
      detail: initialExit ? `基线出口 ${initialExit.ip} (${initialExit.countryCode || '?'})` : '已建立本轮实时监测会话。',
    });
    if (epoch !== sessionEpoch || !state.active) return snapshot();

    // Detach any old stale sampler from previous epoch so current session starts immediately.
    sampling = null;
    await sampleNow(initialContext, { isBaseline: true });
    if (epoch !== sessionEpoch || !state.active) return snapshot();

    if (intervalMs > 0 && typeof sampleSnapshot === 'function') {
      timer = setInterval(() => {
        if (!state.active) return;
        void sampleNow().catch(() => {});
      }, intervalMs);
      timer.unref?.();
    }

    return snapshot();
  }

  async function stopSession({ reason = 'manual' } = {}) {
    sessionEpoch++;
    clearInterval(timer);
    timer = null;
    sampling = null;
    await load();
    const wasActive = state.active;
    const stoppedAt = isoNow();
    state.active = false;
    state.stoppedAt = stoppedAt;
    state.updatedAt = stoppedAt;

    if (wasActive) {
      await recordEvent({
        at: stoppedAt,
        level: 'info',
        kind: 'protection_stopped',
        title: reason === 'shutdown' ? '应用退出，监测会话已归档' : '环境防护已关闭，监测已暂停',
        detail: '本次监测记录已保留，可随时生成健康检测与复盘报告。',
      });
    } else {
      await persistState().catch(() => {});
    }
    return snapshot();
  }

  async function notifyExitChanged(previousExit, nextExit) {
    await load();
    const prev = normalizeExit(previousExit) || state.currentExit;
    const next = normalizeExit(nextExit);
    if (!next) return snapshot();
    if (!prev || prev.ip !== next.ip || (prev.countryCode && next.countryCode && prev.countryCode !== next.countryCode)) {
      state.exitChangeCount += 1;
      state.currentExit = next;
      recordExitTrailPoint(next, isoNow());
      const countryChanged = Boolean(prev?.countryCode && next.countryCode && prev.countryCode !== next.countryCode);
      await recordEvent({
        level: countryChanged ? 'risk' : 'warning',
        kind: 'exit_changed',
        title: countryChanged ? '出口国家与 IP 发生切换' : '出口 IP 发生变更',
        detail: prev ? `${prev.ip} (${prev.countryCode || '?'}) -> ${next.ip} (${next.countryCode || '?'})` : `切换至 ${next.ip} (${next.countryCode || '?'})`,
      });
    }
    return snapshot();
  }

  async function notifyTunDropped(detail = '检测到虚拟网卡路由不可用，已暂停放行。') {
    await load();
    const alreadyCountedMissing = state.tunState === 'missing' && !tunPausedByPower;
    state.tunState = 'missing';
    tunPausedByPower = false;
    if (!alreadyCountedMissing) {
      state.tunDropCount += 1;
      await recordEvent({
        level: 'risk',
        kind: 'tun_dropped',
        title: '虚拟网卡路由掉线',
        detail,
      });
    }
    return snapshot();
  }

  async function notifyTunPaused(detail = '息屏/休眠期间虚拟网卡暂未就绪，防误连门禁已锁定，恢复后将自动重连。') {
    await load();
    const alreadyMissing = state.tunState === 'missing';
    state.tunState = 'missing';
    tunPausedByPower = true;
    if (!alreadyMissing) {
      await recordEvent({
        level: 'info',
        kind: 'tun_power_paused',
        title: '息屏/休眠期间虚拟网卡暂停',
        detail,
      });
    }
    return snapshot();
  }

  async function notifyTunRecovered(detail = '虚拟网卡路由已恢复，保护已自动重新开启。') {
    await load();
    const wasMissing = state.tunState === 'missing';
    const wasPowerPaused = tunPausedByPower;
    state.tunState = 'ready';
    tunPausedByPower = false;
    const lastKind = events.length ? events[events.length - 1]?.kind : null;
    if (wasMissing || lastKind !== 'tun_recovered') {
      await recordEvent({
        level: 'info',
        kind: 'tun_recovered',
        title: wasPowerPaused ? '息屏/休眠后虚拟网卡已自动恢复' : '虚拟网卡路由已恢复',
        detail,
      });
    }
    return snapshot();
  }

  async function recordCircuitBreak(evaluation = {}) {
    await load();
    const detail = evaluation?.reason || '检测到出口偏离锚点或命中中国大陆网段，已自动触发硬熔断并锁定本地防误连。';
    await recordEvent({
      level: 'risk',
      kind: 'exit_circuit_break',
      title: evaluation?.violation === 'mainland_cn' ? '出口命中大陆网段，已触发硬熔断' : '出口锚定漂移，已触发硬熔断',
      detail,
    });
    return snapshot();
  }

  async function refreshIdentities() {
    if (typeof inspectIdentities !== 'function') return latestIdentities;
    try {
      const result = await inspectIdentities();
      if (result && typeof result === 'object') {
        latestIdentities = result;
      }
    } catch {
      // Keep previous identities on transient read error
    }
    return latestIdentities;
  }

  async function resetHistory({ reason = 'manual' } = {}) {
    sessionEpoch++;
    sampling = null;
    await load();
    const wasActive = state.active;
    const preservedProtectionStartedAt = wasActive ? (state.protectionStartedAt || state.startedAt) : null;
    const preservedExit = state.currentExit ? { ...state.currentExit } : null;
    const preservedTun = state.tunState;
    const preservedGuardActive = Boolean(state.guardActive);
    const preservedQuic = state.quicBlockedPrograms;
    const preservedTz = state.timezoneSynced;
    const timestamp = isoNow();
    seenInterceptionIds.clear();
    recentInterceptionKeys.clear();
    events = [];
    latestAccountCheck = null;
    latestHistory = null;
    latestBootWake = null;
    latestDesktopExposure = null;
    latestConflicts = [];
    tunPausedByPower = false;

    state = {
      ...defaultState(),
      active: wasActive,
      startedAt: wasActive ? timestamp : null,
      protectionStartedAt: preservedProtectionStartedAt,
      stoppedAt: null,
      updatedAt: timestamp,
      currentExit: preservedExit,
      tunState: preservedTun,
      guardActive: preservedGuardActive,
      quicBlockedPrograms: preservedQuic,
      timezoneSynced: preservedTz,
    };
    if (preservedExit) recordExitTrailPoint(preservedExit, timestamp);

    const resetStateSnapshot = structuredClone(state);
    await serializePersist(async () => {
      persistedLineCount = 0;
      if (eventsFile) {
        await rm(eventsFile, { force: true }).catch(() => {});
      }
      if (stateFile) {
        await atomicWriteJson(stateFile, resetStateSnapshot);
      }
    }).catch(() => {});
    await refreshIdentities();
    await recordEvent({
      at: timestamp,
      level: 'info',
      kind: 'history_reset',
      title: reason === 'claude_reset' ? '已随 Claude 初始化同步清空旧监测记录' : '监测历史已手动清空',
      detail: '旧账号指纹哈希、历史事件与拦截计数已重置。',
    });
    return snapshot();
  }

  function snapshot() {
    const startMs = state.startedAt ? Date.parse(state.startedAt) : NaN;
    const endMs = state.active ? now() : (state.stoppedAt ? Date.parse(state.stoppedAt) : state.updatedAt ? Date.parse(state.updatedAt) : NaN);
    const durationMs = Number.isFinite(startMs) && Number.isFinite(endMs) ? Math.max(0, endMs - startMs) : 0;

    return {
      active: state.active,
      startedAt: state.startedAt,
      stoppedAt: state.stoppedAt,
      updatedAt: state.updatedAt,
      durationMs,
      currentExit: state.currentExit ? { ...state.currentExit } : null,
      exitTrail: Array.isArray(state.exitTrail) ? [...state.exitTrail].reverse() : [],
      exitChangeCount: state.exitChangeCount,
      tunDropCount: state.tunDropCount,
      tunState: state.tunState,
      guardActive: Boolean(state.guardActive),
      quicBlockedPrograms: state.quicBlockedPrograms,
      timezoneSynced: state.timezoneSynced,
      unmanagedDesktopCount: state.unmanagedDesktopCount,
      unmanagedDesktopActive: state.unmanagedDesktopActive,
      unmanagedDesktopHasZhCn: state.unmanagedDesktopHasZhCn,
      claudeProcessCount: state.claudeProcessCount,
      claudeProcessPeak: state.claudeProcessPeak,
      claudeInstances: state.claudeInstances
        ? { ...state.claudeInstances }
        : { desktop: 0, claudeCode: 0, web: 0 },
      ...(state.claudePeakInstances ? { claudePeakInstances: { ...state.claudePeakInstances } } : {}),
      ...(state.claudePeakAt ? { claudePeakAt: state.claudePeakAt } : {}),
      fingerprintAccountsSeen: Math.max(
        state.seenAccountHashes.length,
        Number(latestIdentities?.totalAccounts ?? latestIdentities?.accounts?.length ?? 0) || 0,
      ),
      warningCount: state.warningCount,
      riskCount: state.riskCount,
      interceptions: {
        counts: { ...state.interceptionCounts },
        items: state.interceptions.slice(-MAX_INTERCEPTIONS).reverse(),
      },
      environmentConflicts: [...latestConflicts],
      ...(latestIdentities ? { identities: latestIdentities } : {}),
      ...(latestHistory ? { claudeHistory: latestHistory } : {}),
      ...(latestBootWake ? { bootWake: latestBootWake } : {}),
      ...(latestAccountCheck ? { accountCheck: latestAccountCheck } : {}),
      ...(latestDesktopExposure ? { desktopExposure: latestDesktopExposure } : {}),
      recentEvents: events.slice(-RECENT_EVENT_LIMIT).reverse(),
    };
  }

  function getEvents() {
    return [...events];
  }

  async function getEventHistory() {
    await load();
    const persisted = await readEventLog();
    const byId = new Map();
    for (const event of [...persisted, ...events]) {
      if (typeof event.id === 'string' && typeof event.at === 'string') byId.set(event.id, event);
    }
    return [...byId.values()].reverse().sort((a, b) => b.at.localeCompare(a.at));
  }

  async function refreshHistory() {
    if (typeof inspectHistory !== 'function') return latestHistory;
    try {
      const next = await inspectHistory();
      if (next && typeof next === 'object') {
        latestHistory = next;
      }
    } catch {
      // Ignore transient history inspection errors
    }
    return latestHistory;
  }

  async function refreshBootWake() {
    if (typeof inspectBootWake !== 'function') return latestBootWake;
    try {
      const next = await inspectBootWake({ protectionStartedAt: state.protectionStartedAt || state.startedAt });
      if (next && typeof next === 'object') {
        latestBootWake = next;
      }
    } catch {
      // Ignore transient boot/wake inspection errors
    }
    return latestBootWake;
  }

  async function refreshDesktopExposure() {
    if (typeof inspectDesktopExposure !== 'function') return latestDesktopExposure;
    try {
      const next = await inspectDesktopExposure({
        tunState: state.tunState,
        exitCountryCode: state.currentExit?.countryCode ?? null,
      });
      if (next && typeof next === 'object') {
        latestDesktopExposure = next;
      }
    } catch {
      // Ignore transient desktop exposure inspection errors
    }
    return latestDesktopExposure;
  }

  function setAccountCheck(next) {
    latestAccountCheck = next && typeof next === 'object' ? { ...next } : null;
    return latestAccountCheck;
  }

  async function generateReport({ refresh = true } = {}) {
    if (refresh) {
      await sampleNow();
      await Promise.all([
        typeof inspectIdentities === 'function' ? refreshIdentities() : Promise.resolve(),
        typeof inspectHistory === 'function' ? refreshHistory() : Promise.resolve(),
        typeof inspectBootWake === 'function' ? refreshBootWake() : Promise.resolve(),
        typeof inspectDesktopExposure === 'function' ? refreshDesktopExposure() : Promise.resolve(),
      ]);
    }
    const snap = snapshot();
    const report = buildHealthReport(snap, getEvents());
    return { snapshot: snap, report };
  }

  return {
    load,
    startSession,
    stopSession,
    sampleNow,
    refreshIdentities,
    refreshHistory,
    setAccountCheck,
    resetHistory,
    recordEvent,
    recordNetworkInterception,
    notifyExitChanged,
    notifyTunDropped,
    notifyTunPaused,
    notifyTunRecovered,
    recordCircuitBreak,
    snapshot,
    getEvents,
    getEventHistory,
    generateReport,
  };
}
