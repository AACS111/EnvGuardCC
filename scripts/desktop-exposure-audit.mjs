import { execFile } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import { homedir } from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import {
  defaultHostsPath,
  GUARD_START_MARKER,
  GUARD_END_MARKER,
} from './local-guard.mjs';
import { scanLocalProxies } from './local-proxy-discovery.mjs';
import { windowsSystemExecutable } from './windows-timezone.mjs';

const execFileAsync = promisify(execFile);

export const DEFAULT_EXPOSURE_PROXY_PORTS = Object.freeze([7890, 7891, 7897, 10808, 10809, 2080, 1080, 8080]);

// Common Windows GeoID -> ISO 3166-1 alpha-2 country codes (subset focused on high-frequency regions)
export const WINDOWS_GEOID_COUNTRY = Object.freeze({
  12: 'AU',
  39: 'CA',
  45: 'CN',
  70: 'FR',
  84: 'FR',
  94: 'DE',
  104: 'HK',
  113: 'IN',
  122: 'JP',
  134: 'KR',
  151: 'MO',
  166: 'MX',
  176: 'NL',
  183: 'NZ',
  203: 'RU',
  215: 'SG',
  217: 'ES',
  221: 'SE',
  223: 'CH',
  237: 'TW',
  242: 'GB',
  244: 'US',
});

const CLAUDE_RELATED_HOST_PATTERNS = [
  /(?:^|\.)claude\.ai$/i,
  /(?:^|\.)claude\.com$/i,
  /(?:^|\.)anthropic\.com$/i,
  /(?:^|\.)claudeusercontent\.com$/i,
  /(?:^|\.)claudemcpcontent\.com$/i,
  /(?:^|\.)challenges\.cloudflare\.com$/i,
  /(?:^|\.)stripe\.com$/i,
  /(?:^|\.)stripe\.network$/i,
];

const CN_NTP_HOST_PATTERNS = [
  /(?:^|\.)aliyun\.com$/i,
  /(?:^|\.)tencent\.com$/i,
  /(?:^|\.)ntsc\.ac\.cn$/i,
  /(?:^|\.)edu\.cn$/i,
  /(?:^|\.)cn\.pool\.ntp\.org$/i,
  /(?:^|\.)ntp\.org\.cn$/i,
  /(?:^|\.)jdcloud\.com$/i,
  /(?:^|\.)baidubce\.com$/i,
  /(?:^|\.)huaweicloud\.com$/i,
];

const MITM_CA_PATTERNS = [
  { tool: 'Charles Proxy', pattern: /\bcharles\s*proxy\b/i },
  { tool: 'Fiddler', pattern: /\b(?:do_not_trust_fiddlerroot|fiddlerroot|telerik\s+fiddler)\b/i },
  { tool: 'mitmproxy', pattern: /\bmitmproxy\b/i },
  { tool: 'Proxyman', pattern: /\bproxyman\b/i },
  { tool: 'Burp / PortSwigger', pattern: /\b(?:portswigger|burp\s*suite)\b/i },
  { tool: 'Reqable', pattern: /\breqable\b/i },
  { tool: 'Whistle', pattern: /\bwhistle\s+(?:root|ca|proxy|mitm)\b/i },
  { tool: 'HttpCanary / SunnyNet', pattern: /\b(?:httpcanary|sunnynet)\b/i },
  { tool: 'Clash / Mihomo MITM', pattern: /\b(?:clash\s*(?:mitm|root|ca)|mihomo\s*(?:mitm|root|ca))\b/i },
];

const VM_HARDWARE_PATTERN = /\b(?:vmware|virtualbox|innotek|qemu|kvm|parallels|xen|bochs|virtual\s+machine|openstack|google\s+compute\s+engine|amazon\s+ec2)\b/i;

const OFFICIAL_ANTHROPIC_HOSTS = new Set([
  'api.anthropic.com',
  'claude.ai',
  'www.claude.ai',
  'claude.com',
  'www.claude.com',
]);

const API_BASE_ENV_KEYS = ['ANTHROPIC_BASE_URL', 'ANTHROPIC_API_BASE', 'CLAUDE_API_BASE_URL'];

function safeString(value, maxLen = 200) {
  if (typeof value !== 'string') return '';
  const trimmed = value.trim();
  return trimmed.length > maxLen ? `${trimmed.slice(0, maxLen)}…` : trimmed;
}

function isLoopbackHostname(hostname) {
  const bare = String(hostname || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  return bare === 'localhost' || bare === '::1' || /^127\.\d+\.\d+\.\d+$/.test(bare);
}

/**
 * Inspect system hosts content AFTER ignoring EnvGuardCC's own managed blocks,
 * while preserving true 1-based line numbers from the original hosts file.
 * Flags custom mappings pointing to Claude / Anthropic / Stripe / Cloudflare domains.
 */
export function analyzeCustomHosts(rawContent) {
  if (typeof rawContent !== 'string' || !rawContent) {
    return { suspiciousEntries: [], totalNonCommentEntries: 0 };
  }
  const suspiciousEntries = [];
  let totalNonCommentEntries = 0;
  const lines = rawContent.split(/\r?\n/);
  let inManagedBlock = false;
  let legacyBlockTag = null;
  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i];
    const trimmed = rawLine.trim();
    if (!inManagedBlock && trimmed === GUARD_START_MARKER) {
      inManagedBlock = true;
      continue;
    }
    if (inManagedBlock && !legacyBlockTag) {
      if (trimmed === GUARD_END_MARKER) inManagedBlock = false;
      continue;
    }
    if (!inManagedBlock) {
      const legacyStart = /^# >>> EnvGuardCC fail-closed \(([\w-]+)\) >>>$/.exec(trimmed);
      if (legacyStart) {
        inManagedBlock = true;
        legacyBlockTag = legacyStart[1];
        continue;
      }
    } else if (legacyBlockTag) {
      if (trimmed === `# <<< EnvGuardCC fail-closed (${legacyBlockTag}) <<<`) {
        inManagedBlock = false;
        legacyBlockTag = null;
      }
      continue;
    }

    const clean = rawLine.replace(/#.*$/, '').trim();
    if (!clean) continue;
    const parts = clean.split(/\s+/);
    if (parts.length < 2) continue;
    const ip = parts[0];
    const hosts = parts.slice(1);
    for (const hostRaw of hosts) {
      const host = hostRaw.trim().toLowerCase().replace(/\.$/, '');
      if (!host) continue;
      if (host === 'localhost' || host === 'ip6-localhost' || host === 'ip6-loopback' || host === 'broadcasthost') {
        continue;
      }
      totalNonCommentEntries++;
      if (CLAUDE_RELATED_HOST_PATTERNS.some((re) => re.test(host))) {
        suspiciousEntries.push({
          line: i + 1,
          ip: safeString(ip, 64),
          host: safeString(host, 128),
        });
      }
    }
  }
  return { suspiciousEntries, totalNonCommentEntries };
}

function parseAndMaskApiBase(rawValue) {
  const trimmed = String(rawValue || '').trim();
  if (!trimmed) return null;
  const hasScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed);
  const candidate = hasScheme ? trimmed : `https://${trimmed}`;
  try {
    const parsed = new URL(candidate);
    if (parsed.hostname) {
      const host = parsed.hostname.toLowerCase();
      const proto = hasScheme ? parsed.protocol : 'https:';
      const hasPath = Boolean((parsed.pathname && parsed.pathname !== '/') || parsed.search || parsed.hash);
      return {
        host,
        maskedValue: `${proto}//${parsed.host}${hasPath ? '/…' : ''}`,
      };
    }
  } catch {
    // Fall through to strict sanitizing parser below (never echo credentials/path/query).
  }

  const schemeMatch = /^([a-z][a-z0-9+.-]*):\/\//i.exec(trimmed);
  const proto = schemeMatch ? `${schemeMatch[1].toLowerCase()}:` : 'https:';
  const withoutScheme = schemeMatch ? trimmed.slice(schemeMatch[0].length) : trimmed;
  const authority = withoutScheme.split(/[/?#]/, 1)[0] || '';
  const withoutCreds = authority.includes('@') ? authority.slice(authority.lastIndexOf('@') + 1) : authority;
  const hostOnlyMatch = /^(\[[0-9a-f:.]+\]|[a-z0-9.-]+)(?::\d+)?$/i.exec(withoutCreds.trim());
  if (hostOnlyMatch) {
    const host = hostOnlyMatch[1].toLowerCase();
    const hasTrailing = withoutScheme.length > authority.length;
    return {
      host,
      maskedValue: `${proto}//${host}${hasTrailing ? '/…' : ''}`,
    };
  }
  return {
    host: '[unparseable-url]',
    maskedValue: '[unparseable-url]',
  };
}

/**
 * Check for non-official ANTHROPIC_BASE_URL overrides in env, Windows registry, or ~/.claude/settings.json.
 * Ignores official Anthropic hosts and loopback (e.g. EnvGuardCC local gateway).
 * Never exposes embedded credentials, paths, or query tokens in maskedValue.
 */
export function analyzeApiBaseOverrides({ env = {}, registryEnv = {}, settingsEnv = {} } = {}) {
  const sources = [
    { name: 'process.env', map: env || {} },
    { name: 'Windows Environment', map: registryEnv || {} },
    { name: '~/.claude/settings.json', map: settingsEnv || {} },
  ];
  const seen = new Set();
  const overrides = [];

  for (const src of sources) {
    for (const key of API_BASE_ENV_KEYS) {
      const raw = src.map?.[key];
      if (typeof raw !== 'string' || !raw.trim()) continue;
      const parsed = parseAndMaskApiBase(raw);
      if (!parsed || !parsed.host) continue;
      if (OFFICIAL_ANTHROPIC_HOSTS.has(parsed.host) || isLoopbackHostname(parsed.host)) continue;
      const dedupKey = `${key}|${parsed.host}|${src.name}`;
      if (seen.has(dedupKey)) continue;
      seen.add(dedupKey);
      overrides.push({
        key,
        source: src.name,
        host: parsed.host,
        maskedValue: parsed.maskedValue,
      });
    }
  }
  return { overrides };
}

/**
 * Extract NTP hostnames from Windows W32Time NtpServer value (e.g. "ntp.aliyun.com,0x9 time.windows.com,0x8")
 * or macOS /etc/ntp.conf lines.
 */
export function extractNtpHosts(raw) {
  if (typeof raw !== 'string' || !raw.trim()) return [];
  const hosts = [];
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.replace(/#.*$/, '').trim();
    if (!trimmed) continue;
    const withoutPrefix = trimmed.replace(/^server\s+/i, '');
    for (const token of withoutPrefix.split(/\s+/)) {
      const host = token.split(',')[0].trim().toLowerCase().replace(/\.$/, '');
      if (!host || !host.includes('.') || /^0x[0-9a-f]+$/i.test(host)) continue;
      if (!hosts.includes(host)) hosts.push(host);
    }
  }
  return hosts;
}

/**
 * Evaluate OS-level region (GeoID / locale / preferred languages) and NTP server consistency against current exit.
 */
export function analyzeOsRegionAndNtp({
  geoId = null,
  geoName = null,
  systemLocale = null,
  currentCulture = null,
  userLanguages = [],
  ntpRaw = '',
  exitCountryCode = null,
} = {}) {
  const hasGeoId = geoId !== null && geoId !== undefined && String(geoId).trim() !== '' && Number.isFinite(Number(geoId));
  const numericGeoId = hasGeoId ? Number(geoId) : null;
  const countryFromGeoId = numericGeoId !== null ? (WINDOWS_GEOID_COUNTRY[numericGeoId] ?? null) : null;
  const normalizedLanguages = (Array.isArray(userLanguages) ? userLanguages : [])
    .map((item) => safeString(String(item || ''), 32))
    .filter(Boolean);
  const sysLocaleStr = safeString(systemLocale || '', 32);
  const cultureStr = safeString(currentCulture || '', 32);
  const exitCountry = typeof exitCountryCode === 'string' && exitCountryCode.trim()
    ? exitCountryCode.trim().toUpperCase()
    : null;

  // Match mainland China locale tags (zh-CN, zh_CN, zh-Hans-CN, bare zh-Hans),
  // while avoiding false positives on Singapore/US/TW/HK tags such as zh-Hans-SG or zh-Hans-US.
  const zhCnRe = /^zh(?:[-_]hans)?[-_]cn(?=$|[-_])|^zh[-_]hans$/i;
  const hasZhCnLanguage = normalizedLanguages.some((tag) => zhCnRe.test(tag));
  const hasZhCnLocale = zhCnRe.test(sysLocaleStr) || zhCnRe.test(cultureStr);
  const geoNameTrimmed = String(geoName || '').trim();
  const isCnRegion = countryFromGeoId === 'CN' || /^(?:cn|chn|china|中国)$/i.test(geoNameTrimmed);
  // Only flag an OS-vs-exit mismatch when we actually have a sampled non-CN exit country.
  const exitIsNonCn = Boolean(exitCountry && exitCountry !== 'CN');

  const regionSignals = [];
  if (isCnRegion) regionSignals.push(`系统国家/地区：${geoNameTrimmed || 'CN'}${numericGeoId !== null ? ` (GeoID=${numericGeoId})` : ''}`);
  if (sysLocaleStr && zhCnRe.test(sysLocaleStr)) regionSignals.push(`系统区域设置 (SystemLocale)：${sysLocaleStr}`);
  if (cultureStr && zhCnRe.test(cultureStr) && cultureStr.toLowerCase() !== sysLocaleStr.toLowerCase()) {
    regionSignals.push(`当前区域格式 (Culture)：${cultureStr}`);
  }
  if (hasZhCnLanguage) {
    regionSignals.push(`首选语言列表含中文：${normalizedLanguages.slice(0, 6).join(', ')}`);
  }

  const osRegionMismatch = exitIsNonCn && (isCnRegion || hasZhCnLocale || hasZhCnLanguage);

  const ntpHosts = extractNtpHosts(ntpRaw);
  const cnNtpHosts = ntpHosts.filter((host) => CN_NTP_HOST_PATTERNS.some((re) => re.test(host)));

  return {
    geoId: numericGeoId,
    geoCountry: countryFromGeoId,
    geoName: safeString(geoNameTrimmed, 64) || null,
    systemLocale: sysLocaleStr || null,
    currentCulture: cultureStr || null,
    userLanguages: normalizedLanguages.slice(0, 10),
    osRegionMismatch,
    regionSignals,
    ntpHosts,
    cnNtpHosts,
  };
}

/**
 * Filter trusted root certificate entries for known local MITM / proxy debugging CAs.
 * Explicitly avoids flagging standard OS / commercial root CAs.
 */
export function analyzeMitmRootCerts(certs) {
  const list = Array.isArray(certs) ? certs : [];
  const matches = [];
  const seen = new Set();
  for (const cert of list) {
    const subject = safeString(cert?.Subject ?? cert?.subject ?? '', 200);
    const friendly = safeString(cert?.FriendlyName ?? cert?.friendlyName ?? '', 120);
    const store = safeString(cert?.Store ?? cert?.store ?? '', 64) || 'Root';
    const combined = `${subject} ${friendly}`;
    if (!combined.trim()) continue;
    for (const rule of MITM_CA_PATTERNS) {
      if (rule.pattern.test(combined)) {
        const key = `${rule.tool}|${subject.toLowerCase()}|${store}`;
        if (seen.has(key)) break;
        seen.add(key);
        matches.push({
          tool: rule.tool,
          subject: subject || friendly,
          store,
        });
        break;
      }
    }
  }
  return { matches };
}

/**
 * Analyze RDP/SSH remote access, virtualization indicators, and Windows kernel anti-tamper flags.
 */
export function analyzeRemoteAndSecurityPosture({
  isRdpSession = false,
  sessionName = '',
  sshdRunning = false,
  manufacturer = '',
  model = '',
  systemStartOptions = '',
  secureBootEnabled = null,
} = {}) {
  const rdpDetected = Boolean(isRdpSession) || /^rdp-tcp#/i.test(String(sessionName || '').trim());
  const hwCombined = `${manufacturer || ''} ${model || ''}`.trim();
  const vmMatch = hwCombined ? VM_HARDWARE_PATTERN.exec(hwCombined) : null;
  const vmDetected = Boolean(vmMatch);
  const vmHint = vmDetected ? safeString(hwCombined, 120) : null;

  const bootOpts = String(systemStartOptions || '').toUpperCase();
  const testSigning = /\bTESTSIGNING\b/.test(bootOpts);
  const kernelDebug = /\b(?:DEBUG|KERNELDEBUG)\b/.test(bootOpts);

  return {
    rdpDetected,
    sshdRunning: Boolean(sshdRunning),
    vmDetected,
    vmHint,
    testSigning,
    kernelDebug,
    secureBootEnabled: typeof secureBootEnabled === 'boolean' ? secureBootEnabled : null,
  };
}

/**
 * Summarize loopback default proxy port listeners and redundant system proxy when TUN is ready.
 */
export function analyzeLocalProxyExposure({
  scannedProxies = [],
  tunState = 'unknown',
  systemProxyEnabled = false,
  systemProxyServer = '',
} = {}) {
  const list = Array.isArray(scannedProxies) ? scannedProxies : [];
  const addresses = [...new Set(list.map((item) => item?.address).filter(Boolean))];
  const ports = [...new Set(addresses.map((addr) => {
    try { return new URL(addr).port || addr; } catch { return addr; }
  }))];
  const hasDefaultPorts = ports.length > 0;
  const redundantSystemProxy = tunState === 'ready' && Boolean(systemProxyEnabled);
  return {
    addresses,
    ports,
    hasDefaultPorts,
    systemProxyEnabled: Boolean(systemProxyEnabled),
    systemProxyServer: safeString(systemProxyServer || '', 120) || null,
    redundantSystemProxy,
  };
}

async function defaultRun(command, args) {
  return execFileAsync(command, args, {
    windowsHide: true,
    timeout: 12000,
    maxBuffer: 1024 * 1024,
  });
}

async function readTextOptional(filePath) {
  try {
    return await readFile(filePath, 'utf8');
  } catch {
    return null;
  }
}

async function readClaudeSettingsEnv(homeDir, readText = readTextOptional) {
  const settingsPath = path.join(homeDir, '.claude', 'settings.json');
  const raw = await readText(settingsPath);
  if (!raw) return {};
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' && parsed.env && typeof parsed.env === 'object'
      ? parsed.env
      : {};
  } catch {
    return {};
  }
}

/**
 * Perform a strictly read-only, non-intrusive audit of desktop-client exposure surfaces
 * (OS region/locale/NTP, non-managed hosts & ANTHROPIC_BASE_URL, MITM root CAs,
 * default proxy ports like 7890, RDP/VM, and kernel anti-tamper flags).
 */
export async function inspectDesktopExposure({
  platform = process.platform,
  run = defaultRun,
  env = process.env,
  homeDir = homedir(),
  hostsPath = defaultHostsPath(platform, env),
  readText = readTextOptional,
  scanProxies = () => scanLocalProxies([...DEFAULT_EXPOSURE_PROXY_PORTS]),
  tunState = 'unknown',
  exitCountryCode = null,
} = {}) {
  const scannedAt = new Date().toISOString();

  const [hostsRaw, settingsEnv, scannedProxies] = await Promise.all([
    readText(hostsPath).catch(() => null),
    readClaudeSettingsEnv(homeDir, readText).catch(() => ({})),
    Promise.resolve().then(() => scanProxies()).catch(() => []),
  ]);

  const customHosts = analyzeCustomHosts(hostsRaw || '');

  let osInfo = {
    geoId: null,
    geoName: null,
    systemLocale: null,
    currentCulture: null,
    userLanguages: [],
    ntpRaw: '',
    registryEnv: {},
    certs: [],
    isRdpSession: false,
    sessionName: env?.SESSIONNAME || '',
    sshdRunning: false,
    manufacturer: '',
    model: '',
    systemStartOptions: '',
    secureBootEnabled: null,
    systemProxyEnabled: false,
    systemProxyServer: '',
  };

  const checked = {
    hosts: typeof hostsRaw === 'string',
    apiBase: true,
    osLocale: false,
    ntp: false,
    proxyPorts: true,
    mitmCerts: false,
    posture: false,
  };

  if (platform === 'win32') {
    try {
      const psScript = [
        '[Console]::OutputEncoding = [System.Text.Encoding]::UTF8',
        '$ErrorActionPreference = "SilentlyContinue"',
        '$geoReg = Get-ItemProperty "HKCU:\\Control Panel\\International\\Geo"',
        '$geoId = if ($geoReg.Nation) { [int]$geoReg.Nation } else { $null }',
        '$geoName = [string]$geoReg.Name',
        '$sysLoc = [System.Globalization.CultureInfo]::InstalledUICulture.Name',
        '$curCult = [System.Globalization.CultureInfo]::CurrentCulture.Name',
        '$langs = @((Get-ItemProperty "HKCU:\\Control Panel\\International\\User Profile").Languages | Where-Object { $_ })',
        '$ntp = (Get-ItemProperty "HKLM:\\SYSTEM\\CurrentControlSet\\Services\\W32Time\\Parameters").NtpServer',
        '$ie = Get-ItemProperty "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings"',
        '$proxyOn = ($ie.ProxyEnable -eq 1)',
        '$proxyServer = [string]$ie.ProxyServer',
        '$uEnv = Get-ItemProperty "HKCU:\\Environment"',
        '$mEnv = Get-ItemProperty "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment"',
        '$regEnv = @{}',
        'foreach ($k in @("ANTHROPIC_BASE_URL","ANTHROPIC_API_BASE","CLAUDE_API_BASE_URL")) { if ($uEnv.$k) { $regEnv[$k] = [string]$uEnv.$k } elseif ($mEnv.$k) { $regEnv[$k] = [string]$mEnv.$k } }',
        '$certs = New-Object System.Collections.ArrayList',
        'foreach ($loc in @([System.Security.Cryptography.X509Certificates.StoreLocation]::CurrentUser, [System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine)) {',
        '  try {',
        '    $st = New-Object System.Security.Cryptography.X509Certificates.X509Store([System.Security.Cryptography.X509Certificates.StoreName]::Root, $loc)',
        '    $st.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly)',
        '    foreach ($c in $st.Certificates) { [void]$certs.Add(@{ Store = "Cert:\\$loc\\Root"; Subject = [string]$c.Subject; FriendlyName = [string]$c.FriendlyName }) }',
        '    $st.Close()',
        '  } catch {}',
        '}',
        '$bios = Get-ItemProperty "HKLM:\\HARDWARE\\DESCRIPTION\\System\\BIOS"',
        '$sshd = @(Get-Process -Name sshd -ErrorAction SilentlyContinue).Count -gt 0',
        '$rdp = ($env:SESSIONNAME -match "^RDP-Tcp#")',
        '$startOpts = [string](Get-ItemProperty "HKLM:\\SYSTEM\\CurrentControlSet\\Control").SystemStartOptions',
        '$sbReg = (Get-ItemProperty "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State").UEFISecureBootEnabled',
        '$sb = if ($sbReg -eq 1) { $true } elseif ($sbReg -eq 0) { $false } else { $null }',
        'ConvertTo-Json -InputObject @{ geoId = $geoId; geoName = $geoName; systemLocale = [string]$sysLoc; currentCulture = [string]$curCult; userLanguages = $langs; ntpRaw = [string]$ntp; proxyOn = $proxyOn; proxyServer = $proxyServer; registryEnv = $regEnv; certs = @($certs); manufacturer = [string]$bios.SystemManufacturer; model = [string]$bios.SystemProductName; sshdRunning = [bool]$sshd; isRdpSession = [bool]$rdp; systemStartOptions = $startOpts; secureBootEnabled = $sb } -Compress -Depth 4',
      ].join('; ');
      const result = await run(windowsSystemExecutable('WindowsPowerShell\\v1.0\\powershell.exe'), [
        '-NoProfile',
        '-NonInteractive',
        '-Command',
        psScript,
      ]);
      const stdout = String(result?.stdout ?? result ?? '').trim();
      if (stdout) {
        const parsed = JSON.parse(stdout);
        checked.osLocale = true;
        checked.ntp = true;
        checked.mitmCerts = true;
        checked.posture = true;
        osInfo = {
          ...osInfo,
          geoId: parsed.geoId ?? null,
          geoName: parsed.geoName ?? null,
          systemLocale: parsed.systemLocale ?? null,
          currentCulture: parsed.currentCulture ?? null,
          userLanguages: Array.isArray(parsed.userLanguages) ? parsed.userLanguages : (parsed.userLanguages ? [parsed.userLanguages] : []),
          ntpRaw: typeof parsed.ntpRaw === 'string' ? parsed.ntpRaw : '',
          registryEnv: parsed.registryEnv && typeof parsed.registryEnv === 'object' ? parsed.registryEnv : {},
          certs: Array.isArray(parsed.certs)
            ? parsed.certs
            : (parsed.certs && typeof parsed.certs === 'object' ? [parsed.certs] : []),
          isRdpSession: Boolean(parsed.isRdpSession),
          sshdRunning: Boolean(parsed.sshdRunning),
          manufacturer: typeof parsed.manufacturer === 'string' ? parsed.manufacturer : '',
          model: typeof parsed.model === 'string' ? parsed.model : '',
          systemStartOptions: typeof parsed.systemStartOptions === 'string' ? parsed.systemStartOptions : '',
          secureBootEnabled: typeof parsed.secureBootEnabled === 'boolean' ? parsed.secureBootEnabled : null,
          systemProxyEnabled: Boolean(parsed.proxyOn),
          systemProxyServer: typeof parsed.proxyServer === 'string' ? parsed.proxyServer : '',
        };
      }
    } catch {
      // Non-fatal read-only inspection failure: continue with available signals
    }
  } else if (platform === 'darwin') {
    const [appleLocaleRes, appleLangsRes, ntpConfRaw] = await Promise.all([
      run('/usr/bin/defaults', ['read', '-g', 'AppleLocale']).catch(() => ({ stdout: '' })),
      run('/usr/bin/defaults', ['read', '-g', 'AppleLanguages']).catch(() => ({ stdout: '' })),
      readText('/etc/ntp.conf').catch(() => null),
    ]);
    const appleLocaleRaw = String(appleLocaleRes?.stdout ?? '').trim();
    const appleLocale = /^[A-Za-z]{2,3}(?:[_-][A-Za-z0-9]{2,8})*$/.test(appleLocaleRaw) ? appleLocaleRaw : '';
    const rawLangs = String(appleLangsRes?.stdout ?? '').trim();
    let langs = [];
    if (rawLangs.startsWith('(') && rawLangs.endsWith(')')) {
      const inner = rawLangs.slice(1, -1);
      langs = inner
        .split(',')
        .map((item) => item.trim().replace(/^"|"$/g, ''))
        .filter((tag) => /^[A-Za-z]{2,3}(?:[-_][A-Za-z0-9]{2,8})*$/.test(tag));
    }
    checked.osLocale = Boolean(appleLocale || langs.length > 0);
    checked.ntp = typeof ntpConfRaw === 'string';
    osInfo = {
      ...osInfo,
      systemLocale: appleLocale || null,
      currentCulture: appleLocale || null,
      userLanguages: langs,
      ntpRaw: ntpConfRaw || '',
    };
  }

  const osLocale = analyzeOsRegionAndNtp({
    geoId: osInfo.geoId,
    geoName: osInfo.geoName,
    systemLocale: osInfo.systemLocale,
    currentCulture: osInfo.currentCulture,
    userLanguages: osInfo.userLanguages,
    ntpRaw: osInfo.ntpRaw,
    exitCountryCode,
  });
  const apiBase = analyzeApiBaseOverrides({
    env,
    registryEnv: osInfo.registryEnv,
    settingsEnv,
  });
  const mitmCerts = analyzeMitmRootCerts(osInfo.certs);
  const posture = analyzeRemoteAndSecurityPosture({
    isRdpSession: osInfo.isRdpSession,
    sessionName: osInfo.sessionName,
    sshdRunning: osInfo.sshdRunning,
    manufacturer: osInfo.manufacturer,
    model: osInfo.model,
    systemStartOptions: osInfo.systemStartOptions,
    secureBootEnabled: osInfo.secureBootEnabled,
  });
  const proxyExposure = analyzeLocalProxyExposure({
    scannedProxies,
    tunState,
    systemProxyEnabled: osInfo.systemProxyEnabled,
    systemProxyServer: osInfo.systemProxyServer,
  });

  return {
    scannedAt,
    platform,
    checked,
    customHosts,
    apiBase,
    osLocale,
    mitmCerts,
    posture,
    proxyExposure,
  };
}
