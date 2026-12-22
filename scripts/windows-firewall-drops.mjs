// Windows 防火墙拦截日志解析器（零业务依赖）：
// 供独立特权服务进程（local-guard-worker.mjs）与会话监测（session-monitor.mjs）共用。

import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { open, stat } from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const MAX_INTERCEPTIONS = 100;

async function defaultRun(command, args) {
  return execFileAsync(command, args, {
    windowsHide: true,
    timeout: 6000,
    maxBuffer: 2 * 1024 * 1024,
  });
}

async function readBoundedTailText(filePath, maxBytes = 256 * 1024) {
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

/**
 * Layer 3: Pure parser for standard Windows Firewall pfirewall.log outbound DROP lines.
 * Only inspects metadata (timestamp, protocol, src/dst IP:port, path); never packet payloads.
 */
export function parseWindowsFirewallDrops(logText, { sinceMs = 0, limit = MAX_INTERCEPTIONS } = {}) {
  if (typeof logText !== 'string' || !logText.trim()) return [];
  const cutoff = Number.isFinite(sinceMs) && sinceMs > 0 ? sinceMs : 0;
  const maxItems = Math.max(1, Math.min(500, Number(limit) || MAX_INTERCEPTIONS));
  const seen = new Set();
  const records = [];

  for (const rawLine of logText.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const parts = line.split(/\s+/);
    if (parts.length < 9) continue;
    const [date, time, action, protocol, srcIp, dstIp, srcPort, dstPort] = parts;
    const pathField = parts[parts.length - 1];
    if (String(action).toUpperCase() !== 'DROP') continue;
    if (String(pathField).toUpperCase() !== 'SEND') continue;
    if (!/^\d{4}-\d{2}-\d{2}$/.test(date) || !/^\d{2}:\d{2}:\d{2}$/.test(time)) continue;

    const ts = Date.parse(`${date}T${time}`);
    if (!Number.isFinite(ts)) continue;
    if (cutoff > 0 && ts < cutoff) continue;

    const proto = String(protocol).toUpperCase();
    const port = Number(dstPort);
    if (!Number.isInteger(port) || port <= 0) continue;

    let type = null;
    let detail = '';
    if (proto === 'UDP' && port === 443) {
      type = 'firewall_quic';
      detail = '防火墙 QUIC (UDP/443) 拦截';
    } else if (proto === 'TCP' && (port === 443 || port === 80)) {
      type = 'firewall_guard';
      detail = '防火墙防误连拦截';
    } else {
      continue;
    }

    const dedupKey = `${date}|${time}|${type}|${proto}|${dstIp}:${port}`;
    if (seen.has(dedupKey)) continue;
    seen.add(dedupKey);

    const id = `fw-${createHash('sha256').update(`${dedupKey}|${srcIp}:${srcPort}`).digest('hex').slice(0, 12)}`;
    records.push({
      id,
      at: new Date(ts).toISOString(),
      type,
      proto,
      local: `${srcIp}:${srcPort}`,
      remote: dstIp,
      port,
      target: `${dstIp}:${port}`,
      detail,
    });
  }

  return records.slice(-maxItems);
}

let cachedFirewallLogPaths = { at: 0, paths: null };

function expandWindowsEnvVars(rawPath) {
  if (typeof rawPath !== 'string') return '';
  return rawPath.replace(/%([^%]+)%/g, (_, name) => process.env[name] || process.env[name.toUpperCase()] || `%${name}%`);
}

async function resolveWindowsFirewallLogPaths({ run = defaultRun } = {}) {
  const defaultPath = path.win32.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'LogFiles', 'Firewall', 'pfirewall.log');
  const now = Date.now();
  if (cachedFirewallLogPaths.paths && now - cachedFirewallLogPaths.at < 60_000) {
    return cachedFirewallLogPaths.paths;
  }
  const found = new Set();
  try {
    const profiles = ['DomainProfile', 'StandardProfile', 'PublicProfile'];
    for (const profile of profiles) {
      const key = `HKLM\\SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\${profile}\\Logging`;
      const result = await run('reg.exe', ['query', key, '/v', 'LogFilePath']).catch(() => null);
      const stdout = String(result?.stdout ?? result ?? '');
      const match = /LogFilePath\s+REG_(?:EXPAND_)?SZ\s+(.+)/i.exec(stdout);
      if (match?.[1]) {
        const expanded = expandWindowsEnvVars(match[1].trim());
        if (expanded) found.add(expanded);
      }
    }
  } catch {
    // fallback to default path
  }
  found.add(defaultPath);
  const paths = [...found];
  cachedFirewallLogPaths = { at: now, paths };
  return paths;
}

export async function readWindowsFirewallDrops({
  platform = process.platform,
  logPath = null,
  sinceMs = 0,
  readText = async (file) => (await readBoundedTailText(file, 256 * 1024))?.text ?? '',
  run = defaultRun,
} = {}) {
  if (platform !== 'win32') return [];
  try {
    const candidates = logPath ? [logPath] : await resolveWindowsFirewallLogPaths({ run });
    const allRecords = [];
    const seenIds = new Set();
    for (const candidate of candidates) {
      let content = '';
      try {
        content = await readText(candidate);
      } catch {
        continue;
      }
      if (typeof content !== 'string' || !content) continue;
      for (const rec of parseWindowsFirewallDrops(content, { sinceMs })) {
        if (!seenIds.has(rec.id)) {
          seenIds.add(rec.id);
          allRecords.push(rec);
        }
      }
    }
    return allRecords.slice(-MAX_INTERCEPTIONS);
  } catch {
    return [];
  }
}
