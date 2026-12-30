import { execFile } from 'node:child_process';
import { join, normalize } from 'node:path';
import { promisify } from 'node:util';
import { windowsSystemExecutable } from './windows-timezone.mjs';

const execFileAsync = promisify(execFile);

export const CLAUDE_CLI_PATH_PATTERN = /(?:^|[\\/])(?:\.claude|\.local[\\/]bin|claude-code|@anthropic-ai|node_modules[\\/]@anthropic-ai)(?:[\\/]|$)/i;
const ELECTRON_SUBPROCESS_PATTERN = /(?:^|\s)--type=/i;
const ZH_CN_LANG_PATTERN = /(?:^|\s)--lang(?:=|\s+)["']?zh(?:[-_]cn|[-_]hans)?\b/i;

function emptyResult(extra = {}) {
  return {
    detected: false,
    desktopRunning: false,
    hasZhCnLang: false,
    count: 0,
    pids: [],
    message: null,
    probeFailed: false,
    ...extra,
  };
}

function normalizePathForMatch(value) {
  return normalize(String(value || '').replace(/[\\/]+/g, '\\')).replace(/\\+$/, '').toLowerCase();
}

function getManagedProfilePrefixes(stateDir) {
  if (!stateDir || typeof stateDir !== 'string') return [];
  return [
    normalizePathForMatch(join(stateDir, 'managed-claude-desktop')),
    normalizePathForMatch(join(stateDir, 'protected-desktop')),
    normalizePathForMatch(join(stateDir, 'profiles')),
  ];
}

function extractUserDataDir(commandLine) {
  if (!commandLine || typeof commandLine !== 'string') return '';
  const quotedFlag = commandLine.match(/(?:^|\s)["']--user-data-dir=([^"']+)["'](?=\s|$)/i);
  if (quotedFlag) return quotedFlag[1] || '';
  const quoted = commandLine.match(/(?:^|\s)--user-data-dir=(?:"([^"]+)"|'([^']+)'|(\S+))/i);
  if (quoted) return (quoted[1] || quoted[2] || quoted[3] || '').replace(/^["']|["']$/g, '');
  const spaced = commandLine.match(/(?:^|\s)--user-data-dir\s+(?:"([^"]+)"|'([^']+)'|(\S+))/i);
  return spaced ? (spaced[1] || spaced[2] || spaced[3] || '') : '';
}

function isManagedUserDataDir(userDataDir, prefixes) {
  if (!userDataDir || !prefixes.length) return false;
  const normalized = normalizePathForMatch(userDataDir);
  return prefixes.some((prefix) => normalized === prefix || normalized.startsWith(`${prefix}\\`));
}

function isClaudeCodeBinary(row) {
  const exe = String(row.ExecutablePath ?? row.executablePath ?? '');
  const cmd = String(row.CommandLine ?? row.commandLine ?? '');
  return CLAUDE_CLI_PATH_PATTERN.test(exe) || CLAUDE_CLI_PATH_PATTERN.test(cmd);
}

/**
 * Inspect Windows Claude.exe process rows and distinguish unmanaged Claude Desktop instances
 * from EGCC-managed profiles, their Electron helper subprocesses, and Claude Code CLI binaries.
 *
 * @param {Array<Record<string, unknown>>} rows
 * @param {{ stateDir?: string, managedPids?: number[] }} [options]
 */
export function inspectClaudeProcesses(rows, { stateDir = '', managedPids = [] } = {}) {
  const list = Array.isArray(rows) ? rows : [];
  if (list.length === 0) return emptyResult();

  const managedPrefixes = getManagedProfilePrefixes(stateDir);
  const managedSet = new Set(
    (Array.isArray(managedPids) ? managedPids : [])
      .map((pid) => Number(pid))
      .filter((pid) => Number.isInteger(pid) && pid > 0),
  );

  const normalizedRows = list
    .map((row) => ({
      pid: Number(row?.ProcessId ?? row?.processId ?? row?.pid),
      parentPid: Number(row?.ParentProcessId ?? row?.parentProcessId ?? row?.ppid ?? 0),
      name: String(row?.Name ?? row?.name ?? ''),
      executablePath: String(row?.ExecutablePath ?? row?.executablePath ?? ''),
      commandLine: String(row?.CommandLine ?? row?.commandLine ?? ''),
      fallback: row?.Fallback === true || row?.fallback === true,
    }))
    .filter((row) => Number.isInteger(row.pid) && row.pid > 0 && row.name.toLowerCase() === 'claude.exe');

  if (normalizedRows.length === 0) return emptyResult();

  for (const row of normalizedRows) {
    const userDataDir = extractUserDataDir(row.commandLine);
    if (isManagedUserDataDir(userDataDir, managedPrefixes)) {
      managedSet.add(row.pid);
    }
  }

  // Propagate EGCC-managed identity from parent desktop process to its renderer/utility subprocesses.
  let changed = true;
  while (changed) {
    changed = false;
    for (const row of normalizedRows) {
      if (!managedSet.has(row.pid) && row.parentPid > 0 && managedSet.has(row.parentPid)) {
        managedSet.add(row.pid);
        changed = true;
      }
    }
  }

  const allDesktopRows = normalizedRows.filter((row) => !isClaudeCodeBinary(row));
  const unmanagedSubprocesses = new Set(
    allDesktopRows
      .filter((row) => !managedSet.has(row.pid) && ELECTRON_SUBPROCESS_PATTERN.test(row.commandLine))
      .map((row) => row.pid),
  );

  // Exclude child helper processes spawned by an unmanaged root desktop process in the same snapshot,
  // and avoid false-flagging fallback rows without CommandLine/ParentProcessId when a managed Desktop is active.
  const desktopRootCandidates = allDesktopRows.filter(
    (row) => !managedSet.has(row.pid)
      && !unmanagedSubprocesses.has(row.pid)
      && !(row.fallback && managedSet.size > 0),
  );
  const candidatePids = new Set(desktopRootCandidates.map((row) => row.pid));
  const unmanagedRoots = desktopRootCandidates.filter((row) => !candidatePids.has(row.parentPid));

  if (unmanagedRoots.length === 0) return { ...emptyResult(), desktopRunning: allDesktopRows.length > 0 };

  const zhCnDetected = allDesktopRows.some(
    (row) => !managedSet.has(row.pid) && ZH_CN_LANG_PATTERN.test(row.commandLine),
  );

  const pids = unmanagedRoots.map((row) => row.pid);
  const message = zhCnDetected
    ? '检测到非 EGCC 受管启动的 Claude Desktop（含中文语言参数 --lang=zh-CN），建议先退出后通过 EnvGuardCC 受管启动，以对齐出口地区与语言环境。'
    : '检测到非 EGCC 受管启动的 Claude Desktop（未使用受管数据目录），建议关闭后通过 EnvGuardCC 启动。';

  return {
    detected: true,
    desktopRunning: true,
    hasZhCnLang: zhCnDetected,
    count: unmanagedRoots.length,
    pids,
    message,
  };
}

async function defaultRun(command, args) {
  return execFileAsync(command, args, {
    windowsHide: true,
    timeout: 5000,
    maxBuffer: 1024 * 1024,
  });
}

function parseCimJson(stdout) {
  const text = String(stdout || '').trim();
  if (!text) return [];
  const parsed = JSON.parse(text);
  return Array.isArray(parsed) ? parsed : (parsed && typeof parsed === 'object' ? [parsed] : []);
}

/**
 * Lightweight read-only check on Windows for running unmanaged / --lang=zh-CN Claude Desktop instances.
 * Uses tasklist fast-path so PowerShell CIM is skipped completely when no Claude.exe process exists.
 */
export async function detectUnmanagedClaudeDesktop({
  stateDir = '',
  managedPids = [],
  platform = process.platform,
  run = defaultRun,
} = {}) {
  if (platform !== 'win32') return emptyResult();

  try {
    const quick = await run('tasklist.exe', ['/FI', 'IMAGENAME eq Claude.exe', '/NH', '/FO', 'CSV']);
    const stdout = String(quick?.stdout ?? quick ?? '');
    if (!/"claude\.exe"/i.test(stdout)) {
      return emptyResult();
    }
  } catch {
    return emptyResult({ probeFailed: true });
  }

  try {
    const script = `
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$session = (Get-Process -Id $PID).SessionId
$items = @(
  try {
    Get-CimInstance Win32_Process -Filter "Name='Claude.exe' AND SessionId=$session" -ErrorAction Stop |
      Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine
  } catch {
    Get-Process -Name Claude -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -eq $session } |
      ForEach-Object { @{ ProcessId = $_.Id; Name = 'Claude.exe'; ExecutablePath = $_.Path; Fallback = $true } }
  }
)
ConvertTo-Json -InputObject $items -Compress`;
    const result = await run(windowsSystemExecutable('WindowsPowerShell\\v1.0\\powershell.exe'), [
      '-NoProfile',
      '-NonInteractive',
      '-ExecutionPolicy',
      'Bypass',
      '-Command',
      script,
    ]);
    const rows = parseCimJson(result?.stdout ?? result);
    return { ...inspectClaudeProcesses(rows, { stateDir, managedPids }), probeFailed: false };
  } catch {
    return emptyResult({ probeFailed: true });
  }
}

/**
 * Cached and in-flight coalesced status reader so GET /protection stays fast and never piles up subprocesses.
 */
export function createUnmanagedClaudeStatusReader(read, { now = () => Date.now(), intervalMs = 4000 } = {}) {
  let cached = emptyResult();
  let cachedAt = 0;
  let pending = null;
  let revision = 0;

  return {
    peek() {
      return cached;
    },
    invalidate() {
      cachedAt = 0;
      revision++;
      pending = null;
    },
    async read({ force = false } = {}) {
      if (!force && cachedAt > 0 && now() - cachedAt < intervalMs) {
        return cached;
      }
      if (pending) return pending;
      const currentRevision = revision;
      pending = (async () => {
        try {
          const next = await read();
          const result = next && typeof next === 'object' ? next : emptyResult({ probeFailed: true });
          if (currentRevision === revision) {
            if (result.probeFailed === true) {
              // Preserve the last confirmed state on transient PowerShell/CIM timeouts so monitoring never flaps.
              cachedAt = now();
              return cachedAt > 0 && cached.detected ? cached : result;
            }
            cached = result;
            cachedAt = now();
          }
          return result;
        } catch {
          return cached;
        } finally {
          if (currentRevision === revision) pending = null;
        }
      })();
      return pending;
    },
  };
}
