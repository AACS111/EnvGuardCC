import { execFile } from 'node:child_process';
import { setTimeout as delay } from 'node:timers/promises';
import { promisify } from 'node:util';
import { CLAUDE_CLI_PATH_PATTERN } from './unmanaged-claude-detector.mjs';
import { windowsSystemExecutable } from './windows-timezone.mjs';

const exec = promisify(execFile);
const macDesktopPath = /^\/.*\/Claude\.app\/Contents\/(?:MacOS\/Claude|Frameworks\/Claude Helper[^/]*\.app\/Contents\/MacOS\/Claude Helper[^/]*)$/i;
const quitWindowsDesktop = String.raw`
$ErrorActionPreference = 'Stop'
$session = (Get-Process -Id $PID).SessionId
$cliPath = '${CLAUDE_CLI_PATH_PATTERN.source}'
function Get-ClaudeDesktop {
  Get-Process -Name Claude -ErrorAction SilentlyContinue | Where-Object {
    if ($_.SessionId -ne $session) { return $false }
    if (-not $_.Path -or ($_.Path -match $cliPath)) { return $false }
    $exited = $false
    try { $exited = $_.HasExited } catch { $exited = $false }
    -not $exited
  }
}
function Get-UnknownClaudeProcess {
  Get-Process -Name Claude -ErrorAction SilentlyContinue | Where-Object {
    if ($_.SessionId -ne $session) { return $false }
    $path = $null
    try { $path = $_.Path } catch { $path = $null }
    if ($path) { return $false }
    $exited = $false
    try { $exited = $_.HasExited } catch { $exited = $false }
    -not $exited
  }
}
$desktop = @(Get-ClaudeDesktop)
foreach ($item in $desktop) {
  try {
    if ($item.Path -and -not $item.HasExited) { [void]$item.CloseMainWindow() }
  } catch {}
}
if ($desktop.Count) { Start-Sleep -Milliseconds 900 }
$remaining = @(Get-ClaudeDesktop)
foreach ($item in $remaining) {
  try {
    if ($item.Path -and -not $item.HasExited) { $item.Kill() }
  } catch {}
}
if ($remaining.Count) { Start-Sleep -Milliseconds 300 }
if (@(Get-ClaudeDesktop).Count -or @(Get-UnknownClaudeProcess).Count) { exit 21 }
`;

export async function listMacClaudeDesktopPids({ run = exec, uid = process.getuid?.(), configuredPath = process.env.CHECKCC_DESKTOP_PATH } = {}) {
  const bundle = configuredPath?.match(/^(.*\.app)(?:\/|$)/i)?.[1];
  const { stdout } = await run('/bin/ps', ['-axww', '-o', 'pid=,uid=,comm='], { timeout: 2500 });
  return stdout.split(/\r?\n/).flatMap((line) => {
    const match = line.match(/^\s*(\d+)\s+(\d+)\s+(\/.*)$/);
    if (!match || Number(match[2]) !== uid) return [];
    const executable = match[3];
    const insideConfiguredBundle = bundle && (executable.startsWith(`${bundle}/Contents/MacOS/`) || executable.startsWith(`${bundle}/Contents/Frameworks/`));
    return macDesktopPath.test(executable) || insideConfiguredBundle || executable === configuredPath ? [Number(match[1])] : [];
  });
}

export async function stopClaudeDesktopProcesses({ platform = process.platform, run = exec, listMac = listMacClaudeDesktopPids, signal = process.kill, wait = delay } = {}) {
  if (platform === 'win32') {
    try {
      await run(windowsSystemExecutable('WindowsPowerShell\\v1.0\\powershell.exe'), ['-NoProfile', '-NonInteractive', '-Command', quitWindowsDesktop], { windowsHide: true, timeout: 9000 });
    } catch (error) {
      throw new Error(error.code === 21 ? '仍有 Claude 桌面进程未退出，请手动退出后重试。' : '无法确认 Claude 桌面进程已经全部关闭。', { cause: error });
    }
  } else if (platform === 'darwin') {
    const requestExit = (pids, kind) => {
      for (const pid of pids) {
        try { signal(pid, kind); }
        catch (error) { if (error.code !== 'ESRCH') throw error; }
      }
    };
    const running = await listMac();
    if (!running.length) return;
    requestExit(running, 'SIGTERM');
    await wait(900);
    const remaining = await listMac();
    if (!remaining.length) return;
    requestExit(remaining, 'SIGKILL');
    await wait(300);
    if ((await listMac()).length) throw new Error('仍有 Claude 桌面进程未退出，请手动退出后重试。');
  }
}
