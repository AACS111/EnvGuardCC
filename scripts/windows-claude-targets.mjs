import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { access, readdir } from 'node:fs/promises';
import { homedir } from 'node:os';
import path from 'node:path';
import { windowsSystemExecutable } from './windows-timezone.mjs';

// Shared by the launcher and guard: failure to enumerate is not an empty installation.
export async function windowsClaudeTargets({ env = process.env, home = homedir(), exec = promisify(execFile), exists = access, list = readdir } = {}) {
  const script = [
    '[Console]::OutputEncoding = [System.Text.Encoding]::UTF8',
    "$ErrorActionPreference = 'Stop'",
    'if (Get-Command Get-AppxPackage -ErrorAction SilentlyContinue) { $p = @(Get-AppxPackage -Name Claude) } else { $p = @() }',
    "$rows = @($p | ForEach-Object { $exe = if ($_.InstallLocation) { Join-Path $_.InstallLocation 'app/Claude.exe' } else { '' }; @{ package = $_.PackageFamilyName; exe = if ($exe -and (Test-Path -LiteralPath $exe)) { $exe } else { '' } } })",
    '$running = @(Get-Process | Where-Object { $_.ProcessName -ieq \'claude\' } | ForEach-Object { try { $_.Path } catch { $null } } | Where-Object { $_ } | Sort-Object -Unique); foreach ($rp in $running) { $rows += @{ package = ""; exe = $rp } }',
    'ConvertTo-Json -Compress -InputObject @($rows)',
  ].join('; ');
  let rows;
  try {
    const { stdout } = await exec(windowsSystemExecutable('WindowsPowerShell\\v1.0\\powershell.exe'), ['-NoProfile', '-NonInteractive', '-Command', script], { windowsHide: true, timeout: 45000, maxBuffer: 65536 });
    const parsed = JSON.parse(stdout.trim());
    rows = Array.isArray(parsed) ? parsed : [parsed];
    if (rows.some(row => !row || typeof row !== 'object' || !('package' in row) || !('exe' in row))) throw new Error('无效的安装信息');
  } catch (error) { throw new Error(`无法识别 Claude 安装信息，请重试：${error.message}`, { cause: error }); }
  const packages = rows.map(row => row.package).filter(value => typeof value === 'string' && value);
  const programs = rows.map(row => row.exe).filter(value => typeof value === 'string' && value);
  const local = env.LOCALAPPDATA || path.join(home, 'AppData', 'Local');
  const roaming = env.APPDATA || path.join(home, 'AppData', 'Roaming');
  const candidates = [
    env.CHECKCC_DESKTOP_PATH,
    path.join(local, 'AnthropicClaude', 'Claude.exe'),
    path.join(local, 'AnthropicClaude', 'Update.exe'),
    path.join(local, 'Programs', 'Claude', 'Claude.exe'),
    path.join(local, 'Programs', 'claude-code', 'claude.exe'),
    path.join(local, 'claude-code', 'claude.exe'),
    path.join(home, '.local', 'bin', 'claude.exe'),
    path.join(home, '.claude', 'local', 'claude.exe'),
  ].filter(Boolean);
  // Squirrel installers keep each release in app-<version>; retain all installed
  // versions as guard targets, including the previous version during an update.
  const squirrel = path.join(local, 'AnthropicClaude');
  let entries = [];
  try { entries = await list(squirrel, { withFileTypes: true }); }
  catch (error) { if (error.code !== 'ENOENT') throw error; }
  const versions = entries.filter(entry => entry.isDirectory() && /^app-\d[\w.-]*$/.test(entry.name))
    .sort((a, b) => b.name.localeCompare(a.name, 'en', { numeric: true }));
  candidates.push(...versions.map(entry => path.join(squirrel, entry.name, 'Claude.exe')));
  async function collectClaudeCodeVersions(codeDir) {
    let codeVersions = [];
    try { codeVersions = await list(codeDir, { withFileTypes: true }); }
    catch (error) { if (error.code !== 'ENOENT') throw error; }
    const sortedCodeVersions = codeVersions
      .filter(entry => entry.isDirectory())
      .sort((a, b) => b.name.localeCompare(a.name, 'en', { numeric: true }));
    for (const versionEntry of sortedCodeVersions) {
      const versionDir = path.join(codeDir, versionEntry.name);
      candidates.push(path.join(versionDir, 'claude.exe'));
      let nested = [];
      try { nested = await list(versionDir, { withFileTypes: true }); }
      catch (error) { if (error.code !== 'ENOENT') throw error; }
      for (const child of nested) {
        if (child.isDirectory()) {
          candidates.push(path.join(versionDir, child.name, 'claude.exe'));
        }
      }
    }
  }
  // MSIX / Store Claude Desktop also extracts embedded Claude Code binaries under
  // %LOCALAPPDATA%\Claude-Data\<pkgDir>\claude-code\<version>\claude.exe.
  const claudeData = path.join(local, 'Claude-Data');
  let dataDirs = [];
  try { dataDirs = await list(claudeData, { withFileTypes: true }); }
  catch (error) { if (error.code !== 'ENOENT') throw error; }
  for (const pkgDir of dataDirs) {
    if (!pkgDir.isDirectory()) continue;
    await collectClaudeCodeVersions(path.join(claudeData, pkgDir.name, 'claude-code'));
  }
  await collectClaudeCodeVersions(path.join(roaming, 'Claude', 'claude-code'));
  for (const candidate of candidates) {
    try { await exists(candidate); programs.push(candidate); }
    catch (error) { if (candidate === env.CHECKCC_DESKTOP_PATH || error.code !== 'ENOENT') throw error; }
  }
  return { packages: [...new Set(packages)], programs: [...new Set(programs)] };
}
