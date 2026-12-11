// Windows 持久化本地防误连系统服务管理模块（EnvGuardCCGuardService）：
// 对齐 macOS timezone-service 的安全模型：
// 1. 首次或版本变更时通过单次 UAC 验证并安装到管理员只读目录（%ProgramData%\EnvGuardCC\guard-service\），
//    用户目录不可篡改服务脚本与宿主程序；
// 2. manifest.json 与服务运行态 /health 均严格绑定 appVersion（package.json 版本号）与 bundleSha256，
//    只要更新到新版本或任何受管脚本变化，强制判定 updateRequired 并要求重新获取授权，绝不复用旧版授权；
// 3. 会话令牌仅写入按当前用户 SID 授权只读的 sessions/<SID>.json，仅保留受管 hosts/防火墙固定接口。

import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFile, realpath, stat } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { windowsSystemExecutable } from './windows-timezone.mjs';

const execFileAsync = promisify(execFile);
const DEFAULT_ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

export const WINDOWS_GUARD_SERVICE_NAME = 'EnvGuardCCGuardService';
export const WINDOWS_GUARD_SERVICE_SCHEMA_VERSION = 1;
export const SERVICE_BUNDLE_FILES = Object.freeze([
  'scripts/local-guard-worker.mjs',
  'scripts/local-guard.mjs',
  'scripts/windows-guard-service.mjs',
  'scripts/windows-tun-firewall.cs',
  'scripts/windows-tun.mjs',
  'scripts/windows-timezone.mjs',
  'scripts/windows-claude-targets.mjs',
  'scripts/guard-sites.mjs',
  'scripts/session-monitor.mjs',
  'scripts/timezone-service.mjs',
  'scripts/browser-catalog.mjs',
  'src/detection/clash-override.mjs',
  'scripts/windows-guard-service-host.cs',
]);

const HOST_SOURCE_RELATIVE = 'scripts/windows-guard-service-host.cs';
const SID_PATTERN = /^S-1-\d+(?:-\d+)+$/;
const SHA256_PATTERN = /^[a-f0-9]{64}$/;

export function defaultServiceRoot(env = process.env) {
  const programData = env.ProgramData || env.ALLUSERSPROFILE || 'C:\\ProgramData';
  return path.win32.join(programData, 'EnvGuardCC', 'guard-service');
}

export async function readAppVersion(rootDir = DEFAULT_ROOT_DIR, readText = (file) => readFile(file, 'utf8')) {
  const raw = await readText(path.join(rootDir, 'package.json'));
  const pkg = JSON.parse(raw);
  const version = typeof pkg?.version === 'string' ? pkg.version.trim() : '';
  if (!version || version.length > 64 || /[\r\n\0]/.test(version)) {
    throw new Error('应用版本号无效，无法校验本地防误连服务版本。');
  }
  return version;
}

const nodeHashCache = new Map();

async function hashNodeBinary(nodePath, readBytes = (file) => readFile(file)) {
  const resolved = await realpath(nodePath).catch(() => nodePath);
  if (readBytes === readFile) {
    const info = await stat(resolved);
    const cached = nodeHashCache.get(resolved);
    if (cached && cached.size === info.size && cached.mtimeMs === info.mtimeMs) {
      return { nodeSourcePath: resolved, nodeSha256: cached.sha256 };
    }
    const sha256 = createHash('sha256').update(await readBytes(resolved)).digest('hex');
    nodeHashCache.set(resolved, { size: info.size, mtimeMs: info.mtimeMs, sha256 });
    return { nodeSourcePath: resolved, nodeSha256: sha256 };
  }
  const sha256 = createHash('sha256').update(await readBytes(resolved)).digest('hex');
  return { nodeSourcePath: resolved, nodeSha256: sha256 };
}

export async function computeServiceBundleDescriptor({
  rootDir = DEFAULT_ROOT_DIR,
  nodePath = process.execPath,
  readBytes = (file) => readFile(file),
} = {}) {
  const appVersion = await readAppVersion(rootDir, async (file) => Buffer.from(await readBytes(file)).toString('utf8'));
  const { nodeSourcePath, nodeSha256 } = await hashNodeBinary(nodePath, readBytes);
  const files = [];
  for (const relative of SERVICE_BUNDLE_FILES) {
    const sourcePath = path.join(rootDir, relative);
    const sha256 = createHash('sha256').update(await readBytes(sourcePath)).digest('hex');
    files.push({
      relative: relative.replace(/\\/g, '/'),
      sourcePath,
      sha256,
    });
  }
  const sorted = [...files]
    .sort((a, b) => a.relative.localeCompare(b.relative))
    .map((item) => ({ path: item.relative, sha256: item.sha256 }));
  const bundleSha256 = createHash('sha256')
    .update(JSON.stringify({
      schemaVersion: WINDOWS_GUARD_SERVICE_SCHEMA_VERSION,
      appVersion,
      nodeSha256,
      files: sorted,
    }))
    .digest('hex');
  return {
    schemaVersion: WINDOWS_GUARD_SERVICE_SCHEMA_VERSION,
    appVersion,
    bundleSha256,
    nodeSourcePath,
    nodeSha256,
    files,
    hostSourceRelative: HOST_SOURCE_RELATIVE,
  };
}

let cachedSid = null;

export async function readCurrentWindowsUserSid({ exec = execFileAsync, useCache = true } = {}) {
  if (useCache && exec === execFileAsync && cachedSid) return cachedSid;
  const { stdout } = await exec(
    windowsSystemExecutable('whoami.exe'),
    ['/user', '/fo', 'csv', '/nh'],
    { windowsHide: true, timeout: 8000 },
  );
  const matches = [...String(stdout ?? '').matchAll(/"(S-1-\d+(?:-\d+)+)"/g)];
  const sid = matches.at(-1)?.[1] || '';
  if (!SID_PATTERN.test(sid)) {
    throw new Error('无法读取当前 Windows 用户安全标识（SID）。');
  }
  if (exec === execFileAsync) cachedSid = sid;
  return sid;
}

function assertSafeConfigString(value, label) {
  if (typeof value !== 'string' || !value.trim() || /[\r\n\0]/.test(value)) {
    throw new Error(`无效的${label}。`);
  }
}

export function buildWindowsGuardServiceInstallScript({
  serviceRoot = defaultServiceRoot(),
  serviceName = WINDOWS_GUARD_SERVICE_NAME,
  appVersion,
  bundleSha256,
  ownerSid,
  nodeSourcePath,
  nodeSha256,
  files = [],
  hostSourceRelative = HOST_SOURCE_RELATIVE,
} = {}) {
  if (typeof appVersion !== 'string' || !appVersion.trim() || appVersion.length > 64 || /[\r\n\0]/.test(appVersion)) {
    throw new Error('无效的服务版本号。');
  }
  if (!SHA256_PATTERN.test(bundleSha256 || '') || !SHA256_PATTERN.test(nodeSha256 || '')) {
    throw new Error('无效的服务文件校验摘要。');
  }
  if (!SID_PATTERN.test(ownerSid || '')) {
    throw new Error('无效的授权用户 SID。');
  }
  if (!Array.isArray(files) || files.length === 0) {
    throw new Error('缺少服务安装文件清单。');
  }
  assertSafeConfigString(serviceRoot, '服务安装目录');
  assertSafeConfigString(serviceName, '服务名称');
  assertSafeConfigString(nodeSourcePath, 'Node 运行时路径');
  assertSafeConfigString(hostSourceRelative, '服务宿主路径');

  const manifestFiles = files.map((file) => {
    const relWin = String(file.relative).replace(/\//g, '\\');
    if (!SHA256_PATTERN.test(file.sha256 || '') || relWin.includes('..') || path.win32.isAbsolute(relWin)) {
      throw new Error(`非法服务清单项：${file.relative}`);
    }
    assertSafeConfigString(file.sourcePath, `服务源文件（${file.relative}）`);
    return {
      relativeWin: relWin,
      sourcePath: file.sourcePath,
      sha256: file.sha256.toLowerCase(),
    };
  });

  // 所有外部路径与摘要均以 UTF-8 JSON Base64 注入，彻底规避 PowerShell 单引号/弯引号/反引号语法注入。
  const payloadB64 = Buffer.from(JSON.stringify({
    schemaVersion: WINDOWS_GUARD_SERVICE_SCHEMA_VERSION,
    serviceName,
    serviceRoot,
    useDefaultRoot: serviceRoot === defaultServiceRoot(),
    appVersion,
    bundleSha256: bundleSha256.toLowerCase(),
    ownerSid,
    nodeSourcePath,
    nodeSha256: nodeSha256.toLowerCase(),
    hostSourceRelWin: String(hostSourceRelative).replace(/\//g, '\\'),
    files: manifestFiles,
  }), 'utf8').toString('base64');

  return [
    '$ErrorActionPreference = "Stop"',
    '$ProgressPreference = "SilentlyContinue"',
    '[Console]::OutputEncoding = [System.Text.Encoding]::UTF8',
    `$cfg = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${payloadB64}')) | ConvertFrom-Json`,
    '$serviceName = [string]$cfg.serviceName',
    '$serviceRoot = if ($cfg.useDefaultRoot) { Join-Path ([Environment]::GetFolderPath("CommonApplicationData")) "EnvGuardCC\\guard-service" } else { [string]$cfg.serviceRoot }',
    '$ownerSid = [string]$cfg.ownerSid',
    '$parentDir = Split-Path -Parent $serviceRoot',
    '$randSuffix = [System.IO.Path]::GetRandomFileName().Replace(".", "")',
    '$stageRoot = Join-Path $parentDir ("guard-service.stage." + $randSuffix)',
    '$backupRoot = Join-Path $parentDir ("guard-service.backup." + $randSuffix)',
    '$scExe = Join-Path ([Environment]::GetFolderPath("System")) "sc.exe"',
    '$fwRoot = Split-Path -Parent ([Environment]::GetFolderPath("System"))',
    '$cscExe = Join-Path $fwRoot "Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe"',
    'if (-not (Test-Path -LiteralPath $cscExe)) { $cscExe = Join-Path $fwRoot "Microsoft.NET\\Framework\\v4.0.30319\\csc.exe" }',
    'if (-not (Test-Path -LiteralPath $cscExe)) { throw "未找到系统 .NET 编译器 (csc.exe)，无法注册持久化防误连服务。" }',
    'function Assert-FileSha256([string]$Path, [string]$Expected) {',
    '  $sha = [System.Security.Cryptography.SHA256]::Create()',
    '  try {',
    '    $actual = ([System.BitConverter]::ToString($sha.ComputeHash([System.IO.File]::ReadAllBytes($Path))) -replace "-", "").ToLowerInvariant()',
    '  } finally { $sha.Dispose() }',
    '  if ($actual -ne $Expected.ToLowerInvariant()) { throw "服务文件完整性校验失败：$Path" }',
    '}',
    'function Test-NoReparsePoint([string]$TargetPath) {',
    '  $cur = $TargetPath',
    '  while ($cur) {',
    '    if (Test-Path -LiteralPath $cur) {',
    '      $item = Get-Item -LiteralPath $cur -Force',
    '      if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {',
    '        throw "检测到不安全的符号链接或重解析点：$cur"',
    '      }',
    '    }',
    '    $p = Split-Path -Parent $cur',
    '    if (-not $p -or $p -eq $cur) { break }',
    '    $cur = $p',
    '  }',
    '}',
    'function Set-ExactDirectoryAcl([string]$DirPath, [string[]]$SidStrings, [System.Security.AccessControl.FileSystemRights[]]$Rights) {',
    '  $acl = New-Object System.Security.AccessControl.DirectorySecurity',
    '  $adminSid = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544")',
    '  $acl.SetOwner($adminSid)',
    '  $acl.SetAccessRuleProtection($true, $false)',
    '  $inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit',
    '  $prop = [System.Security.AccessControl.PropagationFlags]::None',
    '  for ($i = 0; $i -lt $SidStrings.Length; $i++) {',
    '    $sidObj = New-Object System.Security.Principal.SecurityIdentifier($SidStrings[$i])',
    '    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($sidObj, $Rights[$i], $inherit, $prop, [System.Security.AccessControl.AccessControlType]::Allow)',
    '    $acl.AddAccessRule($rule)',
    '  }',
    '  [System.IO.Directory]::SetAccessControl($DirPath, $acl)',
    '}',
    'function Lock-ServiceTree([string]$Root) {',
    '  $full = [System.Security.AccessControl.FileSystemRights]::FullControl',
    '  $rx = [System.Security.AccessControl.FileSystemRights]::ReadAndExecute',
    '  $ro = [System.Security.AccessControl.FileSystemRights]::Read',
    '  Set-ExactDirectoryAcl $Root @("S-1-5-18", "S-1-5-32-544", "S-1-5-32-545") @($full, $full, $rx)',
    '  $rt = Join-Path $Root "runtime"',
    '  $sess = Join-Path $Root "sessions"',
    '  if (Test-Path -LiteralPath $rt) { Set-ExactDirectoryAcl $rt @("S-1-5-18", "S-1-5-32-544") @($full, $full) }',
    '  if (Test-Path -LiteralPath $sess) { Set-ExactDirectoryAcl $sess @("S-1-5-18", "S-1-5-32-544", $ownerSid) @($full, $full, $ro) }',
    '}',
    'function Invoke-ProcessExact([string]$Exe, [string]$ArgumentLine, [int[]]$AllowedExit = @(0)) {',
    '  $psi = New-Object System.Diagnostics.ProcessStartInfo',
    '  $psi.FileName = $Exe',
    '  $psi.Arguments = $ArgumentLine',
    '  $psi.UseShellExecute = $false',
    '  $psi.CreateNoWindow = $true',
    '  $psi.RedirectStandardOutput = $true',
    '  $psi.RedirectStandardError = $true',
    '  $proc = [System.Diagnostics.Process]::Start($psi)',
    '  $stdout = $proc.StandardOutput.ReadToEnd()',
    '  $stderr = $proc.StandardError.ReadToEnd()',
    '  $proc.WaitForExit()',
    '  if ($AllowedExit -notcontains $proc.ExitCode) {',
    '    throw "$Exe 执行失败（退出码 $($proc.ExitCode)）：$stderr $stdout"',
    '  }',
    '  return $stdout',
    '}',
    'function Wait-ServiceStopped([string]$Name, [int]$TimeoutSeconds = 12) {',
    '  $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)',
    '  $prevEap = $ErrorActionPreference',
    '  $ErrorActionPreference = "Continue"',
    '  try {',
    '    while ([DateTime]::UtcNow -lt $deadline) {',
    '      $q = (& $scExe query $Name 2>&1 | Out-String)',
    '      if ($LASTEXITCODE -eq 1060 -or $q -match "STOPPED") { return $true }',
    '      Start-Sleep -Milliseconds 250',
    '    }',
    '    return $false',
    '  } finally { $ErrorActionPreference = $prevEap }',
    '}',
    'function Stop-RootProcesses([string]$Root) {',
    '  try {',
    '    $prefix = ($Root.TrimEnd("\\") + "\\").ToLowerInvariant()',
    '    $procs = @(Get-CimInstance Win32_Process -Filter "Name=\'EnvGuardCCGuardService.exe\' OR Name=\'node.exe\'" -ErrorAction SilentlyContinue)',
    '    foreach ($p in $procs) {',
    '      $exe = $p.ExecutablePath',
    '      if ($exe -and $exe.ToLowerInvariant().StartsWith($prefix)) {',
    '        try { Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue } catch {}',
    '      }',
    '    }',
    '  } catch {}',
    '}',
    '$lifecycleMutex = New-Object System.Threading.Mutex($false, "Global\\EnvGuardCCGuardServiceLifecycle")',
    '$mutexHeld = $false',
    'try {',
    '  try { $mutexHeld = $lifecycleMutex.WaitOne(15000) } catch [System.Threading.AbandonedMutexException] { $mutexHeld = $true }',
    '  if (-not $mutexHeld) { throw "另一个 EnvGuardCC 实例正在更新或卸载防误连服务，请稍后重试。" }',
    '  Test-NoReparsePoint $parentDir',
    '  if (-not (Test-Path -LiteralPath $parentDir)) { New-Item -ItemType Directory -Force -Path $parentDir | Out-Null }',
    '  Test-NoReparsePoint $parentDir',
    '  $fullRight = [System.Security.AccessControl.FileSystemRights]::FullControl',
    '  $rxRight = [System.Security.AccessControl.FileSystemRights]::ReadAndExecute',
    '  Set-ExactDirectoryAcl $parentDir @("S-1-5-18", "S-1-5-32-544", "S-1-5-32-545") @($fullRight, $fullRight, $rxRight)',
    '  Test-NoReparsePoint $serviceRoot',
    '  New-Item -ItemType Directory -Force -Path $stageRoot | Out-Null',
    '  Set-ExactDirectoryAcl $stageRoot @("S-1-5-18", "S-1-5-32-544") @($fullRight, $fullRight)',
    '  $stageApp = Join-Path $stageRoot "app"',
    '  $stageRuntime = Join-Path $stageRoot "runtime"',
    '  $stageSessions = Join-Path $stageRoot "sessions"',
    '  New-Item -ItemType Directory -Force -Path $stageApp, $stageRuntime, $stageSessions | Out-Null',
    '  $nodeDst = Join-Path $stageApp "node.exe"',
    '  Copy-Item -LiteralPath ([string]$cfg.nodeSourcePath) -Destination $nodeDst -Force',
    '  Assert-FileSha256 -Path $nodeDst -Expected ([string]$cfg.nodeSha256)',
    '  foreach ($entry in $cfg.files) {',
    '    $dst = Join-Path $stageApp ([string]$entry.relativeWin)',
    '    $dstDir = Split-Path -Parent $dst',
    '    if (-not (Test-Path -LiteralPath $dstDir)) { New-Item -ItemType Directory -Force -Path $dstDir | Out-Null }',
    '    Copy-Item -LiteralPath ([string]$entry.sourcePath) -Destination $dst -Force',
    '    Assert-FileSha256 -Path $dst -Expected ([string]$entry.sha256)',
    '  }',
    '  [System.IO.File]::WriteAllText((Join-Path $stageApp "package.json"), \'{"name":"envguardcc-guard-service","type":"module"}\', (New-Object System.Text.UTF8Encoding($false)))',
    '  $stageHostCs = Join-Path $stageApp ([string]$cfg.hostSourceRelWin)',
    '  $stageExePath = Join-Path $stageRoot "EnvGuardCCGuardService.exe"',
    '  $prevEap = $ErrorActionPreference; $ErrorActionPreference = "Continue"',
    '  try { $compileOut = (& $cscExe /nologo /optimize+ /platform:anycpu /target:exe /reference:System.ServiceProcess.dll /reference:System.Web.Extensions.dll "/out:$stageExePath" $stageHostCs 2>&1 | Out-String); $compileExit = $LASTEXITCODE } finally { $ErrorActionPreference = $prevEap }',
    '  if ($compileExit -ne 0 -or -not (Test-Path -LiteralPath $stageExePath)) { throw "编译防误连系统服务失败：$compileOut" }',
    '  $shaHost = [System.Security.Cryptography.SHA256]::Create()',
    '  try { $hostSha = ([System.BitConverter]::ToString($shaHost.ComputeHash([System.IO.File]::ReadAllBytes($stageExePath))) -replace "-", "").ToLowerInvariant() } finally { $shaHost.Dispose() }',
    '  $manifestJson = ([ordered]@{',
    '    schemaVersion = [int]$cfg.schemaVersion',
    '    appVersion = [string]$cfg.appVersion',
    '    bundleSha256 = [string]$cfg.bundleSha256',
    '    nodeSha256 = [string]$cfg.nodeSha256',
    '    ownerSid = $ownerSid',
    '    hostSha256 = $hostSha',
    '    installedAt = [DateTime]::UtcNow.ToString("o")',
    '  } | ConvertTo-Json -Compress)',
    '  [System.IO.File]::WriteAllText((Join-Path $stageRoot "manifest.json"), $manifestJson, (New-Object System.Text.UTF8Encoding($false)))',
    '  Lock-ServiceTree $stageRoot',
    '  $prevEap = $ErrorActionPreference; $ErrorActionPreference = "Continue"',
    '  try { & $scExe query $serviceName | Out-Null; $serviceExists = ($LASTEXITCODE -eq 0) } finally { $ErrorActionPreference = $prevEap }',
    '  if ($serviceExists) {',
    '    $prevEap = $ErrorActionPreference; $ErrorActionPreference = "Continue"',
    '    try { & $scExe stop $serviceName | Out-Null } finally { $ErrorActionPreference = $prevEap }',
    '    if (-not (Wait-ServiceStopped $serviceName 12)) { Stop-RootProcesses $serviceRoot; Wait-ServiceStopped $serviceName 5 | Out-Null }',
    '  }',
    '  Stop-RootProcesses $serviceRoot',
    '  $movedBackup = $false',
    '  if (Test-Path -LiteralPath $serviceRoot) {',
    '    try { Move-Item -LiteralPath $serviceRoot -Destination $backupRoot -Force; $movedBackup = $true }',
    '    catch { Start-Sleep -Milliseconds 500; Stop-RootProcesses $serviceRoot; Move-Item -LiteralPath $serviceRoot -Destination $backupRoot -Force; $movedBackup = $true }',
    '  }',
    '  $serviceCreatedOrUpdated = $false',
    '  try {',
    '    Move-Item -LiteralPath $stageRoot -Destination $serviceRoot -Force',
    '    Lock-ServiceTree $serviceRoot',
    '    $installedExe = Join-Path $serviceRoot "EnvGuardCCGuardService.exe"',
    '    $escapedExe = $installedExe.Replace(\'"\', \'\\"\')',
    '    $scVerb = if ($serviceExists) { "config" } else { "create" }',
    '    $scArgs = "$scVerb `"$serviceName`" binPath= `"\\`"$escapedExe\\`"`" start= auto obj= LocalSystem DisplayName= `"EnvGuardCC Local Guard Service`""',
    '    [void](Invoke-ProcessExact $scExe $scArgs @(0))',
    '    $serviceCreatedOrUpdated = $true',
    '    [void](Invoke-ProcessExact $scExe "description `"$serviceName`" `"EnvGuardCC persistent local guard worker for hosts and Windows Firewall/WFP rules.`"" @(0))',
    '    [void](Invoke-ProcessExact $scExe "failure `"$serviceName`" reset= 86400 actions= restart/3000/restart/5000/restart/10000" @(0))',
    '    [void](Invoke-ProcessExact $scExe "start `"$serviceName`"" @(0, 1056))',
    '    $expectedSessionFile = Join-Path (Join-Path $serviceRoot "sessions") ($ownerSid + ".json")',
    '    $readyDeadline = [DateTime]::UtcNow.AddSeconds(8)',
    '    $sessionReady = $false',
    '    while ([DateTime]::UtcNow -lt $readyDeadline) {',
    '      if (Test-Path -LiteralPath $expectedSessionFile) { $sessionReady = $true; break }',
    '      Start-Sleep -Milliseconds 200',
    '    }',
    '    if (-not $sessionReady) { throw "持久化防误连服务启动后未生成工作会话文件，已回滚旧版本。" }',
    '    if ($movedBackup -and (Test-Path -LiteralPath $backupRoot)) { Remove-Item -LiteralPath $backupRoot -Recurse -Force -ErrorAction SilentlyContinue }',
    '  } catch {',
    '    $prevRollbackEap = $ErrorActionPreference; $ErrorActionPreference = "Continue"',
    '    try {',
    '      if ($serviceCreatedOrUpdated) {',
    '        & $scExe stop $serviceName | Out-Null',
    '        Wait-ServiceStopped $serviceName 6 | Out-Null',
    '      }',
    '      Stop-RootProcesses $serviceRoot',
    '      if (-not $serviceExists -and $serviceCreatedOrUpdated) {',
    '        & $scExe delete $serviceName | Out-Null',
    '      }',
    '      if (Test-Path -LiteralPath $serviceRoot) { Remove-Item -LiteralPath $serviceRoot -Recurse -Force -ErrorAction SilentlyContinue }',
    '      if ($movedBackup -and (Test-Path -LiteralPath $backupRoot)) {',
    '        Move-Item -LiteralPath $backupRoot -Destination $serviceRoot -Force',
    '        if ($serviceExists) { [void](Invoke-ProcessExact $scExe "start `"$serviceName`"" @(0, 1056)) }',
    '      }',
    '    } catch {} finally { $ErrorActionPreference = $prevRollbackEap }',
    '    throw',
    '  }',
    '} finally {',
    '  if (Test-Path -LiteralPath $stageRoot) { Remove-Item -LiteralPath $stageRoot -Recurse -Force -ErrorAction SilentlyContinue }',
    '  if ($mutexHeld) { try { $lifecycleMutex.ReleaseMutex() } catch {} }',
    '  $lifecycleMutex.Dispose()',
    '}',
  ].join('\r\n');
}

export function buildWindowsGuardServiceUninstallScript({
  serviceRoot = defaultServiceRoot(),
  serviceName = WINDOWS_GUARD_SERVICE_NAME,
} = {}) {
  assertSafeConfigString(serviceRoot, '服务安装目录');
  assertSafeConfigString(serviceName, '服务名称');
  const payloadB64 = Buffer.from(JSON.stringify({
    serviceName,
    serviceRoot,
    useDefaultRoot: serviceRoot === defaultServiceRoot(),
  }), 'utf8').toString('base64');

  return [
    '$ErrorActionPreference = "Stop"',
    '$ProgressPreference = "SilentlyContinue"',
    '[Console]::OutputEncoding = [System.Text.Encoding]::UTF8',
    `$cfg = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${payloadB64}')) | ConvertFrom-Json`,
    '$serviceName = [string]$cfg.serviceName',
    '$serviceRoot = if ($cfg.useDefaultRoot) { Join-Path ([Environment]::GetFolderPath("CommonApplicationData")) "EnvGuardCC\\guard-service" } else { [string]$cfg.serviceRoot }',
    '$scExe = Join-Path ([Environment]::GetFolderPath("System")) "sc.exe"',
    '$lifecycleMutex = New-Object System.Threading.Mutex($false, "Global\\EnvGuardCCGuardServiceLifecycle")',
    '$mutexHeld = $false',
    'try {',
    '  try { $mutexHeld = $lifecycleMutex.WaitOne(15000) } catch [System.Threading.AbandonedMutexException] { $mutexHeld = $true }',
    '  if (-not $mutexHeld) { throw "另一个 EnvGuardCC 实例正在更新或卸载防误连服务，请稍后重试。" }',
    '  $prevEap = $ErrorActionPreference; $ErrorActionPreference = "Continue"',
    '  try {',
    '    & $scExe query $serviceName | Out-Null',
    '    if ($LASTEXITCODE -eq 0) {',
    '      & $scExe stop $serviceName | Out-Null',
    '      $deadline = [DateTime]::UtcNow.AddSeconds(10)',
    '      while ([DateTime]::UtcNow -lt $deadline) {',
    '        $q = (& $scExe query $serviceName 2>&1 | Out-String)',
    '        if ($q -match "STOPPED") { break }',
    '        Start-Sleep -Milliseconds 250',
    '      }',
    '      & $scExe delete $serviceName | Out-Null',
    '      if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 1060 -and $LASTEXITCODE -ne 1072) { throw "卸载系统服务失败（退出码 $LASTEXITCODE）" }',
    '    }',
    '  } finally { $ErrorActionPreference = $prevEap }',
    '  try {',
    '    $prefix = ($serviceRoot.TrimEnd("\\") + "\\").ToLowerInvariant()',
    '    $procs = @(Get-CimInstance Win32_Process -Filter "Name=\'EnvGuardCCGuardService.exe\' OR Name=\'node.exe\'" -ErrorAction SilentlyContinue)',
    '    foreach ($p in $procs) {',
    '      $exe = $p.ExecutablePath',
    '      if ($exe -and $exe.ToLowerInvariant().StartsWith($prefix)) {',
    '        try { Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue } catch {}',
    '      }',
    '    }',
    '  } catch {}',
    '  if (Test-Path -LiteralPath $serviceRoot) {',
    '    Start-Sleep -Milliseconds 250',
    '    Remove-Item -LiteralPath $serviceRoot -Recurse -Force -ErrorAction SilentlyContinue',
    '  }',
    '} finally {',
    '  if ($mutexHeld) { try { $lifecycleMutex.ReleaseMutex() } catch {} }',
    '  $lifecycleMutex.Dispose()',
    '}',
  ].join('\r\n');
}

function defaultLoopbackPing({ requestImpl, port, token, timeoutMs = 1500 }) {
  return requestImpl({
    port,
    method: 'GET',
    urlPath: '/health',
    headers: { 'X-EnvGuard-Worker-Token': token },
    timeoutMs,
  });
}

export function createWindowsGuardServiceClient({
  platform = process.platform,
  rootDir = DEFAULT_ROOT_DIR,
  nodePath = process.execPath,
  serviceRoot = defaultServiceRoot(),
  serviceName = WINDOWS_GUARD_SERVICE_NAME,
  exec = execFileAsync,
  requestImpl = null,
  readUserSid = () => readCurrentWindowsUserSid({ exec }),
  readText = (file) => readFile(file, 'utf8'),
  readBytes = (file) => readFile(file),
  runElevatedScript = null,
} = {}) {
  let lifecycleQueue = Promise.resolve();
  let installingPromise = null;
  let uninstallingPromise = null;
  const runLifecycle = (task) => {
    const next = lifecycleQueue.then(task, task);
    lifecycleQueue = next.catch(() => {});
    return next;
  };

  async function doRequest(options) {
    if (requestImpl) return requestImpl(options);
    const { loopbackRequest } = await import('./local-guard.mjs');
    return loopbackRequest(options);
  }

  async function executeElevated(script, actionLabel, timeoutMessage) {
    if (runElevatedScript) return runElevatedScript(script, { actionLabel, timeoutMessage });
    const { runWindowsElevatedScript } = await import('./local-guard.mjs');
    return runWindowsElevatedScript(script, { exec, actionLabel, timeoutMessage });
  }

  async function queryScmState() {
    try {
      const { stdout } = await exec(
        windowsSystemExecutable('sc.exe'),
        ['query', serviceName],
        { windowsHide: true, timeout: 4000 },
      );
      const text = String(stdout ?? '');
      return {
        exists: true,
        running: /STATE\s*:\s*4\s+RUNNING/i.test(text),
      };
    } catch (error) {
      const msg = `${error?.stdout || ''}\n${error?.stderr || ''}\n${error?.message || ''}`;
      if (error?.code === 1060 || /1060|does not exist|指定的服务未安装/i.test(msg)) {
        return { exists: false, running: false };
      }
      return { exists: null, running: false };
    }
  }

  async function inspectManifestAndSession() {
    if (platform !== 'win32') {
      return {
        status: {
          supported: false,
          state: 'unsupported',
          installedVersion: null,
          currentVersion: null,
          bundleMatches: false,
          serviceRunning: false,
          detail: '仅 Windows 平台支持持久化防误连系统服务。',
        },
        session: null,
      };
    }

    const descriptor = await computeServiceBundleDescriptor({ rootDir, nodePath, readBytes });
    const manifestPath = path.win32.join(serviceRoot, 'manifest.json');
    let manifest = null;
    try {
      manifest = JSON.parse(await readText(manifestPath));
    } catch (error) {
      if (error?.code !== 'ENOENT') {
        return {
          status: {
            supported: true,
            state: 'updateRequired',
            installedVersion: null,
            currentVersion: descriptor.appVersion,
            bundleMatches: false,
            serviceRunning: false,
            detail: `持久化防误连服务清单无法读取或已损坏，需重新授权安装（${descriptor.appVersion}）。`,
          },
          session: null,
        };
      }
    }

    if (!manifest) {
      const scm = await queryScmState();
      if (scm.exists === true) {
        return {
          status: {
            supported: true,
            state: 'updateRequired',
            installedVersion: null,
            currentVersion: descriptor.appVersion,
            bundleMatches: false,
            serviceRunning: scm.running,
            detail: `检测到未绑定当前版本（${descriptor.appVersion}）的旧服务，需重新授权升级。`,
          },
          session: null,
        };
      }
      return {
        status: {
          supported: true,
          state: 'notInstalled',
          installedVersion: null,
          currentVersion: descriptor.appVersion,
          bundleMatches: false,
          serviceRunning: false,
          detail: '尚未安装持久化防误连系统服务；授权安装一次即可免去每次开启/重启重复 UAC 弹窗。',
        },
        session: null,
      };
    }

    const installedVersion = typeof manifest.appVersion === 'string' ? manifest.appVersion : null;
    const ownerSid = await readUserSid().catch(() => null);
    if (!ownerSid) {
      return {
        status: {
          supported: true,
          state: 'unavailable',
          installedVersion,
          currentVersion: descriptor.appVersion,
          bundleMatches: false,
          serviceRunning: false,
          detail: '无法读取当前 Windows 用户 SID，暂无法校验持久化服务归属。',
        },
        session: null,
      };
    }
    const versionMatches = installedVersion === descriptor.appVersion;
    const schemaMatches = manifest.schemaVersion === WINDOWS_GUARD_SERVICE_SCHEMA_VERSION;
    const bundleMatches = Boolean(versionMatches && schemaMatches && manifest.bundleSha256 === descriptor.bundleSha256);
    const ownerMatches = manifest.ownerSid === ownerSid;

    if (!bundleMatches || !ownerMatches) {
      const scm = await queryScmState();
      const reason = !versionMatches
        ? `检测到应用已更新（已授权版本 ${installedVersion || '未知'} → 当前版本 ${descriptor.appVersion}），为确保权限范围与新版一致，需要重新授权更新服务。`
        : !ownerMatches
          ? '当前 Windows 账户与已授权安装账户不一致，需重新授权安装。'
          : `检测到防误连组件已变更（${descriptor.appVersion}），需要重新授权更新服务。`;
      return {
        status: {
          supported: true,
          state: 'updateRequired',
          installedVersion,
          currentVersion: descriptor.appVersion,
          bundleMatches: false,
          serviceRunning: scm.running,
          detail: reason,
        },
        session: null,
      };
    }

    const sessionPath = path.win32.join(serviceRoot, 'sessions', `${ownerSid}.json`);
    let sessionInfo = null;
    try {
      sessionInfo = JSON.parse(await readText(sessionPath));
    } catch {
      sessionInfo = null;
    }

    if (
      !sessionInfo
      || !Number.isInteger(sessionInfo.port)
      || sessionInfo.port <= 0
      || typeof sessionInfo.token !== 'string'
      || !SHA256_PATTERN.test(sessionInfo.token)
      || sessionInfo.appVersion !== descriptor.appVersion
      || sessionInfo.bundleSha256 !== descriptor.bundleSha256
      || (sessionInfo.ownerSid && sessionInfo.ownerSid !== ownerSid)
    ) {
      const scm = await queryScmState();
      return {
        status: {
          supported: true,
          state: 'unavailable',
          installedVersion,
          currentVersion: descriptor.appVersion,
          bundleMatches: true,
          serviceRunning: scm.running,
          detail: scm.running
            ? '持久化防误连服务正在初始化会话通道，请稍候重试。'
            : '持久化防误连服务当前未运行，可尝试重新授权修复。',
        },
        session: null,
      };
    }

    for (let attempt = 0; attempt < 2; attempt += 1) {
      try {
        const res = await defaultLoopbackPing({
          requestImpl: doRequest,
          port: sessionInfo.port,
          token: sessionInfo.token,
          timeoutMs: 2000,
        });
        const health = res?.json;
        const runtimeVersionMatches = health?.appVersion === descriptor.appVersion;
        const runtimeBundleMatches = health?.bundleSha256 === descriptor.bundleSha256;
        const runtimeOwnerMatches = health?.ownerSid === ownerSid;
        if (
          res?.ok
          && health?.ok === true
          && health?.service === true
          && runtimeVersionMatches
          && runtimeBundleMatches
          && runtimeOwnerMatches
        ) {
          return {
            status: {
              supported: true,
              state: 'ready',
              installedVersion,
              currentVersion: descriptor.appVersion,
              bundleMatches: true,
              serviceRunning: true,
              detail: `持久化防误连服务已就绪（v${descriptor.appVersion}），开关保护与重启后无需重复 UAC 授权。`,
            },
            session: {
              port: sessionInfo.port,
              pid: sessionInfo.pid ?? health.pid,
              token: sessionInfo.token,
              appVersion: descriptor.appVersion,
              bundleSha256: descriptor.bundleSha256,
              ownerSid,
              service: true,
            },
          };
        }
        if (
          res?.ok
          && (!runtimeVersionMatches || !runtimeBundleMatches || !runtimeOwnerMatches)
        ) {
          return {
            status: {
              supported: true,
              state: 'updateRequired',
              installedVersion: typeof health?.appVersion === 'string' ? health.appVersion : installedVersion,
              currentVersion: descriptor.appVersion,
              bundleMatches: false,
              serviceRunning: true,
              detail: !runtimeOwnerMatches
                ? '运行中的持久化服务所属账户与当前用户不一致，需重新授权更新。'
                : `运行中的服务版本（${health?.appVersion || '旧版'}）与当前版本（${descriptor.appVersion}）不一致，需重新授权更新。`,
            },
            session: null,
          };
        }
      } catch {
        // 瞬时超时/连接重试一次
      }
      if (attempt === 0) await new Promise((resolve) => setTimeout(resolve, 150));
    }

    const scm = await queryScmState();
    return {
      status: {
        supported: true,
        state: 'unavailable',
        installedVersion,
        currentVersion: descriptor.appVersion,
        bundleMatches: true,
        serviceRunning: scm.running,
        detail: '持久化防误连服务暂不可达，必要时可重新授权安装或退回本次会话提权。',
      },
      session: null,
    };
  }

  async function status() {
    const { status: report } = await inspectManifestAndSession();
    return report;
  }

  async function connectIfReady() {
    const { status: report, session } = await inspectManifestAndSession();
    return { status: report, session: report.state === 'ready' ? session : null };
  }

  async function install() {
    if (platform !== 'win32') {
      throw new Error('仅 Windows 平台支持安装持久化防误连系统服务。');
    }
    if (installingPromise) return installingPromise;
    installingPromise = runLifecycle(async () => {
      const descriptor = await computeServiceBundleDescriptor({ rootDir, nodePath, readBytes });
      const ownerSid = await readUserSid();
      const script = buildWindowsGuardServiceInstallScript({
        serviceRoot,
        serviceName,
        appVersion: descriptor.appVersion,
        bundleSha256: descriptor.bundleSha256,
        ownerSid,
        nodeSourcePath: descriptor.nodeSourcePath,
        nodeSha256: descriptor.nodeSha256,
        files: descriptor.files,
        hostSourceRelative: descriptor.hostSourceRelative,
      });
      await executeElevated(
        script,
        '安装或更新持久化防误连系统服务',
        '等待管理员授权或服务安装超时，本地防误连持久化服务尚未启用。',
      );
      const deadline = Date.now() + 20000;
      let latest = null;
      while (Date.now() < deadline) {
        latest = await connectIfReady();
        if (latest.session) return latest.status;
        await new Promise((resolve) => setTimeout(resolve, 250));
      }
      throw new Error(latest?.status?.detail || '持久化防误连服务已安装，但未在 20 秒内完成就绪验证。');
    }).finally(() => {
      installingPromise = null;
    });
    return installingPromise;
  }

  async function uninstall() {
    if (platform !== 'win32') {
      return status();
    }
    if (uninstallingPromise) return uninstallingPromise;
    uninstallingPromise = runLifecycle(async () => {
      const script = buildWindowsGuardServiceUninstallScript({ serviceRoot, serviceName });
      await executeElevated(
        script,
        '卸载持久化防误连系统服务',
        '等待管理员授权或卸载服务超时，请重试。',
      );
      return status();
    }).finally(() => {
      uninstallingPromise = null;
    });
    return uninstallingPromise;
  }

  return {
    status,
    connectIfReady,
    install,
    uninstall,
  };
}
