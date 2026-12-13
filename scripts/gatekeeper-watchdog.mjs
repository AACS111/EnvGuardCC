// 独立管道看门狗进程：
// 主进程正常运行期间，stdin 管道保持打开，本进程 0% CPU 静默等待。
// 一旦主进程被任务管理器强杀或崩溃，OS 会立即关闭管道写端，本进程收到 EOF 后
// 检查备份文件是否残留；若残留则立刻还原系统代理，避免系统代理指向死端口导致断网。

import { execFileSync } from 'node:child_process';
import { readFileSync, unlinkSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { windowsSystemExecutable } from './windows-timezone.mjs';

const WIN_INET_KEY = 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings';

function registry(args, run, options = {}) {
  const settings = { windowsHide: true, timeout: 5000, ...options };
  const cmd = run === execFileSync ? windowsSystemExecutable('reg.exe') : 'reg';
  try { return run(cmd, args, settings); }
  catch (error) {
    if (error.code !== 'ETIMEDOUT') throw error;
    return run(cmd, args, settings);
  }
}

export function restoreWindowsSystemProxy(snapshot, { run = execFileSync } = {}) {
  const enable = snapshot?.proxyEnable ? '1' : '0';
  const writeEnable = () => registry(['add', WIN_INET_KEY, '/v', 'ProxyEnable', '/t', 'REG_DWORD', '/d', enable, '/f'], run);
  if (enable === '0') writeEnable();
  if (snapshot?.proxyServer) {
    registry(['add', WIN_INET_KEY, '/v', 'ProxyServer', '/t', 'REG_SZ', '/d', snapshot.proxyServer, '/f'], run);
  } else if (/^\s*ProxyServer\s+REG_SZ\s+/im.test(registry(['query', WIN_INET_KEY], run, { encoding: 'utf8' }))) {
    registry(['delete', WIN_INET_KEY, '/v', 'ProxyServer', '/f'], run);
  }
  if (enable === '1') writeEnable();
  // 通知 WinINet 立即刷新系统代理缓存，避免浏览器继续沿用旧代理
  const psScript = [
    '$sig = \'[DllImport("wininet.dll", SetLastError=true)] public static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);\';',
    '$t = Add-Type -MemberDefinition $sig -Name WinInetRefresh -Namespace EnvGuard -PassThru;',
    '[void]$t::InternetSetOption([IntPtr]::Zero, 39, [IntPtr]::Zero, 0);',
    '[void]$t::InternetSetOption([IntPtr]::Zero, 37, [IntPtr]::Zero, 0);',
  ].join(' ');
  try {
    const psCmd = run === execFileSync ? windowsSystemExecutable('WindowsPowerShell\\v1.0\\powershell.exe') : 'powershell.exe';
    run(psCmd, ['-NoProfile', '-NonInteractive', '-Command', psScript], {
      windowsHide: true,
      timeout: 8000,
    });
  } catch {
    // 刷新通知失败不阻断注册表已还原的事实
  }
}

export function restoreMacSystemProxy(snapshot, { run = execFileSync } = {}) {
  const services = Array.isArray(snapshot?.services) ? snapshot.services : [];
  for (const service of services) {
    if (!service?.name) continue;
    if (service.httpEnabled && service.httpHost && service.httpPort) {
      run('/usr/sbin/networksetup', ['-setwebproxy', service.name, service.httpHost, String(service.httpPort)], { timeout: 5000 });
      run('/usr/sbin/networksetup', ['-setwebproxystate', service.name, 'on'], { timeout: 5000 });
    } else {
      run('/usr/sbin/networksetup', ['-setwebproxystate', service.name, 'off'], { timeout: 5000 });
    }
    if (service.httpsEnabled && service.httpsHost && service.httpsPort) {
      run('/usr/sbin/networksetup', ['-setsecurewebproxy', service.name, service.httpsHost, String(service.httpsPort)], { timeout: 5000 });
      run('/usr/sbin/networksetup', ['-setsecurewebproxystate', service.name, 'on'], { timeout: 5000 });
    } else {
      run('/usr/sbin/networksetup', ['-setsecurewebproxystate', service.name, 'off'], { timeout: 5000 });
    }
  }
}

export function restoreFromBackupFile(backupFile, { platform = process.platform, run = execFileSync } = {}) {
  let raw;
  try {
    raw = readFileSync(backupFile, 'utf8');
  } catch (error) {
    if (error.code === 'ENOENT') return { restored: false, reason: 'no_backup' };
    throw error;
  }
  let backup;
  try {
    backup = JSON.parse(raw);
  } catch {
    try { unlinkSync(backupFile); } catch {}
    return { restored: false, reason: 'invalid_backup' };
  }
  if (!backup || typeof backup !== 'object' || Array.isArray(backup)
    || !backup.original || typeof backup.original !== 'object' || Array.isArray(backup.original)) {
    try { unlinkSync(backupFile); } catch {}
    return { restored: false, reason: 'invalid_backup' };
  }
  const targetPlatform = backup.platform || platform;
  let restored = true;
  if (targetPlatform === 'win32') {
    let endpoint = typeof backup.gatekeeperHostPort === 'string' && backup.gatekeeperHostPort.trim()
      ? backup.gatekeeperHostPort.trim()
      : null;
    if (!endpoint && typeof backup.gatekeeperAddress === 'string') {
      try { endpoint = new URL(backup.gatekeeperAddress).host; } catch {}
    }
    if (!endpoint) {
      try { unlinkSync(backupFile); } catch {}
      return { restored: false, reason: 'invalid_backup' };
    }
    const values = registry(['query', WIN_INET_KEY], run, { encoding: 'utf8' });
    const current = /^\s*ProxyServer\s+REG_SZ\s+([^\r\n]+)/im.exec(values)?.[1].trim();
    const enableMatch = /^\s*ProxyEnable\s+REG_DWORD\s+(0x[0-9a-f]+|\d+)\b/im.exec(values);
    const proxyEnabled = !enableMatch || Number(enableMatch[1]) !== 0;
    // A user or proxy client may already have replaced or disabled EnvGuardCC's setting.
    restored = proxyEnabled && current === endpoint;
    if (restored) restoreWindowsSystemProxy(backup.original, { run });
  } else if (targetPlatform === 'darwin') {
    restoreMacSystemProxy(backup.original, { run });
  }
  try {
    unlinkSync(backupFile);
  } catch {
    // 若已被清理则忽略
  }
  return restored ? { restored, backup } : { restored, reason: 'proxy_changed' };
}

if (path.resolve(process.argv[1] ?? '') === fileURLToPath(import.meta.url)) {
  const index = process.argv.indexOf('--backup');
  const backupFile = index >= 0 ? process.argv[index + 1] : '';
  if (!backupFile) process.exit(0);

  let finished = false;
  const onParentClosed = () => {
    if (finished) return;
    finished = true;
    try {
      restoreFromBackupFile(backupFile);
    } catch {
      // 尽最大努力恢复，不抛出未捕获异常弹窗
    }
    process.exit(0);
  };

  process.stdin.resume();
  process.stdin.once('end', onParentClosed);
  process.stdin.once('close', onParentClosed);
  process.stdin.once('error', onParentClosed);
}
