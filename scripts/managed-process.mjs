import { spawn } from 'node:child_process';

// Only call with a child process created and retained by this EnvGuardCC instance.
export async function stopManagedProcess(child, { platform = process.platform, killTimeoutMs = 5000, escalateMs = 3000 } = {}) {
  if (!child?.pid || child.exitCode !== null || child.signalCode !== null) return;
  await new Promise((resolve, reject) => {
    let escalateTimer;
    let killer = null;
    let settled = false;
    const stopKiller = () => {
      if (!killer) return;
      killer.removeAllListeners();
      if (killer.exitCode === null && killer.signalCode === null) {
        try { killer.kill(); } catch { /* Already exited. */ }
      }
      killer = null;
    };
    const cleanup = () => {
      clearTimeout(timer);
      clearTimeout(escalateTimer);
      stopKiller();
      child.off('exit', exited);
      child.off('error', failed);
    };
    const finish = (cb, value) => {
      if (settled) return;
      settled = true;
      cleanup();
      cb(value);
    };
    const exited = () => finish(resolve);
    const failed = error => finish(reject, error);
    const timer = setTimeout(() => failed(new Error('受控客户端未退出，临时代理配置尚未释放。')), killTimeoutMs);
    child.once('exit', exited);
    child.once('error', failed);
    const killDirect = signal => {
      if (settled) return;
      try { child.kill(signal); }
      catch (error) { failed(error); }
    };
    if (platform === 'win32') {
      try {
        killer = spawn('taskkill', ['/PID', String(child.pid), '/T', '/F'], { windowsHide: true, stdio: 'ignore' });
        killer.once('error', () => killDirect());
        killer.once('exit', code => {
          if (!settled && code !== 0 && child.exitCode === null && child.signalCode === null) killDirect();
        });
      } catch {
        killDirect();
      }
      return;
    }
    killDirect('SIGTERM');
    escalateTimer = setTimeout(() => {
      if (!settled && child.exitCode === null && child.signalCode === null) {
        try { child.kill('SIGKILL'); } catch { /* Already exited or unkillable. */ }
      }
    }, escalateMs);
  });
}
