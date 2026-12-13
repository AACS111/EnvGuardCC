import { execFile, spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { readWindowsFirewallDrops } from './session-monitor.mjs';

const serviceTool = fileURLToPath(new URL('../runtime/EnvGuardCCGuardService.exe', import.meta.url));
const serviceUnavailable = 'Windows 防误连系统服务未就绪';
export const SERVICE_UNAVAILABLE = `${serviceUnavailable}，请安装或修复服务。`;

const connectionDetails = {
  EGCC_CLIENT_LOW_INTEGRITY: '当前进程处于低完整性模式，请从 Windows 文件资源管理器打开已解压的 EnvGuardCC.exe。',
  EGCC_CLIENT_TOKEN: '无法核验当前 Windows 进程的权限。',
  EGCC_OPEN_SCM: '无法打开 Windows 服务管理器。',
  'EGCC_OPEN_SERVICE:1060': 'Windows 尚未注册防误连服务。',
  'EGCC_OPEN_SERVICE:5': '当前 Windows 账号无法查询防误连服务状态。',
  EGCC_QUERY_SERVICE: '无法读取防误连服务的运行状态。',
  EGCC_SERVICE_STOPPED: 'Windows 防误连服务目前已停止。',
  EGCC_SERVICE_OUTDATED: '已安装的防误连服务版本已过期，请点击「安装或修复防误连服务」更新。',
  EGCC_PIPE_ACCESS: '当前 Windows 账号无法连接防误连服务的命名管道。',
  EGCC_PIPE_TIMEOUT: '防误连服务未及时打开命名管道。',
  EGCC_PIPE_IDENTITY: '无法验证命名管道属于 Windows 防误连服务。',
};

function connectionFailure(stderr, exitCode) {
  const code = stderr.trim().split(/\r?\n/).at(-1) ?? '';
  const detail = connectionDetails[code] ?? connectionDetails[code.split(':')[0]] ??
    (exitCode === 0 ? '已连接命名管道，防误连工作进程未完成握手。' : null);
  return new Error(detail ? `${serviceUnavailable}。 ${detail}` : SERVICE_UNAVAILABLE);
}

export async function repairWindowsGuardService() {
  try {
    await promisify(execFile)(serviceTool, ['--setup'], { windowsHide: true });
  } catch (error) {
    const detail = error.stderr?.trim();
    throw new Error(error.code === 1223 ? '已取消 Windows 管理员授权。' : detail || (error.code === 'ENOENT'
      ? '当前开发环境缺少防误连服务组件，请使用 Windows 安装包或完整便携包。'
      : '无法安装或修复 Windows 防误连系统服务。'), { cause: error });
  }
}

export function createWindowsGuardServiceClient({ launch = spawn } = {}) {
  let session;

  function open() {
    const child = launch(serviceTool, ['--connect'], { windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'] });
    const lines = createInterface({ input: child.stdout });
    const pending = new Map();
    let nextId = 0;
    let closed = false;
    let stderr = '';

    function close(error = connectionFailure(stderr)) {
      if (closed) return;
      closed = true;
      if (session === connection) session = undefined;
      child.stdin.end();
      lines.close();
      child.kill();
      for (const waiter of pending.values()) {
        clearTimeout(waiter.timer);
        waiter.reject(error);
      }
      pending.clear();
    }

    function request(method, params, timeout) {
      if (closed) return Promise.reject(new Error(SERVICE_UNAVAILABLE));
      return new Promise((resolve, reject) => {
        const id = ++nextId;
        const timer = setTimeout(() => {
          pending.delete(id);
          reject(new Error(`Windows 防误连系统服务响应超时（${method}）。`));
        }, timeout);
        pending.set(id, { resolve, reject, timer });
        child.stdin.write(JSON.stringify({ id, method, params }) + '\n');
      });
    }

    const connection = { request, close, ready: null };
    child.stderr?.on('data', chunk => { stderr = (stderr + chunk).slice(-2048); });
    child.on('error', () => close());
    child.on('close', code => close(connectionFailure(stderr, code)));
    child.stdin.on('error', () => {
      if (!child.stderr) close();
    });
    lines.on('close', () => {
      if (!child.stderr) close();
    });
    lines.on('line', line => {
      let response;
      try { response = JSON.parse(line); }
      catch { close(); return; }
      const waiter = pending.get(response.id);
      if (!waiter) return;
      pending.delete(response.id);
      clearTimeout(waiter.timer);
      if (response.error) waiter.reject(new Error(response.error));
      else waiter.resolve(response.result);
    });
    connection.ready = request('health', null, 8000).then(result => {
      if (result?.version !== 1) throw new Error(SERVICE_UNAVAILABLE);
    }).catch(error => {
      close();
      throw error.message.startsWith(serviceUnavailable) ? error : new Error(SERVICE_UNAVAILABLE, { cause: error });
    });
    return connection;
  }

  return {
    async apply({ programs = [], quicPrograms = [], tunPrograms = null, ...options }) {
      const current = session ??= open();
      await current.ready;
      await current.request('apply', { ...options, programs, quicPrograms, tunPrograms }, 45000);
    },
    async syncExitLock(lockOnExit) {
      const current = session;
      if (!current) return;
      await current.ready;
      await current.request('exit-lock', { lockOnExit }, 4000);
    },
    async shutdown() {
      const current = session;
      if (!current) return;
      try { await current.ready; await current.request('detach', null, 4000); }
      catch { /* A disconnected client is cleaned up by the service. */ }
      finally { current.close(); }
    },
    async readFirewallDrops(sinceMs) {
      const current = session;
      if (current) {
        try {
          await current.ready;
          return await current.request('firewall-drops', { sinceMs }, 4000);
        } catch { /* Event logs can still be readable by the desktop user. */ }
      }
      return readWindowsFirewallDrops({ platform: 'win32', sinceMs }).catch(() => []);
    },
    hasSession: () => Boolean(session),
  };
}
