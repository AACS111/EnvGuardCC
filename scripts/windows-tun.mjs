import { execFile } from 'node:child_process';
import { setTimeout as delay } from 'node:timers/promises';
import { promisify } from 'node:util';

const runPowerShell = promisify(execFile);
const routeScript = String.raw`
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$adapters = Get-NetAdapter -IncludeHidden
$routes = foreach ($address in @('1.1.1.1', '208.67.222.222')) {
  $route = Find-NetRoute -RemoteIPAddress $address | Where-Object { $_.DestinationPrefix } | Select-Object -First 1
  $adapter = $adapters | Where-Object { $_.ifIndex -eq $route.InterfaceIndex } | Select-Object -First 1
  @{ name = $adapter.Name; description = $adapter.InterfaceDescription; up = $adapter.Status -eq 'Up' }
}
ConvertTo-Json -InputObject @($routes) -Compress
`;

export async function readWindowsTunRoutes({ run = runPowerShell } = {}) {
  const { stdout } = await run('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', routeScript], {
    windowsHide: true, encoding: 'utf8', timeout: 4000,
  });
  const routes = JSON.parse(stdout);
  return Array.isArray(routes) && routes.length === 2 && routes.every(route =>
    route.up === true && /\b(?:wintun|tun|mihomo|flclash|clash|sing-box)\b/i.test(`${route.name} ${route.description}`));
}

function controllerUrl(env) {
  let url;
  try { url = new URL(env.CHECKCC_MIHOMO_CONTROLLER || 'http://127.0.0.1:9090'); } catch {}
  if (!url || !['http:', 'https:'].includes(url.protocol) || !['127.0.0.1', '[::1]'].includes(url.hostname)
    || url.username || url.password || url.pathname !== '/' || url.search || url.hash) {
    throw new Error('Mihomo 控制接口必须为本机回环地址。');
  }
  return url;
}

export function createWindowsTun({ env = process.env, readRoutes = readWindowsTunRoutes, request = fetch, wait = delay } = {}) {
  let state = 'checking';
  let checking;
  const status = () => ({ state });

  function refresh() {
    if (!checking) {
      checking = Promise.resolve().then(readRoutes).then(
        ready => { state = ready ? 'ready' : 'missing'; return status(); },
        () => { state = 'error'; return status(); },
      ).finally(() => { checking = undefined; });
    }
    return checking;
  }

  async function enable() {
    if ((await refresh()).state === 'ready') return status();
    const controller = controllerUrl(env);
    const headers = env.CHECKCC_MIHOMO_SECRET ? { Authorization: `Bearer ${env.CHECKCC_MIHOMO_SECRET}` } : {};
    async function call(path, method, body) {
      let response;
      try {
        response = await request(new URL(path, controller), {
          method, headers: { ...headers, ...(body ? { 'Content-Type': 'application/json' } : {}) },
          body: body && JSON.stringify(body), signal: AbortSignal.timeout(2500), redirect: 'error',
        });
      } catch {
        throw new Error('无法连接 Mihomo 本机控制接口，请检查接口设置或在代理客户端手动开启虚拟网卡。');
      }
      if (!response.ok) throw new Error(`Mihomo 控制接口返回 HTTP ${response.status}，请检查接口密钥和代理客户端权限。`);
      return response;
    }
    const version = await (await call('/version', 'GET')).json().catch(() => null);
    if (version?.meta !== true || typeof version.version !== 'string') throw new Error('此本机接口未识别为 Mihomo，请在代理客户端手动开启虚拟网卡。');
    await call('/configs', 'PATCH', { tun: { enable: true } });
    for (let attempt = 0; attempt < 3; attempt++) {
      if ((await refresh()).state === 'ready') return status();
      if (attempt < 2) await wait(400);
    }
    throw new Error('Windows 路由仍未确认由虚拟网卡接管，请检查代理客户端的管理员权限和自动路由设置。');
  }

  return { status, refresh, enable };
}
