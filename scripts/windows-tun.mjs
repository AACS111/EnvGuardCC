import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { createTunController } from './tun-controller.mjs';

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

export function createWindowsTun(options = {}) {
  return createTunController({ platformName: 'Windows', readRoutes: readWindowsTunRoutes, ...options });
}
