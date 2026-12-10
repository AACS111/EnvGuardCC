import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { createTunController } from './tun-controller.mjs';

const runCommand = promisify(execFile);
const routeTargets = ['1.1.1.1', '208.67.222.222'];

// Inspect the selected routes, not just the presence of utun interfaces: macOS
// creates idle utun devices for system services even when no VPN carries traffic.
export async function readMacTunRoutes({ run = runCommand } = {}) {
  const interfaces = new Set();
  for (const target of routeTargets) {
    let stdout = '';
    try {
      ({ stdout } = await run('/sbin/route', ['-n', 'get', '-inet', target], { encoding: 'utf8', timeout: 4000 }));
    } catch (error) {
      const text = [error?.stderr, error?.stdout, error?.message].filter(Boolean).join('\n');
      if (/not in table/i.test(text)) return false;
      throw error;
    }
    const name = stdout.match(/^\s*interface:\s*(\S+)\s*$/m)?.[1];
    const flags = stdout.match(/^\s*flags:\s*<([^>]+)>/m)?.[1].split(',') ?? [];
    if (!/^utun\d+$/.test(name ?? '') || !flags.includes('UP') || flags.some(flag => ['REJECT', 'BLACKHOLE'].includes(flag))) return false;
    interfaces.add(name);
  }
  if (interfaces.size !== 1) return false;
  for (const name of interfaces) {
    const { stdout } = await run('/sbin/ifconfig', [name], { encoding: 'utf8', timeout: 4000 });
    const flags = stdout.match(new RegExp(`^${name}: flags=[0-9a-f]+<([^>]+)>`, 'im'))?.[1].split(',') ?? [];
    if (!['UP', 'RUNNING', 'POINTOPOINT'].every(flag => flags.includes(flag))) return false;
  }
  return true;
}

export function createMacTun(options = {}) {
  return createTunController({ platformName: 'macOS', readRoutes: readMacTunRoutes, ...options });
}
