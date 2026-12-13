import { readFile, writeFile, rm } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import path from 'node:path';
import { projectRoot, run } from './tauri-tools.mjs';

// The system service can load only the verified runtime and this fixed import graph.
const files = [
  'runtime/node.exe',
  'scripts/browser-catalog.mjs',
  'scripts/guard-sites.mjs',
  'scripts/local-guard-worker.mjs',
  'scripts/local-guard.mjs',
  'scripts/session-monitor.mjs',
  'scripts/timezone-service.mjs',
  'scripts/windows-claude-targets.mjs',
  'scripts/windows-guard-service.mjs',
  'scripts/windows-timezone.mjs',
  'scripts/windows-tun-firewall.cs',
  'scripts/windows-tun.mjs',
  'src/detection/clash-override.mjs',
];

const stage = path.resolve(process.argv[2]);
const manifest = path.join(stage, 'runtime/guard-payload.sha256');
const source = path.join(projectRoot, 'desktop/windows/GuardService.cs');
const hashes = await Promise.all(files.map(async file => {
  const hash = createHash('sha256').update(await readFile(path.join(stage, file))).digest('hex');
  return `${hash} ${file}`;
}));
const serviceSourceHash = createHash('sha256').update(await readFile(source)).digest('hex');
await writeFile(manifest, [`# service-source ${serviceSourceHash}`, ...hashes, ''].join('\n'));
try {
  const compiler = path.join(process.env.SystemRoot ?? 'C:\\Windows', 'Microsoft.NET/Framework64/v4.0.30319/csc.exe');
  await run(compiler, [
    '/nologo', '/target:exe', '/platform:x64', '/optimize+',
    '/reference:System.ServiceProcess.dll',
    `/resource:${manifest},GuardPayload`,
    `/out:${path.join(stage, 'runtime/EnvGuardCCGuardService.exe')}`,
    source,
  ]);
} finally {
  await rm(manifest, { force: true });
}
