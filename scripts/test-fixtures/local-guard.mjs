// Exercise hosts/gatekeeper lifecycle against an isolated file. Integration
// tests must never request administrator privileges or change real networking.
import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { createLocalGuard } from '../local-guard.mjs';

export function createTestGuard({ stateDir, gatekeeper }) {
  return createLocalGuard({
    stateDir, gatekeeper, platform: 'darwin', hostsPath: path.join(stateDir, 'test-hosts'),
    writePosixHosts: async (file, content) => { await mkdir(stateDir, { recursive: true }); await writeFile(file, content); },
  });
}
