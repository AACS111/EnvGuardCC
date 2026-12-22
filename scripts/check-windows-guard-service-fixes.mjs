import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { cp, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { EventEmitter } from 'node:events';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import {
  applyHostsBlock,
  buildWindowsFirewallRules,
  buildWindowsFirewallScript,
  createLocalGuard,
  hasHostsBlock,
  runPowerShellScriptViaStdin,
} from './local-guard.mjs';
import { createGuardWorkerServer, runGuardServiceSession } from './local-guard-worker.mjs';
import { createWindowsGuardServiceClient, isWindowsGuardServiceMaintenanceError } from './windows-guard-service.mjs';
import { createProtectionService } from './protection-service.mjs';

const execFileAsync = promisify(execFile);
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

test('runPowerShellScriptViaStdin handles timeout on Windows without ReferenceError: execFile', { skip: process.platform !== 'win32', timeout: 10000 }, async () => {
  await assert.rejects(
    () => runPowerShellScriptViaStdin('Start-Sleep -Seconds 15\n', {
      timeout: 150,
      actionLabel: '测试超时终止',
      timeoutMessage: '测试超时终止命中。',
    }),
    /测试超时终止命中/,
  );
});

test('psSingleQuote escapes Unicode smart single quotes and prevents PowerShell single-quote breakout', () => {
  const nasty = "C:\\Users\\O\u2018Brien\u2019s\\Claude.exe";
  const script = buildWindowsFirewallScript({
    action: 'engage',
    programs: [nasty],
    hostsPath: 'C:\\Windows\\System32\\drivers\\etc\\hosts',
  });
  assert.ok(script.includes("O\u2018\u2018Brien\u2019\u2019s"));
});

test('applyWindowsGuard passes hostsDomains on EACCES so LocalSystem worker still applies hosts and firewall', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'checkcc-hosts-domains-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const hostsFile = path.join(dir, 'hosts');
  await writeFile(hostsFile, '127.0.0.1 localhost\n', 'utf8');

  let firewallCalls = 0;
  let capturedApplyArgs = null;
  const worker = createGuardWorkerServer({
    token: 'a'.repeat(64),
    hostsPath: hostsFile,
    runFirewall: async () => { firewallCalls += 1; },
  });

  const guard = createLocalGuard({
    stateDir: dir,
    platform: 'win32',
    hostsPath: hostsFile,
    readText: async () => { throw Object.assign(new Error('EACCES'), { code: 'EACCES' }); },
    findTargets: async () => ({ programs: ['C:\\Program Files\\Claude\\Claude.exe'] }),
    windowsWorker: {
      apply: async (args) => {
        capturedApplyArgs = args;
        await worker.apply(args);
      },
      shutdown: async () => {},
    },
  });

  await guard.engage();
  assert.ok(Array.isArray(capturedApplyArgs?.hostsDomains) && capturedApplyArgs.hostsDomains.length > 0);
  assert.equal(firewallCalls, 1);
  assert.equal(hasHostsBlock(await readFile(hostsFile, 'utf8')), true);
});

test('windows-guard-service client omits giant hostsContent over pipe, honors canApply after handshake, and skips detach when detach=false', async () => {
  const sent = [];
  let canApplyFlag = true;
  const client = createWindowsGuardServiceClient({
    launch() {
      const stdin = new PassThrough();
      const stdout = new PassThrough();
      const stderr = new PassThrough();
      let buf = '';
      stdin.setEncoding('utf8');
      stdin.on('data', (chunk) => {
        buf += chunk;
        let nl;
        while ((nl = buf.indexOf('\n')) !== -1) {
          const line = buf.slice(0, nl);
          buf = buf.slice(nl + 1);
          const msg = JSON.parse(line);
          sent.push(msg);
          const result = msg.method === 'health' ? { version: 1 } : null;
          stdout.write(JSON.stringify({ id: msg.id, result }) + '\n');
        }
      });
      return Object.assign(new EventEmitter(), {
        stdin,
        stdout,
        stderr,
        kill() { stdout.end(); },
      });
    },
  });

  const giantHosts = '# comment\n'.repeat(60000);
  assert.ok(Buffer.byteLength(giantHosts) > 512 * 1024);

  await client.apply({
    action: 'engage',
    programs: ['C:\\Claude\\Claude.exe'],
    hostsContent: giantHosts,
    hostsDomains: ['claude.ai', 'api.anthropic.com'],
    canApply: () => canApplyFlag,
  });
  const engageMsg = sent.find((m) => m.method === 'apply');
  assert.equal(engageMsg.params.hostsContent, null);
  assert.deepEqual(engageMsg.params.hostsDomains, ['claude.ai', 'api.anthropic.com']);

  await client.apply({
    action: 'release',
    hostsContent: giantHosts,
    quicPrograms: [],
    tunPrograms: null,
  });
  const releaseMsg = sent.filter((m) => m.method === 'apply')[1];
  assert.equal(releaseMsg.params.hostsContent, null);

  // Cancelled after handshake before apply is sent
  canApplyFlag = false;
  await assert.rejects(
    () => client.apply({ action: 'release', quicPrograms: [], canApply: () => canApplyFlag }),
    /虚拟网卡状态已变化/,
  );

  // shutdown({ detach: false }) must not send detach
  await client.shutdown({ detach: false });
  assert.equal(sent.some((m) => m.method === 'detach'), false);
});

test('local-guard-worker handles partial release failure, preserves empty tunPrograms without blocking browsers, and runs firewall when domains are missing', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'checkcc-worker-hardening-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const hostsFile = path.join(dir, 'hosts');
  await writeFile(hostsFile, '127.0.0.1 localhost\n', 'utf8');

  const firewallCalls = [];
  let failNextReleaseFirewall = false;
  const worker = createGuardWorkerServer({
    token: 'b'.repeat(64),
    hostsPath: hostsFile,
    lockOnExit: true,
    runFirewall: async (args) => {
      firewallCalls.push(args);
      if (failNextReleaseFirewall && args.action === 'release') {
        throw new Error('simulated firewall failure');
      }
    },
  });

  // Missing hostsContent/hostsDomains rejects invalid input cleanly before touching firewall
  await assert.rejects(
    () => worker.apply({ action: 'engage', programs: ['C:\\Claude\\Claude.exe'], hostsContent: null, hostsDomains: null }),
    /缺少合法的 EnvGuardCC 受管区块/,
  );
  assert.equal(firewallCalls.length, 0);

  // Proper engage + release(tunPrograms: [], quicPrograms: [Browser.exe]) + failed release still crashes into engage WITHOUT blocking Browser.exe
  await worker.apply({
    action: 'engage',
    programs: ['C:\\Claude\\Claude.exe'],
    hostsDomains: ['claude.ai'],
  });
  await worker.apply({
    action: 'release',
    quicPrograms: ['C:\\Program Files\\Browser\\chrome.exe'],
    tunPrograms: [],
  });
  failNextReleaseFirewall = true;
  await assert.rejects(
    () => worker.apply({ action: 'release', quicPrograms: ['C:\\Program Files\\Browser\\chrome.exe'], tunPrograms: null }),
    /simulated firewall failure/,
  );

  failNextReleaseFirewall = false;
  firewallCalls.length = 0;
  await worker.onClientExit();
  assert.equal(firewallCalls.length, 1);
  assert.equal(firewallCalls[0].action, 'engage');
  assert.deepEqual(firewallCalls[0].programs, []);
  assert.equal(hasHostsBlock(await readFile(hostsFile, 'utf8')), true);
});

test('local-guard shutdown passes detach:false when keepEngaged engage fails, and firewall log scripts migrate/preserve backup safely', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'checkcc-shutdown-detach-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const hostsFile = path.join(dir, 'hosts');
  await writeFile(hostsFile, '127.0.0.1 localhost\n', 'utf8');

  const shutdownCalls = [];
  let failSecondEngage = false;
  const guard = createLocalGuard({
    stateDir: dir,
    platform: 'win32',
    hostsPath: hostsFile,
    findTargets: async () => ({ programs: ['C:\\Claude\\Claude.exe'] }),
    windowsWorker: {
      apply: async ({ action }) => {
        if (action === 'engage' && failSecondEngage) throw new Error('service pipe busy');
      },
      shutdown: async (opts) => { shutdownCalls.push(opts); },
      hasSession: () => true,
    },
  });

  await guard.engage();
  failSecondEngage = true;
  await assert.rejects(() => guard.shutdown({ keepEngaged: true }), /service pipe busy/);
  assert.equal(shutdownCalls.at(-1)?.detach, false);

  const script = buildWindowsFirewallScript({
    action: 'release',
    quicPrograms: [],
    hostsPath: hostsFile,
  });
  assert.ok(script.includes('egccLegacyLogBackup'));
  assert.ok(script.includes('egccRestoreOk'));
  assert.ok(script.includes('-ErrorAction Stop'));
});

test('GuardService.cs compiles cleanly with .NET Framework csc.exe without syntax regressions', { skip: process.platform !== 'win32' }, async (t) => {
  const compiler = path.join(process.env.SystemRoot ?? 'C:\\Windows', 'Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe');
  if (!existsSync(compiler)) return;
  const workDir = await mkdtemp(path.join(tmpdir(), 'checkcc-guard-csc-'));
  t.after(() => rm(workDir, { recursive: true, force: true }));
  const dummyManifest = path.join(workDir, 'guard-payload.sha256');
  const outExe = path.join(workDir, 'EnvGuardCCGuardService.exe');
  await writeFile(dummyManifest, '# empty\n', 'utf8');
  const source = await readFile(path.join(root, 'desktop/windows/GuardService.cs'), 'utf8');
  for (const symbol of [
    'CreateNamedPipe',
    'FileFlagFirstPipeInstance',
    'ProgramData',
    'activePipes',
    'CopyVerifiedPayloadFiles',
    'IsServiceRunning',
    'installedVerified',
    'if (stopping) return;',
    'ShellExecuteEx',
    'GetForegroundWindow',
    'AllowSetForegroundWindow',
  ]) {
    assert.ok(source.includes(symbol), `GuardService.cs missing ${symbol}`);
  }
  await execFileAsync(compiler, [
    '/nologo',
    '/target:exe',
    '/platform:x64',
    '/optimize+',
    '/warnaserror+',
    '/reference:System.ServiceProcess.dll',
    `/resource:${dummyManifest},GuardPayload`,
    `/out:${outExe}`,
    path.join(root, 'desktop/windows/GuardService.cs'),
  ], { windowsHide: true });
  assert.equal(existsSync(outExe), true);
});

test('PowerShell firewall log prelude succeeds even when $env:ProgramData is empty', { skip: process.platform !== 'win32', timeout: 10000 }, async (t) => {
  const stateDir = await mkdtemp(path.join(tmpdir(), 'checkcc-ps-progdata-'));
  t.after(() => rm(stateDir, { recursive: true, force: true }));
  const script = buildWindowsFirewallScript({
    action: 'release',
    quicPrograms: [],
    hostsPath: path.join(stateDir, 'hosts'),
  });
  const lines = script.split('\n').filter((line) => line.includes('$egccProgramData') || line.includes('$egccLegacyLogBackup'));
  assert.equal(lines.length >= 2, true);
  const probe = [
    '$ErrorActionPreference = "Stop"',
    '$env:ProgramData = ""',
    ...lines.slice(0, 2),
    'if (-not $egccLegacyLogBackup) { throw "empty" }',
    'Write-Output $egccLegacyLogBackup',
  ].join('\n') + '\n';
  const encoded = Buffer.from(probe, 'utf16le').toString('base64');
  const { stdout } = await execFileAsync('powershell.exe', ['-NoProfile', '-EncodedCommand', encoded], {
    windowsHide: true,
    timeout: 10000,
  });
  assert.match(stdout.trim(), /EnvGuardCC\\firewall-log-backup\.json$/);
});

test('runGuardServiceSession does not run releaseAllSafe on disconnect after pure validation error', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'checkcc-session-validation-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const hostsFile = path.join(dir, 'hosts');
  const blockedHosts = applyHostsBlock('127.0.0.1 localhost\n', ['claude.ai']);
  await writeFile(hostsFile, blockedHosts, 'utf8');

  const firewallCalls = [];
  const guard = createGuardWorkerServer({
    token: 'c'.repeat(64),
    hostsPath: hostsFile,
    lockOnExit: false,
    runFirewall: async (args) => { firewallCalls.push(args); },
  });

  const input = new PassThrough();
  const replies = [];
  const pending = runGuardServiceSession({
    input,
    guard,
    send: async (msg) => { replies.push(msg); },
  });
  input.end(JSON.stringify({
    id: 1,
    method: 'apply',
    params: { action: 'engage', programs: ['C:\\Claude\\Claude.exe'], quicPrograms: [], tunPrograms: null, hostsContent: null, hostsDomains: null },
  }) + '\n');
  await pending;

  assert.match(replies[0].error, /缺少合法的 EnvGuardCC 受管区块/);
  assert.equal(firewallCalls.length, 0);
  assert.equal(hasHostsBlock(await readFile(hostsFile, 'utf8')), true);
});

test('failed release preserves previous lastKnownPrograms for crash recovery', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'checkcc-preserve-programs-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const hostsFile = path.join(dir, 'hosts');
  await writeFile(hostsFile, '127.0.0.1 localhost\n', 'utf8');

  const firewallCalls = [];
  let failRelease = false;
  const worker = createGuardWorkerServer({
    token: 'd'.repeat(64),
    hostsPath: hostsFile,
    lockOnExit: true,
    runFirewall: async (args) => {
      firewallCalls.push(args);
      if (failRelease && args.action === 'release') throw new Error('wfp failed');
    },
  });

  await worker.apply({
    action: 'engage',
    programs: ['C:\\Claude\\Claude.exe'],
    hostsDomains: ['claude.ai'],
  });
  failRelease = true;
  await assert.rejects(
    () => worker.apply({ action: 'release', quicPrograms: [], tunPrograms: [] }),
    /wfp failed/,
  );

  failRelease = false;
  firewallCalls.length = 0;
  await worker.onClientExit();
  assert.equal(firewallCalls.length, 1);
  assert.equal(firewallCalls[0].action, 'engage');
  assert.deepEqual(firewallCalls[0].programs, ['C:\\Claude\\Claude.exe']);
});

test('local-guard shutdown on win32 checks hosts block, only ignores absent/stopped service, and preserves hosts read errors', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'checkcc-shutdown-hosts-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const hostsFile = path.join(dir, 'hosts');
  await writeFile(hostsFile, applyHostsBlock('127.0.0.1 localhost\n', ['claude.ai']), 'utf8');

  const actions = [];
  const guard = createLocalGuard({
    stateDir: dir,
    platform: 'win32',
    hostsPath: hostsFile,
    findTargets: async () => ({ programs: ['C:\\Claude\\Claude.exe'] }),
    windowsWorker: {
      apply: async ({ action }) => { actions.push(action); },
      shutdown: async () => {},
      hasSession: () => false,
    },
  });

  await guard.shutdown({ keepEngaged: true });
  assert.deepEqual(actions, ['engage']);

  // Real client errors: only handshake EGCC_OPEN_SERVICE:1060 / EGCC_SERVICE_STOPPED are ignored when !hadRuntimeSession && hostsBlocked
  const makeClientForCode = (stderrCode, failAfterReady = false) => createWindowsGuardServiceClient({
    launch() {
      const stdin = new PassThrough();
      const stdout = new PassThrough();
      const stderr = new PassThrough();
      const child = Object.assign(new EventEmitter(), {
        stdin,
        stdout,
        stderr,
        kill() { stdout.end(); },
      });
      stdin.setEncoding('utf8');
      let buf = '';
      stdin.on('data', (chunk) => {
        buf += chunk;
        let nl;
        while ((nl = buf.indexOf('\n')) !== -1) {
          const msg = JSON.parse(buf.slice(0, nl));
          buf = buf.slice(nl + 1);
          if (msg.method === 'health') {
            if (failAfterReady) {
              stdout.write(JSON.stringify({ id: msg.id, result: { version: 1 } }) + '\n');
            } else {
              stderr.end(`${stderrCode}\n`);
              stdout.end();
              child.emit('close', 1);
            }
          } else if (msg.method === 'apply' && failAfterReady) {
            stderr.end(`${stderrCode}\n`);
            stdout.end();
            child.emit('close', 1);
          }
        }
      });
      return child;
    },
  });

  for (const allowedCode of ['EGCC_OPEN_SERVICE:1060', 'EGCC_SERVICE_STOPPED']) {
    const offlineGuard = createLocalGuard({
      stateDir: dir,
      platform: 'win32',
      hostsPath: hostsFile,
      findTargets: async () => ({ programs: ['C:\\Claude\\Claude.exe'] }),
      windowsWorker: makeClientForCode(allowedCode, false),
    });
    await offlineGuard.shutdown({ keepEngaged: true });
  }

  for (const [fatalCode, afterReady] of [
    ['EGCC_SERVICE_CORRUPT', false],
    ['EGCC_PIPE_IDENTITY', false],
    ['EGCC_PIPE_ACCESS', false],
    ['EGCC_PIPE_TIMEOUT', true],
  ]) {
    const fatalGuard = createLocalGuard({
      stateDir: dir,
      platform: 'win32',
      hostsPath: hostsFile,
      findTargets: async () => ({ programs: ['C:\\Claude\\Claude.exe'] }),
      windowsWorker: makeClientForCode(fatalCode, afterReady),
    });
    await assert.rejects(() => fatalGuard.shutdown({ keepEngaged: true }), /Windows 防误连系统服务未就绪/);
  }

  // P2-2: EACCES reading hosts must not be treated as "no hosts block"
  let gatekeeperSetBlocked = null;
  let workerShutdownOpts = null;
  const client = makeClientForCode('EGCC_OPEN_SERVICE:1060', false);
  const origShutdown = client.shutdown.bind(client);
  client.shutdown = async (opts) => {
    workerShutdownOpts = opts;
    return origShutdown(opts);
  };
  const eaccesGuard = createLocalGuard({
    stateDir: dir,
    platform: 'win32',
    hostsPath: hostsFile,
    readText: async () => { throw Object.assign(new Error('EACCES'), { code: 'EACCES' }); },
    findTargets: async () => ({ programs: ['C:\\Claude\\Claude.exe'] }),
    gatekeeper: {
      setBlocked: async (flag) => { gatekeeperSetBlocked = flag; },
      stop: async () => {},
    },
    windowsWorker: client,
  });
  await assert.rejects(() => eaccesGuard.shutdown({ keepEngaged: true }), /Windows 防误连系统服务未就绪/);
  assert.notEqual(gatekeeperSetBlocked, false);
  assert.equal(gatekeeperSetBlocked, true);
  assert.equal(workerShutdownOpts?.detach, false);
});

test('initial engage firewall failure preserves pending target list for crash recovery', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'checkcc-initial-engage-crash-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const hostsFile = path.join(dir, 'hosts');
  await writeFile(hostsFile, '127.0.0.1 localhost\n', 'utf8');

  const firewallCalls = [];
  let failInitial = true;
  const worker = createGuardWorkerServer({
    token: 'e'.repeat(64),
    hostsPath: hostsFile,
    lockOnExit: true,
    runFirewall: async (args) => {
      firewallCalls.push(args);
      if (failInitial) throw new Error('initial wfp error');
    },
  });

  await assert.rejects(
    () => worker.apply({
      action: 'engage',
      programs: ['C:\\Claude\\Claude.exe'],
      hostsDomains: ['claude.ai'],
    }),
    /initial wfp error/,
  );

  failInitial = false;
  firewallCalls.length = 0;
  await worker.onClientExit();
  assert.equal(firewallCalls.length, 1);
  assert.equal(firewallCalls[0].action, 'engage');
  assert.deepEqual(firewallCalls[0].programs, ['C:\\Claude\\Claude.exe']);
});

test('failed target transitions merge committed and pending programs without blocking browsers or breaking empty clears', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'checkcc-merge-pending-programs-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const hostsFile = path.join(dir, 'hosts');
  await writeFile(hostsFile, '127.0.0.1 localhost\n', 'utf8');

  const programA = 'C:\\Apps\\ClaudeA.exe';
  const programB = 'C:\\Apps\\ClaudeB.exe';
  const browser = 'C:\\Apps\\Browser.exe';

  // Case 1 & 2: released [A], then failed engage([A, B]) or failed engage([B]) -> crash recovery gets [A, B]
  for (const failedEngageTargets of [[programA, programB], [programB]]) {
    const calls = [];
    let shouldFail = false;
    const worker = createGuardWorkerServer({
      token: 'f'.repeat(64),
      hostsPath: hostsFile,
      lockOnExit: true,
      runFirewall: async (args) => {
        calls.push(args);
        if (shouldFail) throw new Error('transition wfp failure');
      },
    });
    await worker.apply({
      action: 'release',
      programs: [],
      quicPrograms: [browser],
      tunPrograms: [programA],
    });
    shouldFail = true;
    await assert.rejects(
      () => worker.apply({
        action: 'engage',
        programs: failedEngageTargets,
        hostsDomains: ['claude.ai'],
      }),
      /transition wfp failure/,
    );
    shouldFail = false;
    calls.length = 0;
    await worker.onClientExit();
    assert.equal(calls.length, 1);
    assert.equal(calls[0].action, 'engage');
    assert.deepEqual(calls[0].programs, [programA, programB]);
  }

  // Case 3: initial failed release(tunPrograms: [B], quicPrograms: [Browser]) -> crash recovery gets [B] only
  {
    const calls = [];
    let shouldFail = true;
    const worker = createGuardWorkerServer({
      token: 'f'.repeat(64),
      hostsPath: hostsFile,
      lockOnExit: true,
      runFirewall: async (args) => {
        calls.push(args);
        if (shouldFail) throw new Error('initial release failure');
      },
    });
    await assert.rejects(
      () => worker.apply({
        action: 'release',
        programs: [],
        quicPrograms: [browser],
        tunPrograms: [programB],
      }),
      /initial release failure/,
    );
    shouldFail = false;
    calls.length = 0;
    await worker.onClientExit();
    assert.equal(calls.length, 1);
    assert.equal(calls[0].action, 'engage');
    assert.deepEqual(calls[0].programs, [programB]);
  }

  // Case 4: committed release(tunPrograms: []) still clears lastKnownPrograms cleanly to []
  {
    const calls = [];
    const worker = createGuardWorkerServer({
      token: 'f'.repeat(64),
      hostsPath: hostsFile,
      lockOnExit: true,
      runFirewall: async (args) => { calls.push(args); },
    });
    await worker.apply({
      action: 'release',
      programs: [],
      quicPrograms: [browser],
      tunPrograms: [programA],
    });
    await worker.apply({
      action: 'release',
      programs: [],
      quicPrograms: [browser],
      tunPrograms: [],
    });
    calls.length = 0;
    await worker.onClientExit();
    assert.equal(calls.length, 1);
    assert.equal(calls[0].action, 'engage');
    assert.deepEqual(calls[0].programs, []);
  }
});

test('PowerShell firewall log restore retains backup when saved JSON is empty array or empty object', { skip: process.platform !== 'win32', timeout: 10000 }, async (t) => {
  const stateDir = await mkdtemp(path.join(tmpdir(), 'checkcc-ps-empty-backup-'));
  t.after(() => rm(stateDir, { recursive: true, force: true }));
  const backupFile = path.join(stateDir, 'firewall-log-backup.json');
  const rulesLines = buildWindowsFirewallRules({
    action: 'release',
    quicPrograms: [],
  });
  const startIdx = rulesLines.findIndex((line) => line.includes('$egccProgramData ='));
  const endIdx = rulesLines.findIndex((line, idx) => idx > startIdx && line === '}');
  assert.ok(startIdx >= 0 && endIdx > startIdx);
  const restoreSnippet = rulesLines.slice(startIdx, endIdx + 1).join('\n');

  for (const invalidJson of ['[]', '{}']) {
    await writeFile(backupFile, invalidJson, 'utf8');
    const probe = [
      '$ErrorActionPreference = "Stop"',
      `$env:ENVGUARD_GUARD_STATE = ${JSON.stringify(stateDir)}`,
      restoreSnippet,
      'if (-not (Test-Path $egccLogBackup)) { throw "backup deleted prematurely" }',
    ].join('\n') + '\n';
    const encoded = Buffer.from(probe, 'utf16le').toString('base64');
    await execFileAsync('powershell.exe', ['-NoProfile', '-EncodedCommand', encoded], {
      windowsHide: true,
      timeout: 10000,
    });
    assert.equal(existsSync(backupFile), true);
  }
});

test('build-windows-guard-service minimal payload boots local-guard-worker --service-session without unrelated business scripts', async (t) => {
  const buildScript = await readFile(path.join(root, 'scripts/build-windows-guard-service.mjs'), 'utf8');
  const match = buildScript.match(/const files = \[([\s\S]*?)\];/);
  assert.ok(match, 'files list not found in build-windows-guard-service.mjs');
  const files = [...match[1].matchAll(/'([^']+)'/g)].map((m) => m[1]);
  assert.ok(files.length <= 7, `expected minimal service payload (<=7 files), got ${files.length}: ${files.join(', ')}`);
  for (const forbidden of [
    'scripts/session-monitor.mjs',
    'scripts/local-guard.mjs',
    'scripts/windows-tun.mjs',
    'scripts/browser-catalog.mjs',
    'scripts/guard-sites.mjs',
    'scripts/timezone-service.mjs',
    'src/detection/clash-override.mjs',
  ]) {
    assert.equal(files.includes(forbidden), false, `guard service payload must not include unrelated module ${forbidden}`);
  }

  const stage = await mkdtemp(path.join(tmpdir(), 'checkcc-guard-minimal-stage-'));
  t.after(() => rm(stage, { recursive: true, force: true }));
  await writeFile(path.join(stage, 'package.json'), JSON.stringify({ type: 'module' }), 'utf8');
  for (const rel of files) {
    if (rel === 'runtime/node.exe') continue;
    const dst = path.join(stage, rel);
    await mkdir(path.dirname(dst), { recursive: true });
    await cp(path.join(root, rel), dst);
  }

  const reply = await new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['scripts/local-guard-worker.mjs', '--service-session'], {
      cwd: stage,
      windowsHide: true,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    const timer = setTimeout(() => {
      child.kill();
      reject(new Error(`minimal worker health handshake timed out (stderr=${stderr})`));
    }, 8000);
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stderr.on('data', (chunk) => { stderr += chunk; });
    child.stdout.on('data', (chunk) => {
      stdout += chunk;
      const nl = stdout.indexOf('\n');
      if (nl !== -1) {
        clearTimeout(timer);
        const line = stdout.slice(0, nl);
        child.stdin.end();
        child.once('close', (code) => {
          if (code !== 0) reject(new Error(`minimal worker exited with ${code}: ${stderr}`));
          else resolve(JSON.parse(line));
        });
      }
    });
    child.once('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
    child.stdin.write(JSON.stringify({ id: 1, method: 'health', params: null }) + '\n');
  });

  assert.deepEqual(reply, { id: 1, result: { version: 1 } });
});

test('protection-service exposes guardErrorCode and suppresses automatic checkTun resume while guard service is outdated', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'checkcc-guard-outdated-backoff-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  const outdatedError = Object.assign(
    new Error('Windows 防误连系统服务未就绪。 已安装的防误连服务版本已过期，请点击「安装或修复防误连服务」更新。'),
    { serviceCode: 'EGCC_SERVICE_OUTDATED', servicePhase: 'handshake' },
  );
  assert.equal(isWindowsGuardServiceMaintenanceError(outdatedError), true);

  let failGuard = true;
  let tunState = 'ready';
  const tun = {
    status: () => ({ state: tunState }),
    refresh: async () => ({ state: tunState }),
    subscribe: () => () => {},
  };
  const runtime = {
    load: async () => {},
    policy: {},
    enabled: false,
    clients: new Map(),
    close: async () => ({ results: [] }),
    restore: async () => ({ results: [] }),
  };
  const browserCloak = {
    sync: async () => ({ results: [], requestProbe: { state: 'verified' } }),
    close: async () => {},
  };
  const protection = createProtectionService({
    stateDir: dir,
    runtime,
    browserCloak,
    currentZone: async () => 'UTC',
    setZone: async () => 'UTC',
    detectExit: async () => ({ primary: { ip: '1.2.3.4', countryCode: 'US', timezone: 'America/New_York' }, consistentCountry: true }),
    localGuard: {
      engage: async () => { if (failGuard) throw outdatedError; },
      release: async () => {},
      isEnabled: () => true,
      getLockOnExit: () => true,
    },
    tun,
    platform: 'win32',
    gatewayRequest: async () => ({ cloak: { enabled: false }, runId: 'run-1', running: false, state: 'passed' }),
  });

  await assert.rejects(() => protection.armGuard(), /版本已过期/);
  const report = protection.report();
  assert.equal(report.tun.guardErrorCode, 'EGCC_SERVICE_OUTDATED');
  assert.match(report.tun.guardError, /版本已过期/);

  // Simulate persisted desiredEnabled=true with TUN ready after update
  await protection.savePreference(true);
  let recoveryCalls = 0;
  await protection.checkTun(async (resume) => {
    recoveryCalls += 1;
    return resume();
  });
  assert.equal(recoveryCalls, 0, 'checkTun must not auto-resume while Windows guard service is outdated');

  // After service repair succeeds, guardError & guardErrorCode clear cleanly
  failGuard = false;
  await protection.armGuard();
  assert.equal(protection.report().tun.guardError, null);
  assert.equal(protection.report().tun.guardErrorCode, null);
});

test('POST /local-guard/service preempts in-flight idle recovery lock instead of returning 409, and rejects duplicate/active requests clearly', { skip: process.platform !== 'win32', timeout: 30000 }, async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'checkcc-repair-service-preempt-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  await writeFile(path.join(dir, 'protection-preference.json'), JSON.stringify({ enabled: true, monitoring: true, intervalMs: 60000 }), 'utf8');

  const script = `
    import { startRepairHelper } from ${JSON.stringify(new URL('./local-repair.mjs', import.meta.url).href)};
    const outdatedError = Object.assign(
      new Error('Windows 防误连系统服务未就绪。 已安装的防误连服务版本已过期，请点击「安装或修复防误连服务」更新。'),
      { serviceCode: 'EGCC_SERVICE_OUTDATED', servicePhase: 'handshake' },
    );
    let repaired = false;
    let resetCalls = 0;
    let repairCalls = 0;
    let releaseRepair = null;
    const repairStarted = new Promise(resolve => { globalThis.__onRepairStart = resolve; });
    const helper = await startRepairHelper(0, {
      readTimezone: async () => 'UTC',
      createTun: () => ({
        status: () => ({ state: 'ready' }),
        refresh: async () => ({ state: 'ready' }),
        subscribe: () => () => {},
      }),
      createGuard: () => ({
        engage: async () => { if (!repaired) throw outdatedError; },
        release: async () => {},
        inspect: async () => ({ enabled: true, active: repaired }),
        inspectHostsHealth: async () => ({ path: 'hosts', exists: true, hasGuardBlock: repaired, hasResidualBlock: false, readOnly: false }),
        resetWindowsSession: async () => { resetCalls += 1; },
        shutdown: async () => {},
        isEnabled: () => true,
        getLockOnExit: () => true,
      }),
      repairGuardService: async () => {
        repairCalls += 1;
        globalThis.__onRepairStart();
        await new Promise(resolve => { releaseRepair = resolve; });
        repaired = true;
      },
    });
    const origin = 'http://localhost:3000';
    const sessionRes = await fetch(helper.url + '/session', { headers: { Origin: origin, 'X-CheckCC-Client': 'repair-ui' } });
    const session = await sessionRes.json();
    const headers = { Origin: origin, 'X-CheckCC-Client': 'repair-ui', 'X-CheckCC-Token': session.token, 'Content-Type': 'application/json' };

    // Fire an in-flight resume (which holds protectionChanging) and simultaneously invoke /local-guard/service
    const resumeReq = fetch(helper.url + '/protection', { method: 'POST', headers, body: JSON.stringify({ action: 'resume', background: true }) }).then(async r => ({ status: r.status, body: await r.json() }));
    const repairReq = fetch(helper.url + '/local-guard/service', { method: 'POST', headers, body: '{}' }).then(async r => ({ status: r.status, body: await r.json() }));
    await repairStarted;
    // Duplicate click while repair is running returns specific 409 message
    const dupRes = await fetch(helper.url + '/local-guard/service', { method: 'POST', headers, body: '{}' });
    const dup = { status: dupRes.status, body: await dupRes.json() };
    releaseRepair();
    const [resumeResult, repairResult] = await Promise.all([resumeReq, repairReq]);
    const afterRes = await fetch(helper.url + '/protection', { headers: { Origin: origin, 'X-CheckCC-Client': 'repair-ui' } });
    const after = await afterRes.json();
    console.log(JSON.stringify({ resetCalls, repairCalls, resumeResult, repairResult, dup, afterGuardError: after.tun?.guardError ?? null, afterGuardErrorCode: after.tun?.guardErrorCode ?? null }));
    helper.server.closeAllConnections?.();
    await new Promise(resolve => helper.server.close(resolve));
    process.exit(0);
  `;

  const { stdout } = await execFileAsync(process.execPath, ['--input-type=module', '-e', script], {
    cwd: root,
    env: { ...process.env, CHECKCC_STATE_DIR: dir },
    windowsHide: true,
    timeout: 25000,
  });
  const result = JSON.parse(stdout.trim().split(/\r?\n/).at(-1));
  assert.equal(result.repairResult.status, 200, `expected 200 repair result, got ${JSON.stringify(result.repairResult)}`);
  assert.equal(result.repairResult.body.ready, true);
  assert.equal(result.resetCalls, 1);
  assert.equal(result.repairCalls, 1);
  assert.equal(result.dup.status, 409);
  assert.match(result.dup.body.error, /正在更新或修复中/);
  assert.equal(result.afterGuardError, null);
  assert.equal(result.afterGuardErrorCode, null);
});

test('EnvironmentRuntime.launch distinguishes early browser exit from cold-start debugging port timeout', async (t) => {
  const { EnvironmentRuntime } = await import('./environment-runtime.mjs');
  const dir = await mkdtemp(path.join(tmpdir(), 'checkcc-browser-launch-errors-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  // Case 1: process exits early (e.g. delegated to an existing browser sharing the same profile)
  const earlyExitRt = new EnvironmentRuntime({
    stateDir: dir,
    headless: false,
    networkProxy: null,
    browserPathProvider: async () => 'C:\\fake\\chrome.exe',
    spawnProcess: () => ({ pid: 44441, exitCode: 0, unref() {}, on() {}, once() {} }),
    stopProcess: async () => {},
  });
  const t0 = Date.now();
  await assert.rejects(
    () => earlyExitRt.launch('web', 'http://127.0.0.1:3000'),
    /受管浏览器未开放脚本接入：浏览器进程已提前退出（退出码 0）/,
  );
  assert.ok(Date.now() - t0 < 2000, 'early process exit must fail fast without waiting for full timeout');

  // Case 2: process stays alive (large profile migration) but never opens DevTools port within timeout
  const prevTimeout = process.env.CHECKCC_BROWSER_READY_TIMEOUT;
  process.env.CHECKCC_BROWSER_READY_TIMEOUT = '250';
  let stopped = false;
  try {
    const slowRt = new EnvironmentRuntime({
      stateDir: dir,
      headless: false,
      networkProxy: null,
      browserPathProvider: async () => 'C:\\fake\\chrome.exe',
      spawnProcess: () => ({ pid: 44442, exitCode: null, unref() {}, on() {}, once() {} }),
      stopProcess: async () => { stopped = true; },
    });
    await assert.rejects(
      () => slowRt.launch('web', 'http://127.0.0.1:3000'),
      /受管浏览器未开放脚本接入：等待调试端口超时/,
    );
    assert.equal(stopped, true);
  } finally {
    if (prevTimeout === undefined) delete process.env.CHECKCC_BROWSER_READY_TIMEOUT;
    else process.env.CHECKCC_BROWSER_READY_TIMEOUT = prevTimeout;
  }
});

test('GET /browsers stays strictly read-only and never blocks on slow syncQuicGuard', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'checkcc-browsers-readonly-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  const script = `
    import { startRepairHelper } from ${JSON.stringify(new URL('./local-repair.mjs', import.meta.url).href)};
    let syncCalls = 0;
    const helper = await startRepairHelper(0, {
      readTimezone: async () => 'UTC',
      createTun: () => ({
        status: () => ({ state: 'ready' }),
        refresh: async () => ({ state: 'ready' }),
        subscribe: () => () => {},
      }),
      createGuard: () => ({
        engage: async () => {},
        release: async () => {},
        syncQuicGuard: async () => {
          syncCalls += 1;
          await new Promise(resolve => setTimeout(resolve, 10000));
        },
        inspect: async () => ({ enabled: true, active: false }),
        inspectHostsHealth: async () => ({ path: 'hosts', exists: true, hasGuardBlock: false, hasResidualBlock: false, readOnly: false }),
        shutdown: async () => {},
        isEnabled: () => true,
        getLockOnExit: () => true,
      }),
    });
    const origin = 'http://localhost:3000';
    const session = await (await fetch(helper.url + '/session', { headers: { Origin: origin, 'X-CheckCC-Client': 'repair-ui' } })).json();
    const headers = { Origin: origin, 'X-CheckCC-Client': 'repair-ui', 'X-CheckCC-Token': session.token };
    const t0 = Date.now();
    const res = await fetch(helper.url + '/browsers', { headers });
    const elapsed = Date.now() - t0;
    const body = await res.json();
    console.log(JSON.stringify({ status: res.status, elapsed, syncCalls, hasBrowsers: Array.isArray(body.browsers) }));
    helper.server.closeAllConnections?.();
    await new Promise(resolve => helper.server.close(resolve));
    process.exit(0);
  `;

  const { stdout } = await execFileAsync(process.execPath, ['--input-type=module', '-e', script], {
    cwd: root,
    env: { ...process.env, CHECKCC_STATE_DIR: dir },
    windowsHide: true,
    timeout: 15000,
  });
  const result = JSON.parse(stdout.trim().split(/\r?\n/).at(-1));
  assert.equal(result.status, 200);
  assert.equal(result.hasBrowsers, true);
  assert.equal(result.syncCalls, 0);
  assert.ok(result.elapsed < 3000, `GET /browsers took too long (${result.elapsed}ms)`);
});
