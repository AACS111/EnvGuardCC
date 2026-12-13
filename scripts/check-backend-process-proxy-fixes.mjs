import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import { EventEmitter } from 'node:events';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, mkdir, readFile, symlink, lstat, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { createSubscriptionLoader, parseNotionPageChunk } from './claude-subscriptions.mjs';
import { createClaudeProxySettings } from './claude-proxy-settings.mjs';
import { maskProxyAddress, maskProxySettings, readProxySettings, saveProxySettings } from './proxy-settings.mjs';
import { windowsClaudeTargets } from './windows-claude-targets.mjs';
import { stopClaudeDesktopProcesses } from './claude-desktop-processes.mjs';
import { scanLocalProxies } from './local-proxy-discovery.mjs';
import { stopManagedProcess } from './managed-process.mjs';
import { applyTimezoneWithService, resetTimezoneServiceAuthorization, timezoneInstallScript } from './timezone-service.mjs';
import { shutdownHelper, HELPER_PROTOCOL } from './helper-connection.mjs';
import { startGateway } from './dev.mjs';

const exec = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, '..');

test('claude-subscriptions removes direct egress fallback, scrubs invalid credentialed sourceUrl, and rejects truncated tables', async () => {
  const originalFetch = globalThis.fetch;
  let directFetchCalled = false;
  globalThis.fetch = async () => {
    directFetchCalled = true;
    throw new Error('direct fetch should not run');
  };
  try {
    const loader = createSubscriptionLoader({
      sourceUrl: 'https://transparent-fountain-7c3.notion.site/42f1a5274ffc80ab8820c831f943a158',
    });
    const prevProxy = process.env.CHECKCC_PROXY;
    process.env.CHECKCC_PROXY = 'http://127.0.0.1:1';
    try {
      const result = await loader.read({ force: true });
      assert.equal(result.status, 'error');
      assert.equal(result.error, 'network');
      assert.equal(directFetchCalled, false);
    } finally {
      if (prevProxy === undefined) delete process.env.CHECKCC_PROXY;
      else process.env.CHECKCC_PROXY = prevProxy;
    }

    const badCredLoader = createSubscriptionLoader({
      sourceUrl: 'https://alice:secret@example.invalid/42f1a5274ffc80ab8820c831f943a158',
    });
    const badResult = await badCredLoader.read();
    assert.equal(badResult.status, 'error');
    assert.equal(badResult.error, 'configuration');
    assert.equal(badResult.sourceUrl, null);

    const pageId = '42f1a527-4ffc-80ab-8820-c831f943a158';
    const tableId = '42f1a527-4ffc-8083-b26f-dc285bf511db';
    const makeChunk = (includeRow2) => ({
      recordMap: {
        block: {
          [pageId]: { value: { value: { id: pageId, type: 'page', properties: { title: [['订阅']] }, content: [tableId] } } },
          [tableId]: {
            value: {
              value: {
                id: tableId,
                type: 'table',
                format: { table_block_column_order: ['c_group', 'c_name', 'c_price', 'c_note'] },
                content: ['row-head', 'row-1', 'row-2'],
              },
            },
          },
          'row-head': {
            value: {
              value: {
                id: 'row-head',
                type: 'table_row',
                properties: { c_group: [['分组']], c_name: [['订阅名称']], c_price: [['价格']], c_note: [['备注']] },
              },
            },
          },
          'row-1': {
            value: {
              value: {
                id: 'row-1',
                type: 'table_row',
                properties: { c_group: [['pro']], c_name: [['无kyc']], c_price: [['180']] },
              },
            },
          },
          ...(includeRow2 ? {
            'row-2': {
              value: {
                value: {
                  id: 'row-2',
                  type: 'table_row',
                  properties: { c_group: [['pro']], c_name: [['包kyc']], c_price: [['280']] },
                },
              },
            },
          } : {}),
        },
      },
    });
    assert.throws(() => parseNotionPageChunk(makeChunk(false), pageId), /invalid-payload/);

    let partial = false;
    const staleLoader = createSubscriptionLoader({
      sourceUrl: 'https://transparent-fountain-7c3.notion.site/42f1a5274ffc80ab8820c831f943a158',
      loadChunk: async () => makeChunk(!partial),
    });
    const ok = await staleLoader.read({ force: true });
    assert.equal(ok.items.length, 2);
    partial = true;
    const fallback = await staleLoader.read({ force: true });
    assert.equal(fallback.status, 'ok');
    assert.equal(fallback.stale, true);
    assert.equal(fallback.error, 'invalid-payload');
    assert.equal(fallback.items.length, 2);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('claude-proxy-settings serializes across instances targeting the same settings.json (LIFO, FIFO, same-port, and cross-alias)', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'checkcc-proxy-concurrent-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const configDir = path.join(dir, 'claude');
  await mkdir(configDir, { recursive: true });
  const settingsPath = path.join(configDir, 'settings.json');
  await writeFile(settingsPath, JSON.stringify({ model: 'sonnet', env: { HTTP_PROXY: 'http://127.0.0.1:7890' } }));

  // Case 1: LIFO with distinct ports
  const instA = createClaudeProxySettings({ stateDir: path.join(dir, 'state-a'), configDir });
  const instB = createClaudeProxySettings({ stateDir: path.join(dir, 'state-b'), configDir });
  await Promise.all([
    instA.apply('http://127.0.0.1:39081'),
    instB.apply('http://127.0.0.1:39082'),
  ]);
  assert.equal(JSON.parse(await readFile(settingsPath, 'utf8')).env.HTTP_PROXY, 'http://127.0.0.1:39082');
  await instB.restore();
  assert.equal(JSON.parse(await readFile(settingsPath, 'utf8')).env.HTTP_PROXY, 'http://127.0.0.1:39081');
  await instA.restore();
  assert.deepEqual(JSON.parse(await readFile(settingsPath, 'utf8')), { model: 'sonnet', env: { HTTP_PROXY: 'http://127.0.0.1:7890' } });

  // Case 2: FIFO with distinct ports preserves instB while running, then restores original 7890
  const instC = createClaudeProxySettings({ stateDir: path.join(dir, 'state-c'), configDir });
  const instD = createClaudeProxySettings({ stateDir: path.join(dir, 'state-d'), configDir });
  await instC.apply('http://127.0.0.1:39083');
  await instD.apply('http://127.0.0.1:39084');
  await instC.restore();
  assert.equal(JSON.parse(await readFile(settingsPath, 'utf8')).env.HTTP_PROXY, 'http://127.0.0.1:39084');
  await instD.restore();
  assert.deepEqual(JSON.parse(await readFile(settingsPath, 'utf8')), { model: 'sonnet', env: { HTTP_PROXY: 'http://127.0.0.1:7890' } });

  // Case 3: Identical port across two instances (both LIFO and FIFO) preserves original 7890
  const instE = createClaudeProxySettings({ stateDir: path.join(dir, 'state-e'), configDir });
  const instF = createClaudeProxySettings({ stateDir: path.join(dir, 'state-f'), configDir });
  await instE.apply('http://127.0.0.1:39085');
  await instF.apply('http://127.0.0.1:39085');
  await instF.restore();
  assert.equal(JSON.parse(await readFile(settingsPath, 'utf8')).env.HTTP_PROXY, 'http://127.0.0.1:39085');
  await instE.restore();
  assert.deepEqual(JSON.parse(await readFile(settingsPath, 'utf8')), { model: 'sonnet', env: { HTTP_PROXY: 'http://127.0.0.1:7890' } });

  // Case 4: A -> B -> A re-apply preserves original 7890 in both restore orders
  const instG = createClaudeProxySettings({ stateDir: path.join(dir, 'state-g'), configDir });
  const instH = createClaudeProxySettings({ stateDir: path.join(dir, 'state-h'), configDir });
  await instG.apply('http://127.0.0.1:39086');
  await instH.apply('http://127.0.0.1:39087');
  await instG.apply('http://127.0.0.1:39088');
  await instH.restore();
  assert.equal(JSON.parse(await readFile(settingsPath, 'utf8')).env.HTTP_PROXY, 'http://127.0.0.1:39088');
  await instG.restore();
  assert.deepEqual(JSON.parse(await readFile(settingsPath, 'utf8')), { model: 'sonnet', env: { HTTP_PROXY: 'http://127.0.0.1:7890' } });

  // Case 5: FIFO restore does not overwrite a user manual edit made between A and B
  const instI = createClaudeProxySettings({ stateDir: path.join(dir, 'state-i'), configDir });
  const instJ = createClaudeProxySettings({ stateDir: path.join(dir, 'state-j'), configDir });
  await instI.apply('http://127.0.0.1:39089');
  const edited = JSON.parse(await readFile(settingsPath, 'utf8'));
  edited.env.HTTP_PROXY = 'http://127.0.0.1:7891';
  await writeFile(settingsPath, JSON.stringify(edited));
  await instJ.apply('http://127.0.0.1:39090');
  await instI.restore();
  await instJ.restore();
  assert.deepEqual(JSON.parse(await readFile(settingsPath, 'utf8')), { model: 'sonnet', env: { HTTP_PROXY: 'http://127.0.0.1:7891' } });
});

test('claude-proxy-settings preserves symlinks and fails closed if symlink is retargeted before restore', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'checkcc-proxy-symlink-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const configDir = path.join(dir, 'claude');
  const linkConfigDir = path.join(dir, 'claude-link');
  const stateDir = path.join(dir, 'state');
  await mkdir(configDir, { recursive: true });
  await mkdir(linkConfigDir, { recursive: true });
  const targetA = path.join(configDir, 'settings.json');
  const targetB = path.join(dir, 'other-settings.json');
  const linkFile = path.join(linkConfigDir, 'settings.json');
  await writeFile(targetA, JSON.stringify({ env: { HTTPS_PROXY: 'http://127.0.0.1:7890' } }));
  await writeFile(targetB, JSON.stringify({ env: { HTTPS_PROXY: 'http://127.0.0.1:9999' } }));
  try {
    await symlink(targetA, linkFile);
  } catch (error) {
    if (error.code === 'EPERM') {
      t.skip('Symlink creation requires elevated or developer-mode permissions on this Windows host');
      return;
    }
    throw error;
  }
  const managerViaLink = createClaudeProxySettings({ stateDir, configDir: linkConfigDir });
  const managerDirect = createClaudeProxySettings({ stateDir: path.join(dir, 'state-direct'), configDir });
  await Promise.all([
    managerViaLink.apply('http://127.0.0.1:39090'),
    managerDirect.apply('http://127.0.0.1:39091'),
  ]);
  assert.equal((await lstat(linkFile)).isSymbolicLink(), true);
  assert.equal(JSON.parse(await readFile(targetA, 'utf8')).env.HTTPS_PROXY, 'http://127.0.0.1:39091');
  await managerDirect.restore();
  await managerViaLink.restore();
  assert.equal((await lstat(linkFile)).isSymbolicLink(), true);
  assert.equal(JSON.parse(await readFile(targetA, 'utf8')).env.HTTPS_PROXY, 'http://127.0.0.1:7890');

  // Verify retargeting symlink before restore or re-apply rejects and preserves backup, and dangling symlinks fail closed
  await managerViaLink.apply('http://127.0.0.1:39092');
  await rm(linkFile);
  await symlink(targetB, linkFile);
  await assert.rejects(managerViaLink.apply('http://127.0.0.1:39093'), /符号链接目标已变更/);
  await assert.rejects(managerViaLink.restore(), /符号链接目标已变更/);
  assert.equal(JSON.parse(await readFile(targetB, 'utf8')).env.HTTPS_PROXY, 'http://127.0.0.1:9999');

  const danglingManager = createClaudeProxySettings({ stateDir: path.join(dir, 'state-dangling'), configDir: path.join(dir, 'dangling-dir') });
  await mkdir(path.join(dir, 'dangling-dir'), { recursive: true });
  await symlink(path.join(dir, 'missing-target.json'), path.join(dir, 'dangling-dir', 'settings.json'));
  await assert.rejects(danglingManager.apply('http://127.0.0.1:39094'), /悬空符号链接/);
});

test('claude-proxy-settings preserves unrelated fields when external edits occur before restore', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'checkcc-proxy-external-edit-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const configDir = path.join(dir, 'claude');
  const stateDir = path.join(dir, 'state');
  await mkdir(configDir, { recursive: true });
  const file = path.join(configDir, 'settings.json');
  await writeFile(file, JSON.stringify({ model: 'sonnet', env: { HTTP_PROXY: 'http://127.0.0.1:7890' } }));
  const manager = createClaudeProxySettings({ stateDir, configDir });
  await manager.apply('http://127.0.0.1:39095');
  const current = JSON.parse(await readFile(file, 'utf8'));
  current.theme = 'dark';
  current.env.CUSTOM_FLAG = '1';
  await writeFile(file, JSON.stringify(current));
  await manager.restore();
  assert.deepEqual(JSON.parse(await readFile(file, 'utf8')), {
    model: 'sonnet',
    theme: 'dark',
    env: { HTTP_PROXY: 'http://127.0.0.1:7890', CUSTOM_FLAG: '1' },
  });
});

test('proxy-settings masks password-only URLs with colon, rejects *** username/password, and validates encoded length', async (t) => {
  const stateDir = await mkdtemp(path.join(tmpdir(), 'checkcc-proxy-settings-len-'));
  t.after(() => rm(stateDir, { recursive: true, force: true }));

  assert.equal(maskProxyAddress('http://:secret@127.0.0.1:7890'), 'http://:***@127.0.0.1:7890');
  assert.equal(maskProxySettings({ mode: 'custom', address: 'socks5://:pass@127.0.0.1:1080' }).address, 'socks5://:***@127.0.0.1:1080');
  await assert.rejects(saveProxySettings(stateDir, { mode: 'custom', address: 'http://***@127.0.0.1:7890' }), /脱敏占位符/);
  await assert.rejects(saveProxySettings(stateDir, { mode: 'custom', address: 'http://:***@127.0.0.1:7890' }), /脱敏占位符/);

  const encodedTooLong = 'http://demo:' + '\u4e2d'.repeat(60) + '@127.0.0.1:7890';
  await assert.rejects(saveProxySettings(stateDir, { mode: 'custom', address: encodedTooLong }), /512/);
  const fits = 'http://demo:' + '\u4e2d'.repeat(50) + '@127.0.0.1:7890';
  await saveProxySettings(stateDir, { mode: 'custom', address: fits });
  assert.equal(readProxySettings(stateDir).mode, 'custom');
});

test('windows-claude-targets propagates enumeration failures instead of masking them', async () => {
  let capturedScript = '';
  await assert.rejects(
    windowsClaudeTargets({
      exec: async (_ps, args) => {
        capturedScript = args[3];
        throw new Error('Get-Process enumeration failed');
      },
    }),
    /无法识别 Claude 安装信息.*Get-Process enumeration failed/,
  );
  assert.match(capturedScript, /Get-Command Get-AppxPackage/);
  assert.doesNotMatch(capturedScript, /try \{ \$p = @\(Get-AppxPackage/);
  assert.doesNotMatch(capturedScript, /try \{ \$running = @\(Get-Process/);
});

test('claude-desktop-processes tracks unknown-path same-session Claude processes as blocking exit', async () => {
  let capturedScript = '';
  await assert.rejects(
    stopClaudeDesktopProcesses({
      platform: 'win32',
      run: async (_ps, args) => {
        capturedScript = args[3];
        const err = new Error('exit 21');
        err.code = 21;
        throw err;
      },
    }),
    /仍有 Claude 桌面进程未退出/,
  );
  assert.match(capturedScript, /function Get-UnknownClaudeProcess/);
  assert.match(capturedScript, /@\(Get-UnknownClaudeProcess\)\.Count/);
});

test('local-proxy-discovery verifies SOCKS5 CONNECT, handles dual-mode 0x00/0x02 servers accurately, flags auth-required as unusable, and stops slow-drip sockets at hard deadline', async (t) => {
  const authServer = net.createServer((socket) => {
    socket.on('error', () => {});
    socket.once('data', (greeting) => {
      if (greeting[0] !== 5) { socket.end(); return; }
      const methods = greeting.subarray(2, 2 + greeting[1]);
      if (methods.includes(2)) socket.end(Buffer.from([5, 2]));
      else socket.end(Buffer.from([5, 0xff]));
    });
  });
  await new Promise((resolve) => authServer.listen(0, '127.0.0.1', resolve));
  t.after(() => authServer.close());

  const dualModePreferAuthServer = net.createServer((socket) => {
    socket.on('error', () => {});
    socket.once('data', (greeting) => {
      if (greeting[0] !== 5) { socket.end(); return; }
      const methods = greeting.subarray(2, 2 + greeting[1]);
      if (methods.includes(2)) {
        socket.end(Buffer.from([5, 2]));
        return;
      }
      if (methods.includes(0)) {
        socket.write(Buffer.from([5, 0]));
        socket.once('data', () => socket.end(Buffer.from([5, 0, 0, 1, 127, 0, 0, 1, 0, 0])));
        return;
      }
      socket.end(Buffer.from([5, 0xff]));
    });
  });
  await new Promise((resolve) => dualModePreferAuthServer.listen(0, '127.0.0.1', resolve));
  t.after(() => dualModePreferAuthServer.close());

  const rejectConnectServer = net.createServer((socket) => {
    socket.on('error', () => {});
    socket.once('data', (greeting) => {
      if (greeting[0] !== 5) { socket.end(); return; }
      socket.write(Buffer.from([5, 0]));
      socket.once('data', () => socket.end(Buffer.from([5, 2, 0, 1, 0, 0, 0, 0, 0, 0])));
    });
  });
  await new Promise((resolve) => rejectConnectServer.listen(0, '127.0.0.1', resolve));
  t.after(() => rejectConnectServer.close());

  const truncatedConnectServer = net.createServer((socket) => {
    socket.on('error', () => {});
    socket.once('data', (greeting) => {
      if (greeting[0] !== 5) { socket.end(); return; }
      socket.write(Buffer.from([5, 0]));
      socket.once('data', () => socket.end(Buffer.from([5, 0, 0, 1])));
    });
  });
  await new Promise((resolve) => truncatedConnectServer.listen(0, '127.0.0.1', resolve));
  t.after(() => truncatedConnectServer.close());

  const dripSockets = new Set();
  const slowDripServer = net.createServer((socket) => {
    dripSockets.add(socket);
    socket.once('close', () => dripSockets.delete(socket));
    socket.on('error', () => {});
    const iv = setInterval(() => {
      if (!socket.destroyed) socket.write(' ');
    }, 350);
    socket.once('close', () => clearInterval(iv));
  });
  await new Promise((resolve) => slowDripServer.listen(0, '127.0.0.1', resolve));
  t.after(() => { for (const s of dripSockets) s.destroy(); slowDripServer.close(); });

  const started = Date.now();
  const candidates = await scanLocalProxies([
    authServer.address().port,
    dualModePreferAuthServer.address().port,
    rejectConnectServer.address().port,
    truncatedConnectServer.address().port,
    slowDripServer.address().port,
  ]);
  const elapsed = Date.now() - started;
  assert.ok(elapsed < 4000, `Expected hard deadline under 4000ms, got ${elapsed}ms`);

  const authCandidate = candidates.find((c) => c.address === `socks5://127.0.0.1:${authServer.address().port}`);
  assert.deepEqual(authCandidate, { address: `socks5://127.0.0.1:${authServer.address().port}`, usable: false });

  const dualCandidate = candidates.find((c) => c.address === `socks5://127.0.0.1:${dualModePreferAuthServer.address().port}`);
  assert.deepEqual(dualCandidate, { address: `socks5://127.0.0.1:${dualModePreferAuthServer.address().port}`, usable: true });

  const rejectCandidate = candidates.find((c) => c.address === `socks5://127.0.0.1:${rejectConnectServer.address().port}`);
  assert.equal(rejectCandidate, undefined);

  const truncatedCandidate = candidates.find((c) => c.address === `socks5://127.0.0.1:${truncatedConnectServer.address().port}`);
  assert.equal(truncatedCandidate, undefined);

  const dripCandidate = candidates.find((c) => c.address.endsWith(`:${slowDripServer.address().port}`));
  assert.equal(dripCandidate, undefined);
});

test('managed-process escalates SIGTERM to SIGKILL on POSIX when process ignores SIGTERM', async () => {
  const child = new EventEmitter();
  child.pid = 99999;
  child.exitCode = null;
  child.signalCode = null;
  const signals = [];
  child.kill = (signal) => {
    signals.push(signal);
    if (signal === 'SIGKILL') {
      child.signalCode = 'SIGKILL';
      queueMicrotask(() => child.emit('exit', null, 'SIGKILL'));
    }
  };
  await stopManagedProcess(child, { platform: 'darwin', escalateMs: 40, killTimeoutMs: 1000 });
  assert.deepEqual(signals, ['SIGTERM', 'SIGKILL']);
});

test('timezone-service splits symlink checks in install script and re-checks health on concurrent auth', async () => {
  const script = timezoneInstallScript('/tmp/daemon', 'a'.repeat(64), '/tmp/service.plist', 'b'.repeat(64));
  assert.doesNotMatch(script, /test ! -L .*&& test ! -L/);
  if (process.platform !== 'win32') {
    await exec('/bin/sh', ['-n', '-c', script]);
  }

  resetTimezoneServiceAuthorization();
  let installed = false;
  let installs = 0;
  let releaseFirstStatus;
  const firstStatusGate = new Promise((resolve) => { releaseFirstStatus = resolve; });
  let statusCalls = 0;

  const options = {
    isSupported: () => true,
    install: async () => { installs += 1; installed = true; },
    request: async (args) => {
      if (args[0] !== 'status') return { state: 'ready', ok: true };
      statusCalls += 1;
      if (statusCalls === 2) {
        // Simulate second concurrent caller receiving a stale pre-install notInstalled status later.
        await firstStatusGate;
        return { state: 'notInstalled', ok: false };
      }
      return { state: installed ? 'ready' : 'notInstalled', ok: installed };
    },
  };

  const p1 = applyTimezoneWithService('Asia/Seoul', false, options);
  const p2 = applyTimezoneWithService('Asia/Tokyo', false, options);
  assert.equal(await p1, true);
  releaseFirstStatus();
  assert.equal(await p2, true);
  assert.equal(installs, 1);
  resetTimezoneServiceAuthorization();
});

test('helper-connection rejects HTTP redirects on /session and /shutdown', async () => {
  const originalFetch = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (url, init) => {
    calls.push({ url, redirect: init?.redirect });
    if (String(url).endsWith('/session')) {
      return new Response(JSON.stringify({ token: 'a'.repeat(64), helperProtocol: HELPER_PROTOCOL, shutdown: 1, desktopLauncher: 1 }), { status: 200 });
    }
    return new Response(JSON.stringify({ restored: true }), { status: 200 });
  };
  try {
    await shutdownHelper('http://127.0.0.1:45555', 'http://localhost:3000');
    assert.equal(calls.length, 2);
    assert.equal(calls[0].redirect, 'error');
    assert.equal(calls[1].redirect, 'error');
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('dev startGateway refuses reusing an existing gateway whose upstream differs', async (t) => {
  const server = http.createServer((req, res) => {
    if (req.url === '/__checkcc/status') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ version: 1, networkMode: 'external-proxy', upstream: 'https://api.anthropic.com/' }));
      return;
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => { server.closeAllConnections(); server.close(); });
  const { port } = server.address();

  const reused = await startGateway(port, { upstreamBase: 'https://api.anthropic.com' });
  assert.equal(reused.server, null);

  await assert.rejects(
    startGateway(port, { upstreamBase: 'https://custom-upstream.example' }),
    /不是可用的 EnvGuardCC 网关/,
  );
});

test('dev-tauri prepares quitFile before spawning Next and guards spawn/exit signals cleanly', async () => {
  const source = await readFile(path.join(root, 'scripts/dev-tauri.mjs'), 'utf8');
  const mkdirIdx = source.indexOf('await mkdir(path.dirname(quitFile)');
  const nextSpawnIdx = source.indexOf("spawn(process.execPath, [path.join(root, 'node_modules/next/dist/bin/next')");
  assert.ok(mkdirIdx > 0 && nextSpawnIdx > mkdirIdx, 'quitFile setup should precede Next spawn');
  assert.match(source, /desktop\.signalCode === null/);
  assert.match(source, /desktopExited = new Promise/);
  assert.match(source, /stopManagedProcess\(desktop\)/);
  assert.doesNotMatch(source, /Promise\.race\(\[desktopExited/);
  assert.match(source, /readyAbort\.abort\(\)/);
  assert.match(source, /if \(!stopping\) \{\s*if \(!ready\)/);
  await exec(process.execPath, ['--check', path.join(root, 'scripts/dev-tauri.mjs')]);
});
