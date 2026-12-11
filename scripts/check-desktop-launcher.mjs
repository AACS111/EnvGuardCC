import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import { EventEmitter, once } from 'node:events';
import { mkdtemp, rm, mkdir, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { DesktopLauncher } from './desktop-launcher.mjs';
import { listMacClaudeDesktopPids, stopClaudeDesktopProcesses } from './claude-desktop-processes.mjs';
import { findDesktop } from './application-paths.mjs';
import { createDesktopGateway } from './desktop-gateway.mjs';
import { DesktopLocale } from './desktop-locale.mjs';
import { HELPER_PROTOCOL } from './helper-connection.mjs';
import { ClassicLevel } from 'classic-level';

async function fixture(t, respond) {
  const sockets = new Set(), received = [];
  const upstream = http.createServer((request, response) => { received.push({ url: request.url, headers: request.headers }); response.end('via-upstream'); });
  upstream.on('connection', socket => { sockets.add(socket); socket.once('close', () => sockets.delete(socket)); });
  upstream.on('connect', (request, socket) => {
    received.push({ url: request.url, headers: request.headers });
    socket.on('error', () => {});
    if (respond) { respond(socket); return; }
    socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
    socket.on('data', bytes => socket.write(bytes));
  });
  await new Promise(resolve => upstream.listen(0, '127.0.0.1', resolve));
  const proxy = { url: new URL(`http://user:secret@127.0.0.1:${upstream.address().port}`) };
  const relay = createDesktopGateway({ proxy });
  await new Promise(resolve => relay.server.listen(0, '127.0.0.1', resolve));
  t.after(async () => { await relay.close(); for (const socket of sockets) socket.destroy(); await new Promise(resolve => upstream.close(resolve)); });
  return { relay, received, port: relay.server.address().port, proxy };
}
async function tunnel(port, authority) {
  const socket = net.connect(port, '127.0.0.1');
  await once(socket, 'connect');
  socket.write(`CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n\r\n`);
  const [response] = await once(socket, 'data');
  return { socket, response: response.toString() };
}

test('桌面 HTTPS 隧道经过选定上游，原始字节不变，状态不泄漏代理凭证', async t => {
  const { relay, received, port } = await fixture(t);
  const { socket, response } = await tunnel(port, 'claude.ai:443');
  t.after(() => socket.destroy());
  assert.match(response, /200 Connection Established/);
  const payload = Buffer.from([0x16, 0x03, 0x03, 0x00, 0x03, 1, 2, 3]);
  const reply = once(socket, 'data'); socket.write(payload);
  assert.deepEqual((await reply)[0], payload);
  assert.equal(received[0].url, 'claude.ai:443');
  assert.equal(received[0].headers['proxy-authorization'], `Basic ${Buffer.from('user:secret').toString('base64')}`);
  assert.equal(relay.snapshot().tunnels, 1);
  assert.doesNotMatch(JSON.stringify(relay.snapshot()), /user|secret|payload/);
  const plain = await tunnel(port, 'claude.ai:80');
  t.after(() => plain.socket.destroy());
  assert.match(plain.response, /200/);
  assert.equal(received[1].url, 'claude.ai:80');
});
test('上游拒绝隧道时失败关闭，不回退直连；本机目标被拒绝', async t => {
  const { relay, received, port } = await fixture(t, socket => socket.end('HTTP/1.1 407 Proxy Authentication Required\r\n\r\n'));
  const failed = await tunnel(port, 'claude.ai:443');
  t.after(() => failed.socket.destroy());
  assert.match(failed.response, /502/);
  assert.equal(relay.snapshot().failed, 1);
  const denied = await tunnel(port, '127.0.0.1:3030');
  t.after(() => denied.socket.destroy());
  assert.match(denied.response, /400/);
  assert.equal(received.length, 1);
});
test('普通 HTTP 请求也使用同一代理路径', async t => {
  const { relay, port, received } = await fixture(t, socket => {
    socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
    socket.once('data', request => {
      assert.match(request.toString(), /^GET \/resource HTTP\/1.1/);
      assert.doesNotMatch(request.toString(), /Proxy-Authorization/i);
      socket.end('HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok');
    });
  });
  const result = await new Promise((resolve, reject) => {
    const request = http.get({ host: '127.0.0.1', port, path: 'http://claude.ai/resource' }, response => { response.resume(); resolve(response.statusCode); });
    request.on('error', reject);
  });
  assert.equal(result, 200);
  assert.equal(received[0].url, 'claude.ai:80');
  assert.equal(relay.snapshot().requests, 1);
});

async function launcherFixture(t, spawnBehavior) {
  const stateDir = await mkdtemp(path.join(tmpdir(), 'checkcc-desktop-'));
  await mkdir(path.join(stateDir, 'resources'));
  await writeFile(path.join(stateDir, 'resources/ko-KR.json'), '{}');
  let options, args, starts = 0;
  const child = new EventEmitter();
  child.stderr = new EventEmitter();
  Object.assign(child, { pid: 12345, exitCode: null, signalCode: null, unref() {}, kill() { this.signalCode = 'SIGTERM'; this.emit('exit', null, 'SIGTERM'); return true; } });
  const launcher = new DesktopLauncher({ stateDir, platform: 'win32', findExecutable: async () => path.join(stateDir, 'Claude.exe'), resolveProxy: () => null, startProcess: (_exe, argv, config) => {
    starts++; options = config; args = argv;
    child.exitCode = null;
    child.signalCode = null;
    queueMicrotask(() => spawnBehavior ? spawnBehavior(child) : child.emit('spawn'));
    return child;
  } });
  t.after(async () => { await launcher.close(); await rm(stateDir, { recursive: true, force: true }); });
  return { launcher, child, stateDir, config: () => ({ options, args, starts }) };
}

test('桌面语言跟随出口，关闭时只还原语言，保留客户端其它新设置', async t => {
  const { launcher, stateDir, config } = await launcherFixture(t);
  const profile = new DesktopLocale(stateDir);
  const originalLang = process.env.LANG;
  await mkdir(path.dirname(profile.file), { recursive: true });
  await writeFile(profile.file, JSON.stringify({ locale: 'zh-Hans', theme: 'light' }));
  await writeFile(profile.preferences, JSON.stringify({ intl: { accept_languages: 'zh-CN,zh', another: true } }));
  assert.equal((await launcher.launch({ locale: 'ko-KR' })).locale, 'ko-KR');
  assert.ok(config().args.includes('--lang=ko-KR'));
  assert.equal(config().options.env.LANG, 'ko_KR.UTF-8');
  assert.equal(config().options.env.LC_ALL, 'ko_KR.UTF-8');
  assert.equal(config().options.env.LANGUAGE, 'ko_KR:ko');
  assert.equal(process.env.LANG, originalLang);
  assert.equal(JSON.parse(await readFile(profile.file, 'utf8')).locale, 'ko-KR');
  assert.equal(JSON.parse(await readFile(profile.preferences, 'utf8')).intl.accept_languages, 'ko-KR,ko,en');
  assert.equal(JSON.parse(await readFile(profile.preferences, 'utf8')).intl.selected_languages, 'ko-KR,ko,en');
  await writeFile(profile.file, JSON.stringify({ locale: 'ko-KR', theme: 'dark', newSetting: true }));
  const stopped = await launcher.stop();
  assert.equal(stopped.state, 'idle');
  assert.equal(stopped.gateway, null);
  assert.deepEqual(JSON.parse(await readFile(profile.file, 'utf8')), { locale: 'zh-Hans', theme: 'dark', newSetting: true });
  assert.deepEqual(JSON.parse(await readFile(profile.preferences, 'utf8')), { intl: { accept_languages: 'zh-CN,zh', another: true } });
  await assert.rejects(readFile(profile.backup), { code: 'ENOENT' });
  assert.equal((await launcher.launch()).state, 'running');
  assert.equal(config().starts, 2);
});

test('语言切换保留第一次的原始备份，原本无语言字段时恢复为自动选择', async t => {
  const { stateDir } = await launcherFixture(t);
  const profile = new DesktopLocale(stateDir);
  await profile.apply('ko-KR');
  await profile.apply('en-US');
  const recovered = new DesktopLocale(stateDir);
  await recovered.restore();
  assert.ok(!Object.hasOwn(JSON.parse(await readFile(profile.file, 'utf8')), 'locale'));
});

test('保留用户在应用内显式选择的 spa:locale，同时系统与 Accept-Language 跟随出口并可恢复', async t => {
  const { stateDir } = await launcherFixture(t);
  const profile = new DesktopLocale(stateDir);
  const key = Buffer.concat([Buffer.from('_https://claude.ai\0'), Buffer.from([1]), Buffer.from('spa:locale')]);
  const original = Buffer.concat([Buffer.from([1]), Buffer.from('zh-Hans')]);
  let db = new ClassicLevel(profile.storage, { keyEncoding: 'buffer', valueEncoding: 'buffer' });
  await db.open();
  await db.put(key, original);
  await db.put(Buffer.from('unrelated-preference'), Buffer.from('keep-original'));
  await db.close();
  await profile.apply('ko-KR');
  assert.equal(JSON.parse(await readFile(profile.preferences, 'utf8')).intl.accept_languages, 'ko-KR,ko,en');
  assert.equal(JSON.parse(await readFile(profile.preferences, 'utf8')).intl.selected_languages, 'ko-KR,ko,en');
  db = new ClassicLevel(profile.storage, { keyEncoding: 'buffer', valueEncoding: 'buffer' });
  await db.open();
  assert.deepEqual(await db.get(key), original);
  await db.put(Buffer.from('another-new-setting'), Buffer.from('keep-new'));
  await db.close();
  await profile.restore();
  db = new ClassicLevel(profile.storage, { keyEncoding: 'buffer', valueEncoding: 'buffer' });
  await db.open();
  assert.deepEqual(await db.get(key), original);
  assert.equal((await db.get(Buffer.from('unrelated-preference'))).toString(), 'keep-original');
  assert.equal((await db.get(Buffer.from('another-new-setting'))).toString(), 'keep-new');
  await db.close();
});

test('受控客户端未能关闭时保留语言备份，不把仍运行的临时语言当作已恢复', async t => {
  const { launcher, child, stateDir } = await launcherFixture(t);
  const profile = new DesktopLocale(stateDir);
  await launcher.launch({ locale: 'ko-KR' });
  const kill = child.kill;
  child.kill = () => { throw new Error('close denied'); };
  await assert.rejects(launcher.close(), /close denied/);
  assert.equal(JSON.parse(await readFile(profile.file, 'utf8')).locale, 'ko-KR');
  assert.equal(JSON.parse(await readFile(profile.backup, 'utf8')).hadLocale, false);
  child.kill = kill;
  await launcher.close();
});
test('并发点击只启动一个桌面进程，代理只注入子进程，尚无流量不得算连通', async t => {
  const { launcher, config, child } = await launcherFixture(t);
  const original = process.env.HTTPS_PROXY;
  const [first, second] = await Promise.all([launcher.launch(), launcher.launch()]);
  assert.equal(config().starts, 1);
  assert.equal(first.state, 'running'); assert.equal(second.pid, first.pid);
  assert.equal(config().args.length, 1);
  assert.match(config().args[0], /^--user-data-dir=/);
  assert.deepEqual(config().options.stdio, ['ignore', 'ignore', 'pipe']);
  assert.equal(config().options.env.HTTPS_PROXY, first.gateway.url);
  assert.equal(process.env.HTTPS_PROXY, original);
  assert.equal(first.gateway.tunnels, 0);
  assert.equal(first.gateway.requests, 0);
  child.exitCode = 0; child.emit('exit', 0);
  assert.equal(launcher.snapshot().state, 'exited');
});
test('启动错误和单实例转交退出均不得冒充托管运行', async t => {
  const failed = await launcherFixture(t, child => child.emit('error', Object.assign(new Error('spawn denied'), { code: 'EACCES' })));
  await assert.rejects(failed.launcher.launch(), /spawn denied/);
  assert.equal(failed.launcher.snapshot().state, 'failed');
  const exited = await launcherFixture(t, child => { child.emit('spawn'); child.exitCode = 0; child.emit('exit', 0); });
  await assert.rejects(exited.launcher.launch(), /启动进程已退出/);
  assert.equal(exited.launcher.snapshot().state, 'failed');
});

test('客户端拒绝网络参数时保留真实原因，异常退出不误报已有实例', async t => {
  const rejected = await launcherFixture(t, child => {
    child.emit('spawn');
    child.stderr.emit('data', Buffer.from('Claude: refusing to start — a debugging or network-override switch is present on the command line.'));
    child.exitCode = 1; child.emit('exit', 1);
  });
  await assert.rejects(rejected.launcher.launch(), /（1）。客户端拒绝调试或网络覆盖启动参数/);
  const crashed = await launcherFixture(t, child => { child.emit('spawn'); child.exitCode = 2; child.emit('exit', 2); });
  await assert.rejects(crashed.launcher.launch(), /（2）。请检查 Claude 客户端日志/);
});

test('本机接口要求会话认证，保护关闭时仍可退出 Claude 桌面端', async t => {
  const stateDir = await mkdtemp(path.join(tmpdir(), 'checkcc-desktop-api-'));
  const originalState = process.env.CHECKCC_STATE_DIR, originalProxy = process.env.CHECKCC_PROXY;
  process.env.CHECKCC_STATE_DIR = stateDir;
  process.env.CHECKCC_PROXY = 'direct';
  const { startRepairHelper } = await import('./local-repair.mjs');
  const { createTestGuard } = await import('./test-fixtures/local-guard.mjs');
  let stopCalls = 0;
  const helper = await startRepairHelper(0, { createGuard: createTestGuard, stopDesktopProcesses: async () => { stopCalls++; } });
  t.after(async () => {
    await helper.closeRuntime();
    helper.server.closeAllConnections();
    await new Promise(resolve => helper.server.close(resolve));
    if (originalState === undefined) delete process.env.CHECKCC_STATE_DIR; else process.env.CHECKCC_STATE_DIR = originalState;
    if (originalProxy === undefined) delete process.env.CHECKCC_PROXY; else process.env.CHECKCC_PROXY = originalProxy;
    await rm(stateDir, { recursive: true, force: true });
  });
  const headers = { Origin: 'http://127.0.0.1:3030', 'X-CheckCC-Client': 'repair-ui' };
  const sessionResponse = await fetch(`${helper.url}/session`, { headers });
  assert.equal(sessionResponse.status, 200);
  const session = await sessionResponse.json();
  assert.equal(session.helperProtocol, HELPER_PROTOCOL);
  assert.equal(session.shutdown, 1);
  assert.equal(session.desktopLauncher, 1);
  const unauthorized = await fetch(`${helper.url}/claude-desktop`, { method: 'POST', headers: { ...headers, 'Content-Type': 'application/json' }, body: JSON.stringify({ action: 'launch' }) });
  assert.equal(unauthorized.status, 403);
  const disabled = await fetch(`${helper.url}/claude-desktop`, { method: 'POST', headers: { ...headers, 'Content-Type': 'application/json', 'X-CheckCC-Token': session.token }, body: JSON.stringify({ action: 'launch' }) });
  assert.equal(disabled.status, 409);
  assert.match((await disabled.json()).error, process.platform === 'darwin' ? /不支持托管/ : /请先开启保护/);
  const stopOptions = { method: 'POST', headers: { ...headers, 'Content-Type': 'application/json' }, body: JSON.stringify({ action: 'stop' }) };
  const unauthorizedStop = await fetch(`${helper.url}/claude-desktop`, stopOptions);
  assert.equal(unauthorizedStop.status, 403);
  assert.equal(stopCalls, 0);
  const stopped = await fetch(`${helper.url}/claude-desktop`, { ...stopOptions, headers: { ...stopOptions.headers, 'X-CheckCC-Token': session.token } });
  assert.equal(stopped.status, 200);
  assert.equal((await stopped.json()).desktopRunning, false);
  assert.equal(stopCalls, 1);
  const status = await (await fetch(`${helper.url}/claude-desktop`, { headers })).json();
  assert.equal(status.state, 'idle');
  assert.equal(status.gateway, null);
  const unauthorizedShutdown = await fetch(`${helper.url}/shutdown`, { method: 'POST', headers });
  assert.equal(unauthorizedShutdown.status, 403);
  const shutdown = await fetch(`${helper.url}/shutdown`, { method: 'POST', headers: { ...headers, 'X-CheckCC-Token': session.token } });
  assert.equal(shutdown.status, 200);
  assert.deepEqual(await shutdown.json(), { restored: true });
  const repeated = await fetch(`${helper.url}/shutdown`, { method: 'POST', headers: { ...headers, 'X-CheckCC-Token': session.token } });
  assert.equal(repeated.status, 200);
  assert.deepEqual(await repeated.json(), { restored: true });
});

test('macOS 退出 Claude 桌面端和残留辅助进程，独立 CLI 不进入关闭列表', async () => {
  const found = await listMacClaudeDesktopPids({
    uid: 501,
    run: async () => ({ stdout: [
      ' 100 501 /Applications/Claude.app/Contents/MacOS/Claude',
      ' 101 501 /Applications/Claude.app/Contents/Frameworks/Claude Helper (GPU).app/Contents/MacOS/Claude Helper (GPU)',
      ' 102 501 /Users/test/.local/bin/claude',
      ' 103 502 /Applications/Claude.app/Contents/MacOS/Claude',
    ].join('\n') }),
  });
  assert.deepEqual(found, [100, 101]);
  const scans = [found, [101], []];
  const signals = [];
  await stopClaudeDesktopProcesses({ platform: 'darwin', listMac: async () => scans.shift(), wait: async () => {}, signal: (...args) => signals.push(args) });
  assert.deepEqual(signals, [[100, 'SIGTERM'], [101, 'SIGTERM'], [101, 'SIGKILL']]);
});

test('findDesktop 在 Windows 上跳过 Squirrel 外层 stub 与 claude-code CLI，优先选择带 resources 的桌面主程序', async t => {
  const root = await mkdtemp(path.join(tmpdir(), 'checkcc-find-desktop-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const stub = path.join(root, 'AnthropicClaude', 'Claude.exe');
  const versioned = path.join(root, 'AnthropicClaude', 'app-1.2.3', 'Claude.exe');
  const cli = path.join(root, 'Claude-Data', 'claude_pkg', 'claude-code', '2.0.0', 'claude.exe');
  await mkdir(path.dirname(stub), { recursive: true });
  await mkdir(path.join(path.dirname(versioned), 'resources'), { recursive: true });
  await mkdir(path.dirname(cli), { recursive: true });
  await writeFile(stub, '');
  await writeFile(versioned, '');
  await writeFile(path.join(path.dirname(versioned), 'resources', 'app.asar'), '');
  await writeFile(cli, '');

  const picked = await findDesktop({
    platform: 'win32',
    env: {},
    targets: async () => ({ packages: [], programs: [stub, versioned, cli] }),
  });
  assert.equal(picked, versioned);

  await assert.rejects(
    findDesktop({
      platform: 'win32',
      env: {},
      targets: async () => ({ packages: [], programs: [cli] }),
    }),
    /未找到 Claude 桌面应用包/,
  );
});

test('Issue #18: 新版 unpacked/pak 结构的 Windows Claude Desktop 通过界面语言校验', async t => {
  const root = await mkdtemp(path.join(tmpdir(), 'checkcc-unpacked-pak-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const exe = path.join(root, 'Claude_18.35363', 'app', 'Claude.exe');
  await mkdir(path.join(path.dirname(exe), 'resources', 'app'), { recursive: true });
  await mkdir(path.join(path.dirname(exe), 'locales'), { recursive: true });
  await writeFile(exe, '');
  await writeFile(path.join(path.dirname(exe), 'locales', 'en-US.pak'), '');

  const child = new EventEmitter();
  child.stderr = new EventEmitter();
  Object.assign(child, { pid: 22345, exitCode: null, signalCode: null, unref() {}, kill() { this.signalCode = 'SIGTERM'; this.emit('exit', null, 'SIGTERM'); return true; } });
  const launcher = new DesktopLauncher({
    stateDir: path.join(root, 'state'),
    platform: 'win32',
    findExecutable: async () => exe,
    resolveProxy: () => null,
    startProcess: () => { queueMicrotask(() => child.emit('spawn')); return child; },
  });
  t.after(() => launcher.close());
  const res = await launcher.launch({ locale: 'en-US' });
  assert.equal(res.state, 'running');
  assert.equal(res.locale, 'en-US');
});

test('windowsClaudeTargets 忽略空的 Appx InstallLocation 且 stopClaudeDesktopProcesses 过滤空路径桌面进程', async () => {
  const { windowsClaudeTargets } = await import('./windows-claude-targets.mjs');
  const found = await windowsClaudeTargets({
    env: { LOCALAPPDATA: path.join(tmpdir(), 'nonexistent-local-' + Date.now()) },
    home: path.join(tmpdir(), 'nonexistent-home-' + Date.now()),
    exec: async (_ps, args) => {
      assert.ok(args[3].includes('if ($_.InstallLocation)'));
      return { stdout: JSON.stringify([{ package: 'Claude_pzs8sxrjxfjjc', exe: '' }]) };
    },
  });
  assert.deepEqual(found.packages, ['Claude_pzs8sxrjxfjjc']);
  assert.deepEqual(found.programs, []);

  let capturedScript = '';
  await stopClaudeDesktopProcesses({
    platform: 'win32',
    run: async (_ps, args) => { capturedScript = args[3]; return { stdout: '' }; },
  });
  assert.ok(capturedScript.includes('if ($_.SessionId -ne $session) { return $false }'));
  assert.ok(capturedScript.includes('if (-not $_.Path -or ($_.Path -match $cliPath)) { return $false }'));
  assert.ok(capturedScript.includes('try { $exited = $_.HasExited }'));
});

test('Batch-3 回归: DesktopLauncher 子进程意外退出后清理 relay、gatewayUrl 并还原语言配置', async t => {
  const root = await mkdtemp(path.join(tmpdir(), 'checkcc-launcher-exit-cleanup-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const exe = path.join(root, 'Claude_exit', 'app', 'Claude.exe');
  await mkdir(path.join(path.dirname(exe), 'resources', 'app'), { recursive: true });
  await mkdir(path.join(path.dirname(exe), 'locales'), { recursive: true });
  await writeFile(exe, '');
  await writeFile(path.join(path.dirname(exe), 'locales', 'ja.pak'), '');

  const child = new EventEmitter();
  child.stderr = new EventEmitter();
  Object.assign(child, { pid: 33456, exitCode: null, signalCode: null, unref() {}, kill() { this.exitCode = 0; this.emit('exit', 0, null); return true; } });
  const launcher = new DesktopLauncher({
    stateDir: path.join(root, 'state'),
    platform: 'win32',
    findExecutable: async () => exe,
    resolveProxy: () => null,
    startProcess: () => { queueMicrotask(() => child.emit('spawn')); return child; },
  });
  let restoreCalls = 0;
  const originalRestore = launcher.localeProfile.restore.bind(launcher.localeProfile);
  launcher.localeProfile.restore = async () => {
    restoreCalls++;
    return originalRestore();
  };
  t.after(() => launcher.close());
  const started = await launcher.launch({ locale: 'ja-JP' });
  assert.equal(started.state, 'running');
  assert.ok(started.gateway);
  const relayServer = launcher.relay?.server;
  assert.equal(Boolean(relayServer?.listening), true);

  child.exitCode = 1;
  child.emit('exit', 1, null);
  assert.equal(launcher.snapshot().state, 'exited');
  await launcher.stop();
  const afterExit = launcher.snapshot();
  assert.equal(afterExit.state, 'idle');
  assert.equal(afterExit.gateway, null);
  assert.equal(afterExit.startedAt, null);
  assert.equal(launcher.relay, null);
  assert.equal(relayServer?.listening, false);
  assert.equal(restoreCalls, 1);
  const restoredCfg = JSON.parse(await readFile(path.join(root, 'state', 'managed-claude-desktop', 'config.json'), 'utf8'));
  assert.equal(restoredCfg.locale, undefined);
});
