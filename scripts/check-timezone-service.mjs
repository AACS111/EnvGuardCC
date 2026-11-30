import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { buildTimezoneService } from './build-timezone-service.mjs';
import { applyTimezoneWithService, applyHostsGuardWithService, timezoneInstallScript, resetTimezoneServiceAuthorization } from './timezone-service.mjs';
import { setSystemTimezone } from './system-timezone.mjs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { mkdtemp, rm } from 'node:fs/promises';
import { applyHostsBlock, stripHostsBlock } from './local-guard.mjs';
const exec = promisify(execFile);

test('无可用服务且禁止安装时不调用服务修改', async () => {
  for (const state of ['notInstalled', 'unavailable', 'updateRequired']) {
    const calls = [];
    assert.equal(await applyTimezoneWithService('Asia/Seoul', false, {
      isSupported: () => true, allowInstall: false,
      request: async args => { calls.push(args); return { state, ok: false }; },
    }), false);
    assert.deepEqual(calls, [['status']]);
  }

});

test('服务就绪时修改与恢复均复用同一通道，失败不重复申请临时权限', async () => {
  for (const automatic of [false, true]) {
    const calls = [];
    assert.equal(await applyTimezoneWithService('Asia/Seoul', automatic, {
      isSupported: () => true, allowInstall: false,
      request: async args => { calls.push(args); return { state: 'ready', ok: true }; },
    }), true);
    assert.deepEqual(calls, [['status'], ['set', 'Asia/Seoul', String(automatic)]]);
  }
  let prompts = 0;
  await setSystemTimezone('Asia/Seoul', {
    platform: 'darwin', useService: true, service: async () => true,
    checkZone: async () => {}, read: async () => 'Asia/Seoul', readAutomatic: async () => false,
    run: async () => { prompts++; },
  });
  assert.equal(prompts, 0);
  await assert.rejects(setSystemTimezone('Asia/Seoul', {
    platform: 'darwin', useService: true, service: async () => { throw new Error('service failed'); },
    checkZone: async () => {}, run: async () => { prompts++; },
  }), /service failed/);
  assert.equal(prompts, 0);
});

test('安装脚本将含特殊字符的路径当数据，校验复制后的文件并具备失败回滚', async () => {
  const script = timezoneInstallScript("/tmp/a'; touch /tmp/not-executed; '/daemon", 'a'.repeat(64), '/tmp/service.plist', 'b'.repeat(64));
  assert.match(script, /shasum -a 256 -c -/);
  assert.match(script, /trap cleanup EXIT/);
  assert.match(script, /old-daemon/);
  assert.match(script, /chown root:wheel/);
  // Syntax-check without executing any installer command or requiring root.
  if (process.platform !== 'win32') await exec('/bin/sh', ['-n', '-c', script]);
  assert.throws(() => timezoneInstallScript('/tmp/file', 'bad hash', '/tmp/plist', 'b'.repeat(64)), /校验值/);
});

test('原生服务真实编译；拒绝非 root 启动并校验时区输入', { skip: process.platform !== 'darwin', timeout: 120000 }, async () => {
  await buildTimezoneService();
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const dir = path.join(root, 'node_modules/.checkcc-timezone-service');
  for (const [zone, expected] of [['Asia/Seoul', 'valid'], ['../etc/passwd', 'invalid'], ['Asia/Seoul;id', 'invalid'], ['Asia/NoSuchZone', 'invalid']]) {
    assert.equal((await exec(path.join(dir, 'daemon'), ['--validate-zone', zone])).stdout.trim(), expected);
  }
  if (process.getuid() !== 0) await assert.rejects(exec(path.join(dir, 'daemon'), []), error => error.code === 1);
  await exec('/usr/bin/codesign', ['--verify', '--strict', path.join(dir, 'bridge')]);
  await exec('/usr/bin/codesign', ['--verify', '--strict', path.join(dir, 'daemon')]);
});


test('首次使用自动绑定服务；取消后后台调用不反复弹窗，显式重试可再次授权', async () => {
  resetTimezoneServiceAuthorization();
  let installed = false, installs = 0;
  const options = {
    isSupported: () => true,
    install: async () => { installs++; installed = true; },
    request: async args => args[0] === 'status' ? { state: installed ? 'ready' : 'notInstalled', ok: installed } : { state: 'ready', ok: true },
  };
  assert.equal(await applyTimezoneWithService('Asia/Seoul', false, options), true);
  assert.equal(await applyTimezoneWithService('Asia/Shanghai', true, options), true);
  assert.equal(installs, 1);
  resetTimezoneServiceAuthorization();
  installed = false; installs = 0;
  options.install = async () => { installs++; throw new Error('用户取消'); };
  await assert.rejects(applyTimezoneWithService('Asia/Seoul', false, options), /用户取消/);
  await assert.rejects(applyTimezoneWithService('Asia/Seoul', false, options), /尚未获得授权/);
  assert.equal(installs, 1);
  resetTimezoneServiceAuthorization();
  await assert.rejects(applyTimezoneWithService('Asia/Seoul', false, options), /用户取消/);
  assert.equal(installs, 2);
  resetTimezoneServiceAuthorization();
});

test('hosts 启停、时区恢复和应用重启共用已批准的服务，仅安装一次', async () => {
  resetTimezoneServiceAuthorization();
  let installed = false, installs = 0;
  const calls = [];
  const options = {
    isSupported: () => true,
    install: async () => { installs++; installed = true; },
    request: async args => {
      calls.push(args);
      return args[0] === 'status' ? { state: installed ? 'ready' : 'notInstalled', ok: installed } : { state: 'ready', ok: true };
    },
  };
  for (let i = 0; i < 3; i++) {
    await applyHostsGuardWithService(true, ['claude.ai', 'api.anthropic.com'], options);
    await applyTimezoneWithService('Asia/Seoul', false, options);
    await applyHostsGuardWithService(false, [], options);
    await applyTimezoneWithService('Asia/Shanghai', true, options);
  }
  const relaunched = await import('./timezone-service.mjs?authorization-relaunch');
  await relaunched.applyHostsGuardWithService(true, ['claude.ai'], options);
  await relaunched.applyHostsGuardWithService(false, [], options);
  assert.equal(installs, 1);
  assert.ok(calls.some(args => args[0] === 'guard' && args[1] === 'true'));
  assert.ok(calls.some(args => args[0] === 'guard' && args[1] === 'false' && args[2] === '[]'));
  resetTimezoneServiceAuthorization();
});

test('hosts 和时区的并发首次操作合并授权，取消后不自动反复授权', async () => {
  resetTimezoneServiceAuthorization();
  let installed = false, installs = 0, release;
  const waiting = new Promise(resolve => { release = resolve; });
  const options = {
    isSupported: () => true,
    install: async () => { installs++; await waiting; installed = true; },
    request: async args => args[0] === 'status' ? { state: installed ? 'ready' : 'notInstalled', ok: installed } : { ok: true },
  };
  const operations = Promise.all([applyHostsGuardWithService(true, ['claude.ai'], options), applyTimezoneWithService('Asia/Seoul', false, options)]);
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(installs, 1);
  release(); await operations;
  resetTimezoneServiceAuthorization(); installed = false; installs = 0;
  options.install = async () => { installs++; throw new Error('用户取消'); };
  await assert.rejects(applyHostsGuardWithService(true, ['claude.ai'], options), /用户取消/);
  await assert.rejects(applyTimezoneWithService('Asia/Seoul', false, options), /尚未获得授权/);
  assert.equal(installs, 1);
  resetTimezoneServiceAuthorization();
});

test('服务暂不可用时 hosts 不放行、不降级逐次提权', async () => {
  const options = { isSupported: () => true, allowInstall: false, request: async () => ({ state: 'unavailable', ok: false }) };
  assert.equal(await applyHostsGuardWithService(false, [], options), false);
  await assert.rejects(applyHostsGuardWithService(false, [], { ...options, request: async args => args[0] === 'status' ? { state: 'ready', ok: true } : { ok: false } }), /本地防误连系统服务操作失败/);
});

test('原生 hosts 操作限制域名与输入大小，精确保留用户内容并兼容旧受管区块', { skip: process.platform !== 'darwin', timeout: 120000 }, async t => {
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const fixture = await mkdtemp(path.join(root, 'node_modules/.envguard-hosts-native-'));
  t.after(() => rm(fixture, { recursive: true, force: true }));
  const source = path.join(root, 'desktop/macos/timezone-service');
  const executable = path.join(fixture, 'hosts-fixture');
  await exec('/usr/bin/xcrun', ['swiftc', '-swift-version', '5', '-parse-as-library', path.join(source, 'Shared.swift'), path.join(source, 'GuardHosts.swift'), path.join(root, 'scripts/test-fixtures/guard-hosts.swift'), '-o', executable], { timeout: 120000 });
  const original = '# user mapping\r\n127.0.0.1 localhost\r\n192.0.2.5 internal.example\r\n';
  const domains = ['claude.ai', 'api.anthropic.com'];
  const blocked = applyHostsBlock(original, domains);
  const legacy = original + '# >>> EnvGuardCC fail-closed (old) >>>\r\n0.0.0.0 claude.ai\r\n# <<< EnvGuardCC fail-closed (old) <<<\r\n';
  const cases = [
    { content: original, domains, blocked: true },
    { content: blocked, domains, blocked: true },
    { content: blocked, domains: [], blocked: false },
    { content: legacy, domains: [], blocked: false },
    ...['localhost', 'home.arpa', 'foo.home.arpa', 'test.local', '127.0.0.1', '../etc/passwd', 'x.com\n0.0.0.0 localhost', 'a'.repeat(64) + '.com'].map(domain => ({ content: original, domains: [domain], blocked: true })),
    { content: original, domains: Array(257).fill('example.com'), blocked: true },
    { content: original, domains: { path: '/etc/hosts' }, blocked: true },
    { content: original, domains, blocked: false },
  ];
  const results = JSON.parse((await exec(executable, [JSON.stringify(cases)])).stdout);
  assert.equal(results[0].content, blocked);
  assert.equal(results[1].content, blocked);
  assert.equal(results[2].content, original);
  assert.equal(results[3].content, stripHostsBlock(legacy));
  assert.ok(results.slice(4).every(result => result.ok === false));
  // Native bridge must reject bad input before reaching any privileged service.
  const bridge = path.join(root, 'node_modules/.checkcc-timezone-service/bridge');
  await assert.rejects(exec(bridge, ['guard', 'true', '["evil\\nlocalhost"]']), error => JSON.parse(error.stdout).state === 'invalid');
});
