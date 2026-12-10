import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import { once } from 'node:events';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import {
  GUARD_DOMAINS,
  GUARD_END_MARKER,
  GUARD_START_MARKER,
  QUIC_FIREWALL_RULE_PREFIX,
  applyHostsBlock,
  buildWindowsFirewallScript,
  createLocalGuard,
  createWindowsGuardWorkerClient,
  formatPowerShellExecError,
  hasHostsBlock,
  readLocalGuardSettings,
  stripHostsBlock,
} from './local-guard.mjs';
import { buildFirewallOnlyScript, createGuardWorkerServer } from './local-guard-worker.mjs';
import {
  DEFAULT_GATEKEEPER_PORT,
  backupPathFor,
  createLocalGatekeeper,
  isBlockedHost,
  parseLoopbackProxyTarget,
} from './local-gatekeeper.mjs';
import { restoreFromBackupFile } from './gatekeeper-watchdog.mjs';
import { selectedProxy } from './gateway-proxy.mjs';
import { createProtectionService } from './protection-service.mjs';
import {
  DEFAULT_GUARD_SITES,
  normalizeGuardSites,
  readGuardSitesSync,
  resolveGuardHostsDomains,
  resolveGuardSuffixes,
  saveGuardSites,
} from './guard-sites.mjs';
import { windowsClaudeTargets } from './windows-claude-targets.mjs';

test('hosts 受管区块写入幂等、保留原内容且可精确清除', () => {
  const original = '# system hosts\r\n127.0.0.1 localhost\r\n';
  const blocked = applyHostsBlock(original);
  assert.equal(hasHostsBlock(blocked), true);
  assert.ok(blocked.includes('127.0.0.1 localhost'));
  assert.ok(blocked.includes('0.0.0.0 claude.ai'));
  assert.ok(blocked.includes(':: api.anthropic.com'));
  assert.equal(applyHostsBlock(blocked), blocked);
  const restored = stripHostsBlock(blocked);
  assert.equal(hasHostsBlock(restored), false);
  assert.equal(restored, original);
});

test('升级时释放完整版的 hosts 区块并保留用户条目', () => {
  const legacy = '# >>> EnvGuardCC fail-closed (ce7b1c3e8bb5daf9) >>>\r\n0.0.0.0 api.openai.com\r\n::1 chatgpt.com\r\n# <<< EnvGuardCC fail-closed (ce7b1c3e8bb5daf9) <<<\r\n';
  const before = '127.0.0.1 localhost\r\n';
  const after = '192.0.2.2 custom.example\r\n';
  assert.equal(hasHostsBlock(before + legacy + after), true);
  assert.equal(stripHostsBlock(before + legacy + after), before + after);
  assert.equal(stripHostsBlock(before + legacy.replace(') <<<', '2) <<<') + after), before + legacy.replace(') <<<', '2) <<<') + after);
});

test('门卫退出主动关闭浏览器尚未断开的 CONNECT 隧道', { timeout: 5000 }, async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'checkcc-gatekeeper-tunnel-'));
  const target = net.createServer(socket => socket.on('data', () => {}));
  target.listen(0, '127.0.0.1');
  await once(target, 'listening');
  const gatekeeper = createLocalGatekeeper({ stateDir: dir, takeoverSystemProxy: false });
  const { port } = await gatekeeper.start(0);
  const client = net.createConnection(port, '127.0.0.1');
  t.after(async () => {
    client.destroy();
    await gatekeeper.stop();
    await new Promise(resolve => target.close(resolve));
    await rm(dir, { recursive: true, force: true });
  });
  await once(client, 'connect');
  const reply = once(client, 'data');
  client.write(`CONNECT 127.0.0.1:${target.address().port} HTTP/1.1\r\n\r\n`);
  assert.match(String((await reply)[0]), /200 Connection Established/);
  const closed = once(client, 'close');
  await gatekeeper.stop();
  await closed;
});

test('门卫域名匹配精准命中 Claude 域名（含静态资源与 MCP 辅助域名）并放行其他网站', () => {
  assert.equal(isBlockedHost('claude.ai'), true);
  assert.equal(isBlockedHost('www.claude.ai'), true);
  assert.equal(isBlockedHost('api.anthropic.com'), true);
  assert.equal(isBlockedHost('console.anthropic.com.'), true);
  assert.equal(isBlockedHost('sub.claude.com'), true);
  assert.equal(isBlockedHost('claudeusercontent.com'), true);
  assert.equal(isBlockedHost('bridge.claudeusercontent.com'), true);
  assert.equal(isBlockedHost('claudemcpcontent.com'), true);
  assert.equal(isBlockedHost('app.claudemcpcontent.com'), true);
  assert.equal(isBlockedHost('google.com'), false);
  assert.equal(isBlockedHost('github.com'), false);
  assert.equal(isBlockedHost('notclaude.ai'), false);

  const defaultHosts = resolveGuardHostsDomains(DEFAULT_GUARD_SITES);
  for (const domain of [
    'a.claude.com',
    'assets.claude.ai',
    'downloads.claude.ai',
    'bridge.claudeusercontent.com',
    'www.claudeusercontent.com',
    's-cdn.anthropic.com',
    'assets-proxy.anthropic.com',
    'o1158394.ingest.us.sentry.io',
  ]) {
    assert.ok(defaultHosts.includes(domain), `guard-sites hostsDomains should include ${domain}`);
    assert.ok(GUARD_DOMAINS.includes(domain), `GUARD_DOMAINS should include ${domain}`);
  }
});

test('windowsClaudeTargets 同时识别 MSIX、Squirrel 与 Claude-Data 内嵌 claude.exe，并忽略缺失目录', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'checkcc-win-targets-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  const local = path.join(dir, 'AppData', 'Local');
  const squirrelExe = path.join(local, 'AnthropicClaude', 'app-1.2.3', 'Claude.exe');
  const embeddedV1 = path.join(local, 'Claude-Data', 'Claude_pzs8sxrjxfjjc', 'claude-code', '2.0.10', 'claude.exe');
  const embeddedV2 = path.join(local, 'Claude-Data', 'Claude_pzs8sxrjxfjjc', 'claude-code', '2.0.11', 'claude.exe');
  const embeddedNestedHash = path.join(local, 'Claude-Data', 'Claude_pzs8sxrjxfjjc', 'claude-code', '2.1.334', '1e0f0968ccce', 'claude.exe');
  const emptyPkgDir = path.join(local, 'Claude-Data', 'OtherPkg');
  await mkdir(path.dirname(squirrelExe), { recursive: true });
  await mkdir(path.dirname(embeddedV1), { recursive: true });
  await mkdir(path.dirname(embeddedV2), { recursive: true });
  await mkdir(path.dirname(embeddedNestedHash), { recursive: true });
  await mkdir(emptyPkgDir, { recursive: true });
  await writeFile(squirrelExe, 'stub');
  await writeFile(embeddedV1, 'stub');
  await writeFile(embeddedV2, 'stub');
  await writeFile(embeddedNestedHash, 'stub');

  const msixExe = 'C:\\Program Files\\WindowsApps\\Claude_1.0.0\\app\\Claude.exe';
  const result = await windowsClaudeTargets({
    env: { LOCALAPPDATA: local },
    home: dir,
    exec: async () => ({
      stdout: JSON.stringify([{ package: 'Claude_pzs8sxrjxfjjc', exe: msixExe }]),
    }),
  });
  assert.deepEqual(result.packages, ['Claude_pzs8sxrjxfjjc']);
  assert.ok(result.programs.includes(msixExe));
  assert.ok(result.programs.includes(squirrelExe));
  assert.ok(result.programs.includes(embeddedV1));
  assert.ok(result.programs.includes(embeddedV2));
  assert.ok(result.programs.includes(embeddedNestedHash));

  // 缺失 Claude-Data 与 AnthropicClaude 目录时应平稳忽略 ENOENT
  const emptyLocal = path.join(dir, 'EmptyLocal');
  const minimal = await windowsClaudeTargets({
    env: { LOCALAPPDATA: emptyLocal },
    home: dir,
    exec: async () => ({ stdout: '[]' }),
  });
  assert.deepEqual(minimal, { packages: [], programs: [] });
});

test('受保护站点支持勾选 Codex/OpenAI、Google/Gemini 与自定义域名，且锁定 Claude', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'checkcc-guard-sites-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  assert.deepEqual(readGuardSitesSync(dir), { presets: ['claude'], customDomains: [] });
  assert.deepEqual(normalizeGuardSites({ presets: ['openai'], customDomains: ['https://Perplexity.ai/search'] }), {
    presets: ['claude', 'openai'],
    customDomains: ['perplexity.ai'],
  });
  await assert.rejects(() => saveGuardSites(dir, { presets: ['claude'], customDomains: ['localhost'] }));

  const saved = await saveGuardSites(dir, { presets: ['openai', 'google'], customDomains: ['perplexity.ai'] });
  const suffixes = resolveGuardSuffixes(saved);
  assert.equal(isBlockedHost('chatgpt.com', suffixes), true);
  assert.equal(isBlockedHost('codex-cloud-backend.chatgpt.com', suffixes), true);
  assert.equal(isBlockedHost('api.openai.com', suffixes), true);
  assert.equal(isBlockedHost('gemini.google.com', suffixes), true);
  assert.equal(isBlockedHost('perplexity.ai', suffixes), true);
  assert.equal(isBlockedHost('github.com', suffixes), false);

  const hostsDomains = resolveGuardHostsDomains(saved);
  assert.ok(hostsDomains.includes('chatgpt.com'));
  assert.ok(hostsDomains.includes('gemini.google.com'));
  assert.ok(hostsDomains.includes('perplexity.ai'));
});

test('Windows 防火墙脚本按 Claude.exe 路径生成出站阻断与清理命令', () => {
  const engageScript = buildWindowsFirewallScript({
    action: 'engage',
    programs: ['C:\\Users\\demo\\AppData\\Local\\AnthropicClaude\\Claude.exe'],
    hostsPath: 'C:\\Windows\\System32\\drivers\\etc\\hosts',
    hostsContent: applyHostsBlock(''),
  });
  assert.ok(engageScript.includes('Get-NetFirewallRule -DisplayName "EnvGuardCC-LocalGuard-*"'));
  assert.ok(engageScript.includes('New-NetFirewallRule -DisplayName \'EnvGuardCC-LocalGuard-Claude-1\' -Direction Outbound -Action Block'));
  assert.ok(engageScript.includes('Claude.exe'));
  assert.ok(engageScript.includes('ipconfig /flushdns'));

  const releaseScript = buildWindowsFirewallScript({
    action: 'release',
    programs: [],
    hostsPath: 'C:\\Windows\\System32\\drivers\\etc\\hosts',
    hostsContent: '',
  });
  assert.ok(releaseScript.includes('Remove-NetFirewallRule'));
  assert.equal(releaseScript.includes('New-NetFirewallRule'), false);
});

test('看门狗在主进程非正常退出残留备份时自动还原 Windows 系统代理并删除备份', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'checkcc-watchdog-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const backupFile = backupPathFor(dir);
  await writeFile(
    backupFile,
    JSON.stringify({
      version: 1,
      platform: 'win32',
      gatekeeperAddress: 'http://127.0.0.1:43210',
      original: { proxyEnable: true, proxyServer: '127.0.0.1:7890' },
    }),
    'utf8'
  );

  const calls = [];
  let timedOut = false;
  const fakeRun = (cmd, args) => {
    calls.push([cmd, ...args]);
    if (args[0] === 'query') return '    ProxyServer    REG_SZ    127.0.0.1:43210\r\n';
    if (!timedOut) {
      timedOut = true;
      throw Object.assign(new Error('simulation timeout'), { code: 'ETIMEDOUT' });
    }
    return '';
  };

  const result = restoreFromBackupFile(backupFile, { platform: 'win32', run: fakeRun });
  assert.equal(result.restored, true);
  assert.ok(calls.some((c) => c[0] === 'reg' && c.includes('ProxyEnable') && c.includes('1')));
  assert.ok(calls.some((c) => c[0] === 'reg' && c.includes('ProxyServer') && c.includes('127.0.0.1:7890')));

  // 第二次调用因备份已删除，不再重复修改
  const second = restoreFromBackupFile(backupFile, { platform: 'win32', run: fakeRun });
  assert.equal(second.restored, false);
  assert.equal(second.reason, 'no_backup');

  await writeFile(backupFile, JSON.stringify(result.backup));
  const changed = restoreFromBackupFile(backupFile, { run: (_cmd, args) => {
    assert.equal(args[0], 'query');
    return '    ProxyServer    REG_SZ    127.0.0.1:10809\r\n';
  } });
  assert.deepEqual(changed, { restored: false, reason: 'proxy_changed' });
});

test('selectedProxy 在系统代理指向门卫地址时自动穿透还原真实上游，防止自环', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'checkcc-unwrap-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  await writeFile(
    backupPathFor(dir),
    JSON.stringify({
      version: 1,
      platform: 'win32',
      gatekeeperAddress: 'http://127.0.0.1:43210',
      original: { proxyEnable: true, proxyServer: '127.0.0.1:7890' },
    }),
    'utf8'
  );

  const resolved = selectedProxy({
    env: { CHECKCC_STATE_DIR: dir },
    providedSystemProxy: 'http://127.0.0.1:43210',
  });
  assert.equal(resolved.url.origin, 'http://127.0.0.1:7890');
  assert.equal(resolved.source, 'system');
});

test('本地防误连始终默认开启，并与门卫和 hosts 联动', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'checkcc-local-guard-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const hostsFile = path.join(dir, 'hosts');
  await writeFile(hostsFile, '127.0.0.1 localhost\n', 'utf8');

  const gatekeeper = createLocalGatekeeper({
    stateDir: dir,
    platform: 'linux',
    takeoverSystemProxy: false,
  });
  t.after(() => gatekeeper.stop());

  const guard = createLocalGuard({
    stateDir: dir,
    platform: 'linux',
    hostsPath: hostsFile,
    writePosixHosts: async (file, content) => writeFile(file, content, 'utf8'),
    gatekeeper,
  });

  assert.equal(guard.isEnabled(), true);
  const engaged = await guard.engage();
  assert.equal(engaged.enabled, true);
  assert.equal(engaged.active, true);
  assert.equal(engaged.domains, GUARD_DOMAINS.length);
  assert.equal(gatekeeper.status().blocked, true);
  const hostsAfterEngage = await readFile(hostsFile, 'utf8');
  assert.ok(hostsAfterEngage.includes(GUARD_START_MARKER));
  assert.ok(hostsAfterEngage.includes(GUARD_END_MARKER));

  const released = await guard.release();
  assert.equal(released.active, false);
  assert.equal(gatekeeper.status().blocked, false);
  assert.equal(await readFile(hostsFile, 'utf8'), '127.0.0.1 localhost\n');
});

for (const platform of ['win32', 'darwin']) test(`${platform} ProtectionService 生命周期联动：启动放行、关闭自动阻断并关受管浏览器、退出彻底释放`, async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'checkcc-guard-lifecycle-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  const events = [];
  let blocked = true;
  let releaseError;
  let tunReady = false;
  let exitError;
  let exitIp = '198.51.100.10';
  let exitChecks = 0;
  const tun = {
    status: () => ({ state: tunReady ? 'ready' : 'missing' }),
    refresh: async () => tun.status(),
  };
  const localGuard = {
    isEnabled: () => true,
    blockProxy: async () => { blocked = true; },
    engage: async () => {
      blocked = true;
      events.push('guard:engage');
      return { enabled: true, active: true };
    },
    release: async ({ canUnblock } = {}) => {
      if (canUnblock) assert.equal(canUnblock(), true);
      if (releaseError) throw releaseError;
      blocked = false;
      events.push('guard:release');
      return { enabled: true, active: false };
    },
  };

  let zone = platform === 'darwin' ? 'Asia/Shanghai' : 'China Standard Time';
  const runtime = {
    policy: {},
    enabled: false,
    clients: new Map([['web', {}]]),
    load: async () => {},
    apply: async () => ({ results: [{ target: 'web', state: 'verified', detail: 'ok' }] }),
    restore: async () => {
      events.push('browser:restore');
      return { results: [{ target: 'web', state: 'restored', detail: 'ok' }] };
    },
    close: async () => {
      events.push('browser:close');
      return { results: [{ target: 'web', state: 'restored', detail: 'closed' }] };
    },
  };
  const browserCloak = {
    sync: async () => {
      events.push('browser:apply');
      return {
        results: [{ target: 'web', state: 'verified', detail: 'ok' }],
        requestProbe: { state: 'verified', detail: 'ok' },
      };
    },
    close: async () => {},
  };

  const service = createProtectionService({
    stateDir: dir,
    runtime,
    browserCloak,
    localGuard,
    tun,
    platform,
    currentZone: async () => zone,
    setZone: async (next) => { zone = next; return next; },
    canTest: () => true,
    detectExit: async () => {
      exitChecks++;
      if (exitError) throw exitError;
      return {
        primary: { ip: exitIp, countryCode: 'US', city: 'Los Angeles', timezone: 'America/Los_Angeles', hosting: false },
        consistentCountry: true,
      };
    },
    gatewayRequest: async endpoint => endpoint === '/__checkcc/simulation' ? { state: 'passed' } : { cloak: { enabled: false } },
  });

  await assert.rejects(service.start('http://localhost:3000'), /虚拟网卡/);
  assert.equal(service.report().enabled, false);
  assert.equal(service.report().tun.state, 'missing');
  assert.equal(blocked, true);
  assert.ok(!events.includes('guard:release'));

  tunReady = true;
  releaseError = new Error('hosts 写入失败');
  await assert.rejects(service.start('http://localhost:3000'), /本地防误连放行失败.*hosts/);
  assert.equal(service.report().enabled, false);
  assert.equal(blocked, true);
  releaseError = undefined;
  events.length = 0;
  await service.start('http://localhost:3000');
  assert.equal(blocked, false);
  assert.deepEqual(events, ['browser:apply', 'guard:release']);
  const initialChecks = exitChecks;

  tunReady = false;
  await Promise.all([service.checkTun(), service.checkTun()]);
  assert.equal(blocked, true);
  assert.equal(service.report().enabled, false);
  assert.equal(service.report().tun.state, 'missing');
  assert.equal(service.report().desiredEnabled, true);
  assert.equal(JSON.parse(await readFile(service.preferenceFile, 'utf8')).enabled, true);
  await service.checkTun();
  assert.equal(exitChecks, initialChecks);

  tunReady = true;
  exitError = new Error('出口暂不可用');
  await assert.rejects(service.checkTun(), /出口暂不可用/);
  assert.equal(blocked, true, '仅路由就绪时仍须等出口识别和配置应用成功');
  assert.equal(service.report().enabled, false);

  exitError = undefined;
  exitIp = '198.51.100.11';
  events.length = 0;
  await Promise.all([service.checkTun(), service.checkTun()]);
  assert.equal(service.report().enabled, true);
  assert.equal(service.report().target.ip, exitIp);
  assert.equal(blocked, false);
  assert.deepEqual(events, ['browser:apply', 'guard:release']);
  await service.checkTun();
  assert.equal(exitChecks, initialChecks + 2, '并发和后续路由检查不会重复开启保护');

  events.length = 0;
  await service.stop('http://localhost:3000');
  assert.equal(blocked, true);
  assert.ok(events.includes('browser:close'));
  assert.equal(events[0], 'guard:engage');

  await service.start('http://localhost:3000');
  tunReady = false;
  await service.checkTun();
  await service.stop();
  tunReady = true;
  await service.checkTun();
  assert.equal(service.report().enabled, false);
  assert.equal(service.report().desiredEnabled, false);
  assert.equal(JSON.parse(await readFile(service.preferenceFile, 'utf8')).enabled, false);
  assert.equal(blocked, true, '手动关闭后，路由恢复也不会放行');

  await service.start('http://localhost:3000');
  tunReady = false;
  await service.checkTun();
  await service.stop({ shutdown: true });
  tunReady = true;
  await service.checkTun();
  assert.equal(service.report().desiredEnabled, true);
  assert.equal(service.report().enabled, false, '退出保留开启意愿，但取消退出前的断线恢复');

  await service.start('http://localhost:3000');
  events.length = 0;
  await service.stop({ shutdown: true });
  assert.equal(blocked, false);
  assert.equal(events[events.length - 1], 'guard:release');
});

test('macOS 系统 hosts 经受限服务启停，不再逐次执行临时提权', async () => {
  const original = '127.0.0.1 localhost\n192.0.2.1 user.example\n';
  let hosts = original, available = true, blocked = true;
  const calls = [];
  const guard = createLocalGuard({
    platform: 'darwin',
    readText: async file => { assert.equal(file, '/etc/hosts'); return hosts; },
    configureMacGuard: async (engage, domains) => {
      calls.push([engage, domains]);
      if (!available) return false;
      hosts = engage ? applyHostsBlock(hosts, domains) : stripHostsBlock(hosts);
      return true;
    },
    gatekeeper: { setBlocked: async value => { blocked = value; } },
  });
  for (let i = 0; i < 3; i++) {
    assert.equal((await guard.engage()).active, true);
    assert.equal(blocked, true);
    assert.equal((await guard.release()).active, false);
    assert.equal(blocked, false);
    assert.equal(hosts, original);
  }
  assert.deepEqual(calls.filter(([engage]) => !engage), Array(3).fill([false, []]));
  await guard.engage(); available = false;
  await assert.rejects(guard.release(), /未包含.*系统服务/);
  assert.equal(blocked, true);
  assert.equal(hasHostsBlock(hosts), true, '服务不可用不得误报已放行');
});

test('Windows 提权工作进程仅首次启动弹窗一次，后续反复启停保护与退出均复用同一会话', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'checkcc-guard-worker-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const hostsFile = path.join(dir, 'hosts');
  await writeFile(hostsFile, '127.0.0.1 localhost\n', 'utf8');

  let spawnCount = 0;
  const firewallCalls = [];
  let runningWorker = null;

  const fakeExec = async (_exe, args) => {
    spawnCount += 1;
    const encodedIdx = args.indexOf('-EncodedCommand');
    let decoded = encodedIdx >= 0 ? Buffer.from(args[encodedIdx + 1], 'base64').toString('utf16le') : args.join(' ');
    const innerMatch = decoded.match(/'-EncodedCommand','([A-Za-z0-9+/=]+)'/);
    if (innerMatch) decoded = Buffer.from(innerMatch[1], 'base64').toString('utf16le');
    const configMatch = decoded.match(/"([^"]+guard-worker-[^"]+\.config\.json)"/);
    assert.ok(configMatch, '应当通过临时配置文件传递令牌');
    const config = JSON.parse(await readFile(configMatch[1], 'utf8'));
    runningWorker = createGuardWorkerServer({
      token: config.token,
      hostsPath: config.hostsPath,
      parentPid: null,
      runFirewall: async (op) => {
        firewallCalls.push(op);
      },
    });
    const { port } = await runningWorker.listen(0);
    await writeFile(config.infoFile, JSON.stringify({ port, pid: process.pid }), 'utf8');
    return { stdout: '', stderr: '' };
  };

  t.after(async () => {
    if (runningWorker) await runningWorker.close().catch(() => {});
  });

  const workerClient = createWindowsGuardWorkerClient({
    stateDir: dir,
    hostsPath: hostsFile,
    exec: fakeExec,
    checkElevated: async () => false,
  });

  const guard = createLocalGuard({
    stateDir: dir,
    platform: 'win32',
    hostsPath: hostsFile,
    findTargets: async () => ({ programs: ['C:\\Users\\demo\\Claude.exe'] }),
    windowsWorker: workerClient,
  });

  await guard.engage();
  await guard.release();
  await guard.setLockOnExit(false);
  assert.equal(readLocalGuardSettings(dir).lockOnExit, false);
  await guard.setLockOnExit(true);
  assert.equal(readLocalGuardSettings(dir).lockOnExit, true);
  await guard.engage();
  await guard.release();
  await guard.shutdown({ keepEngaged: false });

  assert.equal(spawnCount, 1, '整个会话只允许触发一次 UAC 拉起工作进程');
  assert.deepEqual(
    firewallCalls.map((item) => item.action),
    ['engage', 'release', 'engage', 'release']
  );
  assert.equal(hasHostsBlock(await readFile(hostsFile, 'utf8')), false);
  assert.equal(workerClient.hasSession(), false);
});

test('提权工作进程拒绝无效令牌并在父进程异常退出后自动清理 hosts 与防火墙规则', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'checkcc-guard-orphan-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const hostsFile = path.join(dir, 'hosts');
  await writeFile(hostsFile, applyHostsBlock('127.0.0.1 localhost\n'), 'utf8');

  const token = 'a'.repeat(64);
  let parentAlive = true;
  let releasedOnExit = false;
  let shutdownCalled = false;

  const worker = createGuardWorkerServer({
    token,
    hostsPath: hostsFile,
    parentPid: 999999,
    isParentAlive: () => parentAlive,
    pollIntervalMs: 30,
    runFirewall: async ({ action }) => {
      if (action === 'release') releasedOnExit = true;
    },
    onShutdown: () => {
      shutdownCalled = true;
    },
  });
  const { port } = await worker.listen(0);
  t.after(() => worker.close().catch(() => {}));

  const unauthorizedStatus = await new Promise((resolve, reject) => {
    const req = http.request(
      { host: '127.0.0.1', port, path: '/health', headers: { 'X-EnvGuard-Worker-Token': 'b'.repeat(64) }, agent: false },
      (res) => { res.resume(); resolve(res.statusCode); }
    );
    req.once('error', reject);
    req.end();
  });
  assert.equal(unauthorizedStatus, 403);

  parentAlive = false;
  const deadline = Date.now() + 2000;
  while (!shutdownCalled && Date.now() < deadline) {
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
  assert.equal(shutdownCalled, true);
  assert.equal(releasedOnExit, true);
  assert.equal(hasHostsBlock(await readFile(hostsFile, 'utf8')), false);
});

test('守护进程在父进程退出时采用刚同步的退出锁定设置', { timeout: 5000 }, async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'checkcc-guard-exit-lock-'));
  const hostsPath = path.join(dir, 'hosts');
  const actions = [];
  let parentAlive = true;
  let finishShutdown;
  const shutdown = new Promise(resolve => { finishShutdown = resolve; });
  const token = 'b'.repeat(64);
  const worker = createGuardWorkerServer({
    token, hostsPath, lockOnExit: false, parentPid: 999999, pollIntervalMs: 15,
    isParentAlive: () => parentAlive,
    runFirewall: async ({ action }) => { actions.push(action); },
    onShutdown: finishShutdown,
  });
  t.after(async () => {
    await worker.close();
    await rm(dir, { recursive: true, force: true });
  });
  const { port } = await worker.listen();
  const response = await fetch(`http://127.0.0.1:${port}/exit-lock`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-EnvGuard-Worker-Token': token },
    body: JSON.stringify({ lockOnExit: true }),
  });
  assert.deepEqual(await response.json(), { ok: true });
  assert.deepEqual(actions, [], '更新设置时无需重建系统规则');
  parentAlive = false;
  await shutdown;
  assert.deepEqual(actions, ['engage']);
  assert.equal(hasHostsBlock(await readFile(hostsPath, 'utf8')), true);
});

test('门卫优先绑定固定端口，端口被占用时自动回退到随机端口', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'checkcc-gatekeeper-port-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  // 先用临时服务器获取一个当前可用端口并释放，再验证优先绑定与占用回退
  const probe = http.createServer();
  await new Promise((resolve) => probe.listen(0, '127.0.0.1', resolve));
  const preferredPort = probe.address().port;
  await new Promise((resolve) => probe.close(resolve));

  const first = createLocalGatekeeper({
    stateDir: dir,
    platform: 'linux',
    takeoverSystemProxy: false,
    preferredPort,
  });
  t.after(() => first.stop());

  const startedFirst = await first.start();
  assert.equal(startedFirst.port, preferredPort);
  assert.equal(DEFAULT_GATEKEEPER_PORT > 1024 && DEFAULT_GATEKEEPER_PORT <= 65535, true);

  const second = createLocalGatekeeper({
    stateDir: dir,
    platform: 'linux',
    takeoverSystemProxy: false,
    preferredPort,
  });
  t.after(() => second.stop());

  const startedSecond = await second.start();
  assert.ok(startedSecond.port > 0);
  assert.notEqual(startedSecond.port, preferredPort);
});

test('门卫漂移检测：系统代理被改写为死端口时自动修复，指向存活代理/企业代理/关闭时不干预', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'checkcc-gatekeeper-drift-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  assert.deepEqual(parseLoopbackProxyTarget('127.0.0.1:52733'), {
    host: '127.0.0.1',
    port: 52733,
    raw: '127.0.0.1:52733',
  });
  assert.deepEqual(parseLoopbackProxyTarget('http=127.0.0.1:52733;https=localhost:52734'), {
    host: '127.0.0.1',
    port: 52734,
    raw: 'http=127.0.0.1:52733;https=localhost:52734',
  });
  assert.equal(parseLoopbackProxyTarget('10.0.0.8:8080'), null);

  let regProxyEnable = true;
  let regProxyServer = '127.0.0.1:7890';
  const alivePorts = new Set([7890]);
  const repairEvents = [];

  const fakeRun = (cmd, args) => {
    if (cmd === 'reg' && args[0] === 'query') {
      const valueName = args[3];
      if (valueName === undefined) return regProxyServer ? `    ProxyServer    REG_SZ    ${regProxyServer}\r\n` : '';
      if (valueName === 'ProxyEnable') {
        return `    ProxyEnable    REG_DWORD    ${regProxyEnable ? '0x1' : '0x0'}\r\n`;
      }
      if (valueName === 'ProxyServer') {
        return regProxyServer ? `    ProxyServer    REG_SZ    ${regProxyServer}\r\n` : '';
      }
    }
    if (cmd === 'reg' && args[0] === 'add') {
      const valueName = args[3];
      const dataIndex = args.indexOf('/d');
      const data = dataIndex >= 0 ? args[dataIndex + 1] : '';
      if (valueName === 'ProxyEnable') regProxyEnable = data === '1';
      if (valueName === 'ProxyServer') regProxyServer = data;
      return '';
    }
    if (cmd === 'reg' && args[0] === 'delete' && args[3] === 'ProxyServer') {
      regProxyServer = null;
      return '';
    }
    return '';
  };

  const gatekeeper = createLocalGatekeeper({
    stateDir: dir,
    platform: 'win32',
    takeoverSystemProxy: true,
    driftCheckIntervalMs: 0,
    probeLoopbackPort: async (_host, port) => alivePorts.has(port),
    onDriftRepair: (event) => repairEvents.push(event),
    run: fakeRun,
    spawnImpl: () => ({ unref() {}, once() {}, stdin: { end() {} } }),
  });
  t.after(() => gatekeeper.stop());

  const { port } = await gatekeeper.start(0);
  const expectedHostPort = `127.0.0.1:${port}`;
  assert.equal(regProxyServer, expectedHostPort);

  // 1. 正常状态：不修复
  const healthy = await gatekeeper.checkSystemProxyDrift();
  assert.equal(healthy.repaired, false);
  assert.equal(healthy.reason, 'healthy');

  // 2. 第三方软件将代理改为存活的 FlClash 端口 7890：不干预
  regProxyServer = '127.0.0.1:7890';
  const aliveOther = await gatekeeper.checkSystemProxyDrift();
  assert.equal(aliveOther.drifted, true);
  assert.equal(aliveOther.repaired, false);
  assert.equal(aliveOther.reason, 'target_alive');
  assert.equal(regProxyServer, '127.0.0.1:7890');

  // 3. 非回环企业代理：不干预
  regProxyServer = '10.0.0.8:8080';
  const nonLoopback = await gatekeeper.checkSystemProxyDrift();
  assert.equal(nonLoopback.repaired, false);
  assert.equal(nonLoopback.reason, 'non_loopback');
  assert.equal(regProxyServer, '10.0.0.8:8080');

  // 4. 用户主动关闭系统代理：不干预
  regProxyEnable = false;
  regProxyServer = '127.0.0.1:52733';
  const disabled = await gatekeeper.checkSystemProxyDrift();
  assert.equal(disabled.repaired, false);
  assert.equal(disabled.reason, 'proxy_disabled');
  assert.equal(regProxyEnable, false);

  // 5. 系统代理开启但被改写为无人监听的回环死端口 127.0.0.1:52733：自动修复回门卫端口
  regProxyEnable = true;
  regProxyServer = '127.0.0.1:52733';
  const repaired = await gatekeeper.checkSystemProxyDrift();
  assert.equal(repaired.drifted, true);
  assert.equal(repaired.repaired, true);
  assert.equal(repaired.reason, 'dead_loopback_port');
  assert.equal(repaired.deadProxy, '127.0.0.1:52733');
  assert.equal(repaired.repairedTo, expectedHostPort);
  assert.equal(regProxyServer, expectedHostPort);
  assert.equal(repairEvents.length, 1);
  assert.equal(gatekeeper.status().lastDriftRepair?.deadProxy, '127.0.0.1:52733');
});

test('开启保护时生成 Claude 与受管浏览器的 UDP 443 (QUIC) 阻断脚本，关闭或退出时完整清理', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'checkcc-quic-guard-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const hostsFile = path.join(dir, 'hosts');
  await writeFile(hostsFile, '127.0.0.1 localhost\n', 'utf8');

  const msixExe = 'C:\\Program Files\\WindowsApps\\Claude_1.0.0\\app\\Claude.exe';
  const squirrelExe = 'C:\\Users\\demo\\AppData\\Local\\AnthropicClaude\\app-1.0.0\\Claude.exe';
  const embeddedCodeExe = 'C:\\Users\\demo\\AppData\\Local\\Claude-Data\\Claude_pzs8sxrjxfjjc\\claude-code\\2.0.0\\claude.exe';
  const browserExe = 'C:/Program Files/Google/Chrome/Application/chrome.exe';

  // 1. 纯脚本生成校验：保护放行态 (release + quicPrograms) 仅阻断 UDP 443 并先清理旧规则
  const protectScript = buildWindowsFirewallScript({
    action: 'release',
    programs: [],
    quicPrograms: [msixExe, squirrelExe, embeddedCodeExe, browserExe, 'c:\\program files\\google\\chrome\\application\\chrome.exe'],
    hostsPath: hostsFile,
    hostsContent: '127.0.0.1 localhost\n',
  });
  assert.ok(protectScript.includes('Get-NetFirewallRule -DisplayName "EnvGuardCC-LocalGuard-*"'));
  assert.ok(protectScript.includes('Get-NetFirewallRule -DisplayName "EnvGuardCC-QuicGuard-*"'));
  assert.ok(protectScript.includes(`New-NetFirewallRule -DisplayName '${QUIC_FIREWALL_RULE_PREFIX}UDP443-1' -Direction Outbound -Action Block -Protocol UDP -RemotePort 443 -Program 'C:\\Program Files\\WindowsApps\\Claude_1.0.0\\app\\Claude.exe'`));
  assert.ok(protectScript.includes(`New-NetFirewallRule -DisplayName '${QUIC_FIREWALL_RULE_PREFIX}UDP443-4' -Direction Outbound -Action Block -Protocol UDP -RemotePort 443 -Program 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe'`));
  assert.equal(protectScript.includes(`${QUIC_FIREWALL_RULE_PREFIX}UDP443-5`), false, '相同路径应忽略大小写与斜杠去重');
  assert.equal(protectScript.includes('EnvGuardCC-LocalGuard-Claude-'), false);

  const workerOnly = buildFirewallOnlyScript({ action: 'release', programs: [], quicPrograms: [browserExe] });
  assert.ok(workerOnly.includes('Get-NetFirewallRule -DisplayName "EnvGuardCC-QuicGuard-*"'));
  assert.ok(workerOnly.includes('-Protocol UDP -RemotePort 443'));

  // 关闭保护与退出清理均不生成 QUIC 阻断规则，只保留 Remove-NetFirewallRule
  const engageScript = buildWindowsFirewallScript({ action: 'engage', programs: [msixExe], hostsPath: hostsFile, hostsContent: applyHostsBlock('') });
  assert.ok(engageScript.includes('Get-NetFirewallRule -DisplayName "EnvGuardCC-QuicGuard-*"'));
  assert.equal(engageScript.includes(QUIC_FIREWALL_RULE_PREFIX + 'UDP443'), false);

  const shutdownScript = buildFirewallOnlyScript({ action: 'release', programs: [], quicPrograms: [] });
  assert.ok(shutdownScript.includes('Get-NetFirewallRule -DisplayName "EnvGuardCC-QuicGuard-*"'));
  assert.equal(shutdownScript.includes('New-NetFirewallRule'), false);

  // 2. 通过 Worker 串联 engage -> release({ blockQuic: true }) -> engage -> release({ blockQuic: true }) -> shutdown
  const workerCalls = [];
  const worker = createGuardWorkerServer({
    token: 'c'.repeat(64),
    hostsPath: hostsFile,
    parentPid: null,
    runFirewall: async (op) => { workerCalls.push(op); },
  });
  const { port } = await worker.listen(0);
  t.after(() => worker.close().catch(() => {}));

  const workerClient = createWindowsGuardWorkerClient({
    stateDir: dir,
    hostsPath: hostsFile,
    checkElevated: async () => false,
  });
  // Inject active worker session by routing spawn through local worker server
  const fakeExecClient = createWindowsGuardWorkerClient({
    stateDir: dir,
    hostsPath: hostsFile,
    checkElevated: async () => false,
    exec: async (_exe, args) => {
      const encodedIdx = args.indexOf('-EncodedCommand');
      let decoded = Buffer.from(args[encodedIdx + 1], 'base64').toString('utf16le');
      const innerMatch = decoded.match(/'-EncodedCommand','([A-Za-z0-9+/=]+)'/);
      if (innerMatch) decoded = Buffer.from(innerMatch[1], 'base64').toString('utf16le');
      const configMatch = decoded.match(/"([^"]+guard-worker-[^"]+\.config\.json)"/);
      const config = JSON.parse(await readFile(configMatch[1], 'utf8'));
      const srv = createGuardWorkerServer({
        token: config.token,
        hostsPath: config.hostsPath,
        parentPid: null,
        runFirewall: async (op) => { workerCalls.push(op); },
      });
      const listened = await srv.listen(0);
      t.after(() => srv.close().catch(() => {}));
      await writeFile(config.infoFile, JSON.stringify({ port: listened.port, pid: process.pid }), 'utf8');
      return { stdout: '', stderr: '' };
    },
  });
  void workerClient;
  void port;

  const guard = createLocalGuard({
    stateDir: dir,
    platform: 'win32',
    hostsPath: hostsFile,
    findTargets: async () => ({ programs: [msixExe, squirrelExe, embeddedCodeExe] }),
    findBrowserTarget: async () => browserExe,
    windowsWorker: fakeExecClient,
  });

  await guard.engage();
  assert.equal(workerCalls.at(-1).action, 'engage');
  assert.deepEqual(workerCalls.at(-1).quicPrograms, []);

  // 开启保护放行：下发 4 条 UDP 443 阻断规则
  const protectedState = await guard.release({ blockQuic: true, tunOnly: true });
  assert.equal(protectedState.quicBlockedPrograms, 4);
  assert.equal(workerCalls.at(-1).action, 'release');
  assert.equal(workerCalls.at(-1).quicPrograms.length, 4);
  assert.ok(workerCalls.at(-1).quicPrograms.includes('C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe'));
  assert.deepEqual(workerCalls.at(-1).tunPrograms, [msixExe, squirrelExe, embeddedCodeExe]);

  // 关闭保护回到拦截态：清理 QUIC 规则并切回全阻断
  await guard.engage();
  assert.equal(workerCalls.at(-1).action, 'engage');
  assert.deepEqual(workerCalls.at(-1).quicPrograms, []);

  // 再次开启保护放行后直接退出应用：必须清理全部 EnvGuardCC-QuicGuard-* 规则，绝不残留
  await guard.release({ blockQuic: true });
  assert.equal(workerCalls.at(-1).quicPrograms.length, 4);
  await guard.shutdown({ keepEngaged: false });
  assert.equal(workerCalls.at(-1).action, 'release');
  assert.deepEqual(workerCalls.at(-1).quicPrograms, []);

  // 3. 验证 ProtectionService 在 Windows 启动保护时传入 blockQuic: true，退出时不传 blockQuic
  const releaseArgs = [];
  const service = createProtectionService({
    stateDir: dir,
    runtime: { policy: {}, enabled: false, clients: new Map(), load: async () => {}, restore: async () => ({ results: [] }), close: async () => ({ results: [] }) },
    browserCloak: { sync: async () => ({ results: [], requestProbe: { state: 'verified' } }), close: async () => {} },
    localGuard: {
      isEnabled: () => true,
      engage: async () => {},
      release: async (opts = {}) => { releaseArgs.push(opts); },
      blockProxy: async () => {},
    },
    tun: { status: () => ({ state: 'ready' }), refresh: async () => ({ state: 'ready' }) },
    platform: 'win32',
    currentZone: async () => 'Pacific Standard Time',
    setZone: async () => {},
    canTest: () => true,
    detectExit: async () => ({ primary: { ip: '198.51.100.10', countryCode: 'US', timezone: 'America/Los_Angeles', hosting: false }, consistentCountry: true }),
    gatewayRequest: async () => ({ cloak: { enabled: false } }),
  });
  await service.start('http://localhost:3000');
  assert.equal(releaseArgs.at(-1)?.blockQuic, true);
  assert.equal(releaseArgs.at(-1)?.tunOnly, true);
  await service.stop({ shutdown: true });
  assert.equal(Boolean(releaseArgs.at(-1)?.blockQuic), false);
});

test('Windows 先提交 TUN 限定规则，提交失败时保留 hosts 阻断', async (t) => {
  const program = 'C:\\Apps\\Claude.exe';
  const options = { action: 'release', tunPrograms: [program], quicPrograms: [program] };
  const install = `[EnvGuardTunFirewall]::Update([string[]]@('${program}')`;
  const workerScript = buildFirewallOnlyScript(options);
  assert.ok(workerScript.includes(install));
  assert.ok(workerScript.indexOf(install) < workerScript.indexOf('Remove-NetFirewallRule'));
  const directScript = buildWindowsFirewallScript({ ...options, hostsPath: 'C:\\hosts', hostsContent: '' });
  assert.ok(directScript.indexOf(install) < directScript.indexOf('WriteAllBytes'));
  let hosts = applyHostsBlock('');
  const token = 'a'.repeat(64);
  const worker = createGuardWorkerServer({
    token,
    hostsPath: 'C:\\hosts',
    readText: async () => hosts,
    writeText: async (_file, next) => { hosts = next; },
    runFirewall: async () => { throw new Error('TUN changed'); },
  });
  const { port } = await worker.listen(0);
  t.after(() => worker.close());
  const result = await fetch(`http://127.0.0.1:${port}/apply`, {
    method: 'POST', headers: { 'X-EnvGuard-Worker-Token': token },
    body: JSON.stringify({ ...options, hostsContent: '' }),
  });
  assert.equal(result.status, 400);
  assert.equal((await result.json()).error, 'TUN changed');
  assert.equal(hasHostsBlock(hosts), true);
});

test('Windows 已提交的合闸完成后才执行随后请求的放行', async () => {
  const calls = [];
  let notifyStarted;
  let finishEngage;
  const started = new Promise(resolve => { notifyStarted = resolve; });
  const finishing = new Promise(resolve => { finishEngage = resolve; });
  let permitEngage = true;
  const guard = createLocalGuard({
    platform: 'win32',
    findTargets: async () => ({ programs: ['C:\\Apps\\Claude.exe'] }),
    readText: async () => '',
    windowsWorker: { async apply({ action }) {
      if (action === 'engage') {
        notifyStarted();
        await finishing;
      }
      calls.push(action);
    } },
  });
  const engage = guard.engage({ canEngage: () => permitEngage });
  await started;
  permitEngage = false;
  const release = guard.release();
  finishEngage();
  await Promise.all([engage, release]);
  assert.deepEqual(calls, ['engage', 'release']);
});

test('Windows 启动时未成功写入系统规则（如取消 UAC）或仅门卫拦截时，关闭应用不触发额外 UAC 授权', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'checkcc-no-exit-uac-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const hostsFile = path.join(dir, 'hosts');
  await writeFile(hostsFile, '127.0.0.1 localhost\r\n', 'utf8');

  let workerApplyCalls = 0;
  let gateBlocked = false;
  let gateStopped = false;
  const fakeGatekeeper = {
    status: () => ({ running: !gateStopped, blocked: gateBlocked }),
    setBlocked: async (next) => { gateBlocked = next; },
    stop: async () => { gateStopped = true; },
  };
  const fakeWorker = {
    apply: async () => {
      workerApplyCalls++;
      throw new Error('已取消系统授权，本地防误连规则未变更。');
    },
    shutdown: async () => {},
  };

  const guard = createLocalGuard({
    stateDir: dir,
    platform: 'win32',
    hostsPath: hostsFile,
    findTargets: async () => ({ programs: ['C:\\Program Files\\WindowsApps\\Claude_1.0.0\\app\\Claude.exe'] }),
    windowsWorker: fakeWorker,
    gatekeeper: fakeGatekeeper,
  });

  // engage 失败（例如用户取消了 UAC）：gatekeeper 已拦截，但系统 hosts/防火墙从未写入
  await assert.rejects(() => guard.engage(), /已取消系统授权/);
  assert.equal(workerApplyCalls, 1);

  // 关闭应用：只应停止纯用户态 gatekeeper，绝不再触发 worker.apply（即不再弹 UAC）
  await guard.shutdown();
  assert.equal(workerApplyCalls, 1);
  assert.equal(gateBlocked, false);
  assert.equal(gateStopped, true);
});

test('本地门卫拦截受阻 Claude 域名时触发 onBlocked 回调（覆盖 CONNECT 与 HTTP），回调异常不崩代理', { timeout: 5000 }, async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'checkcc-gatekeeper-onblocked-'));
  const events = [];
  const gatekeeper = createLocalGatekeeper({
    stateDir: dir,
    takeoverSystemProxy: false,
    onBlocked: (info) => {
      events.push(info);
      if (events.length === 1) throw new Error('callback error should be caught');
    },
  });
  const { port } = await gatekeeper.start(0);
  t.after(async () => {
    await gatekeeper.stop();
    await rm(dir, { recursive: true, force: true });
  });

  // 1. CONNECT to blocked claude.ai
  const client = net.createConnection(port, '127.0.0.1');
  await once(client, 'connect');
  const replyPromise = once(client, 'data');
  client.write('CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\n\r\n');
  const [chunk] = await replyPromise;
  assert.match(String(chunk), /403 Forbidden/);
  client.destroy();

  // 2. HTTP request to blocked api.anthropic.com
  const httpRes = await new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1',
      port,
      method: 'GET',
      path: 'http://api.anthropic.com/v1/messages',
      headers: { Host: 'api.anthropic.com' },
    }, (res) => {
      res.resume();
      res.once('end', () => resolve(res.statusCode));
    });
    req.once('error', reject);
    req.end();
  });
  assert.equal(httpRes, 403);

  assert.equal(events.length, 2);
  assert.equal(events[0].host, 'claude.ai');
  assert.equal(events[0].port, 443);
  assert.equal(events[0].method, 'CONNECT');
  assert.equal(events[0].proto, 'TCP');
  assert.equal(events[1].host, 'api.anthropic.com');
  assert.equal(events[1].port, 80);
  assert.equal(events[1].method, 'GET');
});

test('Windows 防火墙脚本在 engage 与 QUIC release 时启用丢包日志，工作进程提供 /firewall-drops 只读接口', async (t) => {
  const engageScript = buildWindowsFirewallScript({
    action: 'engage',
    programs: ['C:\\Program Files\\Claude\\Claude.exe'],
    hostsPath: 'C:\\Windows\\System32\\drivers\\etc\\hosts',
    hostsContent: applyHostsBlock(''),
  });
  assert.ok(engageScript.includes('Set-NetFirewallProfile -Profile Domain,Public,Private -LogBlocked True -ErrorAction SilentlyContinue'));

  const quicOnly = buildFirewallOnlyScript({
    action: 'release',
    quicPrograms: ['C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe'],
  });
  assert.ok(quicOnly.includes('Set-NetFirewallProfile -Profile Domain,Public,Private -LogBlocked True -ErrorAction SilentlyContinue'));

  const dir = await mkdtemp(path.join(tmpdir(), 'checkcc-worker-drops-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const token = 'a'.repeat(64);
  let capturedSince = -1;
  const worker = createGuardWorkerServer({
    token,
    hostsPath: path.join(dir, 'hosts'),
    readFirewallDrops: async ({ sinceMs }) => {
      capturedSince = sinceMs;
      return [{ id: 'fw-1', at: '2026-12-01T10:00:05.000Z', type: 'firewall_quic', proto: 'UDP', target: '160.79.104.10:443', detail: '防火墙 QUIC (UDP/443) 拦截' }];
    },
  });
  const { port } = await worker.listen(0);
  t.after(() => worker.close());

  const res = await new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1',
      port,
      method: 'GET',
      path: '/firewall-drops?since=1700000000000',
      headers: { 'X-EnvGuard-Worker-Token': token },
    }, (r) => {
      let body = '';
      r.on('data', (c) => { body += c; });
      r.once('end', () => resolve({ status: r.statusCode, json: JSON.parse(body) }));
    });
    req.once('error', reject);
    req.end();
  });
  assert.equal(res.status, 200);
  assert.equal(capturedSince, 1700000000000);
  assert.equal(res.json.ok, true);
  assert.equal(res.json.items.length, 1);
  assert.equal(res.json.items[0].type, 'firewall_quic');
});

test('Windows 提权服务启动超时或命令行失败时输出简洁提示，不泄漏 EncodedCommand Base64', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'checkcc-guard-timeout-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const hostsFile = path.join(dir, 'hosts');
  await writeFile(hostsFile, '127.0.0.1 localhost\n', 'utf8');

  const giantPayload = 'JABFAHIAcgBvAHIAQQBjAHQAaQBvAG4A'.repeat(60);
  const timeoutClient = createWindowsGuardWorkerClient({
    stateDir: dir,
    hostsPath: hostsFile,
    checkElevated: async () => false,
    exec: async () => {
      throw Object.assign(
        new Error(`Command failed: C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe -NoProfile -NonInteractive -EncodedCommand ${giantPayload}`),
        { killed: true, signal: 'SIGTERM', stderr: '', cmd: `C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe -NoProfile -NonInteractive -EncodedCommand ${giantPayload}` }
      );
    },
  });

  await assert.rejects(
    timeoutClient.apply({ action: 'engage', programs: [], quicPrograms: [], hostsContent: '127.0.0.1 localhost\n' }),
    (error) => {
      assert.match(error.message, /等待管理员授权超时/);
      assert.doesNotMatch(error.message, /EncodedCommand|Command failed|JABFAH/);
      return true;
    }
  );

  const genericFailure = formatPowerShellExecError(
    Object.assign(
      new Error(`Command failed: powershell.exe -NoProfile -NonInteractive -EncodedCommand ${giantPayload}`),
      { code: 1, stderr: '' }
    ),
    { actionLabel: '启动本地防误连提权服务' }
  );
  assert.equal(genericFailure, '启动本地防误连提权服务失败（退出码 1）。');
  assert.doesNotMatch(genericFailure, /EncodedCommand|JABFAH/);
});

test('开启「退出后保持防误连锁定」后，shutdown 保留 hosts 与防火墙阻断而非释放', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'checkcc-guard-lock-exit-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const hostsFile = path.join(dir, 'hosts');
  await writeFile(hostsFile, '127.0.0.1 localhost\n', 'utf8');

  const applied = [];
  let workerShutdownRelease = null;
  let gatekeeperStopped = false;
  const guard = createLocalGuard({
    stateDir: dir,
    platform: 'win32',
    hostsPath: hostsFile,
    findTargets: async () => ({ programs: ['C:\\Program Files\\Claude\\Claude.exe'] }),
    windowsWorker: {
      apply: async ({ action, hostsContent, programs }) => {
        applied.push({ action, programs });
        await writeFile(hostsFile, hostsContent, 'utf8');
      },
      shutdown: async ({ release }) => {
        workerShutdownRelease = release;
      },
    },
    gatekeeper: {
      setBlocked: async () => {},
      stop: async () => { gatekeeperStopped = true; },
      status: () => ({ running: false, blocked: true }),
    },
  });

  assert.equal(guard.getLockOnExit(), true);
  await guard.setLockOnExit(true);
  assert.equal(guard.getLockOnExit(), true);
  assert.equal(readLocalGuardSettings(dir).lockOnExit, true);

  // Even if currently released, shutting down with lockOnExit=true must engage & keep rules intact
  await guard.release({ force: true });
  applied.length = 0;
  await guard.shutdown();
  assert.equal(applied.at(-1)?.action, 'engage');
  assert.equal(workerShutdownRelease, false);
  assert.equal(gatekeeperStopped, true);
  assert.equal(hasHostsBlock(await readFile(hostsFile, 'utf8')), true);

  // Turning lockOnExit back off restores normal release-on-shutdown behavior
  await guard.setLockOnExit(false);
  applied.length = 0;
  await guard.shutdown();
  assert.equal(applied.at(-1)?.action, 'release');
  assert.equal(hasHostsBlock(await readFile(hostsFile, 'utf8')), false);
});

test('windowsClaudeTargets 覆盖独立版 Claude Code 路径与运行中进程路径，且 engage 脚本包含现存 TCP 断链与动态规则', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'checkcc-win-targets-extra-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  const local = path.join(dir, 'AppData', 'Local');
  const roaming = path.join(dir, 'AppData', 'Roaming');
  const localBinExe = path.join(dir, '.local', 'bin', 'claude.exe');
  const dotClaudeExe = path.join(dir, '.claude', 'local', 'claude.exe');
  const roamingCodeExe = path.join(roaming, 'Claude', 'claude-code', '2.1.0', 'claude.exe');
  await mkdir(path.dirname(localBinExe), { recursive: true });
  await mkdir(path.dirname(dotClaudeExe), { recursive: true });
  await mkdir(path.dirname(roamingCodeExe), { recursive: true });
  await writeFile(localBinExe, 'stub');
  await writeFile(dotClaudeExe, 'stub');
  await writeFile(roamingCodeExe, 'stub');

  const liveExe = 'D:\\Tools\\CustomClaude\\claude.exe';
  const result = await windowsClaudeTargets({
    env: { LOCALAPPDATA: local, APPDATA: roaming },
    home: dir,
    exec: async () => ({
      stdout: JSON.stringify([{ package: '', exe: liveExe }]),
    }),
  });
  assert.ok(result.programs.includes(localBinExe));
  assert.ok(result.programs.includes(dotClaudeExe));
  assert.ok(result.programs.includes(roamingCodeExe));
  assert.ok(result.programs.includes(liveExe));

  const engageScript = buildWindowsFirewallScript({
    action: 'engage',
    programs: [localBinExe],
    hostsPath: 'C:\\Windows\\System32\\drivers\\etc\\hosts',
    hostsContent: applyHostsBlock(''),
  });
  assert.ok(engageScript.includes('EnvGuardCC-LocalGuard-Claude-Live-'));
  assert.ok(engageScript.includes('iphlpapi.dll'));
  assert.ok(engageScript.includes('SetTcpEntry'));
  assert.ok(engageScript.includes('dwState = 12'));

  // 缓存机制：release 已刷新目标列表后，紧急 engage 直接复用缓存不重复扫描；强制刷新时重新扫描
  const hostsFile = path.join(dir, 'hosts');
  await writeFile(hostsFile, '127.0.0.1 localhost\n', 'utf8');
  let findCalls = 0;
  const guard = createLocalGuard({
    stateDir: dir,
    platform: 'win32',
    hostsPath: hostsFile,
    findTargets: async () => {
      findCalls++;
      return { programs: [localBinExe] };
    },
    windowsWorker: {
      apply: async ({ hostsContent }) => { await writeFile(hostsFile, hostsContent, 'utf8'); },
      shutdown: async () => {},
    },
  });
  await guard.release({ force: true, blockQuic: true });
  assert.equal(findCalls, 1);
  await guard.engage();
  assert.equal(findCalls, 1, '紧急 engage 应复用已有目标缓存，避免冷启动 PowerShell 扫描');
  await guard.engage({ preferCachedTargets: false });
  assert.equal(findCalls, 2, '显式禁用缓存时应重新枚举目标');

  // 回归：hosts 被锁定但防火墙规则已生效时，后续 release({ force: false }) 仍须执行防火墙清理
  const lockedHostsFile = path.join(dir, 'hosts-locked');
  await writeFile(lockedHostsFile, '127.0.0.1 localhost\n', 'utf8');
  const lockActions = [];
  const lockedGuard = createLocalGuard({
    stateDir: dir,
    platform: 'win32',
    hostsPath: lockedHostsFile,
    findTargets: async () => ({ programs: [localBinExe] }),
    windowsWorker: {
      apply: async ({ action }) => {
        lockActions.push(action);
        if (action === 'engage') {
          throw new Error('Windows 防火墙规则已生效，但写入 hosts 失败（可能被安全软件锁定）：EPERM');
        }
      },
      shutdown: async () => {},
    },
  });
  await assert.rejects(() => lockedGuard.engage(), /防火墙规则已生效/);
  await lockedGuard.release({ force: false });
  assert.deepEqual(lockActions, ['engage', 'release']);
});
