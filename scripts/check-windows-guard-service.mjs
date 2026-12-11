import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { createHash } from 'node:crypto';
import { cp, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import {
  buildWindowsGuardServiceInstallScript,
  buildWindowsGuardServiceUninstallScript,
  computeServiceBundleDescriptor,
  createWindowsGuardServiceClient,
  SERVICE_BUNDLE_FILES,
  WINDOWS_GUARD_SERVICE_SCHEMA_VERSION,
} from './windows-guard-service.mjs';
import {
  createGuardWorkerServer,
  isAllowedWorkerInfoFile,
} from './local-guard-worker.mjs';
import {
  buildVerifiedElevatedLauncher,
  createWindowsGuardWorkerClient,
} from './local-guard.mjs';

const execFileAsync = promisify(execFile);
const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const VALID_TOKEN = 'a'.repeat(64);
const OWNER_SID = 'S-1-5-21-1000-2000-3000-1001';
const OTHER_SID = 'S-1-5-21-1000-2000-3000-1002';

async function createTempFixtureRepo(t, version = '0.3.6') {
  const dir = await mkdtemp(path.join(tmpdir(), 'checkcc-guard-svc-repo-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  await writeFile(path.join(dir, 'package.json'), JSON.stringify({ name: 'envguardcc', version }), 'utf8');
  const nodePath = path.join(dir, 'node-bin.exe');
  await writeFile(nodePath, Buffer.from('fake-node-binary-v1'));
  for (const rel of SERVICE_BUNDLE_FILES) {
    const dest = path.join(dir, rel);
    await mkdir(path.dirname(dest), { recursive: true });
    await writeFile(dest, `// fixture ${rel}\n`, 'utf8');
  }
  return { dir, nodePath };
}

test('SERVICE_BUNDLE_FILES 完整存在于仓库且可独立导入运行 local-guard-worker', async (t) => {
  const descriptor = await computeServiceBundleDescriptor({ rootDir: REPO_ROOT });
  assert.ok(descriptor.appVersion.length > 0);
  assert.match(descriptor.bundleSha256, /^[a-f0-9]{64}$/);
  assert.equal(descriptor.files.length, SERVICE_BUNDLE_FILES.length);

  // 将 SERVICE_BUNDLE_FILES 独立复制到隔离目录，验证服务快照无任何缺失依赖
  const isolated = await mkdtemp(path.join(tmpdir(), 'checkcc-guard-bundle-isolated-'));
  t.after(() => rm(isolated, { recursive: true, force: true }));
  await writeFile(path.join(isolated, 'package.json'), JSON.stringify({ name: 'envguardcc-guard-service', type: 'module' }));
  for (const rel of SERVICE_BUNDLE_FILES) {
    const src = path.join(REPO_ROOT, rel);
    const dst = path.join(isolated, rel);
    await mkdir(path.dirname(dst), { recursive: true });
    await cp(src, dst);
  }
  const mod = await import(pathToFileURL(path.join(isolated, 'scripts', 'local-guard-worker.mjs')).href);
  assert.equal(typeof mod.createGuardWorkerServer, 'function');
});

test('版本更新、脚本变化或用户 SID 不一致时严格判定 updateRequired 并拒绝复用旧授权', async (t) => {
  const { dir, nodePath } = await createTempFixtureRepo(t, '0.3.6');
  const serviceRoot = await mkdtemp(path.join(tmpdir(), 'checkcc-guard-svc-root-'));
  t.after(() => rm(serviceRoot, { recursive: true, force: true }));
  await mkdir(path.join(serviceRoot, 'sessions'), { recursive: true });

  const desc = await computeServiceBundleDescriptor({ rootDir: dir, nodePath });
  let liveHealthOverride = null;
  let scmExists = true;
  let scmRunning = true;

  const client = createWindowsGuardServiceClient({
    platform: 'win32',
    rootDir: dir,
    nodePath,
    serviceRoot,
    readUserSid: async () => OWNER_SID,
    exec: async (_exe, args) => {
      if (args[0] === 'query') {
        if (!scmExists) {
          throw Object.assign(new Error('1060'), { code: 1060 });
        }
        return { stdout: scmRunning ? 'STATE : 4 RUNNING' : 'STATE : 1 STOPPED', stderr: '' };
      }
      return { stdout: '', stderr: '' };
    },
    requestImpl: async ({ urlPath }) => {
      assert.equal(urlPath, '/health');
      return {
        ok: true,
        status: 200,
        json: liveHealthOverride ?? {
          ok: true,
          pid: 4321,
          service: true,
          appVersion: desc.appVersion,
          bundleSha256: desc.bundleSha256,
          ownerSid: OWNER_SID,
        },
      };
    },
  });

  // 1. 完全匹配时就绪并允许直接连接
  await writeFile(path.join(serviceRoot, 'manifest.json'), JSON.stringify({
    schemaVersion: WINDOWS_GUARD_SERVICE_SCHEMA_VERSION,
    appVersion: desc.appVersion,
    bundleSha256: desc.bundleSha256,
    ownerSid: OWNER_SID,
  }));
  await writeFile(path.join(serviceRoot, 'sessions', `${OWNER_SID}.json`), JSON.stringify({
    port: 19999,
    pid: 4321,
    token: VALID_TOKEN,
    appVersion: desc.appVersion,
    bundleSha256: desc.bundleSha256,
  }));
  const ready = await client.connectIfReady();
  assert.equal(ready.status.state, 'ready');
  assert.equal(ready.session?.service, true);
  assert.equal(ready.session?.appVersion, '0.3.6');

  // 2. 仅升级应用版本号（0.3.6 -> 0.3.7）即使未改脚本也必须强制重新授权
  await writeFile(path.join(dir, 'package.json'), JSON.stringify({ name: 'envguardcc', version: '0.3.7' }), 'utf8');
  const afterBump = await client.connectIfReady();
  assert.equal(afterBump.status.state, 'updateRequired');
  assert.equal(afterBump.status.installedVersion, '0.3.6');
  assert.equal(afterBump.status.currentVersion, '0.3.7');
  assert.equal(afterBump.session, null);

  // 3. 恢复 0.3.6，但修改其中一个受管脚本导致 bundleSha256 变化，同样拒绝复用
  await writeFile(path.join(dir, 'package.json'), JSON.stringify({ name: 'envguardcc', version: '0.3.6' }), 'utf8');
  await writeFile(path.join(dir, 'scripts', 'local-guard.mjs'), '// modified content\n', 'utf8');
  const afterCodeEdit = await client.connectIfReady();
  assert.equal(afterCodeEdit.status.state, 'updateRequired');
  assert.equal(afterCodeEdit.session, null);

  // 4. SID 不一致时拒绝复用
  const descModified = await computeServiceBundleDescriptor({ rootDir: dir, nodePath });
  await writeFile(path.join(serviceRoot, 'manifest.json'), JSON.stringify({
    schemaVersion: WINDOWS_GUARD_SERVICE_SCHEMA_VERSION,
    appVersion: descModified.appVersion,
    bundleSha256: descModified.bundleSha256,
    ownerSid: OTHER_SID,
  }));
  const wrongSid = await client.connectIfReady();
  assert.equal(wrongSid.status.state, 'updateRequired');
  assert.equal(wrongSid.session, null);

  // 5. 清单与当前版本一致，但实际运行的 /health 返回旧版本时也必须拦截
  await writeFile(path.join(serviceRoot, 'manifest.json'), JSON.stringify({
    schemaVersion: WINDOWS_GUARD_SERVICE_SCHEMA_VERSION,
    appVersion: descModified.appVersion,
    bundleSha256: descModified.bundleSha256,
    ownerSid: OWNER_SID,
  }));
  await writeFile(path.join(serviceRoot, 'sessions', `${OWNER_SID}.json`), JSON.stringify({
    port: 19999,
    pid: 4321,
    token: VALID_TOKEN,
    appVersion: descModified.appVersion,
    bundleSha256: descModified.bundleSha256,
  }));
  liveHealthOverride = {
    ok: true,
    pid: 4321,
    service: true,
    appVersion: '0.3.5',
    bundleSha256: descModified.bundleSha256,
  };
  const staleRuntime = await client.connectIfReady();
  assert.equal(staleRuntime.status.state, 'updateRequired');
  assert.equal(staleRuntime.session, null);
});

test('local-guard-worker 在 serviceMode 下支持 client-attach / client-detach / 断联保锁且保持常驻', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'checkcc-guard-worker-svc-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const hostsFile = path.join(dir, 'hosts');
  await writeFile(hostsFile, '127.0.0.1 localhost\n', 'utf8');

  let parentAlive = true;
  const fwActions = [];
  let shutdownCalled = false;
  const bundleSha = createHash('sha256').update('test').digest('hex');

  const worker = createGuardWorkerServer({
    token: VALID_TOKEN,
    hostsPath: hostsFile,
    serviceMode: true,
    appVersion: '0.3.6',
    bundleSha256: bundleSha,
    ownerSid: OWNER_SID,
    lockOnExit: true,
    isParentAlive: () => parentAlive,
    pollIntervalMs: 40,
    runFirewall: async ({ action }) => {
      fwActions.push(action);
    },
    onShutdown: () => {
      shutdownCalled = true;
    },
  });
  const { port } = await worker.listen(0);
  t.after(() => worker.close());

  const req = (method, urlPath, body) => new Promise((resolve, reject) => {
    const payload = body === undefined ? null : Buffer.from(JSON.stringify(body), 'utf8');
    const r = http.request({
      host: '127.0.0.1',
      port,
      method,
      path: urlPath,
      headers: {
        'X-EnvGuard-Worker-Token': VALID_TOKEN,
        ...(payload ? { 'Content-Type': 'application/json', 'Content-Length': String(payload.length) } : {}),
      },
    }, (res) => {
      let text = '';
      res.setEncoding('utf8');
      res.on('data', (c) => { text += c; });
      res.on('end', () => resolve({ status: res.statusCode, ok: res.statusCode === 200, json: JSON.parse(text) }));
    });
    r.once('error', reject);
    if (payload) r.write(payload);
    r.end();
  });

  // 1. /health 返回版本绑定元数据与 ownerSid
  const h1 = await req('GET', '/health');
  assert.equal(h1.json.service, true);
  assert.equal(h1.json.appVersion, '0.3.6');
  assert.equal(h1.json.bundleSha256, bundleSha);
  assert.equal(h1.json.ownerSid, OWNER_SID);

  // serviceMode 下 /client-detach 与 /shutdown 拒绝省略 parentPid 的请求
  assert.equal((await req('POST', '/client-detach', { release: true })).status, 400);
  assert.equal((await req('POST', '/shutdown', { release: true })).status, 400);

  // 2. 绑定客户端后放行，随后模拟客户端意外退出，服务自动合闸但进程继续存活
  assert.equal((await req('POST', '/client-attach', { parentPid: 1001, lockOnExit: true })).ok, true);
  assert.equal((await req('POST', '/apply', {
    action: 'release',
    programs: [],
    quicPrograms: [],
    hostsContent: '127.0.0.1 localhost\n',
  })).ok, true);

  parentAlive = false;
  await new Promise((resolve) => setTimeout(resolve, 140));
  assert.equal(fwActions.includes('engage'), true);
  assert.match(await readFile(hostsFile, 'utf8'), /EnvGuardCC Local Guard START/);
  assert.equal(shutdownCalled, false);

  // 3. 新客户端（PID 2002）接入后，旧客户端（PID 1001）迟到的 detach/release 不得误放行或关停服务
  parentAlive = true;
  assert.equal((await req('POST', '/client-attach', { parentPid: 2002, lockOnExit: true })).ok, true);
  assert.equal((await req('POST', '/client-detach', { parentPid: 1001, release: true })).ok, true);
  assert.match(await readFile(hostsFile, 'utf8'), /EnvGuardCC Local Guard START/);

  // 4. 新客户端正常 detach/shutdown(release=true) 会释放规则，但常驻服务仍然保持运行
  assert.equal((await req('POST', '/shutdown', { parentPid: 2002, release: true })).ok, true);
  assert.doesNotMatch(await readFile(hostsFile, 'utf8'), /EnvGuardCC Local Guard START/);
  assert.equal(shutdownCalled, false);
  assert.equal((await req('GET', '/health')).ok, true);

  // 5. infoFile 白名单校验：serviceMode 允许 runtime -> ../sessions/<SID>.json，拒绝越界路径
  assert.equal(
    isAllowedWorkerInfoFile('C:\\ProgramData\\EnvGuardCC\\guard-service\\runtime\\worker-config.json', `C:\\ProgramData\\EnvGuardCC\\guard-service\\sessions\\${OWNER_SID}.json`, { serviceMode: true }),
    true,
  );
  assert.equal(
    isAllowedWorkerInfoFile('C:\\ProgramData\\EnvGuardCC\\guard-service\\runtime\\worker-config.json', `C:\\ProgramData\\EnvGuardCC\\guard-service\\sessions\\${OWNER_SID}.json`, { serviceMode: false }),
    false,
  );
  assert.equal(
    isAllowedWorkerInfoFile('C:\\ProgramData\\EnvGuardCC\\guard-service\\runtime\\worker-config.json', 'C:\\Temp\\evil.json', { serviceMode: true }),
    false,
  );
});

test('安装与卸载 PowerShell 脚本包含文件 SHA256 校验、最小权限 ACL、版本清单及 sc.exe 生命周期控制', async (t) => {
  const { dir, nodePath } = await createTempFixtureRepo(t, '0.3.6');
  const desc = await computeServiceBundleDescriptor({ rootDir: dir, nodePath });
  const installScript = buildWindowsGuardServiceInstallScript({
    appVersion: desc.appVersion,
    bundleSha256: desc.bundleSha256,
    ownerSid: OWNER_SID,
    nodeSourcePath: desc.nodeSourcePath,
    nodeSha256: desc.nodeSha256,
    files: desc.files,
    hostSourceRelative: desc.hostSourceRelative,
  });
  assert.match(installScript, /Assert-FileSha256/);
  assert.match(installScript, /Set-ExactDirectoryAcl/);
  assert.match(installScript, /Test-NoReparsePoint/);
  assert.match(installScript, /Lock-ServiceTree \$serviceRoot/);
  assert.match(installScript, /csc\.exe/);
  assert.match(installScript, /FromBase64String/);
  const cfgB64 = /FromBase64String\('([^']+)'\)/.exec(installScript)?.[1] || '';
  assert.ok(cfgB64.length > 0);
  const decodedCfg = JSON.parse(Buffer.from(cfgB64, 'base64').toString('utf8'));
  assert.equal(decodedCfg.serviceName, 'EnvGuardCCGuardService');
  assert.equal(decodedCfg.ownerSid, OWNER_SID);
  assert.equal(decodedCfg.appVersion, '0.3.6');

  // buildVerifiedElevatedLauncher 内层脚本必须强制 UTF-8 输出且路径走 Base64 防弯引号注入
  const launcherScript = buildVerifiedElevatedLauncher('C:\\Temp\\test’s.ps1', 'A'.repeat(64));
  const encodedInner = /'-EncodedCommand','([^']+)'/.exec(launcherScript)?.[1] || '';
  assert.ok(encodedInner.length > 0);
  const decodedInner = Buffer.from(encodedInner, 'base64').toString('utf16le');
  assert.match(decodedInner, /\[Console\]::OutputEncoding = \[System\.Text\.Encoding\]::UTF8/);
  assert.match(decodedInner, /FromBase64String/);
  assert.doesNotMatch(decodedInner, /’/);

  const uninstallScript = buildWindowsGuardServiceUninstallScript();
  assert.match(uninstallScript, /FromBase64String/);
  assert.match(uninstallScript, /Global\\EnvGuardCCGuardServiceLifecycle/);
  const uninstallCfgB64 = /FromBase64String\('([^']+)'\)/.exec(uninstallScript)?.[1] || '';
  assert.ok(uninstallCfgB64.length > 0);
  const decodedUninstallCfg = JSON.parse(Buffer.from(uninstallCfgB64, 'base64').toString('utf8'));
  assert.equal(decodedUninstallCfg.serviceName, 'EnvGuardCCGuardService');
});

test('workerClient 会话复用、更新强制重授权、ping 瞬断重试、提权检测防污染与 UAC 冷却门禁', async () => {
  let attaches = 0;
  let detaches = 0;
  let installs = 0;
  let pingCalls = 0;
  let uacCalls = 0;

  const readySession = { port: 28080, pid: 5555, token: VALID_TOKEN, appVersion: '0.3.6', bundleSha256: VALID_TOKEN, ownerSid: OWNER_SID, service: true };
  // 1. 就绪的持久化服务：零 UAC 绑定，断连 ping 瞬时超时先重试而非重弹 UAC
  const readyWorkerClient = createWindowsGuardWorkerClient({
    hostsPath: 'C:\\Windows\\System32\\drivers\\etc\\hosts',
    checkElevated: async () => false,
    exec: async () => {
      uacCalls += 1;
      throw new Error('should not invoke powershell UAC when service is ready');
    },
    serviceClient: {
      status: async () => ({ supported: true, state: 'ready', installedVersion: '0.3.6', currentVersion: '0.3.6', bundleMatches: true, serviceRunning: true, detail: 'ready' }),
      connectIfReady: async () => ({
        status: { supported: true, state: 'ready', installedVersion: '0.3.6', currentVersion: '0.3.6', bundleMatches: true, serviceRunning: true, detail: 'ready' },
        session: readySession,
      }),
      install: async () => { installs += 1; },
      uninstall: async () => ({ supported: true, state: 'notInstalled' }),
    },
    requestImpl: async ({ urlPath }) => {
      if (urlPath === '/client-attach') { attaches += 1; return { ok: true, status: 200, json: { ok: true } }; }
      if (urlPath === '/client-detach') { detaches += 1; return { ok: true, status: 200, json: { ok: true } }; }
      if (urlPath === '/health') {
        pingCalls += 1;
        if (pingCalls === 1) throw new Error('ETIMEDOUT');
        return { ok: true, status: 200, json: { ok: true, service: true, appVersion: '0.3.6', bundleSha256: VALID_TOKEN, ownerSid: OWNER_SID } };
      }
      return { ok: true, status: 200, json: { ok: true } };
    },
  });

  await readyWorkerClient.apply({ action: 'engage', programs: [], quicPrograms: [], hostsContent: '# >>> EnvGuardCC Local Guard START\n0.0.0.0 claude.ai\n# <<< EnvGuardCC Local Guard END\n' });
  await readyWorkerClient.apply({ action: 'release', programs: [], quicPrograms: [], hostsContent: '127.0.0.1 localhost\n' });
  assert.equal(attaches, 1);
  assert.equal(pingCalls, 2); // 第一次失败自动重试恢复，没有二次 attach/UAC
  assert.equal(uacCalls, 0);
  await readyWorkerClient.shutdown({ release: true });
  assert.equal(detaches, 1);

  // 2. 版本更新 (updateRequired) 时绝不静默复用旧版，必须重新安装升级授权
  let updated = false;
  const upgradeWorkerClient = createWindowsGuardWorkerClient({
    hostsPath: 'C:\\Windows\\System32\\drivers\\etc\\hosts',
    checkElevated: async () => false,
    exec: async () => { throw new Error('unexpected session UAC'); },
    serviceClient: {
      status: async () => ({ supported: true, state: updated ? 'ready' : 'updateRequired' }),
      connectIfReady: async () => (updated
        ? { status: { state: 'ready' }, session: { port: 28081, pid: 5556, token: VALID_TOKEN, appVersion: '0.3.7', bundleSha256: VALID_TOKEN, ownerSid: OWNER_SID, service: true } }
        : { status: { state: 'updateRequired' }, session: null }),
      install: async () => {
        installs += 1;
        updated = true;
        return { supported: true, state: 'ready', installedVersion: '0.3.7', currentVersion: '0.3.7' };
      },
      uninstall: async () => ({ supported: true, state: 'notInstalled' }),
    },
    requestImpl: async ({ urlPath }) => (
      urlPath === '/health'
        ? { ok: true, status: 200, json: { ok: true, service: true, appVersion: '0.3.7', bundleSha256: VALID_TOKEN, ownerSid: OWNER_SID } }
        : { ok: true, status: 200, json: { ok: true } }
    ),
  });
  await upgradeWorkerClient.apply({ action: 'engage', programs: [], quicPrograms: [], hostsContent: '# >>> EnvGuardCC Local Guard START\n0.0.0.0 claude.ai\n# <<< EnvGuardCC Local Guard END\n' });
  assert.equal(installs, 1);
  assert.equal(updated, true);

  // 2b. 从临时会话 worker 手动安装升级为持久化服务时，同步关闭旧临时 worker 并传递 lockOnExit
  let oldWorkerShutdowns = 0;
  let attachLockOnExit = null;
  let manualInstalled = false;
  const switchClient = createWindowsGuardWorkerClient({
    hostsPath: 'C:\\Windows\\System32\\drivers\\etc\\hosts',
    checkElevated: async () => false,
    exec: async (_exe, args) => {
      if (args.includes('-EncodedCommand')) throw new Error('fast fail');
      return { stdout: '', stderr: '' };
    },
    serviceClient: {
      status: async () => ({ supported: true, state: manualInstalled ? 'ready' : 'notInstalled' }),
      connectIfReady: async () => (manualInstalled
        ? { status: { state: 'ready' }, session: { port: 28082, pid: 5557, token: VALID_TOKEN, appVersion: '0.3.6', bundleSha256: VALID_TOKEN, ownerSid: OWNER_SID, service: true } }
        : { status: { state: 'notInstalled' }, session: null }),
      install: async () => {
        manualInstalled = true;
        return { supported: true, state: 'ready', installedVersion: '0.3.6', currentVersion: '0.3.6' };
      },
      uninstall: async () => ({ supported: true, state: 'notInstalled' }),
    },
    requestImpl: async ({ port, urlPath, body }) => {
      if (port === 28082 && urlPath === '/client-attach') {
        attachLockOnExit = body?.lockOnExit;
        return { ok: true, status: 200, json: { ok: true } };
      }
      if (port === 18080 && urlPath === '/shutdown') {
        oldWorkerShutdowns += 1;
        return { ok: true, status: 200, json: { ok: true } };
      }
      return { ok: true, status: 200, json: { ok: true } };
    },
  });
  await switchClient.installService({ lockOnExit: true });
  assert.equal(attachLockOnExit, true);
  assert.equal(oldWorkerShutdowns, 0);

  // 3. UAC 取消/超时后进入冷却，后台自动调用不重复弹窗，用户 resetAuthorization 后立即恢复
  let spawnExecAttempts = 0;
  let denyUac = true;
  const cooldownClient = createWindowsGuardWorkerClient({
    hostsPath: 'C:\\Windows\\System32\\drivers\\etc\\hosts',
    checkElevated: async () => false,
    serviceClient: null,
    exec: async () => {
      spawnExecAttempts += 1;
      if (denyUac) {
        throw Object.assign(new Error('ENVGUARD_UAC_CANCELLED'), { code: 1223, stderr: 'ENVGUARD_UAC_CANCELLED' });
      }
      throw Object.assign(new Error('other exec error'), { code: 1, stderr: 'other' });
    },
  });
  await assert.rejects(
    cooldownClient.apply({ action: 'engage', programs: [], quicPrograms: [], hostsContent: '# >>> EnvGuardCC Local Guard START\n0.0.0.0 claude.ai\n# <<< EnvGuardCC Local Guard END\n', interactive: false }),
    /已取消管理员授权/,
  );
  assert.equal(spawnExecAttempts, 1);
  // 冷却期内的后台自动重试不得再次触发 exec/UAC
  await assert.rejects(
    cooldownClient.apply({ action: 'engage', programs: [], quicPrograms: [], hostsContent: '# >>> EnvGuardCC Local Guard START\n0.0.0.0 claude.ai\n# <<< EnvGuardCC Local Guard END\n', interactive: false }),
    /已取消管理员授权/,
  );
  assert.equal(spawnExecAttempts, 1);
  // 显式用户恢复授权状态后允许重新触发
  denyUac = false;
  cooldownClient.resetAuthorization();
  await assert.rejects(
    cooldownClient.apply({ action: 'engage', programs: [], quicPrograms: [], hostsContent: '# >>> EnvGuardCC Local Guard START\n0.0.0.0 claude.ai\n# <<< EnvGuardCC Local Guard END\n', interactive: false }),
    /other/,
  );
  assert.equal(spawnExecAttempts, 2);

  // 4. 管理员检测瞬时超时/失败时不得把 false 永久缓存，后续提权成功立刻生效
  let elevAttempt = 0;
  const elevClient = createWindowsGuardWorkerClient({
    hostsPath: 'C:\\Windows\\System32\\drivers\\etc\\hosts',
    serviceClient: null,
    exec: async (_exe, args) => {
      if (args.includes('-Command')) {
        elevAttempt += 1;
        if (elevAttempt === 1) throw new Error('transient timeout');
        return { stdout: 'True\r\n', stderr: '' };
      }
      throw new Error('fast fail encoded launcher');
    },
  });
  await elevClient.apply({ action: 'release', programs: [], quicPrograms: [], hostsContent: '127.0.0.1 localhost\n' }).catch(() => {});
  // 第二次必须再次检测提权状态而非被第一次超时永久缓存为 false
  await elevClient.apply({ action: 'release', programs: [], quicPrograms: [], hostsContent: '127.0.0.1 localhost\n' }).catch(() => {});
  assert.equal(elevAttempt, 2);
});

test('C# Windows 持久化服务宿主源码在当前环境可通过系统 csc.exe 零警告编译', async (t) => {
  if (process.platform !== 'win32') {
    t.skip('仅在 Windows 验证 .NET Framework csc.exe 编译');
    return;
  }
  const csc = path.win32.join(process.env.SystemRoot || 'C:\\Windows', 'Microsoft.NET', 'Framework64', 'v4.0.30319', 'csc.exe');
  const outDir = await mkdtemp(path.join(tmpdir(), 'checkcc-guard-csc-'));
  t.after(() => rm(outDir, { recursive: true, force: true }));
  const outExe = path.join(outDir, 'EnvGuardCCGuardService.exe');
  const source = path.join(REPO_ROOT, 'scripts', 'windows-guard-service-host.cs');
  const { stderr } = await execFileAsync(csc, [
    '/nologo',
    '/warnaserror',
    '/optimize+',
    '/platform:anycpu',
    '/target:exe',
    '/reference:System.ServiceProcess.dll',
    '/reference:System.Web.Extensions.dll',
    `/out:${outExe}`,
    source,
  ], { windowsHide: true, timeout: 30000 });
  assert.equal(String(stderr || '').trim(), '');
});

test('/guard-service 路由支持状态查询、鉴权校验与 install/uninstall 操作', async (t) => {
  const stateDir = await mkdtemp(path.join(tmpdir(), 'checkcc-guard-route-'));
  const originalState = process.env.CHECKCC_STATE_DIR;
  const originalProxy = process.env.CHECKCC_PROXY;
  process.env.CHECKCC_STATE_DIR = stateDir;
  process.env.CHECKCC_PROXY = 'direct';

  const { startRepairHelper } = await import(`./local-repair.mjs?guard-route-${Date.now()}`);
  const { createTestGuard } = await import('./test-fixtures/local-guard.mjs');

  let serviceState = 'notInstalled';
  let resetAuthCalls = 0;
  const helper = await startRepairHelper(0, {
    authToken: VALID_TOKEN,
    requireAuthToken: true,
    createGuard: (opts) => {
      const base = createTestGuard(opts);
      return {
        ...base,
        resetAuthorization: () => { resetAuthCalls += 1; },
        getServiceStatus: async () => ({
          supported: true,
          state: serviceState,
          installedVersion: serviceState === 'ready' ? '0.3.6' : null,
          currentVersion: '0.3.6',
          bundleMatches: serviceState === 'ready',
          serviceRunning: serviceState === 'ready',
          detail: serviceState,
        }),
        installService: async () => {
          serviceState = 'ready';
          return { supported: true, state: 'ready', installedVersion: '0.3.6', currentVersion: '0.3.6', bundleMatches: true, serviceRunning: true, detail: 'ready' };
        },
        uninstallService: async () => {
          serviceState = 'notInstalled';
          return { supported: true, state: 'notInstalled', installedVersion: null, currentVersion: '0.3.6', bundleMatches: false, serviceRunning: false, detail: 'notInstalled' };
        },
      };
    },
  });
  t.after(async () => {
    await helper.closeRuntime();
    helper.server.closeAllConnections();
    await new Promise((resolve) => helper.server.close(resolve));
    if (originalState === undefined) delete process.env.CHECKCC_STATE_DIR;
    else process.env.CHECKCC_STATE_DIR = originalState;
    if (originalProxy === undefined) delete process.env.CHECKCC_PROXY;
    else process.env.CHECKCC_PROXY = originalProxy;
    await rm(stateDir, { recursive: true, force: true });
  });

  const helperPort = Number(new URL(helper.url).port);
  const callApi = (method, urlPath, body, withToken = true) => new Promise((resolve, reject) => {
    const payload = body === undefined ? null : Buffer.from(JSON.stringify(body), 'utf8');
    const req = http.request({
      host: '127.0.0.1',
      port: helperPort,
      method,
      path: urlPath,
      headers: {
        Origin: 'http://127.0.0.1:3030',
        'X-CheckCC-Client': 'repair-ui',
        ...(withToken ? { 'X-CheckCC-Token': VALID_TOKEN } : {}),
        ...(payload ? { 'Content-Type': 'application/json', 'Content-Length': String(payload.length) } : {}),
      },
    }, (res) => {
      let text = '';
      res.setEncoding('utf8');
      res.on('data', (c) => { text += c; });
      res.on('end', () => resolve({ status: res.statusCode, json: JSON.parse(text) }));
    });
    req.once('error', reject);
    if (payload) req.write(payload);
    req.end();
  });

  const initial = await callApi('GET', '/guard-service', undefined, false);
  assert.equal(initial.status, 200);
  assert.equal(initial.json.state, 'notInstalled');

  const unauth = await callApi('POST', '/guard-service', { action: 'install' }, false);
  assert.equal(unauth.status, 403);

  const invalid = await callApi('POST', '/guard-service', { action: 'bogus' }, true);
  assert.equal(invalid.status, 400);

  const installed = await callApi('POST', '/guard-service', { action: 'install' }, true);
  assert.equal(installed.status, 200);
  assert.equal(installed.json.state, 'ready');
  assert.equal(resetAuthCalls, 1);

  const uninstalled = await callApi('POST', '/guard-service', { action: 'uninstall' }, true);
  assert.equal(uninstalled.status, 200);
  assert.equal(uninstalled.json.state, 'notInstalled');
});
