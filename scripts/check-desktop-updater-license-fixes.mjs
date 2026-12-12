import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import { PassThrough } from 'node:stream';
import { createInterface } from 'node:readline';
import { once } from 'node:events';
import { spawn } from 'node:child_process';
import { mkdtemp, mkdir, writeFile, readFile, rm, cp, symlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import http from 'node:http';
import { generateKeyPairSync } from 'node:crypto';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { createProtocol } from '../desktop/protocol.mjs';
import { startSite, closeServer } from '../desktop/site.mjs';
import { createUpdateChecker } from './app-updates.mjs';
import { findDesktop } from './application-paths.mjs';
import { verifyLicenseSignature } from './license-verifier.mjs';
import { issueLicense, loadIssuer } from '../tools/license-generator/issuer.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

async function backendFixture(t, { resetBehavior = 'track' } = {}) {
  const fixture = await mkdtemp(path.join(tmpdir(), 'envguardcc-pre-backend-'));
  t.after(() => rm(fixture, { recursive: true, force: true }));
  for (const dir of ['desktop', 'scripts', 'src/detection', 'src/i18n', 'src/regions']) {
    await cp(path.join(root, dir), path.join(fixture, dir), { recursive: true });
  }
  const helperSource = path.join(fixture, 'scripts/local-repair.mjs');
  await writeFile(helperSource, (await readFile(helperSource, 'utf8')).replace(
    'import { createLocalGuard } from "./local-guard.mjs";',
    'import { createTestGuard as createLocalGuard } from "./test-fixtures/local-guard.mjs";',
  ));
  if (resetBehavior === 'track') {
    await writeFile(path.join(fixture, 'scripts/claude-reset.mjs'), `
      import fs from 'node:fs/promises';
      import path from 'node:path';
      export function createClaudeReset({ stateDir }) {
        return {
          preview: async () => ({
            categories: {
              browser: { paths: ['browser-target'], items: [{ kind: 'path', label: 'b', detail: 'browser-target' }], browserSqlTargets: ['sql-target'], runningProcesses: [] },
              claudeDesktop: { paths: ['desktop-target'], items: [{ kind: 'path', label: 'd', detail: 'desktop-target' }], credentials: ['cred-desktop'], registryKeys: ['reg-desktop'], runningProcesses: [] },
              claudeCode: { paths: ['code-target'], items: [{ kind: 'path', label: 'c', detail: 'code-target' }], credentials: ['cred-code'], runningProcesses: [] },
            },
            skippedSymlinks: [],
            manualReminders: [],
            msixPackage: { installed: false, packageFamilyName: null, packageFullName: null },
            msixResetAvailable: false,
            wslDistros: ['Ubuntu'],
            hasTargets: true,
            platform: 'win32',
            summaryLines: ['browser-target'],
            claudeRunning: false,
            claudeCodeRunning: false,
            browserRunning: false,
            runningBrowsers: [],
            running: false,
          }),
          reset: async (plan) => {
            await fs.writeFile(path.join(stateDir, 'captured-plan.json'), JSON.stringify(plan));
            return { complete: true, cleared: plan.paths || [] };
          },
        };
      }
    `);
  }
  await symlink(path.join(root, 'node_modules'), path.join(fixture, 'node_modules'), 'junction');
  await mkdir(path.join(fixture, 'out'));
  await writeFile(path.join(fixture, 'out/index.html'), '<head></head>');
  const userData = path.join(fixture, 'data');
  await mkdir(path.join(userData, 'state'), { recursive: true });
  await writeFile(path.join(userData, 'desktop-settings.json'), JSON.stringify({ autoStartProtection: false, openAtLogin: false }));
  return { fixture, userData };
}

function spawnBackend(t, { fixture, userData }, { loginHandler, preload } = {}) {
  const extraEnv = preload ? { NODE_OPTIONS: `--import=${pathToFileURL(preload).href}` } : {};
  const child = spawn(process.execPath, [path.join(fixture, 'desktop/backend.mjs')], {
    env: { ...process.env, CHECKCC_DESKTOP_SITE_PORT: '0', CHECKCC_DESKTOP_DEV_URL: '', CHECKCC_DESKTOP_USER_DATA: userData, CHECKCC_STATE_DIR: path.join(userData, 'state'), ...extraEnv },
    windowsHide: true,
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  let stderr = '';
  child.stderr.on('data', d => { stderr += d; });
  t.after(async () => {
    child.stdin.end();
    if (child.exitCode === null) {
      const exit = once(child, 'exit');
      const timer = setTimeout(() => child.kill(), 5000);
      await exit;
      clearTimeout(timer);
    }
  });
  const lines = createInterface({ input: child.stdout });
  const waiters = new Map();
  let nextId = 0;
  let heldConfirm = null;
  let markConfirmSeen;
  const confirmSeen = new Promise(resolve => { markConfirmSeen = resolve; });
  const ready = new Promise((resolve, reject) => {
    child.once('exit', code => {
      for (const w of waiters.values()) w.reject(new Error(`backend exited (${code})`));
      waiters.clear();
      reject(new Error(`backend exited (${code}): ${stderr}`));
    });
    lines.on('line', line => {
      const msg = JSON.parse(line);
      if (msg.type === 'request') {
        if (msg.method === 'get_login') {
          const reply = loginHandler ? loginHandler() : { result: { openAtLogin: false, status: null } };
          child.stdin.write(JSON.stringify({ type: 'response', id: msg.id, ...reply }) + '\n');
        } else if (msg.method === 'confirm_reset') {
          markConfirmSeen();
          heldConfirm = () => child.stdin.write(JSON.stringify({ type: 'response', id: msg.id, result: false }) + '\n');
        } else {
          child.stdin.write(JSON.stringify({ type: 'response', id: msg.id, result: { openAtLogin: false, status: null } }) + '\n');
        }
      } else if (msg.type === 'ready') {
        resolve(msg);
      } else if (msg.type === 'response') {
        const w = waiters.get(msg.id);
        if (w) {
          waiters.delete(msg.id);
          if (msg.error) w.reject(new Error(msg.error));
          else w.resolve(msg.result);
        }
      }
    });
  });
  const call = (method, params) => new Promise((resolve, reject) => {
    const id = ++nextId;
    waiters.set(id, { resolve, reject });
    child.stdin.write(JSON.stringify({ type: 'request', id, method, params }) + '\n');
  });
  return { child, ready, call, confirmSeen, releaseConfirm: () => heldConfirm?.() };
}

test('backend: confirmedInUi 稀疏 scope 仅清理显式勾选的分类，不会波及 Desktop/Code', { timeout: 25000 }, async t => {
  const fx = await backendFixture(t);
  const { call, ready, child } = spawnBackend(t, fx);
  await ready;
  const preview = await call('previewResetClaude');
  const res = await call('resetClaude', {
    confirmed: true,
    previewToken: preview.previewToken,
    scope: { browser: true, resetMsixApp: 'false', wslClaudeCode: 'false' },
  });
  assert.equal(res.complete, true);
  const captured = JSON.parse(await readFile(path.join(fx.userData, 'state', 'captured-plan.json'), 'utf8'));
  assert.deepEqual(captured.paths, ['browser-target']);
  assert.deepEqual(captured.browserSqlTargets, ['sql-target']);
  assert.deepEqual(captured.credentials, []);
  assert.deepEqual(captured.registryKeys, []);
  assert.deepEqual(captured.wslDistros, []);
  assert.equal(captured.msixPackage.installed, false);
  await call('shutdown');
  const exited = once(child, 'exit');
  child.stdin.end();
  assert.equal((await exited)[0], 0);
});

test('backend: shutdown 不被阻塞中的 confirm_reset 对话框卡死，且 get_login 失败不阻断核心服务启动', { timeout: 25000 }, async t => {
  const fx = await backendFixture(t);
  const { ready, call, child, confirmSeen } = spawnBackend(t, fx, {
    loginHandler: () => ({ error: 'login-api-unavailable' }),
  });
  const started = await ready;
  assert.equal((await fetch(started.url)).status, 200);
  const settings = await call('getSettings');
  assert.equal(settings.openAtLogin, false);

  // Start an interactive confirm_reset, wait until confirm_reset actually reaches host, then verify shutdown succeeds cleanly.
  const resetPromise = call('resetClaude', { scope: { browser: true } });
  await Promise.race([
    confirmSeen,
    new Promise((_, reject) => setTimeout(() => reject(new Error('confirm_reset was never sent')), 4000)),
  ]);
  const stopResult = await Promise.race([
    call('shutdown'),
    new Promise((_, reject) => setTimeout(() => reject(new Error('shutdown deadlocked behind queue')), 4000)),
  ]);
  assert.deepEqual(stopResult, { restored: true });
  const exited = once(child, 'exit');
  child.stdin.end();
  assert.equal((await exited)[0], 0);
  await assert.rejects(resetPromise, /backend exited/);
});

test('backend: 失败的 shutdown 后再触发未捕获异常仍以非零退出码 1 退出', { timeout: 25000 }, async t => {
  const fx = await backendFixture(t);
  const preload = path.join(fx.fixture, 'fail-restore-once.mjs');
  await writeFile(preload, `
    import fs from 'node:fs';
    import path from 'node:path';
    const flag = path.join(process.env.CHECKCC_STATE_DIR, 'restore-should-fail');
    fs.writeFileSync(flag, '1');
    const orig = fs.promises.rm;
    // Trigger uncaughtException test hook via unhandled global after failed shutdown:
    globalThis.__ENVGUARD_FORCE_PRELOAD = true;
  `);
  // Use local-repair hook that fails closeRuntime() once then lets backend crash via uncaughtException.
  const lrPath = path.join(fx.fixture, 'scripts/local-repair.mjs');
  const lrSrc = await readFile(lrPath, 'utf8');
  await writeFile(lrPath, lrSrc.replace(
    'return { server, url:',
    'let failClose = true; const origClose = closeRuntime; closeRuntime = async () => { if (failClose) { failClose = false; setTimeout(() => { throw new Error("async crash after failed shutdown"); }, 50); throw new Error("close failed"); } return origClose(); }; return { server, url:',
  ));
  const { ready, call, child } = spawnBackend(t, fx);
  await ready;
  await assert.rejects(call('shutdown'), /close failed/);
  const [code] = await once(child, 'exit');
  assert.equal(code, 1);
});

test('protocol: 忽略 null/原始 JSON 行并将空串/不可字符串化拒绝编码为非空 error 字段', async () => {
  const input = new PassThrough();
  const output = new PassThrough();
  const lines = createInterface({ input: output });
  const proto = createProtocol({
    input,
    output,
    dispatch: (method) => {
      if (method === 'throwStr') return Promise.reject('string rejection');
      if (method === 'throwEmpty') return Promise.reject('');
      if (method === 'throwUnstringifiable') return Promise.reject({ toString: null });
      return { ok: true };
    },
  });
  const firstLine = once(lines, 'line');
  input.write('null\n42\n"str"\n' + JSON.stringify({ type: 'request', id: 1, method: 'throwStr' }) + '\n');
  assert.deepEqual(JSON.parse((await firstLine)[0]), { type: 'response', id: 1, error: 'string rejection' });

  const emptyLine = once(lines, 'line');
  input.write(JSON.stringify({ type: 'request', id: 2, method: 'throwEmpty' }) + '\n');
  assert.deepEqual(JSON.parse((await emptyLine)[0]), { type: 'response', id: 2, error: 'Unknown error' });

  const badLine = once(lines, 'line');
  input.write(JSON.stringify({ type: 'request', id: 3, method: 'throwUnstringifiable' }) + '\n');
  assert.deepEqual(JSON.parse((await badLine)[0]), { type: 'response', id: 3, error: 'Unknown error' });

  const secondLine = once(lines, 'line');
  input.write(JSON.stringify({ type: 'request', id: 4, method: 'ok' }) + '\n');
  assert.deepEqual(JSON.parse((await secondLine)[0]), { type: 'response', id: 4, result: { ok: true } });

  const inboundLine = once(lines, 'line');
  const pendingReq = proto.request('get_login');
  const reqId = JSON.parse((await inboundLine)[0]).id;
  input.write(JSON.stringify({ type: 'response', id: reqId, error: { toString: null } }) + '\n');
  await assert.rejects(pendingReq, /Unknown error/);
  lines.close();
  input.end();
});

test('site: 拒绝非本机端口 Host 头并返回 X-Frame-Options: DENY', async t => {
  const dir = await mkdtemp(path.join(tmpdir(), 'envguardcc-site-host-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  await writeFile(path.join(dir, 'index.html'), '<head></head><body>ok</body>');
  const site = await startSite(dir, { helper: 3001, gateway: 3010 }, 0);
  t.after(() => closeServer(site));
  const port = site.address().port;

  const okRes = await fetch(`http://127.0.0.1:${port}/`);
  assert.equal(okRes.status, 200);
  assert.equal(okRes.headers.get('x-frame-options'), 'DENY');

  const rebindStatus = await new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, path: '/', headers: { Host: 'evil.example:3030' } }, res => {
      res.resume();
      res.on('end', () => resolve(res.statusCode));
    });
    req.on('error', reject);
    req.end();
  });
  assert.equal(rebindStatus, 403);
});

test('hooks.nsh: 包含 DeleteAppData CheckCC 卸载钩子、LegacyElectronDir 限定与 PREINSTALL 错误清理', async () => {
  const nsh = await readFile(path.join(root, 'src-tauri/installer/hooks.nsh'), 'utf8');
  assert.match(nsh, /!macro NSIS_HOOK_POSTUNINSTALL[\s\S]*DeleteAppDataCheckboxState = 1[\s\S]*RMDir \/r "\$APPDATA\\CheckCC"/);
  const preInstall = nsh.match(/!macro NSIS_HOOK_PREINSTALL([\s\S]*?)!macroend/)?.[1] ?? '';
  assert.match(preInstall, /Push \$R3[\s\S]*ClearErrors[\s\S]*StrCpy \$LegacyElectronDir \$R3[\s\S]*Pop \$R3/);
  assert.doesNotMatch(preInstall, /chrome_100_percent\.pak|RMDir \/r "\$INSTDIR\\resources\\app"/);
  const postInstall = nsh.match(/!macro NSIS_HOOK_POSTINSTALL([\s\S]*?)!macroend/)?.[1] ?? '';
  assert.match(postInstall, /\$LegacyElectronDir != ""[\s\S]*\$INSTDIR == \$LegacyElectronDir[\s\S]*Delete "\$INSTDIR\\chrome_100_percent\.pak"[\s\S]*RMDir "\$INSTDIR\\resources"/);
});

test('app-updates: 中转返回 404/null 自动回退 GitHub、自定义仓库不走默认中转、非法端点报 configuration', async (t) => {
  const prevEndpoint = process.env.CHECKCC_UPDATE_ENDPOINT;
  delete process.env.CHECKCC_UPDATE_ENDPOINT;
  t.after(() => {
    if (prevEndpoint === undefined) delete process.env.CHECKCC_UPDATE_ENDPOINT;
    else process.env.CHECKCC_UPDATE_ENDPOINT = prevEndpoint;
  });
  const repo = 'custom/EnvGuardCC';
  const rel = {
    tag_name: 'v2.0.0',
    draft: false,
    prerelease: false,
    body: 'notes',
    assets: [{ name: 'EnvGuardCC-Setup-2.0.0.exe', state: 'uploaded', size: 10, browser_download_url: `https://github.com/${repo}/releases/download/v2.0.0/EnvGuardCC-Setup-2.0.0.exe` }],
  };

  let relayCalls = 0;
  let ghCalls = 0;
  const fallbackChecker = createUpdateChecker({
    currentVersion: '1.0.0',
    repository: 'AACS111/EnvGuardCC',
    endpoint: 'https://relay.example/latest',
    platform: 'win32',
    arch: 'x64',
    loadRelayRelease: async () => { relayCalls++; return null; },
    loadRelease: async () => {
      ghCalls++;
      return {
        ...rel,
        assets: [{ name: 'EnvGuardCC-Setup-2.0.0.exe', state: 'uploaded', size: 10, browser_download_url: 'https://github.com/AACS111/EnvGuardCC/releases/download/v2.0.0/EnvGuardCC-Setup-2.0.0.exe' }],
      };
    },
  });
  const fallbackRes = await fallbackChecker.check();
  assert.equal(relayCalls, 1);
  assert.equal(ghCalls, 1);
  assert.equal(fallbackRes.status, 'available');

  let defaultRelayHit = false;
  const forkChecker = createUpdateChecker({
    currentVersion: '1.0.0',
    repository: repo,
    platform: 'win32',
    arch: 'x64',
    loadRelayRelease: async () => { defaultRelayHit = true; return null; },
    loadRelease: async () => rel,
  });
  const forkRes = await forkChecker.check();
  assert.equal(defaultRelayHit, false);
  assert.equal(forkRes.status, 'available');

  const badEndpointRes = await createUpdateChecker({
    currentVersion: '1.0.0',
    repository: 'AACS111/EnvGuardCC',
    endpoint: 'https://user:pass@relay.example/latest',
    loadRelayRelease: async () => null,
    loadRelease: async () => rel,
  }).check();
  assert.equal(badEndpointRes.status, 'error');
  assert.equal(badEndpointRes.error, 'configuration');
});

test('application-paths: findDesktop 在 Windows 下排除 Claude Code CLI 路径', async t => {
  const dir = await mkdtemp(path.join(tmpdir(), 'envguardcc-cli-excl-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const cliA = path.join(dir, '.local', 'bin', 'claude.exe');
  const cliB = path.join(dir, '.claude', 'local', 'claude.exe');
  await mkdir(path.dirname(cliA), { recursive: true });
  await mkdir(path.dirname(cliB), { recursive: true });
  await writeFile(cliA, 'cli');
  await writeFile(cliB, 'cli');
  await assert.rejects(
    findDesktop({ platform: 'win32', home: dir, env: {}, targets: async () => ({ packages: [], programs: [cliA, cliB] }) }),
    /未找到 Claude 桌面应用包/,
  );
});

test('build-installer / package-desktop / build-timezone-service 结构与版本边界回归', async () => {
  const installerSrc = await readFile(path.join(root, 'scripts/build-installer.mjs'), 'utf8');
  assert.match(installerSrc, /CARGO_TARGET_DIR/);
  const escapedProduct = 'EnvGuardCC'.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const escapedVersion = '1.2.3'.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const installerPattern = new RegExp(`^${escapedProduct}_${escapedVersion}_x64-setup\\.exe$`, 'i');
  assert.equal(installerPattern.test('EnvGuardCC_1.2.3_x64-setup.exe'), true);
  assert.equal(installerPattern.test('EnvGuardCC_2.0.0-1.2.3_x64-setup.exe'), false);
  assert.equal(installerPattern.test('OtherApp_1.2.3_x64-setup.exe'), false);
  assert.equal(installerPattern.test('EnvGuardCC_1.2.3-rc.1_x64-setup.exe'), false);
  assert.equal(installerPattern.test('EnvGuardCC_1.2.30_x64-setup.exe'), false);

  const packageSrc = await readFile(path.join(root, 'scripts/package-desktop.mjs'), 'utf8');
  assert.match(packageSrc, /mkdtemp\(path\.join\(root,\s*'\.checkcc-desktop-build-source-'\)\)/);

  const tzBuildSrc = await readFile(path.join(root, 'scripts/build-timezone-service.mjs'), 'utf8');
  const mkdirIdx = tzBuildSrc.indexOf('mkdir(destination');
  const rmIdx = tzBuildSrc.indexOf("rm(path.join(destination, 'build-id')");
  const swiftcIdx = tzBuildSrc.indexOf("'swiftc'");
  assert.ok(mkdirIdx > 0 && rmIdx > mkdirIdx && swiftcIdx > rmIdx);
});

test('license-generator: 兼容 1.1 小时浮点误差、只读目录已有公钥可启动、并发签发不误报已复制', async t => {
  const accountUuid = '23456789-1234-4321-8765-123456789abc';
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const pubPem = publicKey.export({ type: 'spki', format: 'pem' });
  const privPem = privateKey.export({ type: 'pkcs8', format: 'pem' });

  for (const hours of [1.1, 0.1 * 24]) {
    const issued = issueLicense({ accountUuid, usageHours: hours, now: 1800000000 }, privateKey);
    const verified = verifyLicenseSignature(issued.code, pubPem);
    assert.equal(verified.usageSeconds, Math.round(hours * 3600));
  }
  assert.throws(() => issueLicense({ accountUuid, usageHours: 1.00001, now: 1800000000 }, privateKey));

  const keyDir = await mkdtemp(path.join(tmpdir(), 'envguardcc-ro-issuer-'));
  t.after(() => rm(keyDir, { recursive: true, force: true }));
  await writeFile(path.join(keyDir, 'issuer-private.pem'), privPem);
  await writeFile(path.join(keyDir, 'issuer-public.pem'), pubPem);
  const loaded = await loadIssuer(keyDir);
  assert.equal(loaded.publicKey, pubPem);

  // Verify issuer.mjs does not call createExclusive when exportFile already exists.
  const issuerSrc = await readFile(path.join(root, 'tools/license-generator/issuer.mjs'), 'utf8');
  assert.match(issuerSrc, /exportedPublic = await readFile\(exportFile, 'utf8'\);/);

  // Simulate async clipboard race in app.js inside vm context.
  const appSrc = await readFile(path.join(root, 'tools/license-generator/app.js'), 'utf8');
  const elements = {};
  const el = (id) => (elements[id] ??= {
    value: '',
    textContent: '',
    hidden: false,
    disabled: false,
    readOnly: false,
    listeners: {},
    addEventListener(ev, fn) { this.listeners[ev] = fn; },
    setAttribute() {},
    removeAttribute() {},
    focus() {},
    select() {},
  });
  let resolveCopy;
  let seq = 0;
  const ctx = vm.createContext({
    document: { getElementById: el, querySelector: () => ({ content: 'tok' }), body: { append() {} }, createElement: () => el('dl') },
    navigator: { clipboard: { writeText: () => new Promise(r => { resolveCopy = r; }) } },
    fetch: async (url) => {
      if (url === '/api/info') return { ok: true, json: async () => ({ publicKey: pubPem, fingerprint: 'fp' }) };
      seq++;
      return { ok: true, json: async () => ({ id: `id-${seq}`, code: `code-${seq}`, issuedAt: new Date().toISOString(), activateBefore: new Date().toISOString(), usageHours: 24 }) };
    },
    AbortSignal,
    URL,
    Blob,
    setTimeout,
  });
  vm.runInContext(appSrc, ctx);
  await new Promise(r => setTimeout(r, 10));

  el('account').value = accountUuid;
  el('days').value = '1';
  await el('issue-form').listeners.submit({ preventDefault() {} });
  assert.equal(el('license').value, 'code-1');

  const copyPromise = el('copy').listeners.click();
  el('account').value = accountUuid;
  await el('issue-form').listeners.submit({ preventDefault() {} });
  assert.equal(el('license').value, 'code-2');

  resolveCopy();
  await copyPromise;
  assert.equal(el('copy-status').textContent, '', '旧授权码复制完成不得覆盖新授权码的复制提示');
});
