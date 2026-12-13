import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, readFile, rename, rm, symlink, access } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  createClaudeReset,
  claudeDataPaths,
  isClaudeRunning,
  isClaudeCodeRunning,
  isManagedBrowserRunning,
  matchesClaudeHost,
  matchesClaudeCoreHost,
  matchesFirefoxOriginKey,
  matchesClaudeOriginEntry,
  listSystemCredentials,
  listWindowsRegistryKeys,
  deleteWindowsRegistryKey,
  detectWindowsMsixClaude,
  resetWindowsMsixClaude,
  decodeWslOutput,
  listWslDistros,
  clearWslClaudeCode,
} from './claude-reset.mjs';

async function fixture(t, platform = 'darwin') {
  const home = await mkdtemp(path.join(tmpdir(), 'claude-reset-test-'));
  t.after(() => rm(home, { recursive: true, force: true }));
  const options = {
    platform,
    home,
    env: {},
    running: async () => false,
    claudeCodeRunning: async () => false,
    runningBrowsers: async () => [],
    listCredentials: async () => [],
    deleteCredential: async () => {},
    listRegistryKeys: async () => [],
    deleteRegistryKey: async () => {},
    detectMsix: async () => ({ installed: false, packageFamilyName: null, packageFullName: null }),
    listWsl: async () => [],
  };
  const targets = await claudeDataPaths(options);
  await mkdir(targets[0], { recursive: true });
  await writeFile(path.join(targets[0], 'Cookies'), 'fake test token');
  const trashDir = path.join(home, 'test-trash');
  await mkdir(trashDir);
  let count = 0;
  options.trash = target => rename(target, path.join(trashDir, String(count++)));
  return { home, options, targets, trashDir };
}

test('Windows 和 Mac 同步清理 Claude 桌面客户端与 Claude Code 资料，保留用户项目，废纸篓可恢复', async t => {
  for (const platform of ['darwin', 'win32']) await t.test(platform, async t => {
    const f = await fixture(t, platform);
    await mkdir(path.join(f.home, '.claude'));
    await writeFile(path.join(f.home, '.claude', '.credentials.json'), 'oauth-secret');
    await writeFile(path.join(f.home, '.claude.json'), '{"userID":"old-banned-id"}');
    await writeFile(path.join(f.home, '.claude.json.backup.1700000000'), '{"userID":"old-banned-id"}');
    await writeFile(path.join(f.home, 'project.txt'), 'keep');

    const reset = createClaudeReset(f.options);
    const plan = await reset.preview();
    assert.ok(plan.paths.includes(f.targets[0]));
    assert.ok(plan.paths.includes(path.join(f.home, '.claude')));
    assert.ok(plan.paths.includes(path.join(f.home, '.claude.json')));
    assert.ok(plan.paths.includes(path.join(f.home, '.claude.json.backup.1700000000')));

    const result = await reset.reset(plan);
    assert.equal(result.complete, true);
    await assert.rejects(access(f.targets[0]), { code: 'ENOENT' });
    await assert.rejects(access(path.join(f.home, '.claude')), { code: 'ENOENT' });
    await assert.rejects(access(path.join(f.home, '.claude.json')), { code: 'ENOENT' });
    await assert.rejects(access(path.join(f.home, '.claude.json.backup.1700000000')), { code: 'ENOENT' });
    assert.equal(await readFile(path.join(f.trashDir, '0', 'Cookies'), 'utf8'), 'fake test token');
    assert.equal(await readFile(path.join(f.home, 'project.txt'), 'utf8'), 'keep');
  });
});

test('Windows 识别受支持的 MSIX 资料和外置 Claude-Data，忽略同名前缀的其他软件', async t => {
  const f = await fixture(t, 'win32');
  const local = path.join(f.home, 'AppData', 'Local');
  const profile = path.join(local, 'Packages', 'Claude_pzs8sxrjxfjjc', 'LocalCache', 'Roaming', 'Claude');
  const external = path.join(local, 'Claude-Data', 'claude_pzs8sxrjxfjjc');
  const unrelated = path.join(local, 'Packages', 'Claude_unrelated', 'LocalState');
  for (const name of [profile, external, unrelated]) await mkdir(name, { recursive: true });
  const reset = createClaudeReset(f.options);
  const plan = await reset.preview();
  assert.ok(plan.paths.includes(profile));
  assert.ok(plan.paths.includes(external));
  assert.ok(!plan.paths.includes(unrelated));
  await reset.reset(plan);
  await access(unrelated);
});

test('跳过符号链接和联接祖先且保留真实目标，不阻塞其他正常目录；拒绝用户目录以外的重定向 APPDATA', async t => {
  const f = await fixture(t);
  await rm(f.targets[0], { recursive: true });
  const real = path.join(f.home, 'keep');
  await mkdir(real);
  await writeFile(path.join(f.home, '.claude.json'), '{"userID":"normal-file"}');
  await symlink(real, f.targets[0], 'junction');
  const firstPlan = await createClaudeReset(f.options).preview();
  assert.ok(firstPlan.skippedSymlinks.includes(f.targets[0]));
  assert.ok(!firstPlan.paths.includes(f.targets[0]));
  assert.ok(firstPlan.paths.includes(path.join(f.home, '.claude.json')));
  await rm(f.targets[0]);
  const parent = path.dirname(f.targets[0]);
  await rm(parent, { recursive: true });
  await symlink(real, parent, 'junction');
  const secondPlan = await createClaudeReset(f.options).preview();
  assert.ok(secondPlan.skippedSymlinks.includes(parent));
  assert.ok(!secondPlan.paths.includes(f.targets[0]));
  assert.ok(secondPlan.paths.includes(path.join(f.home, '.claude.json')));
  const other = createClaudeReset({ ...f.options, platform: 'win32', env: { APPDATA: path.dirname(f.home) } });
  await assert.rejects(other.preview(), /用户目录/);
});

test('客户端运行、确认后目录变化及清理中重启时停止；权限失败报告部分完成', async t => {
  const f = await fixture(t);
  let running = true;
  const reset = createClaudeReset({ ...f.options, running: async () => running });
  const plan = await reset.preview();
  await assert.rejects(reset.reset(plan), /先退出/);
  running = false;
  await mkdir(f.targets[1], { recursive: true });
  await assert.rejects(reset.reset(plan), /已变化/);
  const next = await reset.preview();
  let calls = 0;
  const partial = createClaudeReset({ ...f.options, trash: async target => { if (++calls === 2) throw new Error('locked'); await f.options.trash(target); } });
  await assert.rejects(partial.reset(next), error => error.message === 'locked' && error.cleared.length === 1);
  await access(f.targets[1]);
  let reads = 0;
  const restarted = createClaudeReset({ ...f.options, running: async () => ++reads > 1 });
  await assert.rejects(restarted.reset([f.targets[1]]), /再次启动/);
  await access(f.targets[1]);
});

test('进程检查识别客户端、Claude Code 及 Helper，互不混淆', async () => {
  const mac = stdout => isClaudeRunning({ platform: 'darwin', run: async () => ({ stdout }) });
  assert.equal(await mac('/Applications/Claude.app/Contents/MacOS/Claude\n'), true);
  assert.equal(await mac('/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper\n'), true);
  assert.equal(await mac('/usr/local/bin/claude\n/Applications/EnvGuardCC.app/Contents/MacOS/EnvGuardCC\n'), false);
  assert.equal(await isClaudeRunning({ platform: 'win32', run: async () => ({ stdout: '2\r\n' }) }), true);
  await assert.rejects(isClaudeRunning({ platform: 'win32', run: async () => ({ stdout: 'unknown' }) }), /无法确认/);

  assert.equal(await isClaudeCodeRunning({ platform: 'darwin', run: async () => ({ stdout: '/usr/local/bin/claude --resume\n' }) }), true);
  assert.equal(await isClaudeCodeRunning({ platform: 'darwin', run: async () => ({ stdout: '/Applications/Claude.app/Contents/MacOS/Claude\n' }) }), false);
  assert.equal(await isClaudeCodeRunning({ platform: 'win32', run: async () => ({ stdout: '1\r\n' }) }), true);
  assert.equal(await isClaudeCodeRunning({ platform: 'win32', run: async () => ({ stdout: '0\r\n' }) }), false);
});

test('完全清理同时覆盖受管浏览器与本机 Google 账号记录，保留 OAuth 凭据并在受管浏览器运行时拦截', async t => {
  const f = await fixture(t, 'win32');
  const stateDir = await mkdtemp(path.join(tmpdir(), 'claude-reset-state-'));
  t.after(() => rm(stateDir, { recursive: true, force: true }));
  const webDir = path.join(stateDir, 'protected-web');
  const desktopDir = path.join(stateDir, 'protected-desktop');
  const managedDesktopDir = path.join(stateDir, 'managed-claude-desktop');
  const googleAccount = path.join(stateDir, 'google-account.json');
  const googleConfig = path.join(stateDir, 'google-oauth-config.json');
  await mkdir(webDir, { recursive: true });
  await mkdir(desktopDir, { recursive: true });
  await mkdir(managedDesktopDir, { recursive: true });
  await writeFile(path.join(webDir, 'Cookies'), 'stripe-cookie');
  await writeFile(path.join(managedDesktopDir, 'Cookies'), 'desktop-cookie');
  await writeFile(googleAccount, '{"provider":"google"}');
  await writeFile(googleConfig, '{"clientId":"keep-me"}');
  await writeFile(path.join(stateDir, 'managed-web.pid'), '424242');

  assert.equal(await isManagedBrowserRunning({ stateDir, pidAlive: pid => pid === 424242 }), true);
  assert.equal(await isManagedBrowserRunning({ stateDir, pidAlive: () => false }), false);

  let browserRunning = true;
  const reset = createClaudeReset({
    ...f.options,
    stateDir,
    browserRunning: async () => browserRunning,
  });
  const blockedPlan = await reset.preview();
  assert.equal(blockedPlan.running, true);
  assert.equal(blockedPlan.browserRunning, true);
  await assert.rejects(reset.reset(blockedPlan), /受管浏览器/);

  browserRunning = false;
  const plan = await reset.preview();
  assert.ok(plan.paths.includes(webDir));
  assert.ok(plan.paths.includes(desktopDir));
  assert.ok(plan.paths.includes(managedDesktopDir));
  assert.ok(plan.paths.includes(googleAccount));
  assert.ok(!plan.paths.includes(googleConfig));

  const result = await reset.reset(plan);
  assert.equal(result.complete, true);
  await assert.rejects(access(webDir), { code: 'ENOENT' });
  await assert.rejects(access(desktopDir), { code: 'ENOENT' });
  await assert.rejects(access(managedDesktopDir), { code: 'ENOENT' });
  await assert.rejects(access(googleAccount), { code: 'ENOENT' });
  assert.equal(await readFile(googleConfig, 'utf8'), '{"clientId":"keep-me"}');
});

test('精准清理 Chromium 与 Firefox 中的 Claude/Anthropic/Stripe 站点数据，完整保留其他网站数据，并清理系统凭据', async t => {
  const f = await fixture(t, 'win32');

  // 1. Setup fake Chrome profile with SQLite Cookies, IndexedDB, Local Storage, and Bookmarks
  const chromeProfile = path.join(f.home, 'AppData', 'Local', 'Google', 'Chrome', 'User Data', 'Default');
  await mkdir(path.join(chromeProfile, 'Network'), { recursive: true });
  await mkdir(path.join(chromeProfile, 'IndexedDB', 'https_claude.ai_0.indexeddb.leveldb'), { recursive: true });
  await mkdir(path.join(chromeProfile, 'IndexedDB', 'https_github.com_0.indexeddb.leveldb'), { recursive: true });
  await mkdir(path.join(chromeProfile, 'Local Storage', 'leveldb'), { recursive: true });
  await writeFile(path.join(chromeProfile, 'Local Storage', 'leveldb', '000003.log'), 'ajs_anonymous_id https://claude.ai');
  await writeFile(path.join(chromeProfile, 'Bookmarks'), '{"roots":{}}');

  const chromeCookiesPath = path.join(chromeProfile, 'Network', 'Cookies');
  const chromeDb = new DatabaseSync(chromeCookiesPath);
  chromeDb.exec('CREATE TABLE cookies (host_key TEXT, name TEXT, value TEXT)');
  chromeDb.exec("INSERT INTO cookies VALUES ('.claude.ai', 'sessionKey', 'banned'), ('console.anthropic.com', 'sid', 'banned'), ('.stripe.com', 'm', 'pay'), ('.github.com', 'user_session', 'keep')");
  chromeDb.close();

  // 2. Setup fake Firefox profile with cookies.sqlite, webappsstore.sqlite, and storage/default
  const ffProfile = path.join(f.home, 'AppData', 'Roaming', 'Mozilla', 'Firefox', 'Profiles', 'abc.default-release');
  await mkdir(path.join(ffProfile, 'storage', 'default', 'https+++claude.ai'), { recursive: true });
  await mkdir(path.join(ffProfile, 'storage', 'default', 'https+++github.com'), { recursive: true });
  const ffCookiesPath = path.join(ffProfile, 'cookies.sqlite');
  const ffDb = new DatabaseSync(ffCookiesPath);
  ffDb.exec('CREATE TABLE moz_cookies (host TEXT, name TEXT)');
  ffDb.exec("INSERT INTO moz_cookies VALUES ('.claude.ai', 'sessionKey'), ('.github.com', 'keep')");
  ffDb.close();
  const ffWebappsPath = path.join(ffProfile, 'webappsstore.sqlite');
  const ffWebDb = new DatabaseSync(ffWebappsPath);
  ffWebDb.exec('CREATE TABLE webappsstore2 (originKey TEXT, key TEXT)');
  ffWebDb.exec("INSERT INTO webappsstore2 VALUES ('ia.edualc.:https:443', 'statsig'), ('moc.buhtig.:https:443', 'theme')");
  ffWebDb.close();

  // 3. Mock system credentials
  let credentials = [{ store: 'windows-credential', target: 'Claude Code-credentials' }];
  const deletedCreds = [];

  // 4. First verify running Chrome blocks reset
  const blockedReset = createClaudeReset({
    ...f.options,
    runningBrowsers: async browsers => browsers.filter(b => b.id === 'chrome').map(b => b.name),
    listCredentials: async () => [...credentials],
    deleteCredential: async entry => {
      deletedCreds.push(entry.target);
      credentials = credentials.filter(c => c.target !== entry.target);
    },
  });
  const blockedPlan = await blockedReset.preview();
  assert.equal(blockedPlan.running, true);
  assert.deepEqual(blockedPlan.runningBrowsers, ['Google Chrome']);
  await assert.rejects(blockedReset.reset(blockedPlan), /Google Chrome/);

  // 5. Close browsers and run full reset
  const reset = createClaudeReset({
    ...f.options,
    runningBrowsers: async () => [],
    listCredentials: async () => [...credentials],
    deleteCredential: async entry => {
      deletedCreds.push(entry.target);
      credentials = credentials.filter(c => c.target !== entry.target);
    },
  });
  const plan = await reset.preview();
  assert.equal(plan.running, false);
  assert.equal(plan.browserSqlTargets.length, 3);
  assert.equal(plan.credentials.length, 1);

  const result = await reset.reset(plan);
  assert.equal(result.complete, true);
  assert.deepEqual(deletedCreds, ['Claude Code-credentials']);

  // Verify Chrome cookies: only github.com remains; Bookmarks & github IndexedDB intact
  const verifyChromeDb = new DatabaseSync(chromeCookiesPath, { readOnly: true });
  const remainingChromeHosts = verifyChromeDb.prepare('SELECT host_key FROM cookies').all().map(r => r.host_key);
  verifyChromeDb.close();
  assert.deepEqual(remainingChromeHosts, ['.github.com']);
  await assert.rejects(access(path.join(chromeProfile, 'IndexedDB', 'https_claude.ai_0.indexeddb.leveldb')), { code: 'ENOENT' });
  await access(path.join(chromeProfile, 'IndexedDB', 'https_github.com_0.indexeddb.leveldb'));
  await assert.rejects(access(path.join(chromeProfile, 'Local Storage')), { code: 'ENOENT' });
  assert.equal(await readFile(path.join(chromeProfile, 'Bookmarks'), 'utf8'), '{"roots":{}}');

  // Verify Firefox cookies, webappsstore, and storage/default: only github.com remains
  const verifyFfDb = new DatabaseSync(ffCookiesPath, { readOnly: true });
  assert.deepEqual(verifyFfDb.prepare('SELECT host FROM moz_cookies').all().map(r => r.host), ['.github.com']);
  verifyFfDb.close();
  const verifyFfWeb = new DatabaseSync(ffWebappsPath, { readOnly: true });
  assert.deepEqual(verifyFfWeb.prepare('SELECT originKey FROM webappsstore2').all().map(r => r.originKey), ['moc.buhtig.:https:443']);
  verifyFfWeb.close();
  await assert.rejects(access(path.join(ffProfile, 'storage', 'default', 'https+++claude.ai')), { code: 'ENOENT' });
  await access(path.join(ffProfile, 'storage', 'default', 'https+++github.com'));
});

test('域名匹配与 Windows cmdkey 凭据解析准确无误', async () => {
  assert.equal(matchesClaudeHost('.claude.ai'), true);
  assert.equal(matchesClaudeHost('console.anthropic.com'), true);
  assert.equal(matchesClaudeHost('js.stripe.com'), true);
  assert.equal(matchesClaudeHost('notclaude.ai'), false);
  assert.equal(matchesFirefoxOriginKey('ia.edualc.:https:443'), true);
  assert.equal(matchesFirefoxOriginKey('moc.buhtig.:https:443'), false);
  assert.equal(matchesClaudeOriginEntry('https+++claude.ai^userContextId=1'), true);
  assert.equal(matchesClaudeOriginEntry('https_claude.ai_0.indexeddb.leveldb'), true);
  assert.equal(matchesClaudeOriginEntry('https_github.com_0.indexeddb.leveldb'), false);

  const creds = await listSystemCredentials({
    platform: 'win32',
    run: async () => ({
      stdout: [
        '    目标: LegacyGeneric:target=Claude Code-credentials',
        '    目标: LegacyGeneric:target=Claude Safe Storage',
        '    Target: Domain:target=git:https://github.com',
        '    Target: LegacyGeneric:target=anthropic-api-token',
      ].join('\r\n'),
    }),
  });
  assert.deepEqual(creds.map(c => [c.target, c.category]), [
    ['Claude Code-credentials', 'claudeCode'],
    ['Claude Safe Storage', 'claudeDesktop'],
    ['anthropic-api-token', 'claudeCode'],
  ]);
});

test('仅含 Stripe Cookie 但未访问过 Claude 的浏览器 Profile 不受任何影响', async t => {
  const f = await fixture(t, 'win32');
  const edgeProfile = path.join(f.home, 'AppData', 'Local', 'Microsoft', 'Edge', 'User Data', 'Default');
  await mkdir(path.join(edgeProfile, 'Network'), { recursive: true });
  await mkdir(path.join(edgeProfile, 'Local Storage', 'leveldb'), { recursive: true });
  await writeFile(path.join(edgeProfile, 'Local Storage', 'leveldb', '000001.log'), 'https://shop.example.com');
  const edgeDb = new DatabaseSync(path.join(edgeProfile, 'Network', 'Cookies'));
  edgeDb.exec('CREATE TABLE cookies (host_key TEXT, name TEXT, value TEXT)');
  edgeDb.exec("INSERT INTO cookies VALUES ('.stripe.com', 'm', 'ecommerce-only')");
  edgeDb.close();

  const reset = createClaudeReset(f.options);
  const plan = await reset.preview({ browser: true, claudeDesktop: false, claudeCode: false });
  assert.equal(plan.hasTargets, false);
  assert.equal(plan.browserSqlTargets.length, 0);
  assert.equal(plan.paths.length, 0);
});

test('按分类勾选清理时仅处理已勾选项，未勾选分类的运行中进程不阻塞清理', async t => {
  const f = await fixture(t, 'win32');
  await mkdir(path.join(f.home, '.claude'));
  await writeFile(path.join(f.home, '.claude.json'), '{"userID":"old"}');
  const chromeProfile = path.join(f.home, 'AppData', 'Local', 'Google', 'Chrome', 'User Data', 'Default');
  await mkdir(path.join(chromeProfile, 'Network'), { recursive: true });
  const chromeDb = new DatabaseSync(path.join(chromeProfile, 'Network', 'Cookies'));
  chromeDb.exec('CREATE TABLE cookies (host_key TEXT, name TEXT, value TEXT)');
  chromeDb.exec("INSERT INTO cookies VALUES ('.claude.ai', 'sessionKey', 'banned')");
  chromeDb.close();

  // Chrome & Claude Desktop are running, but user only selects claudeCode
  const reset = createClaudeReset({
    ...f.options,
    running: async () => true,
    runningBrowsers: async () => ['Google Chrome'],
  });
  const fullPreview = await reset.preview();
  assert.equal(fullPreview.categories.browser.items.length > 0, true);
  assert.equal(fullPreview.categories.claudeDesktop.items.length > 0, true);
  assert.equal(fullPreview.categories.claudeCode.items.length > 0, true);
  assert.deepEqual(fullPreview.categories.browser.runningProcesses, ['Google Chrome']);
  assert.deepEqual(fullPreview.categories.claudeDesktop.runningProcesses, ['Claude 桌面客户端']);
  assert.deepEqual(fullPreview.categories.claudeCode.runningProcesses, []);

  const codeOnlyPlan = await reset.preview({ browser: false, claudeDesktop: false, claudeCode: true });
  assert.equal(codeOnlyPlan.running, false);
  const result = await reset.reset(codeOnlyPlan);
  assert.equal(result.complete, true);

  // Claude Code cleared; Claude Desktop & Chrome cookies untouched
  await assert.rejects(access(path.join(f.home, '.claude')), { code: 'ENOENT' });
  await assert.rejects(access(path.join(f.home, '.claude.json')), { code: 'ENOENT' });
  await access(f.targets[0]);
  const verifyDb = new DatabaseSync(path.join(chromeProfile, 'Network', 'Cookies'), { readOnly: true });
  assert.equal(verifyDb.prepare('SELECT COUNT(*) AS c FROM cookies').get().c, 1);
  verifyDb.close();
});

test('清理 Windows Local\\Claude 日志目录、HKCU\\Software\\Classes\\claude 注册表项，并在 manualReminders 中列出 MSIX Helium / 符号链接 / WSL / 硬件因素', async t => {
  const f = await fixture(t, 'win32');
  const local = path.join(f.home, 'AppData', 'Local');
  const localClaudeLogs = path.join(local, 'Claude', 'logs');
  const heliumUserDat = path.join(local, 'Packages', 'Claude_pzs8sxrjxfjjc', 'SystemAppData', 'Helium', 'User.dat');
  const junctionTarget = path.join(f.home, 'keep-msix-target');
  const msixLocalState = path.join(local, 'Packages', 'Claude_pzs8sxrjxfjjc', 'LocalState');
  await mkdir(localClaudeLogs, { recursive: true });
  await writeFile(path.join(localClaudeLogs, 'main.log'), 'claude desktop log');
  await mkdir(path.dirname(heliumUserDat), { recursive: true });
  await writeFile(heliumUserDat, 'registry-hive');
  await mkdir(junctionTarget, { recursive: true });
  await symlink(junctionTarget, msixLocalState, 'junction');

  let regKeys = [{ keyPath: 'HKCU\\Software\\Classes\\claude', category: 'claudeDesktop' }];
  const deletedRegs = [];
  const reset = createClaudeReset({
    ...f.options,
    listRegistryKeys: async () => [...regKeys],
    deleteRegistryKey: async entry => {
      deletedRegs.push(entry.keyPath);
      regKeys = regKeys.filter(k => k.keyPath !== entry.keyPath);
    },
  });

  const plan = await reset.preview();
  assert.ok(plan.paths.includes(path.join(local, 'Claude')));
  assert.equal(plan.registryKeys.length, 1);
  assert.equal(plan.registryKeys[0].keyPath, 'HKCU\\Software\\Classes\\claude');
  assert.ok(plan.categories.claudeDesktop.items.some(i => i.kind === 'registry' && i.detail === 'HKCU\\Software\\Classes\\claude'));
  assert.ok(plan.skippedSymlinks.includes(msixLocalState));

  // Verify structured manualReminders in preview()
  assert.ok(plan.manualReminders.some(r => r.path === msixLocalState));
  assert.ok(plan.manualReminders.some(r => r.path === heliumUserDat));
  assert.ok(plan.manualReminders.some(r => r.id === 'wsl-claude-data' && r.path?.includes('\\\\wsl$')));
  assert.ok(plan.manualReminders.some(r => r.id === 'portable-browsers-google-sso' && r.detail.includes('accounts.google.com')));
  assert.ok(plan.manualReminders.some(r => r.id === 'non-local-ban-factors' && r.detail.includes('MachineGuid')));

  const result = await reset.reset(plan);
  assert.equal(result.complete, true);
  assert.deepEqual(deletedRegs, ['HKCU\\Software\\Classes\\claude']);
  await assert.rejects(access(path.join(local, 'Claude')), { code: 'ENOENT' });
  await access(junctionTarget);
  // manualReminders are also returned after reset
  assert.ok(Array.isArray(result.manualReminders) && result.manualReminders.length >= 4);
  assert.ok(result.manualReminders.some(r => r.path === heliumUserDat));

  // Verify listWindowsRegistryKeys & deleteWindowsRegistryKey helpers
  const regCalls = [];
  const listed = await listWindowsRegistryKeys({
    platform: 'win32',
    run: async (cmd, args) => { regCalls.push([cmd, ...args]); return { stdout: 'HKEY_CURRENT_USER\\Software\\Classes\\claude' }; },
  });
  assert.deepEqual(listed, [{ keyPath: 'HKCU\\Software\\Classes\\claude', category: 'claudeDesktop' }]);
  await deleteWindowsRegistryKey(listed[0], {
    platform: 'win32',
    run: async (cmd, args) => { regCalls.push([cmd, ...args]); return { stdout: '' }; },
  });
  assert.ok(regCalls.some(c => c[0] === 'reg.exe' && c[1] === 'delete' && c[2] === 'HKCU\\Software\\Classes\\claude' && c[3] === '/f'));
  await assert.rejects(
    deleteWindowsRegistryKey({ keyPath: 'HKCU\\Software\\Microsoft\\Windows' }, { platform: 'win32', run: async () => ({ stdout: '' }) }),
    /不允许删除/,
  );
});

test('浏览器命中 Claude 核心域时一并清理风控/遥测 Cookie 与 Chromium 网络追踪文件；未命中核心域时不误伤', async t => {
  const f = await fixture(t, 'win32');

  // Profile 1: visited Claude + has risk-control/telemetry cookies + Chromium tracking artifacts
  const hitProfile = path.join(f.home, 'AppData', 'Local', 'Google', 'Chrome', 'User Data', 'Default');
  await mkdir(path.join(hitProfile, 'Network'), { recursive: true });
  await mkdir(path.join(hitProfile, 'WebStorage'), { recursive: true });
  await writeFile(path.join(hitProfile, 'DIPS'), 'dips-db');
  await writeFile(path.join(hitProfile, 'DIPS-wal'), 'dips-wal');
  await writeFile(path.join(hitProfile, 'Network', 'Network Persistent State'), '{}');
  await writeFile(path.join(hitProfile, 'Network', 'TransportSecurity'), '{}');
  const hitDb = new DatabaseSync(path.join(hitProfile, 'Network', 'Cookies'));
  hitDb.exec('CREATE TABLE cookies (host_key TEXT, name TEXT)');
  hitDb.exec(`INSERT INTO cookies VALUES
    ('.claude.ai', 'sessionKey'),
    ('app.claudemcpcontent.com', 'mcp'),
    ('.challenges.cloudflare.com', 'cf_clearance'),
    ('.hcaptcha.com', 'hc'),
    ('.sentry.io', 's'),
    ('.intercom.io', 'ic'),
    ('.hubspot.com', 'hs'),
    ('.github.com', 'keep')`);
  hitDb.close();

  // Profile 2: only has sentry.io & challenges.cloudflare.com (never visited Claude)
  const cleanProfile = path.join(f.home, 'AppData', 'Local', 'Google', 'Chrome', 'User Data', 'Profile 1');
  await mkdir(path.join(cleanProfile, 'Network'), { recursive: true });
  await writeFile(path.join(cleanProfile, 'DIPS'), 'keep-dips');
  const cleanDb = new DatabaseSync(path.join(cleanProfile, 'Network', 'Cookies'));
  cleanDb.exec('CREATE TABLE cookies (host_key TEXT, name TEXT)');
  cleanDb.exec("INSERT INTO cookies VALUES ('.sentry.io', 's'), ('.challenges.cloudflare.com', 'cf'), ('.hcaptcha.com', 'hc')");
  cleanDb.close();

  assert.equal(matchesClaudeCoreHost('challenges.cloudflare.com'), false);
  assert.equal(matchesClaudeHost('challenges.cloudflare.com'), true);
  assert.equal(matchesClaudeHost('app.claudemcpcontent.com'), true);

  const reset = createClaudeReset(f.options);
  const plan = await reset.preview({ browser: true, claudeDesktop: false, claudeCode: false });
  assert.equal(plan.browserSqlTargets.length, 1);
  assert.equal(plan.browserSqlTargets[0].profileName, 'Default');
  assert.ok(plan.paths.includes(path.join(hitProfile, 'DIPS')));
  assert.ok(plan.paths.includes(path.join(hitProfile, 'DIPS-wal')));
  assert.ok(plan.paths.includes(path.join(hitProfile, 'WebStorage')));
  assert.ok(plan.paths.includes(path.join(hitProfile, 'Network', 'Network Persistent State')));
  assert.ok(plan.paths.includes(path.join(hitProfile, 'Network', 'TransportSecurity')));
  assert.ok(!plan.paths.includes(path.join(cleanProfile, 'DIPS')));

  const result = await reset.reset(plan);
  assert.equal(result.complete, true);

  const verifyHit = new DatabaseSync(path.join(hitProfile, 'Network', 'Cookies'), { readOnly: true });
  assert.deepEqual(verifyHit.prepare('SELECT host_key FROM cookies').all().map(r => r.host_key), ['.github.com']);
  verifyHit.close();
  await assert.rejects(access(path.join(hitProfile, 'DIPS')), { code: 'ENOENT' });
  await assert.rejects(access(path.join(hitProfile, 'Network', 'TransportSecurity')), { code: 'ENOENT' });

  // Clean profile completely untouched
  const verifyClean = new DatabaseSync(path.join(cleanProfile, 'Network', 'Cookies'), { readOnly: true });
  assert.equal(verifyClean.prepare('SELECT COUNT(*) AS c FROM cookies').get().c, 3);
  verifyClean.close();
  await access(path.join(cleanProfile, 'DIPS'));
});

test('Windows MSIX 一键 Reset-AppxPackage：成功时移除 Helium 手动提示，不支持或失败时回退保留手动提示', async t => {
  const f = await fixture(t, 'win32');
  const local = path.join(f.home, 'AppData', 'Local');
  const heliumUserDat = path.join(local, 'Packages', 'Claude_pzs8sxrjxfjjc', 'SystemAppData', 'Helium', 'User.dat');
  const junctionTarget = path.join(f.home, 'msix-real-target');
  const msixLocalState = path.join(local, 'Packages', 'Claude_pzs8sxrjxfjjc', 'LocalState');
  await mkdir(path.dirname(heliumUserDat), { recursive: true });
  await writeFile(heliumUserDat, 'registry-hive');
  await mkdir(junctionTarget, { recursive: true });
  await symlink(junctionTarget, msixLocalState, 'junction');

  // 1. 未检测到 Claude_pzs8sxrjxfjjc 时不启用 resetMsixApp
  const absentReset = createClaudeReset({
    ...f.options,
    detectMsix: () => detectWindowsMsixClaude({ platform: 'win32', run: async () => ({ stdout: '[]' }) }),
  });
  const absentPlan = await absentReset.preview({ browser: false, claudeDesktop: false, claudeCode: false, resetMsixApp: true });
  assert.equal(absentPlan.msixPackage.installed, false);
  assert.equal(absentPlan.msixResetAvailable, false);
  assert.equal(absentPlan.hasTargets, false);

  // 2. 检测到已安装 Claude_pzs8sxrjxfjjc 且用户授权 resetMsixApp：成功执行 Get-AppxPackage -Name Claude | Reset-AppxPackage
  const calls = [];
  const mockSuccessRun = async (cmd, args) => {
    calls.push([cmd, ...args]);
    const commandText = args.join(' ');
    if (commandText.includes('ConvertTo-Json')) {
      return {
        stdout: JSON.stringify([{
          packageFamilyName: 'Claude_pzs8sxrjxfjjc',
          packageFullName: 'Claude_1.0.0.0_x64__pzs8sxrjxfjjc',
          version: '1.0.0.0',
        }]),
      };
    }
    if (commandText.includes('Reset-AppxPackage')) {
      return { stdout: '' };
    }
    return { stdout: '0' };
  };

  const successReset = createClaudeReset({
    ...f.options,
    run: mockSuccessRun,
    detectMsix: () => detectWindowsMsixClaude({ platform: 'win32', run: mockSuccessRun }),
    resetMsix: () => resetWindowsMsixClaude({ platform: 'win32', run: mockSuccessRun }),
  });
  const plan = await successReset.preview({ browser: false, claudeDesktop: true, claudeCode: false, resetMsixApp: true });
  assert.equal(plan.msixPackage.installed, true);
  assert.equal(plan.msixResetAvailable, true);
  assert.ok(plan.manualReminders.some(r => r.id.startsWith('msix-helium:')));

  const result = await successReset.reset(plan);
  assert.equal(result.complete, true);
  assert.equal(result.msixReset.attempted, true);
  assert.equal(result.msixReset.succeeded, true);
  const expectedPsExe = path.win32.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  assert.ok(calls.some(c => c[0].toLowerCase() === expectedPsExe.toLowerCase() && c.join(' ').includes('$pkgs | Reset-AppxPackage')));
  assert.ok(result.cleared.some(item => item.includes('Claude_pzs8sxrjxfjjc')));
  assert.equal(result.manualReminders.some(r => r.id.startsWith('msix-helium:')), false);
  assert.equal(result.manualReminders.some(r => r.path === msixLocalState), false);

  // 3. 系统不支持或 Reset-AppxPackage 抛错时回退，不阻塞其余清理并保留手动提示（错误文案不含原始命令行/乱码）
  await mkdir(f.targets[0], { recursive: true });
  const mockFailRun = async (cmd, args) => {
    const commandText = args.join(' ');
    if (commandText.includes('ConvertTo-Json')) {
      return {
        stdout: JSON.stringify({
          resetSupported: true,
          packages: [{ packageFamilyName: 'Claude_pzs8sxrjxfjjc', packageFullName: 'Claude_1.0.0.0_x64__pzs8sxrjxfjjc' }],
        }),
      };
    }
    if (commandText.includes('Reset-AppxPackage')) {
      throw new Error("Command failed: powershell.exe -NoProfile -Command ... Reset-AppxPackage : \uFFFD\uFFFD + CategoryInfo : ObjectNotFound: (Reset-AppxPackage:String) [], CommandNotFoundException");
    }
    return { stdout: '0' };
  };
  const fallbackReset = createClaudeReset({
    ...f.options,
    run: mockFailRun,
    detectMsix: () => detectWindowsMsixClaude({ platform: 'win32', run: mockFailRun }),
    resetMsix: () => resetWindowsMsixClaude({ platform: 'win32', run: mockFailRun }),
  });
  const fallbackPlan = await fallbackReset.preview({ browser: false, claudeDesktop: true, claudeCode: false, resetMsixApp: true });
  const fallbackResult = await fallbackReset.reset(fallbackPlan);
  assert.equal(fallbackResult.complete, true);
  assert.equal(fallbackResult.msixReset.attempted, true);
  assert.equal(fallbackResult.msixReset.succeeded, false);
  assert.match(fallbackResult.msixReset.error, /当前 Windows 版本不支持 Reset-AppxPackage/);
  assert.equal(fallbackResult.msixReset.error.includes('Command failed:'), false);
  assert.equal(fallbackResult.msixReset.error.includes('\uFFFD'), false);
  assert.ok(fallbackResult.manualReminders.some(r => r.id.startsWith('msix-helium:') && r.detail.includes('回退')));

  // 4. Windows 10 等预检即检测到 resetSupported=false：自动禁用 MSIX 一键重置，不报错、不调用 Reset-AppxPackage，并保留干净的手动提示
  await mkdir(f.targets[0], { recursive: true });
  let win10ResetCalled = false;
  const mockWin10Run = async (cmd, args) => {
    const commandText = args.join(' ');
    if (commandText.includes('ConvertTo-Json')) {
      return {
        stdout: JSON.stringify({
          resetSupported: false,
          packages: [{ packageFamilyName: 'Claude_pzs8sxrjxfjjc', packageFullName: 'Claude_1.0.0.0_x64__pzs8sxrjxfjjc' }],
        }),
      };
    }
    if (commandText.includes('Reset-AppxPackage')) {
      win10ResetCalled = true;
      throw new Error('should not invoke Reset-AppxPackage when unsupported');
    }
    return { stdout: '0' };
  };
  const win10Reset = createClaudeReset({
    ...f.options,
    run: mockWin10Run,
    detectMsix: () => detectWindowsMsixClaude({ platform: 'win32', run: mockWin10Run }),
    resetMsix: () => resetWindowsMsixClaude({ platform: 'win32', run: mockWin10Run }),
  });
  const win10Plan = await win10Reset.preview({ browser: false, claudeDesktop: true, claudeCode: false, resetMsixApp: true });
  assert.equal(win10Plan.msixPackage.installed, true);
  assert.equal(win10Plan.msixPackage.resetSupported, false);
  assert.equal(win10Plan.msixResetAvailable, false);
  const win10Result = await win10Reset.reset(win10Plan);
  assert.equal(win10Result.complete, true);
  assert.equal(win10ResetCalled, false);
  assert.equal(win10Result.msixReset.attempted, false);
  const win10HeliumReminder = win10Result.manualReminders.find(r => r.id.startsWith('msix-helium:'));
  assert.ok(win10HeliumReminder && !win10HeliumReminder.detail.includes('失败'));
  assert.match(win10HeliumReminder.command || '', /ms-settings:appsfeatures/);
  const win10WslReminder = win10Result.manualReminders.find(r => r.id === 'wsl-claude-data');
  assert.ok(win10WslReminder);
  assert.match(win10WslReminder.command || '', /wsl -l -q/);
  const win10SymlinkReminder = win10Result.manualReminders.find(r => r.id.startsWith('skipped-symlink:'));
  assert.ok(win10SymlinkReminder);
  assert.match(win10SymlinkReminder.command || '', /Get-Item -LiteralPath/);
});

test('Windows WSL 清理：兼容 UTF-16LE 输出、过滤空白与 docker-desktop*、仅删除 ~/.claude 与 ~/.claude.json', async t => {
  const utf16WithBom = Buffer.concat([
    Buffer.from([0xff, 0xfe]),
    Buffer.from('\r\n  Ubuntu-24.04  \r\ndocker-desktop\r\ndocker-desktop-data\r\n\r\nDebian\r\nUbuntu-24.04\r\n', 'utf16le'),
  ]);
  assert.match(decodeWslOutput(utf16WithBom), /Ubuntu-24\.04/);

  const wslCalls = [];
  const mockWslRun = async (cmd, args) => {
    wslCalls.push([cmd, ...args]);
    if (args.includes('-l') && args.includes('-q')) {
      return { stdout: utf16WithBom };
    }
    return { stdout: Buffer.alloc(0) };
  };

  const distros = await listWslDistros({ platform: 'win32', run: mockWslRun });
  assert.deepEqual(distros, ['Ubuntu-24.04', 'Debian']);

  const f = await fixture(t, 'win32');
  wslCalls.length = 0;
  const reset = createClaudeReset({
    ...f.options,
    listWsl: () => listWslDistros({ platform: 'win32', run: mockWslRun }),
    clearWsl: targets => clearWslClaudeCode(targets, { platform: 'win32', run: mockWslRun }),
  });

  // 默认未勾选 wslClaudeCode 时不删除 WSL 数据且保留手动提示
  const defaultPlan = await reset.preview();
  assert.deepEqual(defaultPlan.wslDistros, ['Ubuntu-24.04', 'Debian']);
  assert.equal(defaultPlan.scope.wslClaudeCode, false);
  assert.ok(defaultPlan.manualReminders.some(r => r.id === 'wsl-claude-data'));

  // 用户显式授权 wslClaudeCode 后逐个发行版执行清理
  const wslPlan = await reset.preview({ browser: false, claudeDesktop: false, claudeCode: false, wslClaudeCode: true });
  assert.equal(wslPlan.hasTargets, true);
  const wslResult = await reset.reset(wslPlan);
  assert.equal(wslResult.complete, true);
  assert.deepEqual(wslResult.wslReset.clearedDistros, ['Ubuntu-24.04', 'Debian']);
  assert.deepEqual(wslResult.wslReset.failedDistros, []);
  assert.equal(wslResult.manualReminders.some(r => r.id === 'wsl-claude-data'), false);

  const execCalls = wslCalls.filter(c => c[0] === 'wsl.exe' && c[1] === '-d');
  assert.equal(execCalls.length, 2);
  assert.deepEqual(execCalls.map(c => c[2]), ['Ubuntu-24.04', 'Debian']);
  for (const call of execCalls) {
    assert.equal(call.at(-1), 'rm -rf "$HOME/.claude" "$HOME/.claude.json"');
  }

  // 部分 WSL 发行版清理失败时保留 wsl-claude-data 手动提示
  const partialFailReset = createClaudeReset({
    ...f.options,
    listWsl: async () => ['Ubuntu', 'Alpine'],
    clearWsl: targets => clearWslClaudeCode(targets, {
      platform: 'win32',
      run: async (_cmd, args) => {
        if (args[1] === 'Alpine') throw new Error('WSL distro stopped');
        return { stdout: Buffer.alloc(0) };
      },
    }),
  });
  const partialPlan = await partialFailReset.preview({ browser: false, claudeDesktop: false, claudeCode: false, wslClaudeCode: true });
  const partialResult = await partialFailReset.reset(partialPlan);
  assert.deepEqual(partialResult.wslReset.clearedDistros, ['Ubuntu']);
  assert.equal(partialResult.wslReset.failedDistros.length, 1);
  assert.ok(partialResult.manualReminders.some(r => r.id === 'wsl-claude-data' && r.detail.includes('Alpine')));
});
