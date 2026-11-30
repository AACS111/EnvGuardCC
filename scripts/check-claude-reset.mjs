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
  matchesFirefoxOriginKey,
  matchesClaudeOriginEntry,
  listSystemCredentials,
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
  const googleAccount = path.join(stateDir, 'google-account.json');
  const googleConfig = path.join(stateDir, 'google-oauth-config.json');
  await mkdir(webDir, { recursive: true });
  await mkdir(desktopDir, { recursive: true });
  await writeFile(path.join(webDir, 'Cookies'), 'stripe-cookie');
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
  assert.ok(plan.paths.includes(googleAccount));
  assert.ok(!plan.paths.includes(googleConfig));

  const result = await reset.reset(plan);
  assert.equal(result.complete, true);
  await assert.rejects(access(webDir), { code: 'ENOENT' });
  await assert.rejects(access(desktopDir), { code: 'ENOENT' });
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
