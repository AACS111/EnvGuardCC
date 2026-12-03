import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, readFile, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createClaudeLocaleSettings, localeEnvFor, posixLocaleFor } from './claude-locale-settings.mjs';
import { createProtectionService } from './protection-service.mjs';
import { BrowserCloakController } from './browser-cloak.mjs';

const read = async file => JSON.parse(await readFile(file, 'utf8'));

async function fixture(t, settings) {
  const stateDir = await mkdtemp(path.join(tmpdir(), 'checkcc-claude-locale-'));
  t.after(() => rm(stateDir, { recursive: true, force: true }));
  const configDir = path.join(stateDir, 'claude');
  const file = path.join(configDir, 'settings.json');
  const backup = path.join(stateDir, 'claude-locale-backup.json');
  if (settings !== undefined) {
    await mkdir(configDir);
    await writeFile(file, JSON.stringify(settings));
  }
  return { file, backup, stateDir, configDir, manager: createClaudeLocaleSettings({ stateDir, configDir }) };
}

test('BCP-47 语言标签正确映射为 POSIX UTF-8 环境变量', () => {
  assert.deepEqual(posixLocaleFor('en-US'), { posix: 'en_US.UTF-8', languageList: 'en_US:en' });
  assert.deepEqual(posixLocaleFor('ja-JP'), { posix: 'ja_JP.UTF-8', languageList: 'ja_JP:ja' });
  assert.deepEqual(posixLocaleFor('de-DE'), { posix: 'de_DE.UTF-8', languageList: 'de_DE:de' });
  assert.deepEqual(posixLocaleFor('en'), { posix: 'en_US.UTF-8', languageList: 'en_US:en' });
  assert.deepEqual(posixLocaleFor('zh-Hans'), { posix: 'zh_CN.UTF-8', languageList: 'zh_CN:zh' });
  assert.deepEqual(posixLocaleFor('zh-Hant'), { posix: 'zh_TW.UTF-8', languageList: 'zh_TW:zh' });
  assert.deepEqual(localeEnvFor('ko_KR.UTF-8'), { LANG: 'ko_KR.UTF-8', LC_ALL: 'ko_KR.UTF-8', LANGUAGE: 'ko_KR:ko' });
  assert.throws(() => posixLocaleFor(''), /缺少有效/);
  assert.throws(() => posixLocaleFor('not_a_valid_locale_12345'), /无效的语言区域/);
});

test('同步现有语言变量并保留其它配置，退出后恢复原值', async t => {
  const settings = {
    model: 'custom',
    env: { LANG: 'zh_CN.UTF-8', LC_ALL: 'zh_CN.UTF-8', LANGUAGE: 'zh_CN:zh', CUSTOM_VALUE: 'keep' },
  };
  const f = await fixture(t, settings);
  await f.manager.apply('en-US');
  assert.deepEqual(await read(f.file), {
    model: 'custom',
    env: { LANG: 'en_US.UTF-8', LC_ALL: 'en_US.UTF-8', LANGUAGE: 'en_US:en', CUSTOM_VALUE: 'keep' },
  });
  assert.equal((await read(f.backup)).entries.LANG.value, 'zh_CN.UTF-8');
  await f.manager.restore();
  assert.deepEqual(await read(f.file), settings);
  await assert.rejects(readFile(f.backup), { code: 'ENOENT' });
});

test('首次创建配置后可恢复为无文件，并保留期间新增的设置', async t => {
  const f = await fixture(t);
  await f.manager.apply('ja-JP');
  assert.equal((await read(f.file)).env.LANG, 'ja_JP.UTF-8');
  assert.equal((await read(f.file)).env.LC_ALL, 'ja_JP.UTF-8');
  assert.equal((await read(f.file)).env.LANGUAGE, 'ja_JP:ja');
  await f.manager.restore();
  await assert.rejects(readFile(f.file), { code: 'ENOENT' });

  await f.manager.apply('de-DE');
  const settings = await read(f.file);
  settings.env.CUSTOM_VALUE = 'new';
  await writeFile(f.file, JSON.stringify(settings));
  await f.manager.restore();
  assert.deepEqual(await read(f.file), { env: { CUSTOM_VALUE: 'new' } });
});

test('出口地区切换不覆盖首次原始备份，支持重启恢复及连续调用', async t => {
  const settings = { env: { LANG: 'zh_CN.UTF-8' } };
  const f = await fixture(t, settings);
  await f.manager.apply('en-US');
  const recovered = createClaudeLocaleSettings(f);
  await Promise.all([recovered.apply('ja-JP'), recovered.apply('de-DE')]);
  assert.deepEqual((await read(f.file)).env, {
    LANG: 'de_DE.UTF-8',
    LC_ALL: 'de_DE.UTF-8',
    LANGUAGE: 'de_DE:de',
  });
  const backup = await read(f.backup);
  assert.equal(backup.entries.LANG.had, true);
  assert.equal(backup.entries.LANG.value, 'zh_CN.UTF-8');
  assert.equal(backup.entries.LC_ALL.had, false);
  await recovered.restore();
  assert.deepEqual(await read(f.file), settings);
  await assert.rejects(readFile(f.backup), { code: 'ENOENT' });
});

test('恢复时保留用户手动修改或删除的语言变量及其它设置', async t => {
  const f = await fixture(t, { env: { LANG: 'zh_CN.UTF-8', LC_ALL: 'zh_CN.UTF-8' } });
  await f.manager.apply('en-US');
  const settings = await read(f.file);
  settings.env.LANG = 'fr_FR.UTF-8';
  delete settings.env.LC_ALL;
  settings.model = 'new-model';
  await writeFile(f.file, JSON.stringify(settings));
  await f.manager.restore();
  assert.deepEqual(await read(f.file), {
    env: { LANG: 'fr_FR.UTF-8' },
    model: 'new-model',
  });
});

test('配置没有 env 时退出恢复原结构', async t => {
  const f = await fixture(t, { model: 'custom' });
  await f.manager.apply('en-US');
  await f.manager.restore();
  assert.deepEqual(await read(f.file), { model: 'custom' });
});

test('无效配置和备份不会被覆盖', async t => {
  const f = await fixture(t, { env: [] });
  await assert.rejects(f.manager.apply('en-US'), /env/);
  assert.deepEqual(await read(f.file), { env: [] });
  await writeFile(f.file, '{broken');
  await assert.rejects(f.manager.apply('en-US'), SyntaxError);
  assert.equal(await readFile(f.file, 'utf8'), '{broken');
  await writeFile(f.file, '{}');
  await f.manager.apply('en-US');
  await writeFile(f.backup, '{"version":999}');
  await assert.rejects(f.manager.restore(), /备份无效/);
  assert.equal((await read(f.file)).env.LANG, 'en_US.UTF-8');
  assert.equal((await read(f.backup)).version, 999);
});

test('异常退出后配置被用户删除时不重建旧配置', async t => {
  const f = await fixture(t, { env: { LANG: 'zh_CN.UTF-8' } });
  await f.manager.apply('en-US');
  await rm(f.file);
  await f.manager.restore();
  await assert.rejects(readFile(f.file), { code: 'ENOENT' });
  await assert.rejects(readFile(f.backup), { code: 'ENOENT' });
});

test('保护服务启停与出口切换联动同步并恢复 Claude Code 语言配置', async t => {
  const f = await fixture(t, { model: 'sonnet', env: { LANG: 'zh_CN.UTF-8' } });
  let zone = 'China Standard Time';
  let exit = { primary: { ip: '203.0.113.22', countryCode: 'US', timezone: 'America/Los_Angeles' } };
  let gateway = { cloak: { enabled: false }, profile: null };
  const runtime = {
    clients: new Map([['web', {}]]), policy: {}, enabled: false, load: async () => {},
    async apply(policy) { this.policy = policy; return { results: [{ state: 'verified' }] }; },
    async probeBrowserHeaders() { return { state: 'verified' }; },
    async restore() { this.policy = {}; return { results: [] }; },
  };
  const browserCloak = new BrowserCloakController(runtime, { intervalMs: 1000000 });
  browserCloak.gatewayState = async () => gateway;
  const session = createProtectionService({
    stateDir: f.stateDir,
    runtime,
    browserCloak,
    platform: 'win32',
    claudeLocaleSettings: f.manager,
    detectExit: async () => exit,
    currentZone: async () => zone,
    setZone: async target => { zone = target; },
    gatewayRequest: async (endpoint, data) => {
      if (endpoint === '/__checkcc/cloak') gateway = { cloak: { enabled: data.enabled }, profile: data.target ?? null };
      return gateway;
    },
  });
  session.test = async () => ({ state: 'passed' });
  t.after(() => session.stop());

  assert.equal((await session.start('http://localhost:3000')).phase, 'active');
  assert.deepEqual((await read(f.file)).env, {
    LANG: 'en_US.UTF-8',
    LC_ALL: 'en_US.UTF-8',
    LANGUAGE: 'en_US:en',
  });

  exit = { primary: { ip: '203.0.113.23', countryCode: 'JP', timezone: 'Asia/Tokyo' } };
  assert.equal((await session.resume('http://localhost:3000')).phase, 'active');
  assert.deepEqual((await read(f.file)).env, {
    LANG: 'ja_JP.UTF-8',
    LC_ALL: 'ja_JP.UTF-8',
    LANGUAGE: 'ja_JP:ja',
  });

  assert.equal((await session.stop()).phase, 'idle');
  assert.deepEqual(await read(f.file), { model: 'sonnet', env: { LANG: 'zh_CN.UTF-8' } });
  await assert.rejects(readFile(f.backup), { code: 'ENOENT' });
});
