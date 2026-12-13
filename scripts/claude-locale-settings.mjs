import { mkdir, readFile, writeFile, rename, rm, chmod } from 'node:fs/promises';
import { homedir } from 'node:os';
import { randomUUID } from 'node:crypto';
import path from 'node:path';

const localeKeys = ['LANG', 'LC_ALL', 'LANGUAGE'];
const isObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);

export function posixLocaleFor(value) {
  if (typeof value !== 'string' || !value.trim()) throw new Error('缺少有效的语言区域配置。');
  const cleaned = value.trim().replace(/\.UTF-?8$/i, '').replace(/_/g, '-');
  if (!/^[A-Za-z]{2,3}(?:-[A-Za-z]{4})?(?:-(?:[A-Za-z]{2}|\d{3}))?$/.test(cleaned)) {
    throw new Error(`无效的语言区域格式：${value}`);
  }
  let canonical;
  try { canonical = Intl.getCanonicalLocales(cleaned)[0]; }
  catch { throw new Error(`无效的语言区域格式：${value}`); }
  if (!canonical) throw new Error(`无效的语言区域格式：${value}`);
  const parsed = new Intl.Locale(canonical);
  const language = parsed.language;
  const region = parsed.region || parsed.maximize().region;
  const base = region ? `${language}_${region}` : language;
  return {
    posix: `${base}.UTF-8`,
    languageList: region ? `${base}:${language}` : language,
  };
}

export function localeEnvFor(value) {
  const { posix, languageList } = posixLocaleFor(value);
  return { LANG: posix, LC_ALL: posix, LANGUAGE: languageList };
}

async function readObject(file) {
  let value;
  try { value = JSON.parse(await readFile(file, 'utf8')); }
  catch (error) { if (error.code === 'ENOENT') return null; throw error; }
  if (!isObject(value)) throw new Error('Claude 语言配置必须是 JSON 对象。');
  return value;
}

async function save(file, value) {
  await mkdir(path.dirname(file), { recursive: true });
  const temporary = `${file}.${randomUUID()}.tmp`;
  try {
    await writeFile(temporary, JSON.stringify(value, null, 2) + '\n', { mode: 0o600 });
    try {
      await rename(temporary, file);
    } catch (error) {
      if (process.platform === 'win32' && (error?.code === 'EPERM' || error?.code === 'EACCES')) {
        await chmod(file, 0o666).catch(() => {});
        await rename(temporary, file);
      } else {
        throw error;
      }
    }
  } finally {
    await rm(temporary, { force: true });
  }
}

export function createClaudeLocaleSettings({ stateDir, configDir = process.env.CLAUDE_CONFIG_DIR || path.join(homedir(), '.claude') }) {
  const settingsFile = path.resolve(configDir, 'settings.json');
  const backupFile = path.join(stateDir, 'claude-locale-backup.json');
  let queue = Promise.resolve();
  const serialize = action => (...args) => {
    const pending = queue.then(() => action(...args));
    queue = pending.catch(() => {});
    return pending;
  };

  async function readBackup() {
    const backup = await readObject(backupFile);
    if (backup && (backup.version !== 1 || backup.settingsFile !== settingsFile ||
      typeof backup.hadFile !== 'boolean' || typeof backup.hadEnv !== 'boolean' || !isObject(backup.entries) ||
      Object.entries(backup.entries).some(([key, entry]) => !localeKeys.includes(key) || !isObject(entry) ||
        typeof entry.had !== 'boolean' || !Object.hasOwn(entry, 'value') || !Array.isArray(entry.applied) ||
        !entry.applied.length || entry.applied.some(value => typeof value !== 'string')))) {
      throw new Error('Claude 语言原始备份无效，已保留配置和备份。');
    }
    return backup;
  }

  function checkEnv(settings) {
    if (Object.hasOwn(settings, 'env') && !isObject(settings.env)) throw new Error('Claude 配置的 env 必须是 JSON 对象。');
  }

  async function apply(locale) {
    const nextEnv = localeEnvFor(locale);
    const current = await readObject(settingsFile);
    const settings = current ?? {};
    checkEnv(settings);
    const backup = await readBackup() ?? {
      version: 1, settingsFile, hadFile: current !== null, hadEnv: Object.hasOwn(settings, 'env'), entries: {},
    };
    const env = settings.env ?? {};
    for (const key of localeKeys) {
      const nextValue = nextEnv[key];
      const saved = backup.entries[key];
      const existing = env[key];
      if (!saved || !saved.applied.includes(existing)) {
        backup.entries[key] = { had: Object.hasOwn(env, key), value: existing ?? null, applied: [nextValue] };
      } else if (!saved.applied.includes(nextValue)) {
        saved.applied.push(nextValue);
      }
      env[key] = nextValue;
    }
    // 先保存原值，写入失败或异常退出后仍可恢复。
    await save(backupFile, backup);
    settings.env = env;
    await save(settingsFile, settings);
  }

  async function restore() {
    const backup = await readBackup();
    if (!backup) return;
    const settings = await readObject(settingsFile);
    if (settings) {
      checkEnv(settings);
      let changed = false;
      for (const [key, entry] of Object.entries(backup.entries)) {
        if (!settings.env || !entry.applied.includes(settings.env[key])) continue;
        if (entry.had) settings.env[key] = entry.value;
        else delete settings.env[key];
        changed = true;
      }
      if (changed) {
        if (!backup.hadEnv && Object.keys(settings.env).length === 0) delete settings.env;
        if (!backup.hadFile && Object.keys(settings).length === 0) await rm(settingsFile);
        else await save(settingsFile, settings);
      }
    }
    await rm(backupFile, { force: true });
  }

  return { apply: serialize(apply), restore: serialize(restore) };
}
