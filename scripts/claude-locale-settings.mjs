import { lstat, mkdir, readFile, realpath, writeFile, rename, rm, chmod } from 'node:fs/promises';
import { homedir } from 'node:os';
import { randomUUID } from 'node:crypto';
import path from 'node:path';

const localeKeys = ['LANG', 'LC_ALL', 'LANGUAGE'];
const sharedQueue = (globalThis[Symbol.for('envguardcc.claudeSettingsQueue')] ??= {
  fileQueues: new Map(),
  dispatchLock: Promise.resolve(),
});
const { fileQueues } = sharedQueue;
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

function parseObject(raw) {
  if (raw === null) return null;
  const value = JSON.parse(raw);
  if (!isObject(value)) throw new Error('Claude 语言配置必须是 JSON 对象。');
  return value;
}

async function readRaw(file) {
  try { return await readFile(file, 'utf8'); }
  catch (error) { if (error.code === 'ENOENT') return null; throw error; }
}

async function resolveTargetFile(file) {
  try {
    const stats = await lstat(file);
    if (stats.isSymbolicLink()) {
      try { return await realpath(file); }
      catch (error) {
        if (error.code === 'ENOENT') throw new Error('Claude 配置文件是悬空符号链接，已拒绝修改，请先修复目标文件。');
        throw error;
      }
    }
    return await realpath(file);
  } catch (error) {
    if (error.code === 'ENOENT') {
      const parent = path.dirname(file);
      if (parent === file) throw error;
      return path.join(await resolveTargetFile(parent), path.basename(file));
    }
    throw error;
  }
}

async function renameWithWindowsFallback(temporary, file, verifyExpected = null) {
  try {
    await rename(temporary, file);
    return true;
  } catch (error) {
    if (process.platform === 'win32' && (error?.code === 'EPERM' || error?.code === 'EACCES')) {
      await chmod(file, 0o666).catch(() => {});
      if (verifyExpected && !(await verifyExpected())) return false;
      await rename(temporary, file);
      return true;
    }
    throw error;
  }
}

async function writeAtomic(file, content, { expectedBeforeRaw, hasExpected = false, settingsFile = null, expectedTargetFile = null } = {}) {
  await mkdir(path.dirname(file), { recursive: true });
  const temporary = `${file}.${randomUUID()}.tmp`;
  const verifyExpected = async () => {
    if (hasExpected) {
      const latestRaw = await readRaw(file);
      if (latestRaw !== expectedBeforeRaw) return false;
    }
    if (expectedTargetFile && settingsFile) {
      const latestTarget = await resolveTargetFile(settingsFile);
      if (latestTarget !== expectedTargetFile) return false;
    }
    return true;
  };
  try {
    await writeFile(temporary, content, { mode: 0o600 });
    if (!(await verifyExpected())) return false;
    return await renameWithWindowsFallback(temporary, file, verifyExpected);
  } finally {
    await rm(temporary, { force: true });
  }
}

async function save(file, value) {
  await writeAtomic(file, JSON.stringify(value, null, 2) + '\n');
}

export function createClaudeLocaleSettings({ stateDir, configDir = process.env.CLAUDE_CONFIG_DIR || path.join(homedir(), '.claude') }) {
  const settingsFile = path.resolve(configDir, 'settings.json');
  const backupFile = path.join(stateDir, 'claude-locale-backup.json');
  const serialize = (action, { allowDanglingFallback = false } = {}) => (...args) => {
    let run;
    const result = new Promise((resolve, reject) => {
      run = async () => {
        try {
          let queueKey;
          try {
            queueKey = await resolveTargetFile(settingsFile);
          } catch (error) {
            if (!allowDanglingFallback) throw error;
            queueKey = settingsFile;
          }
          const previous = fileQueues.get(queueKey) ?? Promise.resolve();
          const pending = previous.then(() => action(...args));
          const tail = pending.catch(() => {}).finally(() => {
            if (fileQueues.get(queueKey) === tail) fileQueues.delete(queueKey);
          });
          fileQueues.set(queueKey, tail);
          pending.then(resolve, reject);
        } catch (error) {
          reject(error);
        }
      };
    });
    const nextDispatch = sharedQueue.dispatchLock.then(run, run);
    sharedQueue.dispatchLock = nextDispatch.catch(() => {});
    return result;
  };

  async function readBackup() {
    const backup = parseObject(await readRaw(backupFile));
    if (backup && (backup.version !== 1 || backup.settingsFile !== settingsFile ||
      (Object.hasOwn(backup, 'targetFile') && typeof backup.targetFile !== 'string') ||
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

  function assertTargetUnchanged(backup, targetFile) {
    if (!backup?.targetFile) return;
    if (targetFile !== backup.targetFile) {
      throw new Error('Claude 配置文件符号链接目标已变更，原始备份已保留，请手动检查原目标配置。');
    }
  }

  async function apply(locale) {
    const nextEnv = localeEnvFor(locale);
    for (let attempt = 0; attempt < 3; attempt++) {
      const targetFile = await resolveTargetFile(settingsFile);
      const existingBackup = await readBackup();
      assertTargetUnchanged(existingBackup, targetFile);
      const beforeRaw = await readRaw(targetFile);
      const current = parseObject(beforeRaw);
      const settings = current ?? {};
      checkEnv(settings);
      const backup = existingBackup ?? {
        version: 1, settingsFile, targetFile, hadFile: current !== null, hadEnv: Object.hasOwn(settings, 'env'), entries: {},
      };
      if (!backup.targetFile) backup.targetFile = targetFile;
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
      const wrote = await writeAtomic(targetFile, JSON.stringify(settings, null, 2) + '\n', {
        expectedBeforeRaw: beforeRaw,
        hasExpected: true,
        settingsFile,
        expectedTargetFile: targetFile,
      });
      if (wrote) return;
    }
    throw new Error('Claude 配置文件正被并发修改，请重试。');
  }

  async function restore() {
    const backup = await readBackup();
    if (!backup) return;
    for (let attempt = 0; attempt < 3; attempt++) {
      const targetFile = await resolveTargetFile(settingsFile);
      assertTargetUnchanged(backup, targetFile);
      const beforeRaw = await readRaw(targetFile);
      const settings = parseObject(beforeRaw);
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
          const resolvedSettings = await resolveTargetFile(settingsFile);
          let isSymlink = false;
          try { isSymlink = (await lstat(settingsFile)).isSymbolicLink(); } catch { isSymlink = false; }
          if (!backup.hadFile && Object.keys(settings).length === 0 && !isSymlink && targetFile === resolvedSettings) {
            if ((await readRaw(targetFile)) !== beforeRaw) continue;
            if ((await resolveTargetFile(settingsFile)) !== targetFile) continue;
            await rm(targetFile);
          } else {
            const wrote = await writeAtomic(targetFile, JSON.stringify(settings, null, 2) + '\n', {
              expectedBeforeRaw: beforeRaw,
              hasExpected: true,
              settingsFile,
              expectedTargetFile: targetFile,
            });
            if (!wrote) continue;
          }
        }
      }
      await rm(backupFile, { force: true });
      return;
    }
    throw new Error('Claude 配置文件正被并发修改，原始备份已保留，请重试恢复。');
  }

  return { apply: serialize(apply), restore: serialize(restore, { allowDanglingFallback: true }) };
}
