import { lstat, mkdir, readFile, realpath, writeFile, rename, rm } from 'node:fs/promises';
import { homedir } from 'node:os';
import { randomUUID } from 'node:crypto';
import path from 'node:path';

const proxyKeys = ['HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy', 'ALL_PROXY', 'all_proxy'];
const sharedQueue = (globalThis[Symbol.for('envguardcc.claudeSettingsQueue')] ??= {
  fileQueues: new Map(),
  dispatchLock: Promise.resolve(),
});
const { fileQueues } = sharedQueue;
const activeStacks = new Map();
const isObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);
// 崩溃后配置里可能留着 EGCC 自己的代理；它既不能当用户原值保存，也不能在恢复时写回去。
function isOwnProxy(value, proxy) {
  if (typeof value !== 'string') return false;
  try {
    const saved = new URL(value), own = new URL(proxy);
    return saved.origin === own.origin && saved.pathname === '/' && !saved.search && !saved.hash;
  } catch { return false; }
}

function parseObject(raw) {
  if (raw === null) return null;
  const value = JSON.parse(raw);
  if (!isObject(value)) throw new Error('Claude 代理配置必须是 JSON 对象。');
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
      // Resolve the nearest existing ancestor before creating directories, so
      // aliases such as macOS /var remain stable after the first write.
      const parent = path.dirname(file);
      if (parent === file) throw error;
      return path.join(await resolveTargetFile(parent), path.basename(file));
    }
    throw error;
  }
}

async function writeAtomic(file, content, { expectedBeforeRaw, hasExpected = false, settingsFile = null, expectedTargetFile = null } = {}) {
  await mkdir(path.dirname(file), { recursive: true });
  const temporary = `${file}.${randomUUID()}.tmp`;
  try {
    await writeFile(temporary, content, { mode: 0o600 });
    if (hasExpected) {
      const latestRaw = await readRaw(file);
      if (latestRaw !== expectedBeforeRaw) return false;
    }
    if (expectedTargetFile && settingsFile) {
      const latestTarget = await resolveTargetFile(settingsFile);
      if (latestTarget !== expectedTargetFile) return false;
    }
    await rename(temporary, file);
    return true;
  } finally { await rm(temporary, { force: true }); }
}

async function save(file, value) {
  await writeAtomic(file, JSON.stringify(value, null, 2) + '\n');
}

export function createClaudeProxySettings({ stateDir, configDir = process.env.CLAUDE_CONFIG_DIR || path.join(homedir(), '.claude') }) {
  const settingsFile = path.resolve(configDir, 'settings.json');
  const backupFile = path.join(stateDir, 'claude-proxy-backup.json');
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
      Object.entries(backup.entries).some(([key, entry]) => !proxyKeys.includes(key) || !isObject(entry) ||
        typeof entry.had !== 'boolean' || !Object.hasOwn(entry, 'value') || !Array.isArray(entry.applied) ||
        !entry.applied.length || entry.applied.some(value => typeof value !== 'string')))) {
      throw new Error('Claude 代理原始备份无效，已保留配置和备份。');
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

  function transferBaselineToNext(backup, nextBackup) {
    let transferredAny = false;
    let allInherited = true;
    for (const [key, entry] of Object.entries(backup.entries)) {
      const nextEntry = nextBackup.entries[key];
      const belongsToMe = nextEntry && nextEntry.had === true && entry.applied.includes(nextEntry.value);
      if (belongsToMe) {
        nextBackup.entries[key] = {
          had: entry.had,
          value: entry.value,
          applied: [...nextEntry.applied],
        };
        transferredAny = true;
      } else if (nextEntry) {
        allInherited = false;
      }
    }
    if (transferredAny && allInherited) {
      nextBackup.hadFile = backup.hadFile;
      nextBackup.hadEnv = backup.hadEnv;
    }
  }

  function registerStackEntry(targetFile, proxy, backup) {
    const stack = activeStacks.get(targetFile) ?? [];
    const existingIdx = stack.findIndex(item => item.backupFile === backupFile);
    const entry = { backupFile, proxy, backup };
    if (existingIdx >= 0) stack.splice(existingIdx, 1);
    stack.push(entry);
    activeStacks.set(targetFile, stack);
  }

  function removeStackEntry(targetFile, idx) {
    const stack = activeStacks.get(targetFile);
    if (!stack || idx < 0) return;
    stack.splice(idx, 1);
    if (stack.length === 0) activeStacks.delete(targetFile);
  }

  async function apply(proxy) {
    const url = new URL(proxy);
    if (url.protocol !== 'http:' || url.hostname !== '127.0.0.1' || !url.port || url.pathname !== '/' || url.search || url.hash) {
      throw new Error('Claude 代理必须使用 EGCC 的本机 HTTP 代理端口。');
    }
    for (let attempt = 0; attempt < 3; attempt++) {
      const targetFile = await resolveTargetFile(settingsFile);
      const existingBackup = await readBackup();
      assertTargetUnchanged(existingBackup, targetFile);
      const stack = activeStacks.get(targetFile) ?? [];
      const existingStackIdx = stack.findIndex(item => item.backupFile === backupFile);
      if (existingBackup && existingStackIdx >= 0 && existingStackIdx < stack.length - 1) {
        // 如果本实例此前在栈中间而现在重新位于栈顶，先将原基线交给上方实例，再重新记录当前顶层值。
        const next = stack[existingStackIdx + 1];
        transferBaselineToNext(existingBackup, next.backup);
        await save(next.backupFile, next.backup);
        removeStackEntry(targetFile, existingStackIdx);
        await rm(backupFile, { force: true });
      }
      const freshStack = activeStacks.get(targetFile) ?? [];
      const activeOther = freshStack.some(item => item.backupFile !== backupFile);
      const beforeRaw = await readRaw(targetFile);
      const current = parseObject(beforeRaw);
      const settings = current ?? {};
      checkEnv(settings);
      const backup = (await readBackup()) ?? {
        version: 1, settingsFile, targetFile, hadFile: current !== null, hadEnv: Object.hasOwn(settings, 'env'), entries: {},
      };
      if (!backup.targetFile) backup.targetFile = targetFile;
      const env = settings.env ?? {};
      for (const key of proxyKeys) {
        if (!['HTTP_PROXY', 'HTTPS_PROXY'].includes(key) && !Object.hasOwn(env, key) && !Object.hasOwn(backup.entries, key)) continue;
        const saved = backup.entries[key];
        const existing = env[key];
        if (!saved || !saved.applied.includes(existing)) {
          // 上次崩溃没来得及恢复时，环境里留着的是 EGCC 自己的代理，记为“本来没有”，恢复时删除；
          // 但若同进程中仍有其它活跃实例正在使用该代理，则需保留它的活跃值供 LIFO 逐级还原。
          const ownedByActiveOther = activeOther && freshStack.some(item => item.backupFile !== backupFile && item.proxy === existing);
          backup.entries[key] = !ownedByActiveOther && isOwnProxy(existing, proxy)
            ? { had: false, value: null, applied: [proxy] }
            : { had: Object.hasOwn(env, key), value: existing ?? null, applied: [proxy] };
        } else if (!saved.applied.includes(proxy)) saved.applied.push(proxy);
        env[key] = proxy;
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
      if (wrote) {
        registerStackEntry(targetFile, proxy, backup);
        return;
      }
    }
    throw new Error('Claude 配置文件正被并发修改，请重试。');
  }

  async function restore() {
    const backup = await readBackup();
    if (!backup) return;
    for (let attempt = 0; attempt < 3; attempt++) {
      const targetFile = await resolveTargetFile(settingsFile);
      assertTargetUnchanged(backup, targetFile);
      const stack = activeStacks.get(targetFile);
      const myIdx = stack ? stack.findIndex(item => item.backupFile === backupFile) : -1;
      if (stack && myIdx >= 0 && myIdx < stack.length - 1) {
        // FIFO 恢复：仅当上方实例记录的原值确实属于本实例时，才向其转移原始基线。
        const next = stack[myIdx + 1];
        transferBaselineToNext(backup, next.backup);
        await save(next.backupFile, next.backup);
        removeStackEntry(targetFile, myIdx);
        await rm(backupFile, { force: true });
        return;
      }
      const beforeRaw = await readRaw(targetFile);
      const settings = parseObject(beforeRaw);
      if (settings) {
        checkEnv(settings);
        let changed = false;
        for (const [key, entry] of Object.entries(backup.entries)) {
          if (!settings.env || !entry.applied.includes(settings.env[key])) continue;
          // 旧版备份可能把 EGCC 自己的代理记成了原值；恢复成死端口等于再次断网。
          const ownedByUnderlying = stack && myIdx > 0 && stack[myIdx - 1].proxy === entry.value;
          if (entry.had && (ownedByUnderlying || !entry.applied.some(applied => isOwnProxy(entry.value, applied)))) {
            settings.env[key] = entry.value;
          } else {
            delete settings.env[key];
          }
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
      if (stack && myIdx >= 0) removeStackEntry(targetFile, myIdx);
      await rm(backupFile, { force: true });
      return;
    }
    throw new Error('Claude 配置文件正被并发修改，原始备份已保留，请重试恢复。');
  }

  return { apply: serialize(apply), restore: serialize(restore, { allowDanglingFallback: true }) };
}
