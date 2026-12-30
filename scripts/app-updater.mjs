import { createWriteStream } from 'node:fs';
import { access, cp, mkdir, readdir, readFile, rename, rm, stat, symlink, writeFile } from 'node:fs/promises';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import path from 'node:path';
import { transportRequest } from './gateway-diagnostics.mjs';
import { sha256File } from './update-crypto.mjs';
import { extractTarGzSafe, extractZipSafe, inspectZipEntries } from './update-archive.mjs';

const execFileAsync = promisify(execFile);
const RESUME_TTL_MS = 15 * 60 * 1000;
const MAX_REDIRECTS = 8;

function sanitizeVersionDir(version) {
  if (typeof version !== 'string' || !/^[0-9A-Za-z._+-]{1,64}$/.test(version) || version.includes('..')) {
    throw new Error(`无效的目标版本号：${String(version)}`);
  }
  return version;
}

function isAllowedDownloadUrl(rawUrl, allowHttpLocalhost = false) {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.username || parsed.password) return false;
    if (parsed.protocol === 'https:') return true;
    if (allowHttpLocalhost && parsed.protocol === 'http:' && ['127.0.0.1', 'localhost'].includes(parsed.hostname)) return true;
    return false;
  } catch {
    return false;
  }
}

export async function downloadFileWithResume(urls, destination, {
  expectedSize = null,
  expectedSha256 = null,
  onProgress = () => {},
  signal = null,
  requestFn = transportRequest,
  allowHttpLocalhost = false,
} = {}) {
  const candidates = (Array.isArray(urls) ? urls : [urls]).filter(url => isAllowedDownloadUrl(url, allowHttpLocalhost));
  if (!candidates.length) throw new Error('没有合法的更新包下载地址。');

  await mkdir(path.dirname(destination), { recursive: true });
  const partFile = `${destination}.part`;

  // If destination already exists and matches expected SHA-256, reuse it immediately.
  if (expectedSha256) {
    try {
      const existing = await stat(destination);
      if (existing.isFile() && (!expectedSize || existing.size === expectedSize)) {
        const hash = await sha256File(destination);
        if (hash.toLowerCase() === expectedSha256.toLowerCase()) {
          onProgress({ downloadedBytes: existing.size, totalBytes: existing.size, speedBytesPerSec: 0, progress: 100 });
          return { path: destination, size: existing.size, sha256: hash, reused: true };
        }
      }
    } catch {
      // Proceed to download.
    }
  }

  let lastError = null;
  for (const candidate of candidates) {
    signal?.throwIfAborted?.();
    try {
      await downloadSingleUrl(candidate, partFile, {
        expectedSize,
        onProgress,
        signal,
        requestFn,
        allowHttpLocalhost,
      });
      const info = await stat(partFile);
      if (expectedSize && info.size !== expectedSize) {
        await rm(partFile, { force: true }).catch(() => {});
        throw new Error(`更新包体积校验失败（期望 ${expectedSize} 字节，实际 ${info.size} 字节）。`);
      }
      const actualSha256 = await sha256File(partFile);
      if (expectedSha256 && actualSha256.toLowerCase() !== expectedSha256.toLowerCase()) {
        await rm(partFile, { force: true }).catch(() => {});
        throw new Error('更新包 SHA-256 校验未通过，文件可能已损坏或被篡改。');
      }
      await rm(destination, { force: true }).catch(() => {});
      await rename(partFile, destination);
      return { path: destination, size: info.size, sha256: actualSha256, reused: false, url: candidate };
    } catch (error) {
      if (signal?.aborted) throw error;
      lastError = error;
    }
  }
  throw lastError ?? new Error('更新包下载失败，请检查网络或代理设置后重试。');
}

function downloadSingleUrl(rawUrl, partFile, { expectedSize, onProgress, signal, requestFn, allowHttpLocalhost }, redirects = 0) {
  return new Promise(async (resolve, reject) => {
    let existingSize = 0;
    try {
      const info = await stat(partFile);
      if (info.isFile() && info.size > 0 && (!expectedSize || info.size < expectedSize)) {
        existingSize = info.size;
      } else if (info.size > 0) {
        await rm(partFile, { force: true }).catch(() => {});
      }
    } catch {
      existingSize = 0;
    }

    const url = new URL(rawUrl);
    const headers = {
      'User-Agent': 'EnvGuardCC-Updater/1.0',
      Accept: 'application/octet-stream,*/*',
      ...(existingSize > 0 ? { Range: `bytes=${existingSize}-` } : {}),
    };

    const req = requestFn(url, { method: 'GET', headers, signal }, (response) => {
      if ([301, 302, 303, 307, 308].includes(response.statusCode) && response.headers.location) {
        response.resume();
        if (redirects >= MAX_REDIRECTS) { reject(new Error('更新下载重定向次数过多。')); return; }
        let nextUrl;
        try { nextUrl = new URL(response.headers.location, url).toString(); }
        catch { reject(new Error('无效的下载跳转地址。')); return; }
        if (!isAllowedDownloadUrl(nextUrl, allowHttpLocalhost)) { reject(new Error('更新跳转地址不安全。')); return; }
        downloadSingleUrl(nextUrl, partFile, { expectedSize, onProgress, signal, requestFn, allowHttpLocalhost }, redirects + 1)
          .then(resolve, reject);
        return;
      }

      if (response.statusCode === 416 && existingSize > 0) {
        response.resume();
        rm(partFile, { force: true })
          .then(() => downloadSingleUrl(rawUrl, partFile, { expectedSize, onProgress, signal, requestFn, allowHttpLocalhost }, redirects))
          .then(resolve, reject);
        return;
      }

      const resumed = response.statusCode === 206 && existingSize > 0;
      if (response.statusCode !== 200 && !resumed) {
        response.resume();
        reject(new Error(`更新包下载失败（HTTP ${response.statusCode}）。`));
        return;
      }

      const contentLength = Number(response.headers['content-length']);
      const totalBytes = Number.isFinite(contentLength) && contentLength > 0
        ? (resumed ? existingSize + contentLength : contentLength)
        : (expectedSize || 0);
      let downloadedBytes = resumed ? existingSize : 0;
      const startedAt = Date.now();
      let lastReportAt = 0;

      const writer = createWriteStream(partFile, { flags: resumed ? 'a' : 'w' });
      const fail = (error) => {
        response.destroy();
        writer.destroy();
        reject(error);
      };

      response.on('data', (chunk) => {
        downloadedBytes += chunk.length;
        const now = Date.now();
        if (now - lastReportAt >= 120 || (totalBytes > 0 && downloadedBytes >= totalBytes)) {
          lastReportAt = now;
          const elapsedSec = Math.max(0.1, (now - startedAt) / 1000);
          const sessionBytes = resumed ? downloadedBytes - existingSize : downloadedBytes;
          const progress = totalBytes > 0 ? Math.min(100, Math.round((downloadedBytes / totalBytes) * 100)) : 0;
          onProgress({
            downloadedBytes,
            totalBytes,
            speedBytesPerSec: Math.round(sessionBytes / elapsedSec),
            progress,
          });
        }
      });

      response.on('error', (error) => fail(new Error(`下载中断：${error.message}`)));
      writer.on('error', (error) => fail(new Error(`写入更新文件失败：${error.message}`)));
      writer.on('finish', () => {
        onProgress({
          downloadedBytes,
          totalBytes: totalBytes || downloadedBytes,
          speedBytesPerSec: 0,
          progress: 100,
        });
        resolve();
      });
      response.pipe(writer);
    });

    req.on('error', (error) => {
      if (signal?.aborted) reject(new Error('已取消更新下载。'));
      else reject(new Error(`无法连接更新服务器：${error.message}`));
    });
    req.end();
  });
}

async function linkOrCopyDir(sourceDir, destDir) {
  await rm(destDir, { recursive: true, force: true }).catch(() => {});
  try {
    await symlink(sourceDir, destDir, process.platform === 'win32' ? 'junction' : 'dir');
    return 'link';
  } catch {
    await cp(sourceDir, destDir, { recursive: true, dereference: true });
    return 'copy';
  }
}

async function locatePortableRoot(extractedDir, platform) {
  if (platform === 'darwin') {
    const direct = path.join(extractedDir, 'EnvGuardCC.app');
    try { await access(path.join(direct, 'Contents/MacOS/EnvGuardCC')); return direct; } catch {}
    for (const entry of await readdir(extractedDir, { withFileTypes: true })) {
      if (!entry.isDirectory()) continue;
      if (entry.name.endsWith('.app')) {
        const candidate = path.join(extractedDir, entry.name);
        try { await access(path.join(candidate, 'Contents/MacOS/EnvGuardCC')); return candidate; } catch {}
      }
      const nested = path.join(extractedDir, entry.name, 'EnvGuardCC.app');
      try { await access(path.join(nested, 'Contents/MacOS/EnvGuardCC')); return nested; } catch {}
    }
    throw new Error('解压后的 macOS 更新包缺少 EnvGuardCC.app。');
  }
  try {
    await access(path.join(extractedDir, 'EnvGuardCC.exe'));
    await access(path.join(extractedDir, 'backend/desktop/backend.mjs'));
    return extractedDir;
  } catch {}
  for (const entry of await readdir(extractedDir, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    const candidate = path.join(extractedDir, entry.name);
    try {
      await access(path.join(candidate, 'EnvGuardCC.exe'));
      await access(path.join(candidate, 'backend/desktop/backend.mjs'));
      return candidate;
    } catch {}
  }
  throw new Error('解压后的 Windows 便携更新包缺少 EnvGuardCC.exe 或 backend 目录。');
}

export async function consumeUpdateResumeToken(stateDir, now = Date.now) {
  const tokenFile = path.join(stateDir, 'update-resume.json');
  try {
    const raw = JSON.parse(await readFile(tokenFile, 'utf8'));
    await rm(tokenFile, { force: true }).catch(() => {});
    if (!raw || typeof raw !== 'object') return null;
    const expiresAt = Date.parse(raw.expiresAt || '');
    if (Number.isFinite(expiresAt) && expiresAt < now()) return null;
    return raw;
  } catch (error) {
    if (error.code === 'ENOENT') return null;
    await rm(tokenFile, { force: true }).catch(() => {});
    return null;
  }
}

export async function writeUpdateResumeToken(stateDir, payload, now = Date.now) {
  const tokenFile = path.join(stateDir, 'update-resume.json');
  await mkdir(stateDir, { recursive: true });
  const record = {
    ...payload,
    createdAt: new Date(now()).toISOString(),
    expiresAt: new Date(now() + RESUME_TTL_MS).toISOString(),
  };
  const tmp = `${tokenFile}.tmp`;
  await writeFile(tmp, JSON.stringify(record, null, 2), { mode: 0o600 });
  await rename(tmp, tokenFile);
  return record;
}

export async function readLastUpdateOutcome(userData) {
  const file = path.join(userData, 'updates', 'last-result.json');
  try {
    const data = JSON.parse(await readFile(file, 'utf8'));
    return data && typeof data === 'object' ? data : null;
  } catch {
    return null;
  }
}

export async function clearLastUpdateOutcome(userData) {
  const file = path.join(userData, 'updates', 'last-result.json');
  await rm(file, { force: true }).catch(() => {});
}

export function createAppUpdater({
  userData,
  stateDir,
  bundledBackendDir,
  currentVersion,
  nativeFingerprint = null,
  installMode = 'unknown',
  checkUpdates,
  getProtectionState,
  prepareRuntimeForUpdate,
  shutdownBackend,
  requestHostApply,
  requestFn = transportRequest,
  allowHttpLocalhost = false,
  now = Date.now,
} = {}) {
  const updatesDir = path.join(userData, 'updates');
  const coreReleasesDir = path.join(updatesDir, 'core', 'releases');
  const stagingDir = path.join(updatesDir, 'staging');
  let activeController = null;
  let running = null;

  const state = {
    phase: 'idle',
    installMode,
    currentVersion,
    targetVersion: null,
    strategy: null,
    downloadedBytes: 0,
    totalBytes: 0,
    progress: 0,
    speedBytesPerSec: 0,
    stepMessage: '',
    error: null,
    wasProtected: false,
    lastOutcome: null,
  };

  async function refreshOutcome() {
    state.lastOutcome = await readLastUpdateOutcome(userData);
  }

  function snapshot() {
    return {
      ...state,
      busy: Boolean(running),
      canCancel: Boolean(activeController && ['downloading', 'verifying', 'extracting'].includes(state.phase)),
    };
  }

  async function stageCorePackage(archivePath, targetVersion) {
    const safeVersion = sanitizeVersionDir(targetVersion);
    const slotStaging = path.join(coreReleasesDir, `${safeVersion}.staging-${Date.now()}`);
    const slotFinal = path.join(coreReleasesDir, safeVersion);
    await rm(slotStaging, { recursive: true, force: true }).catch(() => {});
    await mkdir(slotStaging, { recursive: true });
    try {
      await extractTarGzSafe(archivePath, slotStaging);
      await access(path.join(slotStaging, 'desktop/backend.mjs'));
      await access(path.join(slotStaging, 'out/index.html'));
      const slotPkg = JSON.parse(await readFile(path.join(slotStaging, 'package.json'), 'utf8'));
      const slotRuntime = JSON.parse(await readFile(path.join(slotStaging, 'runtime-manifest.json'), 'utf8'));
      if (slotPkg.version !== targetVersion) {
        throw new Error(`核心更新包版本不匹配（期望 ${targetVersion}，实际 ${slotPkg.version}）。`);
      }
      if (nativeFingerprint && slotRuntime.nativeFingerprint !== nativeFingerprint) {
        throw new Error('核心更新包与当前宿主原生层不兼容，需要完整安装包更新。');
      }
      await linkOrCopyDir(path.join(bundledBackendDir, 'node_modules'), path.join(slotStaging, 'node_modules'));
      await linkOrCopyDir(path.join(bundledBackendDir, 'runtime'), path.join(slotStaging, 'runtime'));

      await rm(slotFinal, { recursive: true, force: true }).catch(() => {});
      await rename(slotStaging, slotFinal);
      return {
        mode: 'core',
        version: targetVersion,
        nativeFingerprint: slotRuntime.nativeFingerprint,
        slotDir: slotFinal,
      };
    } catch (error) {
      await rm(slotStaging, { recursive: true, force: true }).catch(() => {});
      throw error;
    }
  }

  async function stageFullPackage(archivePath, strategy, targetVersion) {
    const safeVersion = sanitizeVersionDir(targetVersion);
    if (strategy === 'nsis') {
      const header = await readFile(archivePath);
      if (header.length < 2 || header[0] !== 0x4d || header[1] !== 0x5a) {
        throw new Error('下载的 Windows 安装包文件头无效。');
      }
      return {
        mode: 'nsis',
        version: targetVersion,
        installerPath: archivePath,
      };
    }
    const unpackedDir = path.join(stagingDir, `${safeVersion}-unpacked`);
    await rm(unpackedDir, { recursive: true, force: true }).catch(() => {});
    await mkdir(unpackedDir, { recursive: true });

    if (strategy === 'macos-app') {
      // Pre-audit ZIP entries for path traversal before delegating extraction to ditto.
      inspectZipEntries(await readFile(archivePath));
      await execFileAsync('/usr/bin/ditto', ['-x', '-k', archivePath, unpackedDir], { timeout: 120000 });
      const appPath = await locatePortableRoot(unpackedDir, 'darwin');
      return {
        mode: 'macos-app',
        version: targetVersion,
        sourceAppPath: appPath,
      };
    }

    if (strategy === 'portable') {
      await extractZipSafe(archivePath, unpackedDir, { allowSymlinks: false });
      const rootDir = await locatePortableRoot(unpackedDir, 'win32');
      return {
        mode: 'portable',
        version: targetVersion,
        sourceDir: rootDir,
      };
    }

    throw new Error(`不支持自动应用更新方式：${strategy}`);
  }

  async function startUpdate({ confirmed = false } = {}) {
    if (!confirmed) throw new Error('执行更新前需要明确确认。');
    if (running) return snapshot();
    if (installMode === 'dev') throw new Error('开发模式不支持应用内覆盖更新，请使用发行版客户端。');

    const controller = new AbortController();
    activeController = controller;
    state.error = null;
    state.phase = 'downloading';
    state.stepMessage = '正在获取最新版本信息…';
    state.downloadedBytes = 0;
    state.totalBytes = 0;
    state.progress = 0;
    state.speedBytesPerSec = 0;

    const job = (async () => {
      try {
        const report = await checkUpdates({ force: true });
        if (report.status !== 'available') {
          throw new Error(report.status === 'current' ? '当前已是最新版本。' : '当前没有可自动安装的新版本。');
        }
        if (!report.canAutoUpdate) {
          throw new Error(report.signatureWarning || '该版本暂不支持应用内自动更新，请前往发布页手动下载。');
        }
        if (report.signatureRequired && !report.signatureVerified) {
          throw new Error('更新清单 Ed25519 签名验证失败，已拒绝安装。');
        }

        state.targetVersion = report.latestVersion;
        state.strategy = report.strategy;
        state.totalBytes = report.packageSize || 0;
        state.stepMessage = report.strategy === 'core'
          ? `正在下载极速核心更新包 v${report.latestVersion}…`
          : `正在下载完整客户端 v${report.latestVersion}…`;

        const safeVersion = sanitizeVersionDir(report.latestVersion);
        const archivePath = path.join(stagingDir, safeVersion, report.assetName);
        const urls = report.candidateUrls?.length ? report.candidateUrls : [report.downloadUrl];
        await downloadFileWithResume(urls, archivePath, {
          expectedSize: report.packageSize || null,
          expectedSha256: report.sha256 || null,
          signal: controller.signal,
          requestFn,
          allowHttpLocalhost,
          onProgress: ({ downloadedBytes, totalBytes, speedBytesPerSec, progress }) => {
            state.downloadedBytes = downloadedBytes;
            state.totalBytes = totalBytes;
            state.speedBytesPerSec = speedBytesPerSec;
            state.progress = progress;
          },
        });
        controller.signal.throwIfAborted();

        state.phase = 'verifying';
        state.stepMessage = '已完成 SHA-256 与签名校验，正在准备更新包…';
        state.phase = 'extracting';
        state.stepMessage = report.strategy === 'core'
          ? '正在准备新版本运行槽位…'
          : '正在解压并校验完整客户端…';
        const applyPlan = report.strategy === 'core'
          ? await stageCorePackage(archivePath, report.latestVersion)
          : await stageFullPackage(archivePath, report.strategy, report.latestVersion);
        controller.signal.throwIfAborted();

        // Point of no return: no longer cancellable while shutting down protection cleanly.
        activeController = null;
        state.phase = 'pausing_protection';
        state.stepMessage = '正在暂停环境防护并记录重启恢复意图…';
        const protection = await getProtectionState().catch(() => ({ enabled: false, desiredEnabled: false }));
        const wasProtected = Boolean(protection?.enabled || protection?.desiredEnabled);
        state.wasProtected = wasProtected;

        await writeUpdateResumeToken(stateDir, {
          resumeProtection: wasProtected,
          fromVersion: currentVersion,
          targetVersion: report.latestVersion,
          strategy: report.strategy,
        }, now);

        state.phase = 'closing_claude';
        state.stepMessage = '正在关闭本机 Claude 桌面进程与受管浏览器…';
        try {
          await prepareRuntimeForUpdate();
        } catch (error) {
          await rm(path.join(stateDir, 'update-resume.json'), { force: true }).catch(() => {});
          throw error;
        }

        state.phase = 'restoring_config';
        state.stepMessage = '正在恢复系统网络、代理与时区原始配置…';
        try {
          await shutdownBackend();
        } catch (error) {
          await rm(path.join(stateDir, 'update-resume.json'), { force: true }).catch(() => {});
          throw new Error(`恢复原配置失败，已中止更新：${error.message}`, { cause: error });
        }

        state.phase = 'handing_off';
        state.stepMessage = '原配置已安全恢复，正在应用新版本并自动重启…';
        const fullPlan = {
          ...applyPlan,
          fromVersion: currentVersion,
          resumeProtection: wasProtected,
          requestedAt: new Date(now()).toISOString(),
        };
        await requestHostApply(fullPlan);
        return snapshot();
      } catch (error) {
        if (controller.signal.aborted) {
          state.phase = 'cancelled';
          state.stepMessage = '已取消更新。';
          state.error = null;
        } else {
          state.phase = 'error';
          state.error = error.message || '更新失败，请稍后重试。';
          state.stepMessage = state.error;
        }
        return snapshot();
      } finally {
        if (activeController === controller) activeController = null;
        running = null;
      }
    })();

    running = job;
    return snapshot();
  }

  function cancelUpdate() {
    if (!activeController || !['downloading', 'verifying', 'extracting'].includes(state.phase)) {
      return { cancelled: false, status: snapshot() };
    }
    activeController.abort();
    return { cancelled: true, status: snapshot() };
  }

  async function dismissOutcome() {
    await clearLastUpdateOutcome(userData);
    state.lastOutcome = null;
    return snapshot();
  }

  return {
    init: refreshOutcome,
    getStatus: snapshot,
    startUpdate,
    cancelUpdate,
    dismissOutcome,
  };
}
