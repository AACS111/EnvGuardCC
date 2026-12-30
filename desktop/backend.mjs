import fs from 'node:fs';
import { randomBytes } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createProtocol } from './protocol.mjs';
import { closeServer, startSite } from './site.mjs';
import { createShutdown } from './lifecycle.mjs';
import { startDesktopServices } from './start-services.mjs';
import { smokeHelperOptions } from './verification.mjs';
import { createDesktopSettings } from '../scripts/desktop-settings.mjs';
import { createClaudeReset } from '../scripts/claude-reset.mjs';
import { consumeUpdateResumeToken, createAppUpdater } from '../scripts/app-updater.mjs';

// Windows GUI launches can inherit a closed stderr pipe. Logging failure must
// leave the control service and its network recovery loop running.
process.stderr.on('error', () => {});
// 打包版没有控制台：宿主把 stderr 落到 <user_data>/logs/backend.log 并传回路径。
// 这里直接追加带时间戳的日志，让“后台已退出”这类事故事后能查到原因。
const BACKEND_LOG_LIMIT = 8 * 1024 * 1024;
const logFile = process.env.CHECKCC_BACKEND_LOG;
let logFd = null;
let logBytes = 0;
if (logFile) {
  try {
    logFd = fs.openSync(logFile, 'a');
    logBytes = fs.fstatSync(logFd).size;
  } catch {
    logFd = null;
  }
}
function rotateLogIfNeeded() {
  if (!logFile || logFd === null || logBytes < BACKEND_LOG_LIMIT) return;
  try { fs.closeSync(logFd); } catch {}
  logFd = null;
  try { fs.renameSync(logFile, `${logFile}.1`); } catch {}
  try {
    logFd = fs.openSync(logFile, 'w');
    logBytes = 0;
  } catch {
    logFd = null;
  }
}
function describe(value) {
  if (value instanceof Error) return value.stack || `${value.name}: ${value.message}`;
  if (typeof value === 'string') return value;
  try { return JSON.stringify(value); } catch { return String(value); }
}
function writeLine(line) {
  const text = `${new Date().toISOString()} ${line}\n`;
  if (logFd !== null) {
    try {
      rotateLogIfNeeded();
      if (logFd !== null) {
        fs.writeSync(logFd, text);
        logBytes += Buffer.byteLength(text);
        return;
      }
    } catch { try { fs.closeSync(logFd); } catch {} logFd = null; }
  }
  // 没有可写的日志目标时必须安静失败，但绝不能打断恢复与网络循环。
  try { process.stderr.write(text); } catch {}
}
for (const level of ['log', 'info', 'debug', 'warn', 'error']) console[level] = (...args) => writeLine(args.map(describe).join(' '));
console.log(`[desktop] 后台启动 pid=${process.pid}${logFile ? `，日志 ${logFile}` : ''}`);
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const devURL = process.env.CHECKCC_DESKTOP_DEV_URL;
// 页面端口由启动器在拉起本进程前探测：3030 被残留后台占用时会自动换到 3031+，这里只接受传入值。
const sitePort = Number(process.env.CHECKCC_DESKTOP_SITE_PORT ?? 3030);
// 0 表示由系统分配随机端口（测试与开发启动器会用到），其余必须是有效端口。
if (!Number.isInteger(sitePort) || sitePort < 0 || sitePort > 65535) throw new Error('桌面页面端口无效。');
let origin = `http://127.0.0.1:${sitePort}`;
if (devURL && new URL(devURL).origin !== origin) throw new Error('开发页面必须使用 ' + origin);
if (!process.env.CHECKCC_DESKTOP_USER_DATA) throw new Error('缺少桌面用户数据目录。');
process.env.CHECKCC_STATE_DIR ||= path.join(process.env.CHECKCC_DESKTOP_USER_DATA, 'state');
process.env.CHECKCC_NODE_EXECUTABLE = process.execPath;
let helper, gateway, site, settings, powerTimer, stopping, servicesReady, resetPending = false, lastResetPreview = null;
let updateResumeToken = null, updater = null;
let queue = Promise.resolve(), powerQueue = Promise.resolve(), shutdownPromise = null, shutdownRestored = false, startupServicesCompleted = false, servicesRunning = false, exiting = false;
const activeWrites = new Set();
let finishStartup;
const startupFinished = new Promise(resolve => { finishStartup = resolve; });
let login = { openAtLogin: false, status: null };
const protocol = createProtocol({ input: process.stdin, output: process.stdout,
  dispatch: (method, params) => {
    if (method === 'shutdown' || method === 'getUpdateStatus' || method === 'startAppUpdate' || method === 'cancelAppUpdate' || method === 'dismissUpdateOutcome') {
      return startupFinished.then(() => dispatch(method, params));
    }
    if (method === 'powerSuspend' || method === 'powerWake' || method === 'powerDisplayOff' || method === 'powerDisplayOn') {
      const nextPower = powerQueue.then(() => startupFinished).then(() => dispatch(method, params));
      powerQueue = nextPower.catch(() => {});
      return nextPower;
    }
    const next = queue.then(() => startupFinished).then(() => dispatch(method, params));
    queue = next.catch(() => {});
    return next;
  }, onDisconnect: () => orphaned(),
});
const native = (method, params) => protocol.request(method, params);
const safeReadLogin = () => native('get_login').catch(error => ({ openAtLogin: false, status: error?.message || 'unavailable' }));
const store = createDesktopSettings({ userData: process.env.CHECKCC_DESKTOP_USER_DATA, app: {
  isPackaged: !devURL,
  getLoginItemSettings: () => login,
  setLoginItemSettings: async ({ openAtLogin }) => { login = await native('set_login', { enabled: openAtLogin }); },
} });
const reset = createClaudeReset({
  stateDir: process.env.CHECKCC_STATE_DIR || '',
  trash: target => native('trash', { path: target }),
});
const authToken = randomBytes(32).toString('hex');
const headers = { Origin: origin, 'X-CheckCC-Client': 'repair-ui', 'X-CheckCC-Token': authToken };
async function report(powerOnly = false) {
  const endpoint = powerOnly ? '/protection?powerOnly=1' : '/protection';
  const response = await fetch(helper.url + endpoint, { headers, signal: AbortSignal.timeout(5000) });
  if (!response.ok) throw new Error('无法确认保护状态。');
  return response.json();
}
const closeRuntime = createShutdown({ restore: () => helper?.closeRuntime(), closeServices: async () => {
    clearInterval(powerTimer);
    // 退出时必须把定时器与内核一并关掉：否则进程退了、内核仍在接管流量（实测事故）。
    // 内核未确认退出时保留页面与控制接口，允许用户查看错误并重试退出。
    await closeServer(helper?.server);
    await closeServer(gateway);
    await closeServer(site);
} });
async function close() {
  // 启动中的后台任务会在下一个检查点看到 stopping 后退出；这里不等待它，
  // 否则退出会被内核/TUN 启动拖住几十秒。
  void servicesReady?.catch(() => {});
  stopping = (async () => {
    if (activeWrites.size) await Promise.allSettled([...activeWrites]);
    return await closeRuntime();
  })().catch(error => { stopping = null; throw error; });
  return stopping;
}
function orphaned() { exitAfterRestore(shutdownRestored ? 0 : 1, '宿主连接已断开'); }
// 崩溃与断管同样必须先恢复用户配置：不恢复会把 Claude 代理指向已经死掉的端口。
function exitAfterRestore(code, reason, detail) {
  if (exiting) return;
  exiting = true;
  console.error(`[desktop] ${reason}，开始恢复配置（退出码 ${code}）。`);
  if (detail) console.error(detail);
  // 恢复可能被内核/TUN 拖住；超时也要退出，否则会留下父进程已不在的僵尸后台。
  const watchdog = setTimeout(() => { console.error('[desktop] 恢复超时，强制退出。'); process.exit(1); }, 60000);
  void (async () => {
    try {
      await startupFinished;
      await close();
      console.error('[desktop] 配置恢复完成。');
    }
    catch (error) { code = 1; console.error('[desktop] 恢复未完成，原始备份已保留：', error.message); }
    finally { clearTimeout(watchdog); process.exit(code); }
  })();
}
process.on('uncaughtException', error => exitAfterRestore(1, '未捕获异常', describe(error)));
process.on('unhandledRejection', reason => exitAfterRestore(1, '未处理的 Promise 拒绝', describe(reason)));
function trackWrite(promise) {
  activeWrites.add(promise);
  return promise.finally(() => { activeWrites.delete(promise); });
}
async function dispatch(method, params) {
  if (method === 'shutdown') {
    if (!shutdownPromise) {
      shutdownPromise = (async () => {
        try {
          await close();
          shutdownRestored = true;
          return { restored: true };
        } catch (error) {
          if (!startupServicesCompleted && !servicesRunning && !stopping) {
            servicesReady = startServices().catch(err => console.error('[desktop] 后台启动未完成：', err.message));
          }
          throw error;
        }
      })().finally(() => { shutdownPromise = null; });
    }
    return shutdownPromise;
  }
  if (method === 'getUpdateStatus') {
    return updater ? updater.getStatus() : { phase: 'idle', busy: false, canCancel: false, lastOutcome: null };
  }
  if (method === 'startAppUpdate') {
    if (!updater) throw new Error('更新服务尚未就绪。');
    if (stopping) throw new Error('应用正在退出。');
    return updater.startUpdate({ confirmed: Boolean(params && typeof params === 'object' && params.confirmed === true) });
  }
  if (method === 'cancelAppUpdate') {
    if (!updater) return { cancelled: false };
    return updater.cancelUpdate();
  }
  if (method === 'dismissUpdateOutcome') {
    if (!updater) return { dismissed: true };
    return await updater.dismissOutcome();
  }
  if (stopping) throw new Error('应用正在退出。');
  if (method === 'powerSuspend' || method === 'powerWake' || method === 'powerDisplayOff' || method === 'powerDisplayOn') {
    if (!helper?.url) return { ok: false };
    const actionMap = {
      powerSuspend: 'power-suspend',
      powerWake: 'power-wake',
      powerDisplayOff: 'power-display-off',
      powerDisplayOn: 'power-display-on',
    };
    const res = await fetch(helper.url + '/protection', {
      method: 'POST',
      headers: { ...headers, 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: actionMap[method] }),
      signal: AbortSignal.timeout(30000),
    });
    return { ok: res.ok };
  }
  if (method === 'getSettings') { if (!devURL) login = await safeReadLogin(); return store.get(); }
  if (method === 'updateSettings') {
    if (!devURL) login = await safeReadLogin();
    if (stopping) throw new Error('应用正在退出。');
    settings = await trackWrite(store.update(params)); return settings;
  }
  if (method === 'previewResetClaude') {
    if (resetPending) return { error: '正在执行完全清理，请稍后重试。' };
    try {
      const plan = await reset.preview();
      const previewToken = `${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
      lastResetPreview = { token: previewToken, plan };
      return {
        previewToken,
        categories: plan.categories,
        skippedSymlinks: plan.skippedSymlinks || [],
        manualReminders: plan.manualReminders || [],
        msixPackage: plan.msixPackage || { installed: false, packageFamilyName: null, packageFullName: null },
        msixResetAvailable: Boolean(plan.msixResetAvailable),
        wslDistros: plan.wslDistros || [],
        hasTargets: plan.hasTargets,
        platform: plan.platform,
      };
    } catch (error) {
      return { error: error.message };
    }
  }
  if (method !== 'resetClaude') throw new Error('不支持的桌面操作。');
  if (resetPending) return { error: '正在执行完全清理，请稍后重试。' };
  resetPending = true;
  try {
    const confirmedInUi = Boolean(params && typeof params === 'object' && params.confirmed === true);
    const scope = params && typeof params === 'object' && params.scope ? params.scope : undefined;
    if (scope && !scope.browser && !scope.claudeDesktop && !scope.claudeCode && !scope.resetMsixApp && !scope.wslClaudeCode) {
      return { error: '请至少勾选一项要清理的内容。' };
    }
    let expectedPlan;
    if (confirmedInUi) {
      if (!lastResetPreview || !params.previewToken || lastResetPreview.token !== params.previewToken) {
        return { error: '待清理预览已过期，请重新扫描后再确认。' };
      }
      const cached = lastResetPreview.plan;
      const effectiveScope = {
        browser: scope ? scope.browser === true : true,
        claudeDesktop: scope ? scope.claudeDesktop === true : true,
        claudeCode: scope ? scope.claudeCode === true : true,
        resetMsixApp: scope?.resetMsixApp === true,
        wslClaudeCode: scope?.wslClaudeCode === true,
      };
      const msixSelected = effectiveScope.resetMsixApp && Boolean(cached.msixResetAvailable);
      const selectedWslDistros = effectiveScope.wslClaudeCode ? (cached.wslDistros || []) : [];
      expectedPlan = {
        scope: effectiveScope,
        paths: [
          ...(effectiveScope.claudeDesktop ? cached.categories.claudeDesktop.paths : []),
          ...(effectiveScope.claudeCode ? cached.categories.claudeCode.paths : []),
          ...(effectiveScope.browser ? cached.categories.browser.paths : []),
        ],
        browserSqlTargets: effectiveScope.browser ? cached.categories.browser.browserSqlTargets : [],
        credentials: [
          ...(effectiveScope.claudeDesktop ? cached.categories.claudeDesktop.credentials : []),
          ...(effectiveScope.claudeCode ? cached.categories.claudeCode.credentials : []),
        ],
        registryKeys: effectiveScope.claudeDesktop ? (cached.categories.claudeDesktop.registryKeys || []) : [],
        msixPackage: msixSelected ? cached.msixPackage : { installed: false, packageFamilyName: null },
        wslDistros: selectedWslDistros,
      };
      if (
        !expectedPlan.paths.length
        && !expectedPlan.browserSqlTargets.length
        && !expectedPlan.credentials.length
        && !expectedPlan.registryKeys.length
        && !msixSelected
        && !selectedWslDistros.length
      ) {
        return { complete: true, cleared: [], manualReminders: cached.manualReminders || [], message: '所选分类下未发现需要清理的本地数据。' };
      }
    } else {
      const plan = await reset.preview(scope);
      if (plan.running) {
        const runningNames = [
          plan.claudeRunning ? 'Claude 桌面客户端（含后台进程）' : null,
          plan.claudeCodeRunning ? 'Claude Code' : null,
          plan.browserRunning ? 'EnvGuardCC 受管浏览器' : null,
          ...(plan.runningBrowsers || []),
        ].filter(Boolean).join('、');
        return {
          running: true,
          error: `检测到本地正在运行${runningNames || ' Claude 相关进程'}。请先完全退出，再重试恢复初始化。`,
        };
      }
      if (!plan.hasTargets) return { complete: true, cleared: [], manualReminders: plan.manualReminders || [], message: '所选分类下未发现需要清理的本地数据。' };
      if (!await native('confirm_reset', { paths: plan.summaryLines })) return { cancelled: true };
      expectedPlan = plan;
    }
    if (stopping) return { error: '应用正在退出。', cleared: [] };
    const result = await trackWrite((async () => {
      const resetResult = await reset.reset(expectedPlan);
      lastResetPreview = null;
      // 清理完成后同步清空旧监测黑匣子，避免切新号后旧账号哈希/告警残留在复盘报告中
      try {
        if (helper?.url) {
          await fetch(helper.url + '/session-monitor/reset', {
            method: 'POST',
            headers: { ...headers, 'Content-Type': 'application/json' },
            body: JSON.stringify({ reason: 'claude_reset' }),
            signal: AbortSignal.timeout(4000),
          }).catch(() => {});
        }
      } catch {
        // 监测重置失败不影响主清理结果
      }
      return resetResult;
    })());
    const msixFallback = result.msixReset?.attempted && !result.msixReset?.succeeded;
    const message = msixFallback
      ? '已完成常规 Claude 数据清理；MSIX 应用自动重置未成功，已保留下方手动重置提示。'
      : '已完成所选 Claude 相关数据清理；文件已移至废纸篓/回收站，浏览器站点数据、系统凭据与所选扩展项已处理。';
    return { ...result, message };
  } catch (error) { return { error: error.message, cleared: error.cleared ?? [] }; }
  finally { resetPending = false; }
}
try {
  if (!devURL) login = await safeReadLogin();
  settings = await store.load();
  updateResumeToken = await consumeUpdateResumeToken(process.env.CHECKCC_STATE_DIR).catch(() => null);
  const currentPkg = (() => {
    try { return JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8')); }
    catch { return {}; }
  })();
  const runtimeMeta = (() => {
    try { return JSON.parse(fs.readFileSync(path.join(root, 'runtime-manifest.json'), 'utf8')); }
    catch { return {}; }
  })();
  const { createGateway } = await import('../scripts/claude-gateway.mjs');
  let tunReadyFn = () => false;
  let canForwardDirectFn = () => false;
  gateway = createGateway({
    authToken,
    allowedOrigin: () => origin,
    isTunReady: () => tunReadyFn(),
    canForwardDirect: () => canForwardDirectFn(),
  });
  await new Promise((resolve, reject) => { gateway.once('error', reject); gateway.listen(devURL ? 3010 : 0, '127.0.0.1', resolve); });
  process.env.CHECKCC_GATEWAY_URL = `http://127.0.0.1:${gateway.address().port}`;
  const { startRepairHelper } = await import('../scripts/local-repair.mjs');
  helper = await startRepairHelper(devURL ? 3001 : 0, {
    ...(await smokeHelperOptions()),
    authToken,
    allowedOrigin: () => origin,
    requireAuthToken: true,
    onTunDropped: () => gateway.dropDirectConnections(),
  });
  if (!helper.server) { helper = null; throw new Error('本机助手端口已被占用，请先退出旧服务。'); }
  if (typeof helper.isTunReady === 'function') tunReadyFn = helper.isTunReady;
  if (typeof helper.canForwardDirect === 'function') canForwardDirectFn = helper.canForwardDirect;
  const ports = { helper: helper.server.address().port, gateway: gateway.address().port };
  if (!devURL) {
    site = await startSite(path.join(root, 'out'), ports, sitePort).catch(async error => {
      if (error?.code !== 'EADDRINUSE') throw error;
      // 启动器已探测过端口；走到这里说明探测与绑定之间有进程抢入。把占用人写清楚，别只丢一行 listen EADDRINUSE。
      const { findPortOwner, processName } = await import('../scripts/local-ports.mjs');
      const pid = await findPortOwner(sitePort).catch(() => null);
      const name = pid ? await processName(pid).catch(() => null) : null;
      throw new Error(`应用端口 ${sitePort} 被${pid ? ` ${name ?? '未知进程'}（PID ${pid}）` : '其他进程'}占用（EADDRINUSE），请退出占用者后重试。`);
    });
    origin = `http://127.0.0.1:${site.address().port}`;
    headers.Origin = origin;
  }
  updater = createAppUpdater({
    userData: process.env.CHECKCC_DESKTOP_USER_DATA,
    stateDir: process.env.CHECKCC_STATE_DIR,
    bundledBackendDir: process.env.CHECKCC_BUNDLED_BACKEND_DIR || root,
    currentVersion: currentPkg.version ?? null,
    nativeFingerprint: process.env.CHECKCC_NATIVE_FINGERPRINT || runtimeMeta.nativeFingerprint || null,
    installMode: process.env.CHECKCC_INSTALL_MODE || (devURL ? 'dev' : (process.platform === 'darwin' ? 'macos-app' : 'windows-portable')),
    platform: process.platform,
    checkUpdates: async ({ force = true } = {}) => {
      const response = await fetch(`${process.env.CHECKCC_GATEWAY_URL}/__checkcc/updates${force ? '?force=1' : ''}`, {
        headers: { Origin: origin, 'X-CheckCC-Client': 'gateway-ui', 'X-CheckCC-Token': authToken },
        signal: AbortSignal.timeout(15000),
      });
      if (!response.ok) throw new Error('更新检查服务暂不可用。');
      return response.json();
    },
    getProtectionState: () => report(true),
    prepareRuntimeForUpdate: async () => {
      const response = await fetch(`${helper.url}/prepare-update`, {
        method: 'POST',
        headers: { ...headers, 'Content-Type': 'application/json' },
        body: '{}',
        signal: AbortSignal.timeout(30000),
      });
      const payload = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(payload.error || '关闭本机 Claude 或暂停防护失败。');
      return payload;
    },
    shutdownBackend: () => dispatch('shutdown'),
    requestHostApply: (plan) => native('apply_update', plan),
  });
  await updater.init();
  // 页面能访问就先出窗口：应用启动保护可能需要等待出口验证，
  // 不能把它们挡在窗口前面，否则用户看到托盘图标却半分钟没有界面。
  protocol.send({ type: 'ready', url: origin, ports, token: authToken });
  finishStartup();
  servicesReady = startServices().catch(error => console.error('[desktop] 后台启动未完成：', error.message));
} catch (error) {
  console.error('[desktop] 启动失败：', error.message);
  try { await close(); } catch (cleanup) { console.error('[desktop] 配置恢复未完成，备份已保留：', cleanup.message); }
  protocol.send({ type: 'failed', error: error.message });
  process.exitCode = 1;
  protocol.close();
} finally { finishStartup(); }

// 「应用启动保护」放在窗口之后执行；出错只记录真实原因，页面会按时轮询到。
async function startServices() {
  if (servicesRunning) return;
  servicesRunning = true;
  let powerInFlight = false;
  let lastPowerEnabled = null;
  const syncPower = () => {
    if (powerInFlight || stopping) return;
    powerInFlight = true;
    void report(true)
      .then(value => {
        const enabled = Boolean(value.enabled || value.desiredEnabled);
        if (enabled !== lastPowerEnabled) {
          lastPowerEnabled = enabled;
          protocol.send({ type: 'power', enabled });
        }
      })
      .catch(() => {})
      .finally(() => { powerInFlight = false; });
  };
  try {
    const effectiveAutoStartProtection = Boolean(
      settings.autoStartProtection || updateResumeToken?.resumeProtection === true
    );
    await startDesktopServices({ autoStartProtection: effectiveAutoStartProtection,
      stopping: () => stopping, configureProtection: applyStartupProtection });
  } finally {
    servicesRunning = false;
    if (!stopping) {
      startupServicesCompleted = true;
      if (!powerTimer) {
        syncPower();
        powerTimer = setInterval(syncPower, 2500);
        powerTimer.unref();
      }
    }
  }
}

async function applyStartupProtection(enabled) {
  // 每次启动都执行启动策略：已有会话要 resume 重新应用（退出时已恢复系统时区），不能只看状态。
  await report();
  if (stopping) return;
  const configured = await fetch(helper.url + '/protection', { method: 'POST', headers: { ...headers, 'Content-Type': 'application/json' }, body: JSON.stringify({ action: 'startup', enabled }), signal: AbortSignal.timeout(120000) });
  if (!configured.ok) throw new Error('无法应用启动保护设置：' + (await configured.json()).error);
  if (stopping) return;
}
process.once('SIGTERM', () => { void orphaned(); });
process.once('SIGINT', () => { void orphaned(); });
