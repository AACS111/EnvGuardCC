import { spawn, execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdir, access } from 'node:fs/promises';
import { homedir } from 'node:os';
import path from 'node:path';
import { findDesktop, sanitizeChildEnv } from './environment-runtime.mjs';
import { selectedProxy } from './gateway-proxy.mjs';
import { createDesktopGateway } from './desktop-gateway.mjs';
import { stopManagedProcess } from './managed-process.mjs';
import { DesktopLocale, desktopLocale } from './desktop-locale.mjs';
import { localeEnvFor } from './claude-locale-settings.mjs';
import { applicationResources } from './application-paths.mjs';

export async function resolveExistingWindowsDesktopProfile({ env = process.env, home = homedir(), exists = access } = {}) {
  const local = env.LOCALAPPDATA || path.join(home, 'AppData', 'Local');
  const roaming = env.APPDATA || path.join(home, 'AppData', 'Roaming');
  const msixDir = path.join(local, 'Claude-Data', 'claude_pzs8sxrjxfjjc');
  if (await exists(msixDir).then(() => true, () => false)) return msixDir;
  const roamingDir = path.join(roaming, 'Claude');
  const hasRoamingProfile = await exists(path.join(roamingDir, 'config.json')).then(() => true, () => false)
    || await exists(path.join(roamingDir, 'Preferences')).then(() => true, () => false);
  if (hasRoamingProfile) return roamingDir;
  return null;
}

export class DesktopLauncher {
  constructor({ stateDir, findExecutable = findDesktop, startProcess = spawn, resolveProxy = selectedProxy, allowDirect = null, platform = process.platform, openApplication = promisify(execFile), reuseExistingProfile = false, resolveExistingProfile = resolveExistingWindowsDesktopProfile } = {}) {
    this.stateDir = stateDir;
    this.platform = platform;
    this.openApplication = openApplication;
    this.findExecutable = findExecutable;
    this.startProcess = startProcess;
    this.resolveProxy = resolveProxy;
    this.allowDirect = allowDirect;
    this.reuseExistingProfile = reuseExistingProfile;
    this.resolveExistingProfile = resolveExistingProfile;
    this.state = 'idle';
    this.error = null;
    this.stopping = false;
    this.stopPromise = null;
    this.localeRestorePromise = null;
    this.relayClosePromises = new Map();
    this.pendingRelayCloses = new Set();
    this.localeProfile = new DesktopLocale(stateDir);
  }
  _cleanupRelay(expectedRelay) {
    if (!expectedRelay) return Promise.resolve();
    if (this.relay === expectedRelay) {
      this.relay = null;
      this.gatewayUrl = null;
    }
    if (!this.relayClosePromises.has(expectedRelay)) {
      const closePromise = Promise.resolve()
        .then(() => expectedRelay.close())
        .catch(() => {})
        .finally(() => {
          this.relayClosePromises.delete(expectedRelay);
          this.pendingRelayCloses.delete(closePromise);
        });
      this.relayClosePromises.set(expectedRelay, closePromise);
      this.pendingRelayCloses.add(closePromise);
    }
    return this.relayClosePromises.get(expectedRelay);
  }
  _restoreLocaleOnce() {
    if (!this.localeRestorePromise) {
      this.localeRestorePromise = Promise.resolve()
        .then(() => this.localeProfile.restore())
        .finally(() => { this.localeRestorePromise = null; });
    }
    return this.localeRestorePromise;
  }
  dropDirectConnections() {
    if (this.relay?.snapshot?.().mode === 'direct') {
      this.relay.dropActiveConnections?.();
    }
  }
  snapshot() {
    return { version: 1, mode: this.platform === 'darwin' ? 'standard' : 'managed', detail: this.platform === 'darwin' ? '普通打开请求不代表独立资料、网关转发或接口保护已验证。' : null, state: this.state, pid: this.child?.pid ?? null, startedAt: this.startedAt ?? null, error: this.error, locale: this.localeProfile.locale ?? null, gateway: this.relay ? { url: this.gatewayUrl, ...this.relay.snapshot() } : null };
  }
  launch(target = {}) {
    if (this.closed) return Promise.reject(new Error('应用正在退出，请重新打开 EnvGuardCC。'));
    if (this.pending) return this.pending;
    if (this.state === 'running') return Promise.resolve(this.snapshot());
    this.pending = this.start(target).finally(() => { this.pending = null; });
    return this.pending;
  }
  async start(target) {
    this.state = 'starting'; this.error = null;
    let relay;
    try {
      if (this.stopPromise) await this.stopPromise.catch(() => {});
      if (this.localeRestorePromise) await this.localeRestorePromise.catch(() => {});
      if (this.pendingRelayCloses.size > 0) await Promise.all([...this.pendingRelayCloses]);
      if (this.closed) throw new Error('应用正在退出，请重新打开 EnvGuardCC。');
      const executable = await this.findExecutable();
      if (this.platform === 'darwin') {
        const resources = applicationResources(executable);
        if (path.basename(resources) !== 'Resources') throw new Error('普通打开需要有效的 macOS Claude 应用包。');
        await this.openApplication('/usr/bin/open', ['-a', path.dirname(path.dirname(resources))], { timeout: 10000 });
        this.state = 'opened'; this.startedAt = new Date().toISOString();
        return this.snapshot();
      }
      const existingProfile = (!target.profileDir && this.platform === 'win32' && this.reuseExistingProfile)
        ? await this.resolveExistingProfile().catch(() => null)
        : null;
      const profile = target.profileDir || existingProfile || path.join(this.stateDir, 'managed-claude-desktop');
      await mkdir(profile, { recursive: true });
      this.localeProfile.setProfileDir(profile);
      if (target.locale || target.language) {
        const locale = desktopLocale(target.locale || target.language);
        const resourcesDir = applicationResources(executable);
        const appDir = path.dirname(executable);
        const pakCandidates = [...new Set([
          locale,
          ...(locale === 'zh-Hans' ? ['zh-CN'] : []),
          ...(locale === 'zh-Hant' ? ['zh-TW'] : []),
          locale.split('-')[0],
        ].filter(Boolean))];
        const exists = (file) => access(file).then(() => true, () => false);
        const hasLooseLocale = await exists(path.join(resourcesDir, `${locale}.json`));
        const hasBundledAsar = hasLooseLocale ? false : await exists(path.join(resourcesDir, 'app.asar'));
        const hasUnpackedApp = (hasLooseLocale || hasBundledAsar) ? false : await exists(path.join(resourcesDir, 'app'));
        let hasLocalePak = false;
        if (hasUnpackedApp) {
          for (const candidate of pakCandidates) {
            if (await exists(path.join(appDir, 'locales', `${candidate}.pak`))) {
              hasLocalePak = true;
              break;
            }
          }
        }
        if (!hasLooseLocale && !hasBundledAsar && !hasLocalePak) {
          throw new Error(`当前 Claude 版本未提供 ${locale} 界面语言。`);
        }
        await this.localeProfile.apply(locale);
      }
      relay = createDesktopGateway({ proxy: target.proxy !== undefined ? target.proxy : this.resolveProxy(), allowDirect: this.allowDirect });
      await new Promise((resolve, reject) => { relay.server.once('error', reject); relay.server.listen(0, '127.0.0.1', resolve); });
      this.relay = relay;
      this.gatewayUrl = `http://127.0.0.1:${relay.server.address().port}`;
      const localeEnv = this.localeProfile.locale ? localeEnvFor(this.localeProfile.locale) : {};
      const env = {
        ...sanitizeChildEnv(process.env),
        ...localeEnv,
        ...(target.claudeConfigDir ? { CLAUDE_CONFIG_DIR: target.claudeConfigDir } : {}),
        HTTP_PROXY: this.gatewayUrl,
        HTTPS_PROXY: this.gatewayUrl,
        ALL_PROXY: this.gatewayUrl,
        http_proxy: this.gatewayUrl,
        https_proxy: this.gatewayUrl,
        all_proxy: this.gatewayUrl,
        NO_PROXY: 'localhost,127.0.0.1,::1',
        no_proxy: 'localhost,127.0.0.1,::1',
        NODE_USE_ENV_PROXY: '1',
      };
      delete env.ELECTRON_RUN_AS_NODE;
      // Claude rejects Chromium network/debug switches. Its renderer uses the system proxy;
      // proxy environment variables remain available to compatible Node subprocesses.
      const args = [`--user-data-dir=${profile}`, ...(this.localeProfile.locale ? [`--lang=${this.localeProfile.locale}`] : [])];
      const child = this.startProcess(executable, args, { env, windowsHide: false, stdio: ['ignore', 'ignore', 'pipe'] });
      let startupError = '';
      child.stderr?.on('data', chunk => { startupError = (startupError + chunk.toString()).slice(-4096); });
      this.child = child;
      child.on('error', () => {});
      child.once('exit', () => {
        if (this.child !== child) return;
        this.child = null;
        this.state = 'exited';
        this.startedAt = null;
        void this._cleanupRelay(relay);
        if (!this.stopping) {
          void this._restoreLocaleOnce().catch(() => {});
        }
      });
      await new Promise((resolve, reject) => { child.once('spawn', resolve); child.once('error', reject); });
      // A singleton handoff or rejected startup often exits immediately. Never report it as a managed session.
      await new Promise(resolve => setTimeout(resolve, 900));
      if (child.exitCode !== null || child.signalCode !== null || this.child !== child) {
        const reason = /refusing to start.*(?:debugging|network-override)/i.test(startupError)
          ? '客户端拒绝调试或网络覆盖启动参数。'
          : child.exitCode === 0 ? '客户端可能已将启动请求转交给已有实例。' : '请检查 Claude 客户端日志。';
        throw new Error(`Claude 启动进程已退出（${child.signalCode ?? child.exitCode ?? '未知退出状态'}）。${reason}`);
      }
      this.state = 'running'; this.startedAt = new Date().toISOString();
      child.unref();
      return this.snapshot();
    } catch (error) {
      this.state = 'failed'; this.error = error.message;
      if (this.child?.exitCode !== null || !this.child?.pid) this.child = null;
      await this._cleanupRelay(relay);
      if (!this.child && !this.stopping) {
        await this._restoreLocaleOnce().catch(() => {});
      }
      throw error;
    }
  }
  stop() {
    if (this.stopPromise) return this.stopPromise;
    this.stopping = true;
    const run = (async () => {
      try {
        await this.pending?.catch(() => {});
        await stopManagedProcess(this.child);
        try { await this._restoreLocaleOnce(); }
        finally {
          await this._cleanupRelay(this.relay);
          if (this.pendingRelayCloses.size > 0) await Promise.all([...this.pendingRelayCloses]);
          this.child = null;
          this.relay = null;
          this.gatewayUrl = null;
          this.startedAt = null;
          this.state = 'idle';
          this.error = null;
        }
        return this.snapshot();
      } finally {
        this.stopping = false;
        this.stopPromise = null;
      }
    })();
    this.stopPromise = run;
    return run;
  }
  close() {
    this.closed = true;
    return this.stop();
  }
}
