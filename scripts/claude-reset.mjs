import { lstat, readdir, readFile, stat } from 'node:fs/promises';
import { homedir } from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { recordPreResetExitSnapshot } from './exit-history.mjs';
import { windowsSystemExecutable } from './windows-timezone.mjs';

const winPowerShellExe = () => windowsSystemExecutable('WindowsPowerShell\\v1.0\\powershell.exe');

const exec = promisify(execFile);
const bundle = 'com.anthropic.claudefordesktop';
const managedResetEntries = ['protected-web', 'protected-desktop', 'managed-claude-desktop', 'google-account.json'];

export const MSIX_CLAUDE_PACKAGE_FAMILY = 'Claude_pzs8sxrjxfjjc';

export const DEFAULT_RESET_SCOPE = Object.freeze({
  browser: true,
  claudeDesktop: true,
  claudeCode: true,
  resetMsixApp: false,
  wslClaudeCode: false,
});

export function normalizeResetScope(scope) {
  if (!scope || typeof scope !== 'object') return { ...DEFAULT_RESET_SCOPE };
  return {
    browser: scope.browser !== false,
    claudeDesktop: scope.claudeDesktop !== false,
    claudeCode: scope.claudeCode !== false,
    resetMsixApp: scope.resetMsixApp === true,
    wslClaudeCode: scope.wslClaudeCode === true,
  };
}

export const CLAUDE_CORE_DOMAINS = [
  'claude.ai',
  'anthropic.com',
  'claude.com',
  'claudeusercontent.com',
];

export const CLAUDE_PAYMENT_DOMAINS = [
  'stripe.com',
  'stripe.network',
];

export const CLAUDE_RISK_TELEMETRY_DOMAINS = [
  'claudemcpcontent.com',
  'challenges.cloudflare.com',
  'hcaptcha.com',
  'sentry.io',
  'intercom.io',
  'hubspot.com',
];

export const CLAUDE_SITE_DOMAINS = [
  ...CLAUDE_CORE_DOMAINS,
  ...CLAUDE_PAYMENT_DOMAINS,
  ...CLAUDE_RISK_TELEMETRY_DOMAINS,
];

const CHROMIUM_SHARED_ARTIFACTS = [
  'Local Storage',
  'Session Storage',
  'Service Worker',
  'SharedStorage',
  'WebStorage',
  'DIPS',
  'DIPS-wal',
  path.join('Network', 'Network Persistent State'),
  path.join('Network', 'TransportSecurity'),
];
const WINDOWS_CLAUDE_REGISTRY_KEYS = [
  'HKCU\\Software\\Classes\\claude',
];

const LOCAL_STORAGE_MARKERS = ['claude.ai', 'anthropic.com', 'claude.com'];
const MAX_LEVELDB_SCAN_BYTES = 16 * 1024 * 1024;
const MACOS_KEYCHAIN_SERVICES = [
  { service: 'Claude Code-credentials', category: 'claudeCode' },
  { service: 'Claude Code', category: 'claudeCode' },
  { service: 'Claude Safe Storage', category: 'claudeDesktop' },
];
const WIN_CREDENTIAL_PATTERN = /claude\s*code|claude\s*safe\s*storage|claude\.ai|anthropic/i;

function matchesDomainList(rawHost, domains) {
  if (typeof rawHost !== 'string') return false;
  const host = rawHost.trim().toLowerCase().replace(/^\.+/, '').replace(/:\d+$/, '');
  if (!host) return false;
  return domains.some(domain => host === domain || host.endsWith('.' + domain));
}

export function matchesClaudeCoreHost(rawHost) {
  return matchesDomainList(rawHost, CLAUDE_CORE_DOMAINS);
}

export function matchesClaudeHost(rawHost) {
  return matchesDomainList(rawHost, CLAUDE_SITE_DOMAINS);
}

export function matchesFirefoxOriginKey(originKey, coreOnly = false) {
  if (typeof originKey !== 'string') return false;
  const reversedHost = originKey.split(':')[0]?.replace(/\.+$/, '');
  if (!reversedHost) return false;
  const host = reversedHost.split('').reverse().join('');
  return coreOnly ? matchesClaudeCoreHost(host) : matchesClaudeHost(host);
}

export function matchesClaudeOriginEntry(entryName, coreOnly = false) {
  if (typeof entryName !== 'string') return false;
  const lower = entryName.toLowerCase();
  const ffMatch = lower.match(/^https?\+{3}([^^+]+)/);
  if (ffMatch) return coreOnly ? matchesClaudeCoreHost(ffMatch[1]) : matchesClaudeHost(ffMatch[1]);
  const crMatch = lower.match(/^https?_([^_]+)_\d+\.indexeddb\.(?:leveldb|blob)$/);
  if (crMatch) return coreOnly ? matchesClaudeCoreHost(crMatch[1]) : matchesClaudeHost(crMatch[1]);
  return false;
}

function browserDefinitions({ platform, home, env }) {
  if (platform === 'win32') {
    const local = env.LOCALAPPDATA || path.join(home, 'AppData', 'Local');
    const roaming = env.APPDATA || path.join(home, 'AppData', 'Roaming');
    return [
      { id: 'chrome', name: 'Google Chrome', family: 'chromium', processNames: ['chrome'], userDataDirs: [path.join(local, 'Google', 'Chrome', 'User Data')] },
      { id: 'chrome-beta', name: 'Google Chrome Beta', family: 'chromium', processNames: ['chrome'], userDataDirs: [path.join(local, 'Google', 'Chrome Beta', 'User Data')] },
      { id: 'chrome-canary', name: 'Google Chrome Canary', family: 'chromium', processNames: ['chrome'], userDataDirs: [path.join(local, 'Google', 'Chrome SxS', 'User Data')] },
      { id: 'edge', name: 'Microsoft Edge', family: 'chromium', processNames: ['msedge'], userDataDirs: [path.join(local, 'Microsoft', 'Edge', 'User Data')] },
      { id: 'edge-beta', name: 'Microsoft Edge Beta', family: 'chromium', processNames: ['msedge'], userDataDirs: [path.join(local, 'Microsoft', 'Edge Beta', 'User Data')] },
      { id: 'brave', name: 'Brave Browser', family: 'chromium', processNames: ['brave'], userDataDirs: [path.join(local, 'BraveSoftware', 'Brave-Browser', 'User Data')] },
      { id: 'opera', name: 'Opera', family: 'chromium', processNames: ['opera'], userDataDirs: [path.join(roaming, 'Opera Software', 'Opera Stable')], flatProfile: true },
      { id: 'opera-gx', name: 'Opera GX', family: 'chromium', processNames: ['opera'], userDataDirs: [path.join(roaming, 'Opera Software', 'Opera GX Stable')], flatProfile: true },
      { id: 'vivaldi', name: 'Vivaldi', family: 'chromium', processNames: ['vivaldi'], userDataDirs: [path.join(local, 'Vivaldi', 'User Data')] },
      { id: 'arc', name: 'Arc', family: 'chromium', processNames: ['Arc'], userDataDirs: [path.join(local, 'Packages', 'TheBrowserCompany.Arc_ttt1ap7aakyb4', 'LocalCache', 'Local', 'Arc', 'User Data')] },
      { id: 'chromium', name: 'Chromium', family: 'chromium', processNames: ['chromium', 'chrome'], userDataDirs: [path.join(local, 'Chromium', 'User Data')] },
      { id: 'firefox', name: 'Mozilla Firefox', family: 'firefox', processNames: ['firefox'], userDataDirs: [path.join(roaming, 'Mozilla', 'Firefox', 'Profiles')] },
    ];
  }
  if (platform === 'darwin') {
    const appSupport = path.join(home, 'Library', 'Application Support');
    return [
      { id: 'chrome', name: 'Google Chrome', family: 'chromium', processNames: ['Google Chrome'], userDataDirs: [path.join(appSupport, 'Google', 'Chrome')] },
      { id: 'chrome-beta', name: 'Google Chrome Beta', family: 'chromium', processNames: ['Google Chrome Beta'], userDataDirs: [path.join(appSupport, 'Google', 'Chrome Beta')] },
      { id: 'chrome-canary', name: 'Google Chrome Canary', family: 'chromium', processNames: ['Google Chrome Canary'], userDataDirs: [path.join(appSupport, 'Google', 'Chrome Canary')] },
      { id: 'edge', name: 'Microsoft Edge', family: 'chromium', processNames: ['Microsoft Edge'], userDataDirs: [path.join(appSupport, 'Microsoft Edge')] },
      { id: 'edge-beta', name: 'Microsoft Edge Beta', family: 'chromium', processNames: ['Microsoft Edge Beta'], userDataDirs: [path.join(appSupport, 'Microsoft Edge Beta')] },
      { id: 'brave', name: 'Brave Browser', family: 'chromium', processNames: ['Brave Browser'], userDataDirs: [path.join(appSupport, 'BraveSoftware', 'Brave-Browser')] },
      { id: 'opera', name: 'Opera', family: 'chromium', processNames: ['Opera'], userDataDirs: [path.join(appSupport, 'com.operasoftware.Opera')], flatProfile: true },
      { id: 'opera-gx', name: 'Opera GX', family: 'chromium', processNames: ['Opera GX'], userDataDirs: [path.join(appSupport, 'com.operasoftware.OperaGX')], flatProfile: true },
      { id: 'vivaldi', name: 'Vivaldi', family: 'chromium', processNames: ['Vivaldi'], userDataDirs: [path.join(appSupport, 'Vivaldi')] },
      { id: 'arc', name: 'Arc', family: 'chromium', processNames: ['Arc'], userDataDirs: [path.join(appSupport, 'Arc', 'User Data')] },
      { id: 'chromium', name: 'Chromium', family: 'chromium', processNames: ['Chromium'], userDataDirs: [path.join(appSupport, 'Chromium')] },
      { id: 'firefox', name: 'Mozilla Firefox', family: 'firefox', processNames: ['firefox'], userDataDirs: [path.join(appSupport, 'Firefox', 'Profiles')] },
    ];
  }
  return [];
}

export async function claudeDataPathGroups({ platform = process.platform, home = homedir(), env = process.env, stateDir = '' } = {}) {
  const claudeDesktop = [];
  const claudeCode = [];
  const browser = [];

  if (platform === 'darwin') {
    for (const name of [
      'Library/Application Support/Claude', 'Library/Caches/Claude',
      `Library/Caches/${bundle}`, 'Library/Logs/Claude',
      `Library/Preferences/${bundle}.plist`, `Library/Saved Application State/${bundle}.savedState`,
      `Library/WebKit/${bundle}`, `Library/HTTPStorages/${bundle}`,
      `Library/HTTPStorages/${bundle}.binarycookies`,
    ]) claudeDesktop.push(path.join(home, name));
    for (const name of [
      'Library/Application Support/claude-code',
      'Library/Caches/claude-cli-nodejs',
    ]) claudeCode.push(path.join(home, name));
  } else if (platform === 'win32') {
    const roaming = env.APPDATA || path.join(home, 'AppData', 'Roaming');
    const local = env.LOCALAPPDATA || path.join(home, 'AppData', 'Local');
    claudeDesktop.push(path.join(roaming, 'Claude'), path.join(local, 'Claude'));
    for (const base of [path.join(local, 'Packages'), path.join(local, 'Claude-Data')]) {
      let entries;
      try { entries = await readdir(base, { withFileTypes: true }); }
      catch (error) { if (error.code === 'ENOENT') continue; throw error; }
      for (const entry of entries) {
        if (entry.name.toLowerCase() !== 'claude_pzs8sxrjxfjjc') continue;
        if (base.endsWith('Packages')) {
          for (const relative of ['LocalCache/Roaming/Claude', 'LocalCache/Local/Claude', 'LocalState', 'RoamingState', 'TempState', 'Settings']) {
            claudeDesktop.push(path.join(base, entry.name, relative));
          }
        } else {
          claudeDesktop.push(path.join(base, entry.name));
        }
      }
    }
    claudeCode.push(
      path.join(roaming, 'claude-code'),
      path.join(local, 'claude-code'),
      path.join(local, 'claude-cli-nodejs'),
    );
  } else {
    throw new Error('Claude 完全清理仅支持 Windows 和 macOS。');
  }

  for (const relative of [
    '.claude',
    '.claude.json',
    '.claude.json.backup',
    '.config/claude',
    '.config/claude-code',
    '.cache/claude',
    '.cache/claude-code',
    '.local/share/claude',
    '.local/state/claude',
  ]) {
    claudeCode.push(path.join(home, relative));
  }
  try {
    const homeEntries = await readdir(home, { withFileTypes: true });
    for (const entry of homeEntries) {
      if (entry.isFile() && /^\.claude\.json\.backup\..+$/.test(entry.name)) {
        claudeCode.push(path.join(home, entry.name));
      }
    }
  } catch (error) {
    if (error?.code !== 'ENOENT') throw error;
  }

  if (typeof stateDir === 'string' && stateDir.trim()) {
    const resolvedState = path.resolve(stateDir);
    for (const entry of managedResetEntries) {
      browser.push(path.join(resolvedState, entry));
    }
  }

  return {
    claudeDesktop: [...new Set(claudeDesktop)],
    claudeCode: [...new Set(claudeCode)],
    browser: [...new Set(browser)],
  };
}

// Only fixed Claude Desktop, Claude Code, and EnvGuardCC managed-browser locations; never accept paths from the renderer.
export async function claudeDataPaths(options = {}) {
  const groups = await claudeDataPathGroups(options);
  return [...new Set([...groups.claudeDesktop, ...groups.claudeCode, ...groups.browser])];
}

function isWithinRoot(target, allowedRoot) {
  const relative = path.relative(allowedRoot, target);
  return Boolean(relative) && relative !== '..' && !relative.startsWith('..' + path.sep) && !path.isAbsolute(relative);
}

async function inspectPath(target, allowedRoot, { allowSkipSymlink = false } = {}) {
  if (!isWithinRoot(target, allowedRoot)) throw new Error('数据目录不在当前用户目录或受管状态目录内，已停止重置。');
  const relative = path.relative(allowedRoot, target);
  // Refuse symlink/junction ancestors too: do not touch a redirected directory.
  let current = allowedRoot;
  for (const part of relative.split(path.sep)) {
    current = path.join(current, part);
    try {
      const info = await lstat(current);
      if (info.isSymbolicLink()) {
        if (allowSkipSymlink) return { exists: false, skippedSymlink: current };
        throw new Error('数据路径包含符号链接或目录联接，已停止重置：' + current);
      }
    } catch (error) { if (error.code === 'ENOENT') return { exists: false, skippedSymlink: null }; throw error; }
  }
  return { exists: true, skippedSymlink: null };
}

async function pathExistsSafe(target, allowedRoot) {
  return inspectPath(target, allowedRoot).then(res => res.exists).catch(() => false);
}

function rootForTarget(target, home, stateDir) {
  if (typeof stateDir === 'string' && stateDir.trim()) {
    const resolvedState = path.resolve(stateDir);
    if (isWithinRoot(target, resolvedState)) return resolvedState;
  }
  return home;
}

let sqliteLoader;
async function loadDatabaseSync() {
  if (!sqliteLoader) {
    sqliteLoader = import('node:sqlite')
      .then(mod => mod.DatabaseSync)
      .catch(() => null);
  }
  return sqliteLoader;
}

async function querySqliteMatches(dbPath, sql, coreMatchFn, allMatchFn) {
  const DatabaseSync = await loadDatabaseSync();
  if (!DatabaseSync) return { coreCount: 0, allCount: 0, locked: false, unsupported: true };
  let db;
  try {
    db = new DatabaseSync(dbPath, { readOnly: true });
    const rows = db.prepare(sql).all();
    let coreCount = 0;
    let allCount = 0;
    for (const row of rows) {
      if (coreMatchFn(row)) coreCount++;
      if (allMatchFn(row)) allCount++;
    }
    return { coreCount, allCount, locked: false, unsupported: false };
  } catch (error) {
    const msg = String(error?.message || error || '');
    const locked = /locked|busy|unable to open|permission|ebusy|eperm/i.test(msg);
    return { coreCount: 0, allCount: 0, locked, unsupported: false };
  } finally {
    try { db?.close(); } catch {}
  }
}

async function deleteSqliteRows(dbPath, selectSql, deleteSql, keyField, matchFn) {
  const DatabaseSync = await loadDatabaseSync();
  if (!DatabaseSync) throw new Error('当前运行环境缺少 SQLite 支持，无法清理浏览器 Cookie 数据库。');
  let db;
  try {
    db = new DatabaseSync(dbPath);
    const rows = db.prepare(selectSql).all();
    const matchedKeys = [...new Set(rows.filter(matchFn).map(row => row[keyField]))];
    if (!matchedKeys.length) return 0;
    const stmt = db.prepare(deleteSql);
    db.exec('BEGIN IMMEDIATE');
    try {
      let changes = 0;
      for (const key of matchedKeys) {
        const res = stmt.run(key);
        changes += Number(res?.changes || 0);
      }
      db.exec('COMMIT');
      try { db.exec('PRAGMA wal_checkpoint(TRUNCATE)'); } catch {}
      return changes;
    } catch (error) {
      try { db.exec('ROLLBACK'); } catch {}
      throw error;
    }
  } finally {
    try { db?.close(); } catch {}
  }
}

async function directoryContainsMarkers(dirPath, markers) {
  let entries;
  try { entries = await readdir(dirPath, { withFileTypes: true }); }
  catch { return false; }
  for (const entry of entries) {
    if (!entry.isFile()) continue;
    if (!/\.(ldb|log)$/i.test(entry.name)) continue;
    const full = path.join(dirPath, entry.name);
    try {
      const info = await stat(full);
      if (info.size === 0 || info.size > MAX_LEVELDB_SCAN_BYTES) continue;
      const buf = await readFile(full);
      for (const marker of markers) {
        if (buf.includes(marker)) return true;
      }
    } catch { /* ignore unreadable file */ }
  }
  return false;
}

async function listChromiumProfiles(userDataDir, flatProfile) {
  if (flatProfile) {
    try {
      const info = await lstat(userDataDir);
      if (info.isDirectory() && !info.isSymbolicLink()) return [{ name: 'Default', dir: userDataDir }];
    } catch {}
    return [];
  }
  let entries;
  try { entries = await readdir(userDataDir, { withFileTypes: true }); }
  catch { return []; }
  const profiles = [];
  for (const entry of entries) {
    if (!entry.isDirectory()) continue;
    if (/^(Default|Profile \d+|Guest Profile|System Profile)$/i.test(entry.name)) {
      profiles.push({ name: entry.name, dir: path.join(userDataDir, entry.name) });
    }
  }
  return profiles;
}

async function listFirefoxProfiles(profilesRoot) {
  let entries;
  try { entries = await readdir(profilesRoot, { withFileTypes: true }); }
  catch { return []; }
  return entries
    .filter(entry => entry.isDirectory())
    .map(entry => ({ name: entry.name, dir: path.join(profilesRoot, entry.name) }));
}

export async function scanBrowserClaudeData({ platform = process.platform, home = homedir(), env = process.env } = {}) {
  const defs = browserDefinitions({ platform, home, env });
  const browserPaths = [];
  const browserSqlTargets = [];
  const lockedBrowsers = [];
  const affectedMap = new Map();

  const markAffected = def => {
    if (!affectedMap.has(def.id)) affectedMap.set(def.id, { id: def.id, name: def.name, processNames: def.processNames });
  };

  for (const def of defs) {
    for (const rootDir of def.userDataDirs) {
      const safeRoot = await pathExistsSafe(rootDir, home);
      if (!safeRoot) continue;

      if (def.family === 'chromium') {
        const profiles = await listChromiumProfiles(rootDir, def.flatProfile);
        for (const profile of profiles) {
          let coreClaudeHit = false;
          const pendingSqlTargets = [];
          const pendingIdbPaths = [];

          for (const relDb of [path.join('Network', 'Cookies'), 'Cookies']) {
            const dbPath = path.join(profile.dir, relDb);
            if (!await pathExistsSafe(dbPath, home)) continue;
            const res = await querySqliteMatches(
              dbPath,
              'SELECT DISTINCT host_key FROM cookies',
              row => matchesClaudeCoreHost(row.host_key),
              row => matchesClaudeHost(row.host_key),
            );
            if (res.locked) {
              markAffected(def);
              lockedBrowsers.push({ browserId: def.id, browserName: def.name, profileName: profile.name, dbPath });
            } else if (res.allCount > 0) {
              if (res.coreCount > 0) coreClaudeHit = true;
              pendingSqlTargets.push({
                browserId: def.id,
                browserName: def.name,
                profileName: profile.name,
                kind: 'chromium-cookies',
                dbPath,
                matchedHosts: res.allCount,
              });
            }
          }

          const idbRoot = path.join(profile.dir, 'IndexedDB');
          if (await pathExistsSafe(idbRoot, home)) {
            const idbEntries = await readdir(idbRoot, { withFileTypes: true }).catch(() => []);
            for (const entry of idbEntries) {
              if (!matchesClaudeOriginEntry(entry.name)) continue;
              const full = path.join(idbRoot, entry.name);
              if (await pathExistsSafe(full, home)) {
                if (matchesClaudeOriginEntry(entry.name, true)) coreClaudeHit = true;
                pendingIdbPaths.push(full);
              }
            }
          }

          const localStorageLeveldb = path.join(profile.dir, 'Local Storage', 'leveldb');
          const hasLocalStorageTrace = await pathExistsSafe(localStorageLeveldb, home)
            && await directoryContainsMarkers(localStorageLeveldb, LOCAL_STORAGE_MARKERS);
          if (hasLocalStorageTrace) coreClaudeHit = true;

          // Only touch a Chromium profile when Claude/Anthropic itself was actually used there
          // (never wipe a profile just because another unrelated site used Stripe).
          if (coreClaudeHit) {
            markAffected(def);
            browserSqlTargets.push(...pendingSqlTargets);
            browserPaths.push(...pendingIdbPaths);
            for (const sharedArtifact of CHROMIUM_SHARED_ARTIFACTS) {
              const full = path.join(profile.dir, sharedArtifact);
              if (await pathExistsSafe(full, home)) {
                browserPaths.push(full);
              }
            }
          }
        }
      } else if (def.family === 'firefox') {
        const profiles = await listFirefoxProfiles(rootDir);
        for (const profile of profiles) {
          let coreClaudeHit = false;
          const pendingSqlTargets = [];
          const pendingOriginPaths = [];

          const cookiesDb = path.join(profile.dir, 'cookies.sqlite');
          if (await pathExistsSafe(cookiesDb, home)) {
            const res = await querySqliteMatches(
              cookiesDb,
              'SELECT DISTINCT host FROM moz_cookies',
              row => matchesClaudeCoreHost(row.host),
              row => matchesClaudeHost(row.host),
            );
            if (res.locked) {
              markAffected(def);
              lockedBrowsers.push({ browserId: def.id, browserName: def.name, profileName: profile.name, dbPath: cookiesDb });
            } else if (res.allCount > 0) {
              if (res.coreCount > 0) coreClaudeHit = true;
              pendingSqlTargets.push({
                browserId: def.id,
                browserName: def.name,
                profileName: profile.name,
                kind: 'firefox-cookies',
                dbPath: cookiesDb,
                matchedHosts: res.allCount,
              });
            }
          }

          const webappsDb = path.join(profile.dir, 'webappsstore.sqlite');
          if (await pathExistsSafe(webappsDb, home)) {
            const res = await querySqliteMatches(
              webappsDb,
              'SELECT DISTINCT originKey FROM webappsstore2',
              row => matchesFirefoxOriginKey(row.originKey, true),
              row => matchesFirefoxOriginKey(row.originKey, false),
            );
            if (res.locked) {
              markAffected(def);
              lockedBrowsers.push({ browserId: def.id, browserName: def.name, profileName: profile.name, dbPath: webappsDb });
            } else if (res.allCount > 0) {
              if (res.coreCount > 0) coreClaudeHit = true;
              pendingSqlTargets.push({
                browserId: def.id,
                browserName: def.name,
                profileName: profile.name,
                kind: 'firefox-webappsstore',
                dbPath: webappsDb,
                matchedHosts: res.allCount,
              });
            }
          }

          const storageDefault = path.join(profile.dir, 'storage', 'default');
          if (await pathExistsSafe(storageDefault, home)) {
            const originEntries = await readdir(storageDefault, { withFileTypes: true }).catch(() => []);
            for (const entry of originEntries) {
              if (!matchesClaudeOriginEntry(entry.name)) continue;
              const full = path.join(storageDefault, entry.name);
              if (await pathExistsSafe(full, home)) {
                if (matchesClaudeOriginEntry(entry.name, true)) coreClaudeHit = true;
                pendingOriginPaths.push(full);
              }
            }
          }

          if (coreClaudeHit) {
            markAffected(def);
            browserSqlTargets.push(...pendingSqlTargets);
            browserPaths.push(...pendingOriginPaths);
          }
        }
      }
    }
  }

  return {
    browserPaths: [...new Set(browserPaths)],
    browserSqlTargets,
    lockedBrowsers,
    affectedBrowsers: [...affectedMap.values()],
  };
}

export async function clearBrowserSqlTarget(target) {
  if (target.kind === 'chromium-cookies') {
    return deleteSqliteRows(target.dbPath, 'SELECT DISTINCT host_key FROM cookies', 'DELETE FROM cookies WHERE host_key = ?', 'host_key', row => matchesClaudeHost(row.host_key));
  }
  if (target.kind === 'firefox-cookies') {
    return deleteSqliteRows(target.dbPath, 'SELECT DISTINCT host FROM moz_cookies', 'DELETE FROM moz_cookies WHERE host = ?', 'host', row => matchesClaudeHost(row.host));
  }
  if (target.kind === 'firefox-webappsstore') {
    return deleteSqliteRows(target.dbPath, 'SELECT DISTINCT originKey FROM webappsstore2', 'DELETE FROM webappsstore2 WHERE originKey = ?', 'originKey', row => matchesFirefoxOriginKey(row.originKey));
  }
  throw new Error('不支持的浏览器数据库清理类型：' + target.kind);
}

export async function listSystemCredentials({ platform = process.platform, run = exec } = {}) {
  if (platform === 'win32') {
    try {
      const { stdout } = await run('cmdkey.exe', ['/list'], { windowsHide: true, timeout: 10000, maxBuffer: 1024 * 1024 });
      const results = [];
      for (const rawLine of stdout.split(/\r?\n/)) {
        const match = rawLine.match(/target=(.+)$/i);
        if (!match) continue;
        const target = match[1].trim();
        if (WIN_CREDENTIAL_PATTERN.test(target)) {
          const category = /safe\s*storage/i.test(target) ? 'claudeDesktop' : 'claudeCode';
          results.push({ store: 'windows-credential', target, category });
        }
      }
      return results;
    } catch {
      return [];
    }
  }
  if (platform === 'darwin') {
    const found = [];
    for (const { service, category } of MACOS_KEYCHAIN_SERVICES) {
      try {
        await run('/usr/bin/security', ['find-generic-password', '-s', service], { timeout: 5000, maxBuffer: 256 * 1024 });
        found.push({ store: 'macos-keychain', target: service, category });
      } catch { /* not present */ }
    }
    return found;
  }
  return [];
}

export async function deleteSystemCredential(entry, { platform = process.platform, run = exec } = {}) {
  if (platform === 'win32') {
    await run('cmdkey.exe', [`/delete:${entry.target}`], { windowsHide: true, timeout: 10000, maxBuffer: 64 * 1024 });
    return;
  }
  if (platform === 'darwin') {
    for (let i = 0; i < 10; i++) {
      try {
        await run('/usr/bin/security', ['delete-generic-password', '-s', entry.target], { timeout: 5000, maxBuffer: 64 * 1024 });
      } catch (error) {
        if (i === 0) throw error;
        break;
      }
    }
    return;
  }
  throw new Error('不支持当前系统的凭据清理。');
}

function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return error?.code === 'EPERM';
  }
}

async function defaultVerifyManagedPid(pid, stateDir, platform = process.platform, run = exec) {
  if (!Number.isInteger(pid) || pid <= 1) return false;
  try {
    let cmdline = '';
    if (platform === 'win32') {
      const psExe = windowsSystemExecutable('WindowsPowerShell\\v1.0\\powershell.exe');
      const script = `$p = Get-CimInstance Win32_Process -Filter "ProcessId=${pid}" -ErrorAction SilentlyContinue; if ($p) { "$($p.Name) $($p.CommandLine)" }`;
      const { stdout } = await run(psExe, ['-NoProfile', '-NonInteractive', '-Command', script], { windowsHide: true, timeout: 3000, maxBuffer: 65536 });
      cmdline = String(stdout ?? '');
    } else if (platform === 'darwin' || platform === 'linux') {
      const { stdout } = await run(platform === 'darwin' ? '/bin/ps' : 'ps', ['-p', String(pid), '-o', 'args='], { timeout: 3000, maxBuffer: 65536 });
      cmdline = String(stdout ?? '');
    } else {
      return true;
    }
    const norm = cmdline.replace(/[\\/]+/g, '/').toLowerCase();
    const normState = stateDir.trim().replace(/[\\/]+/g, '/').replace(/\/+$/, '').toLowerCase();
    if (normState && norm.includes(normState)) return true;
    return /--user-data-dir=/i.test(cmdline) && /(?:protected-(?:web|desktop)|profiles[\\/])/i.test(cmdline);
  } catch {
    return false;
  }
}

export async function isManagedBrowserRunning({ stateDir = '', pidAlive = isPidAlive, verifyPid = null, platform = process.platform, run = exec } = {}) {
  if (typeof stateDir !== 'string' || !stateDir.trim()) return false;
  for (const name of ['managed-web.pid', 'managed-desktop.pid']) {
    try {
      const raw = await readFile(path.join(stateDir, name), 'utf8');
      const pid = Number.parseInt(raw.trim(), 10);
      if (!pidAlive(pid)) continue;
      if (typeof verifyPid === 'function') {
        if (await verifyPid(pid, stateDir)) return true;
      } else if (pidAlive === isPidAlive) {
        if (await defaultVerifyManagedPid(pid, stateDir, platform, run)) return true;
      } else {
        return true;
      }
    } catch { /* ignore missing or unreadable pid file */ }
  }
  return false;
}

export async function isClaudeRunning({ platform = process.platform, run = exec } = {}) {
  if (platform === 'darwin') {
    const { stdout } = await run('/bin/ps', ['-axo', 'comm='], { timeout: 5000, maxBuffer: 1024 * 1024 });
    return stdout.split('\n').some(line => /\/Claude\.app\/Contents\//.test(line) || /^Claude(?: Helper.*)?$/.test(line.trim()));
  }
  if (platform === 'win32') {
    const { stdout } = await run(winPowerShellExe(), ['-NoProfile', '-NonInteractive', '-Command', "@(Get-Process -Name 'Claude','Claude Helper*' -ErrorAction SilentlyContinue).Count"], { windowsHide: true, timeout: 10000, maxBuffer: 4096 });
    if (!/^\d+$/.test(stdout.trim())) throw new Error('无法确认 Claude 是否已退出。');
    return Number(stdout.trim()) > 0;
  }
  throw new Error('不支持当前系统。');
}

export async function isClaudeCodeRunning({ platform = process.platform, run = exec } = {}) {
  if (platform === 'darwin') {
    try {
      const { stdout } = await run('/bin/ps', ['-axo', 'args='], { timeout: 5000, maxBuffer: 2 * 1024 * 1024 });
      return stdout.split('\n').some(line => /(?:^|\/)claude(?:\s|$)/.test(line.trim()) && !/Claude\.app|EnvGuardCC|claude-reset/.test(line));
    } catch { return false; }
  }
  if (platform === 'win32') {
    try {
      const cmd = "@(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { ($_.Name -ieq 'claude.exe' -and (-not $_.ExecutablePath -or ($_.ExecutablePath -notmatch '[\\\\/]AnthropicClaude(?:[\\\\/]|$)|[\\\\/]WindowsApps[\\\\/]Claude_')) -and (-not $_.CommandLine -or ($_.CommandLine -notmatch '(?:^|\\s)--(?:type|user-data-dir)(?:=|\\s)'))) -or ($_.Name -ieq 'node.exe' -and $_.CommandLine -match '@anthropic-ai[\\\\/]claude-code|\\\\claude(\\.cmd|\\.js)?(\\s|$)' -and $_.CommandLine -notmatch 'claude-reset') }).Count";
      const { stdout } = await run(winPowerShellExe(), ['-NoProfile', '-NonInteractive', '-Command', cmd], { windowsHide: true, timeout: 10000, maxBuffer: 4096 });
      return /^\d+$/.test(stdout.trim()) && Number(stdout.trim()) > 0;
    } catch { return false; }
  }
  return false;
}

export async function detectRunningBrowsers(affectedBrowsers, { platform = process.platform, run = exec } = {}) {
  if (!Array.isArray(affectedBrowsers) || !affectedBrowsers.length) return [];
  if (platform === 'win32') {
    try {
      const { stdout } = await run(winPowerShellExe(), ['-NoProfile', '-NonInteractive', '-Command', "Get-Process -ErrorAction SilentlyContinue | Select-Object -ExpandProperty ProcessName -Unique"], { windowsHide: true, timeout: 10000, maxBuffer: 512 * 1024 });
      const active = new Set(stdout.split(/\r?\n/).map(line => line.trim().toLowerCase()).filter(Boolean));
      return affectedBrowsers.filter(b => b.processNames.some(name => active.has(name.toLowerCase()))).map(b => b.name);
    } catch { return []; }
  }
  if (platform === 'darwin') {
    try {
      const { stdout } = await run('/bin/ps', ['-axo', 'comm='], { timeout: 5000, maxBuffer: 1024 * 1024 });
      const lines = stdout.split('\n').map(line => line.trim());
      return affectedBrowsers
        .filter(b => b.processNames.some(name => lines.some(line => line === name || line.endsWith('/' + name) || line.includes(`/${name}.app/`))))
        .map(b => b.name);
    } catch { return []; }
  }
  return [];
}

export async function listWindowsRegistryKeys({ platform = process.platform, run = exec } = {}) {
  if (platform !== 'win32') return [];
  const found = [];
  for (const keyPath of WINDOWS_CLAUDE_REGISTRY_KEYS) {
    try {
      await run('reg.exe', ['query', keyPath], { windowsHide: true, timeout: 5000, maxBuffer: 256 * 1024 });
      found.push({ keyPath, category: 'claudeDesktop' });
    } catch { /* key not present or unreadable */ }
  }
  return found;
}

export async function deleteWindowsRegistryKey(entry, { platform = process.platform, run = exec } = {}) {
  if (platform !== 'win32') return;
  const keyPath = typeof entry === 'string' ? entry : entry?.keyPath;
  if (!WINDOWS_CLAUDE_REGISTRY_KEYS.includes(keyPath)) {
    throw new Error('不允许删除未知的注册表项：' + String(keyPath));
  }
  await run('reg.exe', ['delete', keyPath, '/f'], { windowsHide: true, timeout: 10000, maxBuffer: 64 * 1024 });
}

export async function detectWindowsHeliumPaths({ platform = process.platform, home = homedir(), env = process.env } = {}) {
  if (platform !== 'win32') return [];
  const local = env.LOCALAPPDATA || path.join(home, 'AppData', 'Local');
  const packagesDir = path.join(local, 'Packages');
  if (!isWithinRoot(packagesDir, home)) return [];
  let entries;
  try { entries = await readdir(packagesDir, { withFileTypes: true }); }
  catch (error) { if (error.code === 'ENOENT') return []; throw error; }
  const found = [];
  for (const entry of entries) {
    if (entry.name.toLowerCase() !== 'claude_pzs8sxrjxfjjc') continue;
    const heliumDir = path.join(packagesDir, entry.name, 'SystemAppData', 'Helium');
    const userDat = path.join(heliumDir, 'User.dat');
    try {
      await lstat(userDat);
      found.push(userDat);
      continue;
    } catch { /* check directory */ }
    try {
      await lstat(heliumDir);
      found.push(heliumDir);
    } catch { /* not present */ }
  }
  return [...new Set(found)];
}

export function isMsixResetSupported(msixPackage) {
  return Boolean(msixPackage?.installed && msixPackage?.resetSupported !== false);
}

export function formatMsixResetError(error) {
  const parts = [error?.stderr, error?.stdout, error?.message, typeof error === 'string' ? error : '']
    .map(part => (Buffer.isBuffer(part) ? part.toString('utf8') : String(part ?? '')))
    .filter(Boolean);
  const raw = parts.join('\n');
  if (
    /MSIX_RESET_UNSUPPORTED/i.test(raw)
    || /CommandNotFoundException/i.test(raw)
    || (/Reset-AppxPackage/i.test(raw) && /(not recognized|ObjectNotFound|cmdlet|无法将)/i.test(raw))
  ) {
    return '当前 Windows 版本不支持 Reset-AppxPackage（需 Windows 11 或 Windows 10 Build 20175+）';
  }
  if (/MSIX_PACKAGE_NOT_FOUND/i.test(raw) || /未检测到已安装的\s*Claude\s*MSIX\s*应用包/.test(raw)) {
    return '未检测到已安装的 Claude MSIX 应用包';
  }
  const cleanedLines = raw
    .replace(/^Command failed:[^\r\n]*/gim, '')
    .split(/\r?\n/)
    .map(line => line.trim())
    .filter(line => line && !/^(\+|At line:|所在位置|所在行|CategoryInfo|FullyQualifiedErrorId|~+)/i.test(line) && !line.includes('\uFFFD'));
  const summary = cleanedLines[0] || '';
  if (!summary) return 'PowerShell 执行 Reset-AppxPackage 失败';
  return summary.length > 200 ? `${summary.slice(0, 200)}…` : summary;
}

export async function detectWindowsMsixClaude({ platform = process.platform, run = exec } = {}) {
  if (platform !== 'win32') return { installed: false, packageFamilyName: null, packageFullName: null, resetSupported: false };
  const cmd = "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; $OutputEncoding = [System.Text.Encoding]::UTF8; $ErrorActionPreference = 'Stop'; $pkgs = @(Get-AppxPackage -Name Claude -ErrorAction SilentlyContinue | Where-Object { $_.PackageFamilyName -ieq 'Claude_pzs8sxrjxfjjc' }); $canReset = [bool](Get-Command Reset-AppxPackage -ErrorAction SilentlyContinue); ConvertTo-Json -Compress -InputObject @{ resetSupported = $canReset; packages = @($pkgs | ForEach-Object { @{ packageFamilyName = $_.PackageFamilyName; packageFullName = $_.PackageFullName; version = [string]$_.Version } }) }";
  try {
    const { stdout } = await run(winPowerShellExe(), ['-NoProfile', '-NonInteractive', '-Command', cmd], {
      windowsHide: true,
      timeout: 15000,
      maxBuffer: 256 * 1024,
    });
    const text = String(stdout ?? '').trim().replace(/^\uFEFF/, '');
    if (!text) return { installed: false, packageFamilyName: null, packageFullName: null, resetSupported: false };
    try {
      const parsed = JSON.parse(text);
      const hasResetFlag = Boolean(parsed && !Array.isArray(parsed) && typeof parsed === 'object' && typeof parsed.resetSupported === 'boolean');
      const resetSupported = hasResetFlag ? parsed.resetSupported : true;
      const list = Array.isArray(parsed)
        ? parsed
        : Array.isArray(parsed?.packages)
          ? parsed.packages
          : [parsed];
      const hit = list.find(item => typeof item?.packageFamilyName === 'string' && item.packageFamilyName.toLowerCase() === MSIX_CLAUDE_PACKAGE_FAMILY.toLowerCase());
      if (hit) {
        return {
          installed: true,
          packageFamilyName: hit.packageFamilyName,
          packageFullName: typeof hit.packageFullName === 'string' ? hit.packageFullName : null,
          version: typeof hit.version === 'string' ? hit.version : null,
          resetSupported,
        };
      }
      return { installed: false, packageFamilyName: null, packageFullName: null, resetSupported };
    } catch {
      if (text.toLowerCase().includes(MSIX_CLAUDE_PACKAGE_FAMILY.toLowerCase())) {
        return { installed: true, packageFamilyName: MSIX_CLAUDE_PACKAGE_FAMILY, packageFullName: null, resetSupported: true };
      }
      return { installed: false, packageFamilyName: null, packageFullName: null, resetSupported: false };
    }
  } catch {
    return { installed: false, packageFamilyName: null, packageFullName: null, resetSupported: false };
  }
}

export async function resetWindowsMsixClaude({ platform = process.platform, run = exec } = {}) {
  if (platform !== 'win32') throw new Error('MSIX 应用重置仅支持 Windows。');
  const cmd = "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; $OutputEncoding = [System.Text.Encoding]::UTF8; $ErrorActionPreference = 'Stop'; $pkgs = @(Get-AppxPackage -Name Claude | Where-Object { $_.PackageFamilyName -ieq 'Claude_pzs8sxrjxfjjc' }); if ($pkgs.Count -eq 0) { throw 'MSIX_PACKAGE_NOT_FOUND' }; if (-not (Get-Command Reset-AppxPackage -ErrorAction SilentlyContinue)) { throw 'MSIX_RESET_UNSUPPORTED' }; $pkgs | Reset-AppxPackage";
  try {
    await run(winPowerShellExe(), ['-NoProfile', '-NonInteractive', '-Command', cmd], {
      windowsHide: true,
      timeout: 60000,
      maxBuffer: 512 * 1024,
    });
  } catch (error) {
    throw new Error(formatMsixResetError(error));
  }
}

export function decodeWslOutput(stdout) {
  if (Buffer.isBuffer(stdout)) {
    const hasBom = stdout.length >= 2 && stdout[0] === 0xff && stdout[1] === 0xfe;
    const hasNull = stdout.includes(0);
    const decoded = hasBom || hasNull ? stdout.toString('utf16le') : stdout.toString('utf8');
    return decoded.replace(/^\uFEFF/, '').replace(/\0/g, '');
  }
  return String(stdout ?? '').replace(/^\uFEFF/, '').replace(/\0/g, '');
}

export async function listWslDistros({ platform = process.platform, run = exec } = {}) {
  if (platform !== 'win32') return [];
  try {
    const { stdout } = await run('wsl.exe', ['-l', '-q'], {
      windowsHide: true,
      encoding: 'buffer',
      timeout: 10000,
      maxBuffer: 1024 * 1024,
    });
    const text = decodeWslOutput(stdout);
    const seen = new Set();
    const distros = [];
    for (const rawLine of text.split(/\r?\n/)) {
      const name = rawLine.trim();
      if (!name || /[\r\n\0]/.test(name)) continue;
      if (/^docker-desktop/i.test(name)) continue;
      const key = name.toLowerCase();
      if (!seen.has(key)) {
        seen.add(key);
        distros.push(name);
      }
    }
    return distros;
  } catch {
    return [];
  }
}

export async function clearWslClaudeCode(distros, { platform = process.platform, run = exec } = {}) {
  if (platform !== 'win32' || !Array.isArray(distros) || !distros.length) {
    return { attempted: false, clearedDistros: [], failedDistros: [] };
  }
  const clearedDistros = [];
  const failedDistros = [];
  for (const rawDistro of distros) {
    const distro = typeof rawDistro === 'string' ? rawDistro.trim() : '';
    if (!distro || /[\r\n\0]/.test(distro) || /^docker-desktop/i.test(distro)) continue;
    try {
      await run('wsl.exe', ['-d', distro, '--', 'sh', '-c', 'rm -rf "$HOME/.claude" "$HOME/.claude.json"'], {
        windowsHide: true,
        timeout: 20000,
        maxBuffer: 256 * 1024,
      });
      clearedDistros.push(distro);
    } catch (error) {
      failedDistros.push({ distro, error: error?.message || String(error) });
    }
  }
  return { attempted: clearedDistros.length > 0 || failedDistros.length > 0, clearedDistros, failedDistros };
}

function isMsixPackagePath(targetPath) {
  return typeof targetPath === 'string' && /[\\/]packages[\\/]claude_pzs8sxrjxfjjc(?:[\\/]|$)/i.test(targetPath);
}

function escapePowerShellSingleQuoted(value) {
  return String(value ?? '').replace(/'/g, "''");
}

function escapePosixSingleQuoted(value) {
  return String(value ?? '').replace(/'/g, "'\\''");
}

const MSIX_MANUAL_RESET_SCRIPT = "if (Get-Command Reset-AppxPackage -ErrorAction SilentlyContinue) { Get-AppxPackage -Name Claude | Where-Object { $_.PackageFamilyName -ieq 'Claude_pzs8sxrjxfjjc' } | Reset-AppxPackage } else { Start-Process 'ms-settings:appsfeatures'; Write-Host '当前系统不支持 Reset-AppxPackage，已打开「应用和功能」，请找到 Claude → 高级选项 → 重置。' }";
const WSL_MANUAL_CLEANUP_SCRIPT = "wsl -l -q | ForEach-Object { $_.Trim([char]0, ' ', \"`r\", \"`n\") } | Where-Object { $_ -and $_ -notlike 'docker-desktop*' } | ForEach-Object { wsl -d $_ -- sh -c 'rm -rf \"$HOME/.claude\" \"$HOME/.claude.json\"' }";

export function buildManualReminders({
  platform = process.platform,
  skippedSymlinkEntries = [],
  heliumPaths = [],
  msixResetSucceeded = false,
  msixResetError = null,
  wslCleared = false,
  wslFailedDistros = [],
} = {}) {
  const reminders = [];

  for (const entry of skippedSymlinkEntries) {
    const linkPath = typeof entry === 'string' ? entry : entry.path;
    if (msixResetSucceeded && isMsixPackagePath(linkPath)) continue;
    const category = typeof entry === 'string' ? 'claudeDesktop' : (entry.category || 'claudeDesktop');
    const escapedPath = platform === 'win32' ? escapePowerShellSingleQuoted(linkPath) : escapePosixSingleQuoted(linkPath);
    reminders.push({
      id: `skipped-symlink:${linkPath}`,
      category,
      title: '已跳过符号链接/目录联接（NTFS Junction）',
      detail: '为防止误删跨目录重定向目标，未自动删除此链接。如确认是 MSIX 沙箱联接或历史残留，请手动检查并清理其真实目标目录，或在系统应用设置中重置/卸载 Claude。',
      path: linkPath,
      commandLabel: platform === 'win32' ? 'PowerShell 脚本（查看指向并仅移除联接）' : 'Shell 命令（查看指向并仅移除符号链接）',
      command: platform === 'win32'
        ? `Get-Item -LiteralPath '${escapedPath}' | Select-Object FullName, LinkType, Target; # 确认无误后执行: (Get-Item -LiteralPath '${escapedPath}').Delete()`
        : `ls -la '${escapedPath}' # 确认无误后执行: rm '${escapedPath}'`,
    });
  }

  if (!msixResetSucceeded) {
    for (const heliumPath of heliumPaths) {
      reminders.push({
        id: `msix-helium:${heliumPath}`,
        category: 'claudeDesktop',
        title: 'MSIX 虚拟化注册表配置单元（Helium）',
        detail: msixResetError
          ? `自动重置 MSIX 应用沙箱失败（${msixResetError}），已回退为手动提示。请打开「Windows 设置 → 应用 → 已安装的应用 → Claude → 高级选项」执行「重置」或卸载重装。`
          : 'Microsoft Store 版 Claude 的虚拟注册表通常由系统锁定，无法直接删除。若需彻底消除封号残留，建议在「Windows 设置 → 应用 → 已安装的应用 → Claude → 高级选项」中执行「重置」或卸载重装。',
        path: heliumPath,
        commandLabel: 'PowerShell 脚本（重置或打开应用设置）',
        command: MSIX_MANUAL_RESET_SCRIPT,
      });
    }
    if (msixResetError && heliumPaths.length === 0) {
      reminders.push({
        id: 'msix-reset-fallback',
        category: 'claudeDesktop',
        title: 'MSIX 应用沙箱自动重置未成功（已回退为手动提示）',
        detail: `执行 Reset-AppxPackage 失败或当前系统版本不支持（${msixResetError}）。请打开「Windows 设置 → 应用 → 已安装的应用 → Claude → 高级选项」中执行「重置」或卸载重装。`,
        commandLabel: 'PowerShell 脚本（重置或打开应用设置）',
        command: MSIX_MANUAL_RESET_SCRIPT,
      });
    }
  }

  if (platform === 'win32' && (!wslCleared || wslFailedDistros.length > 0)) {
    const failedSummary = wslFailedDistros.length
      ? `（以下发行版清理失败：${wslFailedDistros.map(item => `${item.distro}: ${item.error}`).join('；')}）`
      : '';
    reminders.push({
      id: 'wsl-claude-data',
      category: 'claudeCode',
      title: 'WSL Linux 子系统中的 Claude Code 目录',
      detail: wslFailedDistros.length
        ? `部分 WSL 发行版中的 Claude Code 目录未能自动删除${failedSummary}。请进入对应发行版手动删除 ~/.claude 与 ~/.claude.json。`
        : 'Windows 侧清理不会自动访问 WSL 发行版内部文件系统。如曾在 WSL 中使用 Claude Code，请进入对应发行版手动删除 ~/.claude 与 ~/.claude.json。',
      path: '\\\\wsl$\\<发行版>\\home\\<用户名>\\.claude 和 ~/.claude.json',
      commandLabel: 'PowerShell 脚本（清理所有 WSL 发行版）',
      command: WSL_MANUAL_CLEANUP_SCRIPT,
    });
  }

  reminders.push({
    id: 'portable-browsers-google-sso',
    category: 'browser',
    title: '便携版 / IDE 内置浏览器与 Google SSO 登录态',
    detail: '自定义目录的便携浏览器、Cursor/VS Code 内置浏览器及 Safari 等未纳入自动扫描；此外清理不会退出本机浏览器中的 Google 账号（accounts.google.com），切号前请先退出旧 Google 账号或改用全新受管浏览器配置。',
  });

  reminders.push({
    id: 'non-local-ban-factors',
    category: 'environment',
    title: '非本地存储与硬件级风控关联因素',
    detail: '清理本地文件无法消除服务端与硬件关联信号，切号前请一并核查：出口 IP / ASN（避免复用已封号节点）、Stripe 支付卡与账单指纹、系统/硬件标识（如 Windows MachineGuid 与 GPU 硬件指纹），并确保系统时区与出口地区一致。',
  });

  return reminders;
}

function planSignature(plan) {
  const scope = normalizeResetScope(plan.scope);
  return JSON.stringify({
    scope,
    paths: plan.paths,
    browserSqlTargets: (plan.browserSqlTargets || []).map(item => ({ kind: item.kind, dbPath: item.dbPath })),
    credentials: (plan.credentials || []).map(item => ({ store: item.store, target: item.target })),
    registryKeys: (plan.registryKeys || []).map(item => ({ keyPath: item.keyPath, category: item.category })),
    msixSelected: Boolean(scope.resetMsixApp && isMsixResetSupported(plan.msixPackage)),
    wslDistros: scope.wslClaudeCode && Array.isArray(plan.wslDistros) ? plan.wslDistros : [],
  });
}

function buildSummaryLines(paths, browserSqlTargets, credentials, registryKeys = [], { msixPackage = null, wslDistros = [] } = {}) {
  const lines = [...paths];
  for (const item of browserSqlTargets) {
    lines.push(`[浏览器站点数据] ${item.browserName} (${item.profileName}): ${item.dbPath}`);
  }
  for (const cred of credentials) {
    lines.push(`[系统凭据] ${cred.target}`);
  }
  for (const reg of registryKeys) {
    lines.push(`[注册表协议项] ${reg.keyPath}`);
  }
  if (msixPackage?.installed) {
    lines.push(`[MSIX 应用重置] ${msixPackage.packageFamilyName || MSIX_CLAUDE_PACKAGE_FAMILY} (Reset-AppxPackage)`);
  }
  for (const distro of wslDistros) {
    lines.push(`[WSL Claude Code] ${distro}: ~/.claude, ~/.claude.json`);
  }
  return lines;
}

export function createClaudeReset({
  platform = process.platform,
  home = homedir(),
  env = process.env,
  stateDir = '',
  run = exec,
  running = () => isClaudeRunning({ platform, run }),
  claudeCodeRunning = () => isClaudeCodeRunning({ platform, run }),
  browserRunning = () => isManagedBrowserRunning({ stateDir }),
  runningBrowsers = browsers => detectRunningBrowsers(browsers, { platform, run }),
  scanBrowsers = () => scanBrowserClaudeData({ platform, home, env }),
  listCredentials = () => listSystemCredentials({ platform, run }),
  deleteCredential = entry => deleteSystemCredential(entry, { platform, run }),
  listRegistryKeys = () => listWindowsRegistryKeys({ platform, run }),
  deleteRegistryKey = entry => deleteWindowsRegistryKey(entry, { platform, run }),
  detectMsix = () => detectWindowsMsixClaude({ platform, run }),
  resetMsix = () => resetWindowsMsixClaude({ platform, run }),
  listWsl = () => listWslDistros({ platform, run }),
  clearWsl = distros => clearWslClaudeCode(distros, { platform, run }),
  clearBrowserSql = target => clearBrowserSqlTarget(target),
  trash,
} = {}) {
  let pending = false;

  const filterExisting = async (candidates, skippedMap, category) => {
    const existing = [];
    for (const candidate of candidates) {
      const result = await inspectPath(candidate, rootForTarget(candidate, home, stateDir), { allowSkipSymlink: true });
      if (result.skippedSymlink && !skippedMap.has(result.skippedSymlink)) {
        skippedMap.set(result.skippedSymlink, category);
      } else if (result.exists) {
        existing.push(candidate);
      }
    }
    return existing;
  };

  const preview = async rawScope => {
    const scope = normalizeResetScope(rawScope);
    const groups = await claudeDataPathGroups({ platform, home, env, stateDir });
    const skippedMap = new Map();

    const desktopPaths = await filterExisting(groups.claudeDesktop, skippedMap, 'claudeDesktop');
    const codePaths = await filterExisting(groups.claudeCode, skippedMap, 'claudeCode');
    const managedBrowserPaths = await filterExisting(groups.browser, skippedMap, 'browser');
    const browserScan = await scanBrowsers();
    const browserPaths = [...new Set([...managedBrowserPaths, ...browserScan.browserPaths])];
    const lockedBrowsers = browserScan.lockedBrowsers || [];
    const heliumPaths = await detectWindowsHeliumPaths({ platform, home, env });
    const msixPackage = await detectMsix();
    const wslDistros = await listWsl();

    const allCredentials = await listCredentials();
    const desktopCredentials = allCredentials.filter(c => c.category === 'claudeDesktop');
    const codeCredentials = allCredentials.filter(c => c.category !== 'claudeDesktop');
    const allRegistryKeys = await listRegistryKeys();
    const desktopRegistryKeys = allRegistryKeys.filter(k => k.category === 'claudeDesktop');

    const claudeActive = await running();
    const codeActive = await claudeCodeRunning();
    const managedActive = await browserRunning();
    const activeBrowsers = await runningBrowsers(browserScan.affectedBrowsers);
    const blockedBrowserNames = [...new Set([
      ...activeBrowsers,
      ...lockedBrowsers.map(item => item.browserName),
    ])];

    const categories = {
      browser: {
        paths: browserPaths,
        browserSqlTargets: browserScan.browserSqlTargets,
        affectedBrowsers: browserScan.affectedBrowsers,
        credentials: [],
        registryKeys: [],
        items: [
          ...lockedBrowsers.map(item => ({
            kind: 'browser-sql',
            label: `${item.browserName} (${item.profileName}) — 数据库被占用，请关闭浏览器后重新扫描`,
            detail: item.dbPath,
          })),
          ...browserScan.browserSqlTargets.map(item => ({
            kind: 'browser-sql',
            label: `${item.browserName} (${item.profileName}) — Claude/Anthropic/Stripe/风控站点 Cookie/存储`,
            detail: item.dbPath,
          })),
          ...browserPaths.map(p => ({ kind: 'path', label: p, detail: p })),
        ],
        runningProcesses: [
          ...(managedActive ? ['EnvGuardCC 受管浏览器'] : []),
          ...blockedBrowserNames,
        ],
      },
      claudeDesktop: {
        paths: desktopPaths,
        browserSqlTargets: [],
        affectedBrowsers: [],
        credentials: desktopCredentials,
        registryKeys: desktopRegistryKeys,
        items: [
          ...desktopPaths.map(p => ({ kind: 'path', label: p, detail: p })),
          ...desktopCredentials.map(c => ({ kind: 'credential', label: `系统凭据：${c.target}`, detail: c.target })),
          ...desktopRegistryKeys.map(r => ({ kind: 'registry', label: `注册表协议项：${r.keyPath}`, detail: r.keyPath })),
        ],
        runningProcesses: claudeActive ? ['Claude 桌面客户端'] : [],
      },
      claudeCode: {
        paths: codePaths,
        browserSqlTargets: [],
        affectedBrowsers: [],
        credentials: codeCredentials,
        registryKeys: [],
        items: [
          ...codePaths.map(p => ({ kind: 'path', label: p, detail: p })),
          ...codeCredentials.map(c => ({ kind: 'credential', label: `系统凭据：${c.target}`, detail: c.target })),
        ],
        runningProcesses: codeActive ? ['Claude Code'] : [],
      },
    };

    const paths = [
      ...(scope.claudeDesktop ? desktopPaths : []),
      ...(scope.claudeCode ? codePaths : []),
      ...(scope.browser ? browserPaths : []),
    ];
    const browserSqlTargets = scope.browser ? browserScan.browserSqlTargets : [];
    const affectedBrowsers = scope.browser ? browserScan.affectedBrowsers : [];
    const credentials = [
      ...(scope.claudeDesktop ? desktopCredentials : []),
      ...(scope.claudeCode ? codeCredentials : []),
    ];
    const registryKeys = scope.claudeDesktop ? desktopRegistryKeys : [];
    const msixResetAvailable = isMsixResetSupported(msixPackage);
    const msixResetSelected = scope.resetMsixApp && msixResetAvailable;
    const selectedWslDistros = scope.wslClaudeCode ? wslDistros : [];

    const selectedClaudeRunning = (scope.claudeDesktop || msixResetSelected) && claudeActive;
    const selectedCodeRunning = scope.claudeCode && codeActive;
    const selectedManagedRunning = scope.browser && managedActive;
    const selectedActiveBrowsers = scope.browser ? blockedBrowserNames : [];

    const skippedSymlinkEntries = [...skippedMap.entries()].map(([linkPath, category]) => ({ path: linkPath, category }));
    const manualReminders = buildManualReminders({ platform, skippedSymlinkEntries, heliumPaths });
    const summaryLines = buildSummaryLines(paths, browserSqlTargets, credentials, registryKeys, {
      msixPackage: msixResetSelected ? msixPackage : null,
      wslDistros: selectedWslDistros,
    });
    return {
      scope,
      categories,
      skippedSymlinks: [...skippedMap.keys()],
      skippedSymlinkEntries,
      heliumPaths,
      msixPackage,
      msixResetAvailable,
      wslDistros,
      manualReminders,
      paths,
      browserSqlTargets,
      credentials,
      registryKeys,
      affectedBrowsers,
      summaryLines,
      hasTargets: summaryLines.length > 0,
      running: selectedClaudeRunning || selectedCodeRunning || selectedManagedRunning || selectedActiveBrowsers.length > 0,
      claudeRunning: selectedClaudeRunning,
      claudeCodeRunning: selectedCodeRunning,
      browserRunning: selectedManagedRunning,
      runningBrowsers: selectedActiveBrowsers,
      platform,
    };
  };

  const describeRunningTargets = plan => [
    plan.claudeRunning ? 'Claude 桌面客户端' : null,
    plan.claudeCodeRunning ? 'Claude Code' : null,
    plan.browserRunning ? '受管浏览器' : null,
    ...(plan.runningBrowsers || []),
  ].filter(Boolean).join('、');

  return {
    preview,
    async reset(expectedPlanOrPaths) {
      if (pending) throw new Error('正在执行完全清理，请勿重复操作。');
      pending = true;
      const cleared = [];
      try {
        const scope = Array.isArray(expectedPlanOrPaths) ? DEFAULT_RESET_SCOPE : normalizeResetScope(expectedPlanOrPaths?.scope);
        const plan = await preview(scope);
        if (plan.running) {
          throw new Error(`请先退出${describeRunningTargets(plan) || 'Claude 及其后台任务'}，再继续清理。`);
        }
        const expectedPaths = Array.isArray(expectedPlanOrPaths) ? expectedPlanOrPaths : expectedPlanOrPaths?.paths;
        const expectedSig = Array.isArray(expectedPlanOrPaths)
          ? null
          : planSignature({
            scope,
            paths: expectedPlanOrPaths?.paths || [],
            browserSqlTargets: expectedPlanOrPaths?.browserSqlTargets || [],
            credentials: expectedPlanOrPaths?.credentials || [],
            registryKeys: expectedPlanOrPaths?.registryKeys || [],
            msixPackage: expectedPlanOrPaths?.msixPackage,
            wslDistros: expectedPlanOrPaths?.wslDistros,
          });
        if (!Array.isArray(expectedPaths) || JSON.stringify(plan.paths) !== JSON.stringify(expectedPaths) || (expectedSig && expectedSig !== planSignature(plan))) {
          throw new Error('待清理数据已变化，请重新预览并确认。');
        }
        if (plan.paths.length && typeof trash !== 'function') throw new Error('系统废纸篓服务不可用，未清理任何数据。');

        const msixSelected = scope.resetMsixApp && isMsixResetSupported(plan.msixPackage);
        const ensureNotRestarted = async () => {
          const restarted = ((scope.claudeDesktop || msixSelected) && await running())
            || (scope.claudeCode && await claudeCodeRunning())
            || (scope.browser && (await browserRunning() || (await runningBrowsers(plan.affectedBrowsers)).length > 0));
          if (restarted) {
            throw new Error('检测到 Claude、Claude Code 或相关浏览器再次启动，已停止后续清理。');
          }
        };

        for (const target of plan.paths) {
          await ensureNotRestarted();
          if (!(await inspectPath(target, rootForTarget(target, home, stateDir))).exists) continue;
          await trash(target);
          cleared.push(target);
        }
        for (const sqlTarget of plan.browserSqlTargets) {
          await ensureNotRestarted();
          if (!(await inspectPath(sqlTarget.dbPath, home)).exists) continue;
          await clearBrowserSql(sqlTarget);
          cleared.push(`[浏览器站点数据] ${sqlTarget.browserName} (${sqlTarget.profileName})`);
        }
        for (const cred of plan.credentials) {
          await ensureNotRestarted();
          await deleteCredential(cred);
          cleared.push(`[系统凭据] ${cred.target}`);
        }
        for (const reg of plan.registryKeys) {
          await ensureNotRestarted();
          await deleteRegistryKey(reg);
          cleared.push(`[注册表协议项] ${reg.keyPath}`);
        }

        // Verify local file/SQL/credential/registry targets are gone before running Reset-AppxPackage,
        // because Reset-AppxPackage recreates empty skeleton directories under Packages/<PFN>.
        const remaining = await preview({ ...scope, resetMsixApp: false, wslClaudeCode: false });
        if (remaining.running || remaining.hasTargets) {
          throw new Error('清理目标被重新创建或仍存在残留，请退出 Claude、Claude Code 及相关浏览器后重试。');
        }

        let msixReset = { attempted: false, succeeded: false, error: null };
        if (msixSelected) {
          await ensureNotRestarted();
          try {
            await resetMsix();
            msixReset = { attempted: true, succeeded: true, error: null };
            cleared.push(`[MSIX 应用重置] ${plan.msixPackage.packageFamilyName || MSIX_CLAUDE_PACKAGE_FAMILY}`);
          } catch (error) {
            msixReset = { attempted: true, succeeded: false, error: error?.message || String(error) };
          }
        }

        let wslReset = { attempted: false, clearedDistros: [], failedDistros: [] };
        if (scope.wslClaudeCode && plan.wslDistros.length > 0) {
          wslReset = { attempted: true, ...(await clearWsl(plan.wslDistros)) };
          for (const distro of wslReset.clearedDistros) {
            cleared.push(`[WSL Claude Code] ${distro}`);
          }
        }

        const manualReminders = buildManualReminders({
          platform,
          skippedSymlinkEntries: remaining.skippedSymlinkEntries,
          heliumPaths: remaining.heliumPaths,
          msixResetSucceeded: msixReset.succeeded,
          msixResetError: msixReset.error,
          wslCleared: Boolean(wslReset.attempted && wslReset.failedDistros.length === 0),
          wslFailedDistros: wslReset.failedDistros,
        });

        const preResetExitSnapshot = stateDir
          ? await recordPreResetExitSnapshot(stateDir).catch(() => null)
          : null;

        return { cleared, complete: true, manualReminders, msixReset, wslReset, preResetExitSnapshot };
      } catch (error) {
        error.cleared = cleared;
        throw error;
      } finally { pending = false; }
    },
  };
}
