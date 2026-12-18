import { randomUUID } from "node:crypto";
import { mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import { isIP } from "node:net";
import path from "node:path";

export const DEFAULT_PROFILE_ID = "default";
export const COMMON_WINDOW_SIZES = Object.freeze([
  Object.freeze({ width: 1280, height: 800 }),
  Object.freeze({ width: 1366, height: 768 }),
  Object.freeze({ width: 1440, height: 900 }),
  Object.freeze({ width: 1536, height: 864 }),
  Object.freeze({ width: 1600, height: 900 }),
  Object.freeze({ width: 1920, height: 1080 }),
]);

const STORE_FILE = "account-profiles.json";
const ALLOWED_PROXY_PROTOCOLS = new Set(["http:", "https:", "socks5:", "socks5h:"]);
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);
const operations = new Map();
const serialize = (stateDir, action) => {
  const key = path.resolve(stateDir);
  const next = (operations.get(key) ?? Promise.resolve()).catch(() => {}).then(action);
  operations.set(key, next);
  void next.finally(() => { if (operations.get(key) === next) operations.delete(key); }).catch(() => {});
  return next;
};

export function validateProfileProxyUrl(raw) {
  if (raw === null || raw === undefined || raw === "") return null;
  if (typeof raw !== "string") throw new Error("专属代理地址必须是字符串。");
  const trimmed = raw.trim();
  if (!trimmed) return null;
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error("专属代理地址格式无效，请使用如 http://127.0.0.1:7890 或 socks5://127.0.0.1:7891。");
  }
  if (!ALLOWED_PROXY_PROTOCOLS.has(parsed.protocol)) {
    throw new Error("专属代理仅支持 http、https、socks5 或 socks5h 协议。");
  }
  if (!LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase())) {
    throw new Error("为避免凭据泄露，专属代理仅支持本机回环地址（127.0.0.1 / localhost）。");
  }
  const port = Number(parsed.port);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error("专属代理地址必须包含有效端口号（1–65535）。");
  }
  if (parsed.username || parsed.password) {
    throw new Error("受管浏览器暂不支持带认证的专属代理，请使用无认证的本机回环端口。");
  }
  const protocol = parsed.protocol === "socks5h:" ? "socks5:" : parsed.protocol;
  return `${protocol}//${parsed.hostname}:${port}`;
}

export function validateWindowSize(raw) {
  if (raw === null || raw === undefined) return null;
  if (typeof raw !== "object" || Array.isArray(raw)) return null;
  const width = Math.trunc(Number(raw.width));
  const height = Math.trunc(Number(raw.height));
  if (!Number.isInteger(width) || !Number.isInteger(height)) return null;
  if (width < 800 || width > 3840 || height < 600 || height > 2160) return null;
  return { width, height };
}

export function pickRandomWindowSize(exclude = null) {
  const candidates = exclude
    ? COMMON_WINDOW_SIZES.filter((item) => item.width !== exclude.width || item.height !== exclude.height)
    : COMMON_WINDOW_SIZES;
  const pool = candidates.length ? candidates : COMMON_WINDOW_SIZES;
  return { ...pool[Math.floor(Math.random() * pool.length)] };
}

export function validateBoundExitIp(raw) {
  if (raw === null || raw === undefined || raw === "") return null;
  if (typeof raw !== "string") throw new Error("绑定出口 IP 必须是字符串。");
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (isIP(trimmed) === 0) {
    throw new Error("绑定出口 IP 格式无效，请输入合法的 IPv4 或 IPv6 地址（留空表示不限制）。");
  }
  return trimmed.toLowerCase();
}

function cleanBoundExitLabel(raw) {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim().replace(/\s+/g, " ");
  return trimmed ? trimmed.slice(0, 96) : null;
}

export function assertProfileExitIpMatch(profile, actualIp) {
  const expected = typeof profile?.boundExitIp === "string" ? profile.boundExitIp.trim().toLowerCase() : "";
  if (!expected) return { ok: true, enforced: false };
  const actual = typeof actualIp === "string" ? actualIp.trim().toLowerCase() : "";
  const label = profile?.name || profile?.id || "当前配置";
  if (!actual) {
    throw new Error(`账号「${label}」已绑定出口 IP ${profile.boundExitIp}，但未能检测到当前实际出口 IP，已阻止使用。请检查代理软件是否正常运行。`);
  }
  if (actual !== expected) {
    throw new Error(`账号「${label}」已绑定出口 IP ${profile.boundExitIp}，但当前实测出口为 ${actualIp.trim()}，已阻止使用。请先在代理软件切回对应节点后再重试。`);
  }
  return { ok: true, enforced: true, ip: actualIp.trim() };
}

function cleanName(raw, fallback = "未命名配置") {
  if (typeof raw !== "string") return fallback;
  const trimmed = raw.trim().replace(/\s+/g, " ");
  if (!trimmed) return fallback;
  return trimmed.slice(0, 48);
}

function cleanClashField(raw) {
  if (raw === null || raw === undefined || raw === "") return null;
  if (typeof raw !== "string") return null;
  const trimmed = raw.replace(/[\r\n\t]+/g, " ").trim();
  if (!trimmed) return null;
  return trimmed.slice(0, 128);
}

function profileDirs(stateDir, id) {
  if (id === DEFAULT_PROFILE_ID) {
    return {
      browserProfileDir: path.join(stateDir, "protected-web"),
      claudeConfigDir: path.join(stateDir, "profiles", DEFAULT_PROFILE_ID, "claude-config"),
    };
  }
  return {
    browserProfileDir: path.join(stateDir, "profiles", id, "browser"),
    claudeConfigDir: path.join(stateDir, "profiles", id, "claude-config"),
  };
}

function parseStoredProxyUrl(raw) {
  if (!raw) return { proxyUrl: null, invalidProxyUrl: null, proxyError: null };
  try {
    return { proxyUrl: validateProfileProxyUrl(raw), invalidProxyUrl: null, proxyError: null };
  } catch (error) {
    return {
      proxyUrl: null,
      invalidProxyUrl: String(raw),
      proxyError: error?.message || "账号配置代理地址无效，请重新配置。",
    };
  }
}

function buildDefaultProfile(stateDir, existing = null) {
  const dirs = profileDirs(stateDir, DEFAULT_PROFILE_ID);
  const now = new Date().toISOString();
  let boundExitIp = null;
  try {
    boundExitIp = validateBoundExitIp(existing?.boundExitIp);
  } catch {
    boundExitIp = null;
  }
  const { proxyUrl, invalidProxyUrl, proxyError } = parseStoredProxyUrl(existing?.proxyUrl);
  const clashGroup = cleanClashField(existing?.clashGroup);
  const clashNode = clashGroup ? cleanClashField(existing?.clashNode) : null;
  return {
    id: DEFAULT_PROFILE_ID,
    name: cleanName(existing?.name, "默认配置"),
    builtin: true,
    proxyUrl,
    ...(proxyError ? { invalidProxyUrl, proxyError } : {}),
    clashGroup: clashNode ? clashGroup : null,
    clashNode,
    boundExitIp,
    boundExitLabel: boundExitIp ? cleanBoundExitLabel(existing?.boundExitLabel) : null,
    windowSize: validateWindowSize(existing?.windowSize),
    browserProfileDir: dirs.browserProfileDir,
    claudeConfigDir: dirs.claudeConfigDir,
    createdAt: typeof existing?.createdAt === "string" ? existing.createdAt : now,
    updatedAt: typeof existing?.updatedAt === "string" ? existing.updatedAt : now,
  };
}

function normalizeStoredProfile(stateDir, item) {
  if (!item || typeof item !== "object") return null;
  const id = typeof item.id === "string" && /^[a-z0-9][a-z0-9_-]{0,47}$/i.test(item.id.trim())
    ? item.id.trim()
    : null;
  if (!id) return null;
  if (id === DEFAULT_PROFILE_ID) return buildDefaultProfile(stateDir, item);
  const dirs = profileDirs(stateDir, id);
  const { proxyUrl, invalidProxyUrl, proxyError } = parseStoredProxyUrl(item.proxyUrl);
  let boundExitIp = null;
  try {
    boundExitIp = validateBoundExitIp(item.boundExitIp);
  } catch {
    boundExitIp = null;
  }
  const now = new Date().toISOString();
  const clashGroup = cleanClashField(item.clashGroup);
  const clashNode = clashGroup ? cleanClashField(item.clashNode) : null;
  return {
    id,
    name: cleanName(item.name, id),
    builtin: false,
    proxyUrl,
    ...(proxyError ? { invalidProxyUrl, proxyError } : {}),
    clashGroup: clashNode ? clashGroup : null,
    clashNode,
    boundExitIp,
    boundExitLabel: boundExitIp ? cleanBoundExitLabel(item.boundExitLabel) : null,
    windowSize: validateWindowSize(item.windowSize),
    browserProfileDir: dirs.browserProfileDir,
    claudeConfigDir: dirs.claudeConfigDir,
    createdAt: typeof item.createdAt === "string" ? item.createdAt : now,
    updatedAt: typeof item.updatedAt === "string" ? item.updatedAt : now,
  };
}

async function saveStore(stateDir, store) {
  const file = path.join(stateDir, STORE_FILE);
  const tmp = `${file}.${randomUUID()}.tmp`;
  await mkdir(stateDir, { recursive: true });
  const serializable = {
    version: 1,
    activeId: store.activeId,
    profiles: store.profiles.map(({ id, name, builtin, proxyUrl, invalidProxyUrl, clashGroup, clashNode, boundExitIp, boundExitLabel, windowSize, createdAt, updatedAt }) => ({
      id,
      name,
      builtin: Boolean(builtin),
      proxyUrl: proxyUrl ?? invalidProxyUrl ?? null,
      clashGroup: clashNode ? (clashGroup ?? null) : null,
      clashNode: clashGroup ? (clashNode ?? null) : null,
      boundExitIp: boundExitIp ?? null,
      boundExitLabel: boundExitIp ? (boundExitLabel ?? null) : null,
      windowSize: windowSize ?? null,
      createdAt,
      updatedAt,
    })),
  };
  try {
    await writeFile(tmp, JSON.stringify(serializable, null, 2), { mode: 0o600 });
    await rename(tmp, file);
  } finally {
    await rm(tmp, { force: true }).catch(() => {});
  }
  return store;
}

async function loadAccountProfilesUnlocked(stateDir) {
  let raw = null;
  let existed = true;
  try {
    raw = JSON.parse(await readFile(path.join(stateDir, STORE_FILE), "utf8"));
  } catch (error) {
    if (error?.code !== "ENOENT") {
      throw Object.assign(
        new Error("读取账号配置列表失败（可能已损坏或无权限），为避免丢失代理或出口绑定配置，已中止默认覆盖。", { cause: error }),
        error instanceof SyntaxError ? { code: "ACCOUNT_PROFILES_CORRUPTED" } : {},
      );
    }
    existed = false;
    raw = null;
  }
  if (existed && (!raw || typeof raw !== "object" || Array.isArray(raw) || !Array.isArray(raw.profiles))) {
    throw Object.assign(
      new Error("账号配置列表文件结构无效，为避免丢失代理或出口绑定配置，已中止默认覆盖。"),
      { code: "ACCOUNT_PROFILES_CORRUPTED" },
    );
  }
  const seen = new Set();
  const profiles = [];
  let defaultItem = null;
  for (const item of Array.isArray(raw?.profiles) ? raw.profiles : []) {
    const normalized = normalizeStoredProfile(stateDir, item);
    if (!normalized || seen.has(normalized.id)) continue;
    seen.add(normalized.id);
    if (normalized.id === DEFAULT_PROFILE_ID) defaultItem = normalized;
    else profiles.push(normalized);
  }
  profiles.unshift(defaultItem ?? buildDefaultProfile(stateDir));
  const activeId = profiles.some((p) => p.id === raw?.activeId) ? raw.activeId : DEFAULT_PROFILE_ID;
  return { activeId, profiles };
}

export async function loadAccountProfiles(stateDir) {
  await operations.get(path.resolve(stateDir))?.catch(() => {});
  return loadAccountProfilesUnlocked(stateDir);
}

export async function getActiveProfile(stateDir) {
  const store = await loadAccountProfiles(stateDir);
  return store.profiles.find((p) => p.id === store.activeId) ?? store.profiles[0];
}

async function createAccountProfileUnlocked(stateDir, { name, proxyUrl = null, clashGroup = null, clashNode = null, boundExitIp = null, boundExitLabel = null, windowSize = null } = {}) {
  const store = await loadAccountProfilesUnlocked(stateDir);
  if (store.profiles.length >= 20) throw new Error("最多支持创建 20 个账号配置。");
  const validatedName = cleanName(name, "");
  if (!validatedName) throw new Error("请输入账号配置名称。");
  const validatedProxy = validateProfileProxyUrl(proxyUrl);
  const cleanedGroup = cleanClashField(clashGroup);
  const cleanedNode = cleanedGroup ? cleanClashField(clashNode) : null;
  const validatedBoundIp = validateBoundExitIp(boundExitIp);
  const validatedBoundLabel = validatedBoundIp ? cleanBoundExitLabel(boundExitLabel) : null;
  const validatedSize = validateWindowSize(windowSize);
  const id = `profile-${randomUUID().slice(0, 8)}`;
  const dirs = profileDirs(stateDir, id);
  const now = new Date().toISOString();
  const created = {
    id,
    name: validatedName,
    builtin: false,
    proxyUrl: validatedProxy,
    clashGroup: cleanedNode ? cleanedGroup : null,
    clashNode: cleanedNode,
    boundExitIp: validatedBoundIp,
    boundExitLabel: validatedBoundLabel,
    windowSize: validatedSize,
    browserProfileDir: dirs.browserProfileDir,
    claudeConfigDir: dirs.claudeConfigDir,
    createdAt: now,
    updatedAt: now,
  };
  await mkdir(created.browserProfileDir, { recursive: true });
  await mkdir(created.claudeConfigDir, { recursive: true });
  store.profiles.push(created);
  await saveStore(stateDir, store);
  return { ...store, created };
}

export function createAccountProfile(stateDir, options = {}) {
  return serialize(stateDir, () => createAccountProfileUnlocked(stateDir, options));
}

export function updateAccountProfile(stateDir, id, patch = {}) {
  return serialize(stateDir, async () => {
    const store = await loadAccountProfilesUnlocked(stateDir);
    const target = store.profiles.find((p) => p.id === id);
    if (!target) throw new Error("未找到指定的账号配置。");
    if (patch.name !== undefined) {
      const nextName = cleanName(patch.name, "");
      if (!nextName) throw new Error("配置名称不能为空。");
      target.name = nextName;
    }
    if (patch.proxyUrl !== undefined) {
      target.proxyUrl = validateProfileProxyUrl(patch.proxyUrl);
      delete target.invalidProxyUrl;
      delete target.proxyError;
    }
    if (patch.clashGroup !== undefined || patch.clashNode !== undefined) {
      const nextGroup = patch.clashGroup !== undefined ? cleanClashField(patch.clashGroup) : cleanClashField(target.clashGroup);
      const rawNode = patch.clashNode !== undefined ? cleanClashField(patch.clashNode) : cleanClashField(target.clashNode);
      const nextNode = nextGroup ? rawNode : null;
      target.clashGroup = nextNode ? nextGroup : null;
      target.clashNode = nextNode;
    }
    if (patch.boundExitIp !== undefined) {
      const prevIp = target.boundExitIp ?? null;
      const nextIp = validateBoundExitIp(patch.boundExitIp);
      target.boundExitIp = nextIp;
      if (!nextIp) {
        target.boundExitLabel = null;
      } else if (patch.boundExitLabel !== undefined) {
        target.boundExitLabel = cleanBoundExitLabel(patch.boundExitLabel);
      } else if (nextIp !== prevIp) {
        target.boundExitLabel = null;
      }
    } else if (patch.boundExitLabel !== undefined) {
      target.boundExitLabel = target.boundExitIp ? cleanBoundExitLabel(patch.boundExitLabel) : null;
    }
    if (patch.windowSize !== undefined) {
      target.windowSize = validateWindowSize(patch.windowSize);
    }
    target.updatedAt = new Date().toISOString();
    await saveStore(stateDir, store);
    return { ...store, updated: target };
  });
}

async function switchAccountProfileUnlocked(stateDir, id) {
  const store = await loadAccountProfilesUnlocked(stateDir);
  const target = store.profiles.find((p) => p.id === id);
  if (!target) throw new Error("未找到指定的账号配置。");
  store.activeId = target.id;
  await saveStore(stateDir, store);
  return { ...store, active: target };
}

export function switchAccountProfile(stateDir, id) {
  return serialize(stateDir, () => switchAccountProfileUnlocked(stateDir, id));
}

export function deleteAccountProfile(stateDir, id) {
  if (id === DEFAULT_PROFILE_ID) return Promise.reject(new Error("默认配置不可删除。"));
  return serialize(stateDir, async () => {
    const store = await loadAccountProfilesUnlocked(stateDir);
    const index = store.profiles.findIndex((p) => p.id === id);
    if (index < 0) throw new Error("未找到指定的账号配置。");
    store.profiles.splice(index, 1);
    if (store.activeId === id) store.activeId = DEFAULT_PROFILE_ID;
    await saveStore(stateDir, store);
    await rm(path.join(stateDir, "profiles", id), { recursive: true, force: true }).catch(() => {});
    return store;
  });
}

export function rotateAccountProfile(stateDir, { baseName = "重置后配置" } = {}) {
  return serialize(stateDir, async () => {
    const store = await loadAccountProfilesUnlocked(stateDir);
    if (store.profiles.length >= 20) throw new Error("最多支持创建 20 个账号配置。");
    const current = store.profiles.find((p) => p.id === store.activeId) ?? store.profiles[0];
    const windowSize = pickRandomWindowSize(current?.windowSize ?? null);
    const stamp = new Date().toISOString().slice(5, 16).replace("T", " ");
    const validatedName = cleanName(`${baseName} (${stamp})`, "");
    const id = `profile-${randomUUID().slice(0, 8)}`;
    const dirs = profileDirs(stateDir, id);
    const now = new Date().toISOString();
    const created = {
      id,
      name: validatedName,
      builtin: false,
      proxyUrl: null,
      clashGroup: null,
      clashNode: null,
      boundExitIp: null,
      boundExitLabel: null,
      windowSize,
      browserProfileDir: dirs.browserProfileDir,
      claudeConfigDir: dirs.claudeConfigDir,
      createdAt: now,
      updatedAt: now,
    };
    await mkdir(created.browserProfileDir, { recursive: true });
    await mkdir(created.claudeConfigDir, { recursive: true });
    store.profiles.push(created);
    store.activeId = created.id;
    await saveStore(stateDir, store);
    return { ...store, active: created, rotated: created, windowSize };
  });
}

export function resolveProfileProxy(profile, fallbackProxy = null) {
  if (profile?.proxyError) {
    throw new Error(`账号配置代理无效（${profile.proxyError}），已拒绝回退系统路由，请先修复该配置。`);
  }
  if (profile?.proxyUrl) {
    const normalizedUrl = profile.proxyUrl.replace(/^socks5h:/i, "socks5:");
    return { url: new URL(normalizedUrl), source: "profile" };
  }
  return fallbackProxy;
}
