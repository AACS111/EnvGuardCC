import { readFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

let yamlParserPromise = null;
async function parseYamlObject(content) {
  if (!yamlParserPromise) {
    yamlParserPromise = import('yaml')
      .then((mod) => mod?.default?.parse ?? mod?.parse ?? null)
      .catch(() => null);
  }
  const parse = await yamlParserPromise;
  if (typeof parse === 'function') {
    return parse(content);
  }
  // Minimal fallback for top-level scalar keys when `yaml` package is unavailable.
  const result = {};
  for (const rawLine of String(content || '').split(/\r?\n/)) {
    const match = /^(external-controller|clash_external_controller|secret|clash_secret)\s*:\s*(.*)$/.exec(rawLine);
    if (!match) continue;
    const rawValue = match[2].trim();
    let value;
    if (rawValue.startsWith('"')) {
      const quoted = /^"((?:[^"\\]|\\.)*)"(?:\s*(?:#.*)?)?$/.exec(rawValue);
      value = quoted ? quoted[1].replace(/\\(.)/g, '$1') : rawValue;
    } else if (rawValue.startsWith("'")) {
      const quoted = /^'((?:[^']|'')*)'(?:\s*(?:#.*)?)?$/.exec(rawValue);
      value = quoted ? quoted[1].replace(/''/g, "'") : rawValue;
    } else {
      value = rawValue.replace(/\s+#.*$/, '').trim();
    }
    result[match[1]] = value;
  }
  return result;
}

const FALLBACK_CONTROLLER_PORTS = [9090, 9097, 9091];
const CONTROL_TIMEOUT_MS = 1800;

function normalizeLoopbackController(raw) {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  let candidate = trimmed;
  if (!/^https?:\/\//i.test(candidate)) {
    candidate = candidate.startsWith(':')
      ? `http://127.0.0.1${candidate}`
      : `http://${candidate}`;
  }
  let url;
  try {
    url = new URL(candidate);
  } catch {
    return null;
  }
  if (!['http:', 'https:'].includes(url.protocol)) return null;
  const host = url.hostname.toLowerCase();
  if (host === '0.0.0.0' || host === 'localhost') {
    url.hostname = '127.0.0.1';
  } else if (host !== '127.0.0.1' && host !== '[::1]' && host !== '::1') {
    return null;
  }
  url.pathname = '/';
  url.search = '';
  url.hash = '';
  url.username = '';
  url.password = '';
  return url.origin;
}

function candidateConfigPaths(env = process.env, platform = process.platform, homeDir = os.homedir()) {
  const paths = [];
  if (platform === 'win32') {
    const appData = env.APPDATA || path.join(homeDir, 'AppData', 'Roaming');
    const localAppData = env.LOCALAPPDATA || path.join(homeDir, 'AppData', 'Local');
    paths.push(
      path.join(appData, 'io.github.clash-verge-rev.clash-verge-rev', 'clash-verge.yaml'),
      path.join(appData, 'io.github.clash-verge-rev.clash-verge-rev', 'verge.yaml'),
      path.join(appData, 'clash-verge', 'clash-verge.yaml'),
      path.join(appData, 'FlClash', 'config.yaml'),
      path.join(localAppData, 'FlClash', 'config.yaml'),
      path.join(homeDir, '.config', 'clash', 'config.yaml'),
      path.join(homeDir, '.config', 'mihomo', 'config.yaml'),
    );
  } else if (platform === 'darwin') {
    paths.push(
      path.join(homeDir, 'Library', 'Application Support', 'io.github.clash-verge-rev.clash-verge-rev', 'clash-verge.yaml'),
      path.join(homeDir, 'Library', 'Application Support', 'clash-verge', 'clash-verge.yaml'),
      path.join(homeDir, '.config', 'clash', 'config.yaml'),
      path.join(homeDir, '.config', 'mihomo', 'config.yaml'),
    );
  } else {
    paths.push(
      path.join(homeDir, '.config', 'clash-verge', 'clash-verge.yaml'),
      path.join(homeDir, '.config', 'clash', 'config.yaml'),
      path.join(homeDir, '.config', 'mihomo', 'config.yaml'),
    );
  }
  return paths;
}

async function discoverCandidates({ env = process.env, platform = process.platform, homeDir = os.homedir() } = {}) {
  const candidates = [];
  const seen = new Set();
  const push = (origin, secret = '') => {
    const normalized = normalizeLoopbackController(origin);
    if (!normalized) return;
    const key = `${normalized}|${secret || ''}`;
    if (seen.has(key)) return;
    seen.add(key);
    candidates.push({ origin: normalized, secret: secret || '' });
  };

  if (env.CHECKCC_MIHOMO_CONTROLLER) {
    push(env.CHECKCC_MIHOMO_CONTROLLER, env.CHECKCC_MIHOMO_SECRET || '');
  }

  for (const filePath of candidateConfigPaths(env, platform, homeDir)) {
    try {
      const content = await readFile(filePath, 'utf8');
      const parsed = await parseYamlObject(content);
      if (parsed && typeof parsed === 'object') {
        const rawCtrl = parsed['external-controller'] ?? parsed.clash_external_controller;
        const normalizeSecret = (v) => (typeof v === 'string'
          ? v
          : typeof v === 'number' && Number.isFinite(v)
            ? String(v)
            : undefined);
        const rawSecret = normalizeSecret(parsed.secret) ?? normalizeSecret(parsed.clash_secret) ?? '';
        if (typeof rawCtrl === 'string' && rawCtrl.trim()) {
          push(rawCtrl, rawSecret);
        }
      }
    } catch {
      // Ignore missing or unreadable client config files.
    }
  }

  for (const port of FALLBACK_CONTROLLER_PORTS) {
    push(`http://127.0.0.1:${port}`, env.CHECKCC_MIHOMO_SECRET || '');
  }
  return candidates;
}

async function fetchControllerProxies(origin, secret, request = fetch) {
  const headers = secret ? { Authorization: `Bearer ${secret}` } : {};
  const response = await request(new URL('/proxies', origin), {
    method: 'GET',
    headers,
    signal: AbortSignal.timeout(CONTROL_TIMEOUT_MS),
    redirect: 'error',
  });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  const payload = await response.json();
  if (!payload || typeof payload !== 'object' || !payload.proxies || typeof payload.proxies !== 'object') {
    throw new Error('Invalid /proxies payload');
  }
  return payload.proxies;
}

function extractSelectorGroups(proxiesMap) {
  const groups = [];
  for (const [name, entry] of Object.entries(proxiesMap)) {
    if (!entry || typeof entry !== 'object') continue;
    const type = String(entry.type || '');
    if (type !== 'Selector') continue;
    const nodes = Array.isArray(entry.all)
      ? entry.all.filter((item) => typeof item === 'string' && item.trim().length > 0)
      : [];
    if (nodes.length === 0) continue;
    groups.push({
      name,
      now: typeof entry.now === 'string' ? entry.now : null,
      nodes,
    });
  }
  const nonGlobal = groups.filter((g) => g.name !== 'GLOBAL');
  return nonGlobal.length > 0 ? nonGlobal : groups;
}

export async function listClashProxyGroups({ env = process.env, platform = process.platform, homeDir = os.homedir(), request = fetch } = {}) {
  const candidates = await discoverCandidates({ env, platform, homeDir });
  for (const candidate of candidates) {
    try {
      const proxiesMap = await fetchControllerProxies(candidate.origin, candidate.secret, request);
      const groups = extractSelectorGroups(proxiesMap);
      return {
        available: true,
        controller: candidate.origin,
        groups,
      };
    } catch {
      // Try next candidate controller.
    }
  }
  return {
    available: false,
    controller: null,
    groups: [],
    reason: '未检测到本机 Clash / Mihomo 外部控制接口（如 127.0.0.1:9090）。请在代理客户端开启 External Controller 后点击刷新。',
  };
}

export async function selectClashProxyNode(
  groupName,
  nodeName,
  { env = process.env, platform = process.platform, homeDir = os.homedir(), request = fetch } = {},
) {
  const group = typeof groupName === 'string' ? groupName : '';
  const node = typeof nodeName === 'string' ? nodeName : '';
  if (!group.trim() || !node.trim()) throw new Error('代理分组与节点名称不能为空。');
  const candidates = await discoverCandidates({ env, platform, homeDir });
  let lastError = null;
  for (const candidate of candidates) {
    try {
      const headers = {
        'Content-Type': 'application/json',
        ...(candidate.secret ? { Authorization: `Bearer ${candidate.secret}` } : {}),
      };
      const response = await request(
        new URL(`/proxies/${encodeURIComponent(group)}`, candidate.origin),
        {
          method: 'PUT',
          headers,
          body: JSON.stringify({ name: node }),
          signal: AbortSignal.timeout(CONTROL_TIMEOUT_MS),
          redirect: 'error',
        },
      );
      if (!response.ok) {
        lastError = new Error(`Clash 控制接口（${candidate.origin}）返回 HTTP ${response.status}`);
        continue;
      }
      return { ok: true, controller: candidate.origin, group, node };
    } catch (error) {
      lastError = error;
    }
  }
  throw new Error(
    `切换 Clash 代理节点「${group} → ${node}」失败：${lastError instanceof Error ? lastError.message : '未连接到本机控制接口'}`,
  );
}

function validPort(value) {
  if (typeof value === 'string') {
    if (!/^\d+$/.test(value.trim())) return null;
  } else if (typeof value !== 'number') {
    return null;
  }
  const port = Number(value);
  return Number.isInteger(port) && port > 0 && port <= 65535 ? port : null;
}

/**
 * Discover the local proxy port of the Clash / Mihomo instance that is actively
 * managing TUN mode (`tun.enable === true`). Only returns an unauthenticated
 * loopback proxy URL so the managed browser never connects to a different proxy
 * client or hits an auth prompt.
 */
export async function discoverClashTunProxy({
  env = process.env,
  platform = process.platform,
  homeDir = os.homedir(),
  request = fetch,
  includeAuthMetadata = false,
} = {}) {
  const candidates = await discoverCandidates({ env, platform, homeDir });
  for (const candidate of candidates) {
    try {
      const headers = candidate.secret ? { Authorization: `Bearer ${candidate.secret}` } : {};
      const response = await request(new URL('/configs', candidate.origin), {
        method: 'GET',
        headers,
        signal: AbortSignal.timeout(CONTROL_TIMEOUT_MS),
        redirect: 'error',
      });
      if (!response.ok) continue;
      const config = await response.json();
      if (!config || typeof config !== 'object') continue;
      if (config.tun?.enable !== true) continue;

      const mixedPort = validPort(config['mixed-port']);
      const httpPort = validPort(config.port);
      const socksPort = validPort(config['socks-port']);
      if (Array.isArray(config.authentication) && config.authentication.length > 0) {
        if (includeAuthMetadata) {
          const authPorts = [mixedPort, httpPort, socksPort].filter(Boolean);
          return {
            url: null,
            source: 'clash-tun',
            controller: candidate.origin,
            authRequired: true,
            authPorts,
          };
        }
        continue;
      }

      if (mixedPort) {
        return {
          url: new URL(`http://127.0.0.1:${mixedPort}`),
          source: 'clash-tun',
          controller: candidate.origin,
        };
      }
      if (httpPort) {
        return {
          url: new URL(`http://127.0.0.1:${httpPort}`),
          source: 'clash-tun',
          controller: candidate.origin,
        };
      }
      if (socksPort) {
        return {
          url: new URL(`socks5://127.0.0.1:${socksPort}`),
          source: 'clash-tun',
          controller: candidate.origin,
        };
      }
    } catch {
      // Try next candidate controller.
    }
  }
  return null;
}
