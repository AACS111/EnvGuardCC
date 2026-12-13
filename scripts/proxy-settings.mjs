import { readFileSync } from 'node:fs';
import { mkdir, rename, rm, writeFile } from 'node:fs/promises';
import { randomUUID } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const defaultProxyStateDir = fileURLToPath(new URL('../node_modules/.check-cc-local', import.meta.url));
const settingsFile = stateDir => path.join(stateDir, 'external-proxy.json');

export function proxyAddress(url) {
  return `${url.protocol}//${url.host}`;
}

function safeDecodeCredential(value) {
  if (!value) return '';
  try { return decodeURIComponent(value); } catch { return value; }
}

export function maskProxyAddress(raw) {
  try {
    const url = typeof raw === 'string' ? new URL(raw) : raw;
    const base = proxyAddress(url);
    if (!url.username && !url.password) return base;
    const user = url.username ? `${safeDecodeCredential(url.username)}:` : ':';
    return `${url.protocol}//${user}***@${url.host}`;
  } catch {
    return '';
  }
}

export function maskProxySettings(settings) {
  if (!settings || settings.mode !== 'custom') return { mode: 'auto' };
  let hasAuth = false;
  try {
    const url = new URL(settings.address);
    hasAuth = Boolean(url.username || url.password);
  } catch { /* ignore */ }
  return { mode: 'custom', address: maskProxyAddress(settings.address), hasAuth };
}

function normalize(settings) {
  if (settings?.mode === 'auto') return { mode: 'auto' };
  if (settings?.mode !== 'custom' || typeof settings.address !== 'string' || settings.address.length > 512) {
    throw new Error('请选择自动跟随或输入有效的代理地址。');
  }
  const raw = settings.address.trim();
  if (/[\r\n\t\0]/.test(raw)) throw new Error('代理地址不能包含换行或控制字符。');
  let url;
  try { url = new URL(raw); } catch { throw new Error('请输入完整的代理地址，例如 http://127.0.0.1:7890 或 socks5://user:pass@host:1080。'); }
  const port = Number(url.port || ({ 'http:': '80', 'https:': '443', 'socks5:': '1080' })[url.protocol]);
  if (!['http:', 'https:', 'socks5:'].includes(url.protocol) || !url.hostname || !Number.isInteger(port) || port < 1 || port > 65535 || !['', '/'].includes(url.pathname) || url.search || url.hash) {
    throw new Error('仅支持 HTTP、HTTPS 或 SOCKS5 代理地址（格式：protocol://[user:pass@]host:port）。');
  }
  if (safeDecodeCredential(url.password) === '***' || safeDecodeCredential(url.username) === '***') {
    throw new Error('请填写完整的代理凭据，不能直接提交脱敏占位符 ***。');
  }
  const auth = url.username || url.password ? `${url.username}${url.password ? `:${url.password}` : ''}@` : '';
  const normalized = `${url.protocol}//${auth}${url.host}`;
  if (normalized.length > 512) {
    throw new Error('代理地址编码后超过长度限制（最多 512 字符）。');
  }
  return { mode: 'custom', address: normalized };
}

export function readProxySettings(stateDir = process.env.CHECKCC_STATE_DIR || defaultProxyStateDir) {
  try { return normalize(JSON.parse(readFileSync(settingsFile(stateDir), 'utf8'))); }
  catch (error) { if (error.code === 'ENOENT') return { mode: 'auto' }; throw error; }
}

export async function saveProxySettings(stateDir, input) {
  const settings = normalize(input);
  const file = settingsFile(stateDir);
  const temporary = `${file}.${randomUUID()}.tmp`;
  await mkdir(stateDir, { recursive: true });
  try {
    await writeFile(temporary, JSON.stringify(settings), { mode: 0o600 });
    await rename(temporary, file);
  } finally { await rm(temporary, { force: true }); }
  return settings;
}
