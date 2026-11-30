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

function normalize(settings) {
  if (settings?.mode === 'auto') return { mode: 'auto' };
  if (settings?.mode !== 'custom' || typeof settings.address !== 'string' || settings.address.length > 256) throw new Error('请选择自动跟随或输入本机代理地址。');
  let url;
  try { url = new URL(settings.address.trim()); } catch { throw new Error('请输入完整的本机代理地址，例如 http://127.0.0.1:7890。'); }
  const port = url.port || ({ 'http:': '80', 'https:': '443' })[url.protocol];
  if (!['http:', 'https:', 'socks5:'].includes(url.protocol) || !['127.0.0.1', '[::1]', 'localhost'].includes(url.hostname) || !Number(port) || url.username || url.password || !['', '/'].includes(url.pathname) || url.search || url.hash) {
    throw new Error('仅支持无认证的本机回环 HTTP、HTTPS 或 SOCKS5 代理地址。');
  }
  return { mode: 'custom', address: proxyAddress(url) };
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
