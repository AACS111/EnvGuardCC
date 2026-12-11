// 受保护站点清单（仅用于本地防误连拦截与受管浏览器环境适配，不涉及任何代理内核或分流规则）。
// 默认锁定 Claude；用户可在设置中按需勾选 Codex/OpenAI、Google/Gemini 或手动添加自定义域名。

import { isIP } from 'node:net';
import { readFileSync } from 'node:fs';
import { mkdir, rename, rm, writeFile } from 'node:fs/promises';
import { randomUUID } from 'node:crypto';
import path from 'node:path';

export const MAX_CUSTOM_DOMAINS = 200;

const INTERNAL_SUFFIXES = new Set(['localhost', 'lan', 'local', 'home.arpa']);
const DOMAIN_PATTERN = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/;

export const GUARD_SITE_PRESETS = Object.freeze([
  Object.freeze({
    id: 'claude',
    locked: true,
    name: Object.freeze({ zh: 'Claude（Anthropic）', en: 'Claude (Anthropic)' }),
    description: Object.freeze({
      zh: '内置核心目标，未开启保护时始终拦截，受管浏览器始终适配。',
      en: 'Core target; always blocked while protection is off and adapted in the managed browser.',
    }),
    suffixes: Object.freeze([
      'claude.ai',
      'claude.com',
      'anthropic.com',
      'claudeusercontent.com',
      'claudemcpcontent.com',
    ]),
    hostsDomains: Object.freeze([
      'claude.ai',
      'www.claude.ai',
      'assets.claude.ai',
      'downloads.claude.ai',
      'claude.com',
      'www.claude.com',
      'a.claude.com',
      'anthropic.com',
      'www.anthropic.com',
      'api.anthropic.com',
      'console.anthropic.com',
      'auth.anthropic.com',
      'statsig.anthropic.com',
      's-cdn.anthropic.com',
      'assets-proxy.anthropic.com',
      'bridge.claudeusercontent.com',
      'www.claudeusercontent.com',
      'o1158394.ingest.us.sentry.io',
    ]),
  }),
  Object.freeze({
    id: 'openai',
    locked: false,
    name: Object.freeze({ zh: 'Codex / ChatGPT（OpenAI）', en: 'Codex / ChatGPT (OpenAI)' }),
    description: Object.freeze({
      zh: '覆盖 Codex、ChatGPT、OpenAI API、Platform 与 Sora 等域名。',
      en: 'Covers Codex, ChatGPT, OpenAI API, Platform, and Sora domains.',
    }),
    suffixes: Object.freeze(['openai.com', 'chatgpt.com', 'oaistatic.com', 'oaiusercontent.com', 'sora.com']),
    hostsDomains: Object.freeze([
      'openai.com',
      'www.openai.com',
      'api.openai.com',
      'auth.openai.com',
      'platform.openai.com',
      'chatgpt.com',
      'www.chatgpt.com',
      'chat.openai.com',
      'sora.com',
      'www.sora.com',
    ]),
  }),
  Object.freeze({
    id: 'google',
    locked: false,
    name: Object.freeze({ zh: 'Gemini / Google（谷歌服务）', en: 'Gemini / Google' }),
    description: Object.freeze({
      zh: '覆盖 Gemini、AI Studio、Google 搜索、Gmail、YouTube、Drive 等谷歌服务。',
      en: 'Covers Gemini, AI Studio, Google Search, Gmail, YouTube, Drive, and Google services.',
    }),
    suffixes: Object.freeze([
      'google.com',
      'googleapis.com',
      'gstatic.com',
      'googleusercontent.com',
      'googlevideo.com',
      'youtube.com',
      'youtu.be',
      'gmail.com',
      'deepmind.com',
      'deepmind.google',
      'labs.google',
      'withgoogle.com',
    ]),
    hostsDomains: Object.freeze([
      'gemini.google.com',
      'aistudio.google.com',
      'makersuite.google.com',
      'generativelanguage.googleapis.com',
      'labs.google',
      'notebooklm.google.com',
      'accounts.google.com',
      'www.google.com',
      'google.com',
      'mail.google.com',
      'drive.google.com',
      'www.youtube.com',
      'youtube.com',
    ]),
  }),
]);

const PRESET_BY_ID = new Map(GUARD_SITE_PRESETS.map((preset) => [preset.id, preset]));

export const DEFAULT_GUARD_SITES = Object.freeze({
  presets: Object.freeze(['claude']),
  customDomains: Object.freeze([]),
});

export function normalizeCustomDomain(input) {
  if (typeof input !== 'string') throw new Error('域名必须是字符串。');
  let raw = input.trim().toLowerCase();
  if (!raw) throw new Error('域名不能为空。');
  if (/^[a-z][a-z0-9+.-]*:\/\//.test(raw)) {
    try {
      raw = new URL(raw).hostname.toLowerCase();
    } catch {
      throw new Error(`无法解析网址：${input}`);
    }
  } else {
    raw = raw.replace(/^[*]\./, '').replace(/\/.*$/, '').replace(/:\d+$/, '');
  }
  raw = raw.replace(/^\.+|\.+$/g, '');
  if (!raw || raw.length > 253 || isIP(raw) !== 0 || !DOMAIN_PATTERN.test(raw)) {
    throw new Error(`无效域名：${input}`);
  }
  const isInternal = [...INTERNAL_SUFFIXES].some((suffix) => raw === suffix || raw.endsWith(`.${suffix}`));
  if (isInternal) {
    throw new Error(`不允许添加本机或内网域名：${input}`);
  }
  return raw;
}

export function normalizeGuardSites(input) {
  const rawPresets = Array.isArray(input?.presets) ? input.presets : DEFAULT_GUARD_SITES.presets;
  const presets = ['claude'];
  for (const id of rawPresets) {
    if (typeof id === 'string' && PRESET_BY_ID.has(id) && !presets.includes(id)) {
      presets.push(id);
    }
  }
  const rawCustom = Array.isArray(input?.customDomains) ? input.customDomains : [];
  if (rawCustom.length > MAX_CUSTOM_DOMAINS) {
    throw new Error(`自定义域名数量不能超过 ${MAX_CUSTOM_DOMAINS} 个。`);
  }
  const seen = new Set();
  const customDomains = [];
  for (const item of rawCustom) {
    const normalized = normalizeCustomDomain(item);
    if (!seen.has(normalized)) {
      seen.add(normalized);
      customDomains.push(normalized);
    }
  }
  return { presets, customDomains };
}

const configFile = (stateDir) => path.join(stateDir, 'guard-sites.json');

export function readGuardSitesSync(stateDir) {
  if (!stateDir) return { presets: [...DEFAULT_GUARD_SITES.presets], customDomains: [] };
  try {
    return normalizeGuardSites(JSON.parse(readFileSync(configFile(stateDir), 'utf8')));
  } catch {
    return { presets: [...DEFAULT_GUARD_SITES.presets], customDomains: [] };
  }
}

export async function saveGuardSites(stateDir, input) {
  const normalized = normalizeGuardSites(input);
  const file = configFile(stateDir);
  const tmp = `${file}.${randomUUID()}.tmp`;
  await mkdir(stateDir, { recursive: true });
  try {
    await writeFile(tmp, JSON.stringify(normalized, null, 2), { mode: 0o600 });
    await rename(tmp, file);
  } finally {
    await rm(tmp, { force: true }).catch(() => {});
  }
  return normalized;
}

export function resolveGuardSuffixes(config) {
  const normalized = normalizeGuardSites(config);
  const suffixes = new Set();
  for (const id of normalized.presets) {
    const preset = PRESET_BY_ID.get(id);
    if (preset) {
      for (const suffix of preset.suffixes) suffixes.add(suffix);
    }
  }
  for (const domain of normalized.customDomains) suffixes.add(domain);
  return [...suffixes];
}

export function resolveGuardHostsDomains(config) {
  const normalized = normalizeGuardSites(config);
  const domains = new Set();
  for (const id of normalized.presets) {
    const preset = PRESET_BY_ID.get(id);
    if (preset) {
      for (const domain of preset.hostsDomains) domains.add(domain);
    }
  }
  for (const domain of normalized.customDomains) domains.add(domain);
  return [...domains];
}

export {
  DEFAULT_CLASH_TARGET_GROUP,
  CLASH_OVERRIDE_DOMAINS,
  validateClashTargetGroup,
  normalizeClashTargetGroup,
  buildClashOverrideRules,
} from '../src/detection/clash-override.mjs';

