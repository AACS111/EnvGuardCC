// 受保护网站/服务清单：管理走固定出口、防直连与 QUIC 阻断的域名集合。
// 默认内置 Claude（不可关闭），用户可在设置中按需启用 ChatGPT（OpenAI）、
// Gemini（谷歌全家桶）或手动添加自定义网站域名。

import { isIP } from "node:net";
import { CLAUDE_DOMAINS } from "./config.mjs";
import { CLAUDE_GUARD_DOMAINS } from "./claude-guard.mjs";

export const MAX_CUSTOM_DOMAINS = 200;

const INTERNAL_SUFFIXES = new Set(["localhost", "lan", "local", "home.arpa"]);
const DOMAIN_PATTERN = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/;

export const PROTECTED_SITE_PRESETS = Object.freeze([
  Object.freeze({
    id: "claude",
    locked: true,
    name: Object.freeze({ zh: "Claude（Anthropic）", en: "Claude (Anthropic)" }),
    description: Object.freeze({
      zh: "内置核心目标，固定出口与防直连始终生效。",
      en: "Built-in core target; dedicated exit and fail-closed always stay active.",
    }),
    domains: Object.freeze([...CLAUDE_DOMAINS]),
    guardDomains: Object.freeze([...CLAUDE_GUARD_DOMAINS]),
  }),
  Object.freeze({
    id: "openai",
    locked: false,
    name: Object.freeze({ zh: "ChatGPT（OpenAI）", en: "ChatGPT (OpenAI)" }),
    description: Object.freeze({
      zh: "覆盖 ChatGPT、OpenAI API、Platform 与 Sora 等域名。",
      en: "Covers ChatGPT, OpenAI API, Platform, and Sora domains.",
    }),
    domains: Object.freeze([
      "openai.com",
      "chatgpt.com",
      "oaistatic.com",
      "oaiusercontent.com",
      "sora.com",
    ]),
    guardDomains: Object.freeze([
      "openai.com",
      "www.openai.com",
      "api.openai.com",
      "auth.openai.com",
      "platform.openai.com",
      "chatgpt.com",
      "www.chatgpt.com",
      "chat.openai.com",
      "sora.com",
      "www.sora.com",
    ]),
  }),
  Object.freeze({
    id: "google",
    locked: false,
    name: Object.freeze({ zh: "Gemini（谷歌全家桶）", en: "Gemini (Google Suite)" }),
    description: Object.freeze({
      zh: "覆盖 Gemini、AI Studio、Google 搜索、Gmail、YouTube、Drive 等谷歌服务。",
      en: "Covers Gemini, AI Studio, Google Search, Gmail, YouTube, Drive, and Google services.",
    }),
    domains: Object.freeze([
      "google.com",
      "googleapis.com",
      "gstatic.com",
      "googleusercontent.com",
      "googlevideo.com",
      "youtube.com",
      "youtu.be",
      "ytimg.com",
      "ggpht.com",
      "gmail.com",
      "g.co",
      "goo.gl",
      "google.dev",
      "deepmind.com",
      "deepmind.google",
      "labs.google",
      "withgoogle.com",
      "android.com",
      "chromium.org",
      "firebaseapp.com",
      "web.dev",
    ]),
    guardDomains: Object.freeze([
      "gemini.google.com",
      "aistudio.google.com",
      "makersuite.google.com",
      "generativelanguage.googleapis.com",
      "labs.google",
      "notebooklm.google.com",
      "accounts.google.com",
      "www.google.com",
      "google.com",
      "mail.google.com",
      "drive.google.com",
      "www.youtube.com",
      "youtube.com",
    ]),
  }),
]);

export const PRESET_BY_ID = new Map(PROTECTED_SITE_PRESETS.map((preset) => [preset.id, preset]));

export const DEFAULT_PROTECTED_SITES = Object.freeze({
  presets: Object.freeze(["claude"]),
  customDomains: Object.freeze([]),
});

/**
 * 归一化单个手动输入的网站/域名。
 * 支持直接粘贴网址（如 https://perplexity.ai/search）或裸域名（perplexity.ai）。
 */
export function normalizeCustomDomain(input) {
  if (typeof input !== "string") throw new Error("域名必须是字符串。");
  let raw = input.trim().toLowerCase();
  if (!raw) throw new Error("域名不能为空。");
  if (/^[a-z][a-z0-9+.-]*:\/\//.test(raw)) {
    try {
      raw = new URL(raw).hostname.toLowerCase();
    } catch {
      throw new Error(`无效网址或域名：${input}`);
    }
  } else {
    // 去掉路径、查询串、片段和端口。
    raw = raw.split(/[/?#]/)[0];
    if (raw.includes(":")) {
      const [host, port, ...rest] = raw.split(":");
      if (rest.length || !/^\d{1,5}$/.test(port)) throw new Error(`无效域名：${input}`);
      raw = host;
    }
  }
  raw = raw.replace(/^\*\./, "").replace(/\.$/, "");
  if (!raw || raw.length > 253) throw new Error(`无效域名：${input}`);
  if (isIP(raw) !== 0) throw new Error(`请填写域名而不是 IP 地址：${input}`);
  if (INTERNAL_SUFFIXES.has(raw) || [...INTERNAL_SUFFIXES].some((suffix) => raw.endsWith(`.${suffix}`))) {
    throw new Error(`内网保留域名不能加入受保护网站：${raw}`);
  }
  if (!DOMAIN_PATTERN.test(raw)) throw new Error(`无效域名：${input}（示例：perplexity.ai）`);
  return raw;
}

/** 校验并归一化受保护网站配置；Claude 预设始终启用。 */
export function normalizeProtectedSites(raw = {}) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("受保护网站配置必须是对象。");
  }
  const rawPresets = raw.presets === undefined ? ["claude"] : raw.presets;
  if (!Array.isArray(rawPresets)) throw new Error("presets 必须是数组。");
  const presets = ["claude"];
  for (const item of rawPresets) {
    if (typeof item !== "string" || !PRESET_BY_ID.has(item)) {
      throw new Error(`未知的预设服务：${String(item)}`);
    }
    if (!presets.includes(item)) presets.push(item);
  }
  const rawCustom = raw.customDomains === undefined ? [] : raw.customDomains;
  if (!Array.isArray(rawCustom)) throw new Error("customDomains 必须是数组。");
  const customDomains = [];
  const seen = new Set();
  for (const entry of rawCustom) {
    const normalized = normalizeCustomDomain(entry);
    if (!seen.has(normalized)) {
      seen.add(normalized);
      customDomains.push(normalized);
    }
  }
  if (customDomains.length > MAX_CUSTOM_DOMAINS) {
    throw new Error(`手动添加的网站数量不能超过 ${MAX_CUSTOM_DOMAINS} 个。`);
  }
  return { presets, customDomains };
}

/** 展开为内核置顶域名后缀列表（用于 DOMAIN-SUFFIX、QUIC 阻断与 DNS 策略）。 */
export function resolveProtectedDomains(config = DEFAULT_PROTECTED_SITES) {
  const normalized = normalizeProtectedSites(config);
  const domains = [];
  const seen = new Set();
  for (const id of normalized.presets) {
    const preset = PRESET_BY_ID.get(id);
    if (!preset) continue;
    for (const domain of preset.domains) {
      if (!seen.has(domain)) {
        seen.add(domain);
        domains.push(domain);
      }
    }
  }
  for (const domain of normalized.customDomains) {
    if (!seen.has(domain)) {
      seen.add(domain);
      domains.push(domain);
    }
  }
  return domains;
}

/** 展开为 Windows hosts 兜底阻断用的具体主机名列表（不含通配符与 Cloudflare 共享验证域）。 */
export function resolveProtectedGuardDomains(config = DEFAULT_PROTECTED_SITES) {
  const normalized = normalizeProtectedSites(config);
  const hosts = [];
  const seen = new Set();
  const push = (host) => {
    if (!seen.has(host)) {
      seen.add(host);
      hosts.push(host);
    }
  };
  for (const id of normalized.presets) {
    const preset = PRESET_BY_ID.get(id);
    if (!preset) continue;
    for (const host of preset.guardDomains) push(host);
  }
  for (const domain of normalized.customDomains) {
    push(domain);
    // 二级裸域顺带覆盖 www 子域，避免浏览器自动跳转 www 后绕过 hosts 阻断。
    if (domain.split(".").length === 2 && !domain.startsWith("www.")) {
      push(`www.${domain}`);
    }
  }
  return hosts;
}

/** 返回供界面与接口使用的完整快照。 */
export function protectedSitesSnapshot(config = DEFAULT_PROTECTED_SITES) {
  const normalized = normalizeProtectedSites(config);
  return {
    presets: normalized.presets,
    customDomains: normalized.customDomains,
    domains: resolveProtectedDomains(normalized),
    guardDomains: resolveProtectedGuardDomains(normalized),
    availablePresets: PROTECTED_SITE_PRESETS.map((preset) => ({
      id: preset.id,
      locked: preset.locked,
      name: preset.name,
      description: preset.description,
      domains: [...preset.domains],
    })),
  };
}
