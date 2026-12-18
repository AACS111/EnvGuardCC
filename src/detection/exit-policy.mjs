import { claudeRegionSupport } from "./claude-regions.mjs";

export const EXIT_ANCHOR_MODES = Object.freeze(["any", "country", "region", "city", "static"]);

// 内置中国大陆主流 IPv4 骨干网段（电信 / 联通 / 移动 / 教育网 / 主流云厂商国内区），
// 作为在线 GeoIP 之外的离线一票否决兜底，防止 GeoIP 误差或临时不可用导致直连漏流。
export const CN_IPV4_CIDRS = Object.freeze([
  "1.0.1.0/24", "1.0.2.0/23", "1.0.8.0/21", "1.0.32.0/19",
  "1.12.0.0/14", "1.24.0.0/13", "1.45.0.0/16", "1.48.0.0/15",
  "1.50.0.0/16", "1.56.0.0/13", "1.68.0.0/14", "1.80.0.0/13",
  "1.92.0.0/14", "1.180.0.0/14", "1.188.0.0/14", "1.192.0.0/13",
  "1.202.0.0/15", "1.204.0.0/14",
  "14.16.0.0/12", "14.104.0.0/13", "14.112.0.0/12", "14.144.0.0/12", "14.208.0.0/12",
  "27.8.0.0/13", "27.16.0.0/12", "27.36.0.0/14", "27.115.0.0/16",
  "27.152.0.0/13", "27.184.0.0/13", "27.200.0.0/13",
  "36.32.0.0/12", "36.96.0.0/11", "36.128.0.0/10",
  "39.64.0.0/11", "39.96.0.0/12", "39.128.0.0/10",
  "42.48.0.0/12", "42.80.0.0/12", "42.120.0.0/15", "42.176.0.0/12",
  "42.192.0.0/12", "42.224.0.0/12",
  "47.92.0.0/14", "47.96.0.0/11",
  "49.64.0.0/11", "49.112.0.0/12",
  "58.16.0.0/13", "58.32.0.0/12", "58.48.0.0/13", "58.56.0.0/14",
  "58.60.0.0/14", "58.100.0.0/15", "58.208.0.0/12", "58.240.0.0/12",
  "59.32.0.0/12", "59.48.0.0/13", "59.56.0.0/13", "59.64.0.0/12",
  "59.108.0.0/14", "59.172.0.0/14",
  "60.0.0.0/12", "60.16.0.0/12", "60.160.0.0/11", "60.192.0.0/11",
  "61.48.0.0/13", "61.128.0.0/10", "61.232.0.0/13",
  "101.64.0.0/10", "101.128.0.0/10", "101.200.0.0/13", "101.224.0.0/11",
  "106.0.0.0/10", "106.64.0.0/10", "106.112.0.0/12", "106.224.0.0/12",
  "110.16.0.0/12", "110.52.0.0/14", "110.80.0.0/12", "110.176.0.0/12", "110.240.0.0/12",
  "111.0.0.0/10", "111.112.0.0/12", "111.128.0.0/10", "111.192.0.0/11",
  "112.0.0.0/10", "112.64.0.0/10", "112.112.0.0/12", "112.224.0.0/11",
  "113.0.0.0/10", "113.64.0.0/10", "113.128.0.0/10", "113.192.0.0/10",
  "114.64.0.0/10", "114.112.0.0/12", "114.216.0.0/13", "114.224.0.0/11",
  "115.16.0.0/12", "115.48.0.0/12", "115.192.0.0/11", "115.224.0.0/12",
  "116.16.0.0/12", "116.64.0.0/10", "116.128.0.0/10", "116.192.0.0/10",
  "117.16.0.0/12", "117.32.0.0/11", "117.64.0.0/10", "117.128.0.0/10",
  "118.64.0.0/10", "118.112.0.0/12", "118.144.0.0/12", "118.184.0.0/13",
  "118.192.0.0/11", "118.248.0.0/13",
  "119.0.0.0/11", "119.32.0.0/11", "119.80.0.0/12", "119.96.0.0/11", "119.128.0.0/10",
  "120.0.0.0/11", "120.32.0.0/11", "120.64.0.0/10", "120.128.0.0/10", "120.192.0.0/10",
  "121.0.0.0/11", "121.32.0.0/12", "121.40.0.0/14", "121.48.0.0/12",
  "121.64.0.0/11", "121.192.0.0/10",
  "122.4.0.0/14", "122.64.0.0/10", "122.136.0.0/13", "122.192.0.0/11", "122.224.0.0/11",
  "123.0.0.0/10", "123.64.0.0/10", "123.112.0.0/12", "123.128.0.0/10",
  "123.192.0.0/12", "123.232.0.0/13",
  "124.16.0.0/12", "124.64.0.0/11", "124.96.0.0/11", "124.128.0.0/11",
  "124.160.0.0/12", "124.192.0.0/11", "124.224.0.0/11",
  "125.32.0.0/11", "125.64.0.0/10", "125.104.0.0/13", "125.112.0.0/12",
  "139.128.0.0/12", "139.159.0.0/16", "139.196.0.0/14", "139.208.0.0/12",
  "140.206.0.0/15", "140.240.0.0/12",
  "150.109.0.0/16", "150.138.0.0/15",
  "153.0.0.0/12", "153.32.0.0/12",
  "157.0.0.0/13", "159.226.0.0/16", "166.111.0.0/16",
  "171.8.0.0/13", "171.32.0.0/11", "171.80.0.0/12", "171.104.0.0/13", "171.208.0.0/12",
  "175.0.0.0/10", "175.144.0.0/12", "175.160.0.0/11",
  "180.64.0.0/10", "180.128.0.0/10", "180.192.0.0/12",
  "182.32.0.0/11", "182.80.0.0/12", "182.96.0.0/11", "182.128.0.0/11",
  "182.200.0.0/13", "182.240.0.0/12",
  "183.0.0.0/10", "183.64.0.0/11", "183.128.0.0/10", "183.192.0.0/10",
  "202.96.0.0/12", "202.112.0.0/12",
  "210.12.0.0/14", "210.21.0.0/16", "210.25.0.0/16", "210.32.0.0/12",
  "210.51.0.0/16", "210.72.0.0/13",
  "211.64.0.0/12", "211.80.0.0/12", "211.96.0.0/12", "211.136.0.0/13",
  "211.144.0.0/12", "211.160.0.0/13",
  "218.0.0.0/10", "218.64.0.0/10", "218.192.0.0/11", "218.240.0.0/12",
  "219.128.0.0/10", "219.216.0.0/13", "219.224.0.0/11",
  "220.160.0.0/11", "220.192.0.0/11", "220.248.0.0/13",
  "221.0.0.0/11", "221.128.0.0/10", "221.192.0.0/10",
  "222.16.0.0/12", "222.32.0.0/11", "222.64.0.0/10", "222.128.0.0/10", "222.192.0.0/10",
  "223.4.0.0/14", "223.64.0.0/10", "223.128.0.0/11", "223.160.0.0/11", "223.192.0.0/10",
]);

export function ipv4ToInt(rawIp) {
  if (typeof rawIp !== "string") return null;
  let ip = rawIp.trim();
  if (ip.includes(":")) {
    const clean = ip.toLowerCase().replace(/^\[|\]$/g, "").split("%")[0];
    const halves = clean.split("::");
    if (halves.length > 2) return null;
    const parseSide = (part) => {
      if (!part) return [];
      const tokens = part.split(":");
      const words = [];
      for (let i = 0; i < tokens.length; i++) {
        const token = tokens[i];
        if (!token) return null;
        if (token.includes(".")) {
          if (i !== tokens.length - 1) return null;
          const octets = token.split(".");
          if (octets.length !== 4 || octets.some((o) => !/^\d{1,3}$/.test(o) || Number(o) > 255)) return null;
          words.push((Number(octets[0]) << 8) | Number(octets[1]), (Number(octets[2]) << 8) | Number(octets[3]));
        } else {
          if (!/^[0-9a-f]{1,4}$/.test(token)) return null;
          words.push(Number.parseInt(token, 16));
        }
      }
      return words;
    };
    const left = parseSide(halves[0]);
    if (!left) return null;
    let words;
    if (halves.length === 1) {
      if (left.length !== 8) return null;
      words = left;
    } else {
      const right = parseSide(halves[1]);
      if (!right) return null;
      const fill = 8 - (left.length + right.length);
      if (fill < 1) return null;
      words = [...left, ...Array(fill).fill(0), ...right];
    }
    if (words[0] === 0 && words[1] === 0 && words[2] === 0 && words[3] === 0 && words[4] === 0 && words[5] === 0xffff) {
      return (((words[6] << 16) | words[7]) >>> 0);
    }
    return null;
  }
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const num = Number(part);
    if (num < 0 || num > 255) return null;
    value = ((value << 8) | num) >>> 0;
  }
  return value;
}

const PARSED_CN_CIDRS = CN_IPV4_CIDRS.map((cidr) => {
  const [base, prefixText] = cidr.split("/");
  const prefix = Number(prefixText);
  const mask = prefix === 0 ? 0 : ((0xffffffff << (32 - prefix)) >>> 0);
  const network = (ipv4ToInt(base) & mask) >>> 0;
  return { cidr, network, mask };
});

export function matchMainlandChinaIpv4(rawIp) {
  const ipInt = ipv4ToInt(rawIp);
  if (ipInt === null) return null;
  for (const entry of PARSED_CN_CIDRS) {
    if (((ipInt & entry.mask) >>> 0) === entry.network) {
      return entry.cidr;
    }
  }
  return null;
}

// 混合分配的粗网段：其中夹杂日本、东南亚等非大陆地址。
// 命中这些网段时，若 GeoIP 已明确给出非 CN 国家码，则以 GeoIP 为准，避免误杀。
// 其余网段仍是一票否决，即使 GeoIP 给出非 CN 也拒绝。
export const MIXED_ALLOCATION_CIDRS = Object.freeze(["116.192.0.0/10"]);

function cidrVetoApplies(matchedCidr, countryCode) {
  if (!matchedCidr) return false;
  if (MIXED_ALLOCATION_CIDRS.includes(matchedCidr) && countryCode && countryCode !== "CN") return false;
  return true;
}

export function isMainlandChinaIpv4(rawIp) {
  return matchMainlandChinaIpv4(rawIp) !== null;
}

export function isMainlandChinaExit(exit) {
  if (!exit || typeof exit !== "object") return false;
  const code = typeof exit.countryCode === "string" ? exit.countryCode.trim().toUpperCase() : "";
  if (code === "CN") return true;
  if (typeof exit.ip === "string") return cidrVetoApplies(matchMainlandChinaIpv4(exit.ip), code);
  return false;
}

function cleanText(value, maxLen = 64) {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  return trimmed ? trimmed.slice(0, maxLen) : null;
}

export function createAnchorFromExit(exit, boundAt = new Date().toISOString()) {
  if (!exit || typeof exit !== "object") return null;
  const ip = cleanText(exit.ip, 64);
  const countryCode = cleanText(exit.countryCode, 16)?.toUpperCase() ?? null;
  if (!ip && !countryCode) return null;
  return {
    ip,
    countryCode,
    region: cleanText(exit.region ?? exit.regionName, 64),
    city: cleanText(exit.city, 64),
    org: cleanText(exit.org ?? exit.asn ?? exit.isp, 128),
    boundAt,
  };
}

export function defaultExitPolicy() {
  return {
    mode: "any",
    autoCircuitBreak: true,
    closeBrowserOnBreak: false,
    anchor: null,
    circuitBreak: null,
  };
}

export function normalizeExitPolicy(input) {
  const base = defaultExitPolicy();
  if (!input || typeof input !== "object") return base;
  const mode = EXIT_ANCHOR_MODES.includes(input.mode) ? input.mode : base.mode;
  const autoCircuitBreak = input.autoCircuitBreak !== false;
  const closeBrowserOnBreak = input.closeBrowserOnBreak === true;
  const anchor = input.anchor && typeof input.anchor === "object"
    ? createAnchorFromExit(input.anchor, cleanText(input.anchor.boundAt, 64) || new Date().toISOString())
    : null;
  const circuitBreak = input.circuitBreak && typeof input.circuitBreak === "object" && input.circuitBreak.active === true
    ? {
        active: true,
        triggeredAt: cleanText(input.circuitBreak.triggeredAt, 64) || new Date().toISOString(),
        violation: cleanText(input.circuitBreak.violation, 64) || "drift",
        reason: cleanText(input.circuitBreak.reason, 300) || "检测到出口策略违约，已触发熔断。",
        observedExit: createAnchorFromExit(input.circuitBreak.observedExit, cleanText(input.circuitBreak.triggeredAt, 64) || new Date().toISOString()),
      }
    : null;
  return { mode, autoCircuitBreak, closeBrowserOnBreak, anchor, circuitBreak };
}

export function bindAnchorIfEmpty(policy, exit) {
  const normalized = normalizeExitPolicy(policy);
  if (normalized.anchor) return normalized;
  const anchor = createAnchorFromExit(exit);
  if (!anchor) return normalized;
  return { ...normalized, anchor };
}

function sameLooseText(a, b) {
  if (!a || !b) return true;
  return a.trim().toLowerCase() === b.trim().toLowerCase();
}

export function evaluateExitPolicy(rawPolicy, exit) {
  const policy = normalizeExitPolicy(rawPolicy);
  if (!exit || typeof exit !== "object" || (!exit.ip && !exit.countryCode)) {
    return {
      allowed: false,
      violation: "missing_exit",
      severity: "critical",
      reason: "未获取到有效出口信息，无法通过出口策略校验。",
      matchedCidr: null,
      anchor: policy.anchor,
      current: null,
      needsAnchorBind: false,
    };
  }
  const current = createAnchorFromExit(exit);
  const rawCidr = exit.ip ? matchMainlandChinaIpv4(exit.ip) : null;
  const matchedCidr = cidrVetoApplies(rawCidr, current?.countryCode) ? rawCidr : null;
  if (matchedCidr || current?.countryCode === "CN") {
    return {
      allowed: false,
      violation: "mainland_cn",
      severity: "critical",
      reason: matchedCidr
        ? `当前出口 IP (${current?.ip}) 命中内置中国大陆网段 (${matchedCidr})，已拒绝放行。`
        : "当前出口国家码为中国大陆 (CN)，已拒绝放行。",
      matchedCidr,
      anchor: policy.anchor,
      current,
      needsAnchorBind: false,
    };
  }
  if (!current?.countryCode) {
    return {
      allowed: false,
      violation: "missing_country",
      severity: "critical",
      reason: "未获取到出口国家信息，无法确认该出口是否在 Claude 支持地区范围内，已拒绝放行。",
      matchedCidr: null,
      anchor: policy.anchor,
      current,
      needsAnchorBind: false,
    };
  }
  if (claudeRegionSupport(current.countryCode) !== "supported") {
    return {
      allowed: false,
      violation: "unsupported_region",
      severity: "critical",
      reason: `当前出口地区 (${current.countryCode}) 不在 Claude 支持范围内，已拒绝放行。`,
      matchedCidr: null,
      anchor: policy.anchor,
      current,
      needsAnchorBind: false,
    };
  }
  if (policy.mode === "any") {
    return {
      allowed: true,
      violation: null,
      severity: null,
      reason: null,
      matchedCidr: null,
      anchor: policy.anchor,
      current,
      needsAnchorBind: false,
    };
  }
  if (!policy.anchor) {
    if (policy.mode === "static" && !current?.ip) {
      return {
        allowed: false,
        violation: "missing_ip",
        severity: "critical",
        reason: "静态 IP 锚定模式下未获取到有效出口 IP，已拒绝放行。",
        matchedCidr: null,
        anchor: null,
        current,
        needsAnchorBind: false,
      };
    }
    if (policy.mode === "region" && !current?.region) {
      return {
        allowed: false,
        violation: "missing_region",
        severity: "critical",
        reason: "州/省锚定模式下未获取到有效出口州/省，已拒绝放行。",
        matchedCidr: null,
        anchor: null,
        current,
        needsAnchorBind: false,
      };
    }
    if (policy.mode === "city" && !current?.city) {
      return {
        allowed: false,
        violation: "missing_city",
        severity: "critical",
        reason: "城市锚定模式下未获取到有效出口城市，已拒绝放行。",
        matchedCidr: null,
        anchor: null,
        current,
        needsAnchorBind: false,
      };
    }
    return {
      allowed: true,
      violation: null,
      severity: null,
      reason: null,
      matchedCidr: null,
      anchor: null,
      current,
      needsAnchorBind: true,
    };
  }
  const anchor = policy.anchor;
  if (anchor.countryCode && anchor.countryCode !== current.countryCode) {
    return {
      allowed: false,
      violation: "country_drift",
      severity: "critical",
      reason: `出口国家漂移：锚定 ${anchor.countryCode}，当前变为 ${current.countryCode}（${current.ip || "未知 IP"}）。`,
      matchedCidr: null,
      anchor,
      current,
      needsAnchorBind: false,
    };
  }
  if (policy.mode === "region" && !anchor.region) {
    return {
      allowed: false,
      violation: "region_unverified",
      severity: "critical",
      reason: `州/省锚定模式下未能核验当前出口州/省（锚定 ${anchor.countryCode}/${anchor.region || "未知"}），已拒绝放行。`,
      matchedCidr: null,
      anchor,
      current,
      needsAnchorBind: false,
    };
  }
  if ((policy.mode === "region" || policy.mode === "city") && anchor.region) {
    if (!current.region) {
      return {
        allowed: false,
        violation: "region_unverified",
        severity: "critical",
        reason: `州/省锚定模式下未能核验当前出口州/省（锚定 ${anchor.countryCode}/${anchor.region}），已拒绝放行。`,
        matchedCidr: null,
        anchor,
        current,
        needsAnchorBind: false,
      };
    }
    if (!sameLooseText(anchor.region, current.region)) {
      return {
        allowed: false,
        violation: "region_drift",
        severity: "critical",
        reason: `出口州/省漂移：锚定 ${anchor.countryCode}/${anchor.region}，当前变为 ${current.countryCode}/${current.region}。`,
        matchedCidr: null,
        anchor,
        current,
        needsAnchorBind: false,
      };
    }
  }
  if (policy.mode === "city") {
    if (!anchor.city || !current.city) {
      return {
        allowed: false,
        violation: "city_unverified",
        severity: "critical",
        reason: `城市锚定模式下未能核验当前出口城市（锚定 ${anchor.countryCode}/${anchor.city || "未知"}），已拒绝放行。`,
        matchedCidr: null,
        anchor,
        current,
        needsAnchorBind: false,
      };
    }
    if (!sameLooseText(anchor.city, current.city)) {
      return {
        allowed: false,
        violation: "city_drift",
        severity: "critical",
        reason: `出口城市漂移：锚定 ${anchor.countryCode}/${anchor.city}，当前变为 ${current.countryCode}/${current.city}。`,
        matchedCidr: null,
        anchor,
        current,
        needsAnchorBind: false,
      };
    }
  }
  if (policy.mode === "static") {
    if (!anchor.ip || !current?.ip) {
      return {
        allowed: false,
        violation: "ip_unverified",
        severity: "critical",
        reason: `静态 IP 锚定模式下未能核验当前出口 IP（锚定 ${anchor.ip || "未知"}），已拒绝放行。`,
        matchedCidr: null,
        anchor,
        current,
        needsAnchorBind: false,
      };
    }
    if (anchor.ip !== current.ip) {
      return {
        allowed: false,
        violation: "ip_drift",
        severity: "critical",
        reason: `静态出口 IP 漂移：锚定 ${anchor.ip}，当前变为 ${current.ip}。`,
        matchedCidr: null,
        anchor,
        current,
        needsAnchorBind: false,
      };
    }
  }
  return {
    allowed: true,
    violation: null,
    severity: null,
    reason: null,
    matchedCidr: null,
    anchor,
    current,
    needsAnchorBind: false,
  };
}
