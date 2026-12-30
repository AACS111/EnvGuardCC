export const DEFAULT_CLASH_TARGET_GROUP = 'CLAUDE-PIN';

export const CLASH_OVERRIDE_DOMAINS = Object.freeze([
  'claude.ai',
  'claude.com',
  'anthropic.com',
  'claudeusercontent.com',
  'claudemcpcontent.com',
  'challenges.cloudflare.com',
  'hcaptcha.com',
  'stripe.com',
  'stripe.network',
  'sentry.io',
  'intercom.io',
  'hubspot.com',
]);

const MAX_TARGET_GROUP_LENGTH = 120;
// Reject control chars, newlines, commas (Clash rule separator), YAML syntax tokens, and script quotes.
const FORBIDDEN_TARGET_GROUP_PATTERN = /[\u0000-\u001F\u007F,;'"`\\<>{}[\]#*]/;

/**
 * Validate a user-supplied Clash/FlClash node or proxy group name against rule and script injection.
 * @param {unknown} value
 * @param {{ locale?: string }} [options]
 * @returns {{ valid: true, targetGroup: string } | { valid: false, error: string }}
 */
export function validateClashTargetGroup(value, { locale = 'zh' } = {}) {
  const en = typeof locale === 'string' && !locale.startsWith('zh');
  if (value === undefined || value === null) {
    return { valid: true, targetGroup: DEFAULT_CLASH_TARGET_GROUP };
  }
  if (typeof value !== 'string') {
    return {
      valid: false,
      error: en ? 'Node or proxy group name must be text.' : '节点或策略组名称必须是文本。',
    };
  }
  const trimmed = value.trim();
  if (!trimmed) {
    return { valid: true, targetGroup: DEFAULT_CLASH_TARGET_GROUP };
  }
  if (trimmed.length > MAX_TARGET_GROUP_LENGTH) {
    return {
      valid: false,
      error: en
        ? `Node or proxy group name must be at most ${MAX_TARGET_GROUP_LENGTH} characters.`
        : `节点或策略组名称不能超过 ${MAX_TARGET_GROUP_LENGTH} 个字符。`,
    };
  }
  if (FORBIDDEN_TARGET_GROUP_PATTERN.test(trimmed)) {
    return {
      valid: false,
      error: en
        ? 'Name cannot include line breaks, commas, quotes, brackets, #, or control characters.'
        : '名称不能包含换行、逗号、引号、括号、# 或控制字符。',
    };
  }
  if (/^(?:direct|reject)$/i.test(trimmed)) {
    return {
      valid: false,
      error: en
        ? 'Target cannot be DIRECT or REJECT; select a dedicated proxy node or group.'
        : '目标不能设为 DIRECT 或 REJECT，必须固定到专用代理节点或策略组。',
    };
  }
  return { valid: true, targetGroup: trimmed };
}

/**
 * Normalize a Clash/FlClash target node or proxy group name, falling back to DEFAULT_CLASH_TARGET_GROUP when blank.
 * @param {unknown} value
 * @returns {string}
 */
export function normalizeClashTargetGroup(value) {
  const result = validateClashTargetGroup(value);
  if (!result.valid) {
    throw new Error(result.error);
  }
  return result.targetGroup;
}

/**
 * Build QUIC-blocking and domain-pinning override rules in both YAML and Clash/FlClash JS formats.
 * Optionally includes TUN DNS leak hardening (`fake-ip` + `respect-rules` + `dns-hijack`) when `hardenDns` is true.
 * @param {{ targetGroup?: unknown, hardenDns?: boolean }} [options]
 */
export function buildClashOverrideRules({ targetGroup, hardenDns = false } = {}) {
  const normalizedGroup = normalizeClashTargetGroup(targetGroup);
  const quicRules = CLASH_OVERRIDE_DOMAINS.map(
    (domain) => `AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,${domain})),REJECT`,
  );
  const routeRules = CLASH_OVERRIDE_DOMAINS.map(
    (domain) => `DOMAIN-SUFFIX,${domain},${normalizedGroup}`,
  );
  const rules = [...quicRules, ...routeRules];

  const dnsYamlBlock = [
    '# EnvGuardCC: Prevent Clash TUN DNS leaks (fake-ip + respect-rules + direct-nameserver + UDP/TCP 53 hijack).',
    'dns:',
    '  enable: true',
    '  enhanced-mode: fake-ip',
    '  respect-rules: true',
    '  direct-nameserver-follow-policy: false',
    '  proxy-server-nameserver:',
    '    - https://223.5.5.5/dns-query',
    '    - https://119.29.29.29/dns-query',
    '  direct-nameserver:',
    '    - https://223.5.5.5/dns-query',
    '    - https://119.29.29.29/dns-query',
    '  nameserver:',
    '    - https://1.1.1.1/dns-query',
    '    - https://8.8.8.8/dns-query',
    '  fallback: []',
    '  fake-ip-filter:',
    '    - "*.lan"',
    '    - "*.local"',
    '    - "+.msftconnecttest.com"',
    '    - "+.msftncsi.com"',
    '    - "time.*.com"',
    '    - "ntp.*.com"',
    'tun:',
    '  enable: true',
    '  dns-hijack:',
    '    - any:53',
    '    - tcp://any:53',
    '',
  ];

  const yaml = [
    ...(hardenDns ? dnsYamlBlock : []),
    '# EnvGuardCC: Block UDP/443 (QUIC) before pinning Claude domains to prevent IP/exit splits.',
    'rules:',
    ...rules.map((rule) => `  - ${JSON.stringify(rule)}`),
  ].join('\n');

  const dnsScriptBlock = [
    '  const prevDns = nextConfig.dns && typeof nextConfig.dns === "object" ? { ...nextConfig.dns } : {};',
    '  delete prevDns["nameserver-policy"];',
    '  delete prevDns["fallback-filter"];',
    '  const existingFakeIpFilter = Array.isArray(prevDns["fake-ip-filter"]) && prevDns["fake-ip-filter"].length > 0',
    '    ? prevDns["fake-ip-filter"]',
    '    : ["*.lan", "*.local", "+.msftconnecttest.com", "+.msftncsi.com", "time.*.com", "ntp.*.com"];',
    '  nextConfig.dns = {',
    '    ...prevDns,',
    '    enable: true,',
    '    "enhanced-mode": "fake-ip",',
    '    "respect-rules": true,',
    '    "direct-nameserver-follow-policy": false,',
    '    "proxy-server-nameserver": ["https://223.5.5.5/dns-query", "https://119.29.29.29/dns-query"],',
    '    "direct-nameserver": ["https://223.5.5.5/dns-query", "https://119.29.29.29/dns-query"],',
    '    nameserver: ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"],',
    '    fallback: [],',
    '    "fake-ip-filter": existingFakeIpFilter,',
    '  };',
    '  const prevTun = nextConfig.tun && typeof nextConfig.tun === "object" ? nextConfig.tun : {};',
    '  nextConfig.tun = {',
    '    ...prevTun,',
    '    enable: true,',
    '    "dns-hijack": ["any:53", "tcp://any:53"],',
    '  };',
  ];

  const serializedRules = rules.map((rule) => `    ${JSON.stringify(rule)},`).join('\n');
  const script = [
    '// EnvGuardCC: FlClash / Clash Verge / Mihomo JS override script',
    'function main(config) {',
    '  const nextConfig = config && typeof config === "object" ? config : {};',
    ...(hardenDns ? dnsScriptBlock : []),
    '  const overrideRules = [',
    serializedRules,
    '  ];',
    '  const existingRules = Array.isArray(nextConfig.rules) ? nextConfig.rules : [];',
    '  const overrideSet = new Set(overrideRules);',
    '  nextConfig.rules = [',
    '    ...overrideRules,',
    '    ...existingRules.filter((rule) => !overrideSet.has(rule)),',
    '  ];',
    '  return nextConfig;',
    '}',
  ].join('\n');

  return {
    targetGroup: normalizedGroup,
    hardenDns: hardenDns === true,
    domains: [...CLASH_OVERRIDE_DOMAINS],
    quicRules,
    routeRules,
    rules,
    yaml,
    script,
  };
}
