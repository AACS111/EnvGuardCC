import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {
  buildClashOverrideRules,
  CLASH_OVERRIDE_DOMAINS,
  DEFAULT_CLASH_TARGET_GROUP,
  normalizeClashTargetGroup,
  validateClashTargetGroup,
} from '../src/detection/clash-override.mjs';
import * as guardSites from './guard-sites.mjs';

const EXPECTED_DOMAINS = [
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
];

test('guard-sites re-exports clash override helpers without private node names', () => {
  assert.equal(guardSites.DEFAULT_CLASH_TARGET_GROUP, 'CLAUDE-PIN');
  assert.equal(typeof guardSites.buildClashOverrideRules, 'function');
  assert.deepEqual(CLASH_OVERRIDE_DOMAINS, EXPECTED_DOMAINS);
});

test('buildClashOverrideRules places QUIC UDP/443 REJECT rules strictly before DOMAIN-SUFFIX pins', () => {
  const result = buildClashOverrideRules({ targetGroup: 'MyNodeGroup' });
  assert.equal(result.targetGroup, 'MyNodeGroup');
  assert.equal(result.quicRules.length, EXPECTED_DOMAINS.length);
  assert.equal(result.routeRules.length, EXPECTED_DOMAINS.length);
  assert.equal(result.rules.length, EXPECTED_DOMAINS.length * 2);

  for (let i = 0; i < EXPECTED_DOMAINS.length; i++) {
    assert.equal(
      result.rules[i],
      `AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,${EXPECTED_DOMAINS[i]})),REJECT`,
    );
    assert.equal(
      result.rules[EXPECTED_DOMAINS.length + i],
      `DOMAIN-SUFFIX,${EXPECTED_DOMAINS[i]},MyNodeGroup`,
    );
  }

  for (const domain of EXPECTED_DOMAINS) {
    const quicIdx = result.yaml.indexOf(`AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,${domain})),REJECT`);
    const routeIdx = result.yaml.indexOf(`DOMAIN-SUFFIX,${domain},MyNodeGroup`);
    assert.ok(quicIdx > 0, `YAML contains QUIC reject for ${domain}`);
    assert.ok(routeIdx > quicIdx, `YAML places QUIC reject before route pin for ${domain}`);
  }
});

test('buildClashOverrideRules falls back to generic CLAUDE-PIN placeholder when blank/omitted', () => {
  assert.equal(DEFAULT_CLASH_TARGET_GROUP, 'CLAUDE-PIN');
  assert.equal(normalizeClashTargetGroup(undefined), 'CLAUDE-PIN');
  assert.equal(normalizeClashTargetGroup('   '), 'CLAUDE-PIN');
  const result = buildClashOverrideRules();
  assert.equal(result.targetGroup, 'CLAUDE-PIN');
  assert.match(result.yaml, /DOMAIN-SUFFIX,claude\.ai,CLAUDE-PIN/);
});

test('Generated FlClash JS script executes cleanly in VM, prepends QUIC+route rules, and deduplicates', () => {
  const { script, rules } = buildClashOverrideRules({ targetGroup: 'US-Residential 01' });
  const context = vm.createContext({ config: null });
  vm.runInContext(`${script}\nconfig = main({ rules: ['MATCH,DIRECT', ${JSON.stringify(rules[0])}] });`, context);
  const outRules = Array.from(context.config.rules);
  assert.equal(outRules.length, rules.length + 1);
  assert.deepEqual(outRules.slice(0, rules.length), rules);
  assert.equal(outRules.at(-1), 'MATCH,DIRECT');
});

test('validateClashTargetGroup & normalizeClashTargetGroup reject newlines, commas, quotes, and script/YAML injection', () => {
  const maliciousInputs = [
    'CLAUDE-PIN\nDOMAIN-SUFFIX,evil.com,DIRECT',
    'CLAUDE-PIN\r\nMATCH,DIRECT',
    'PROXY,no-resolve',
    'GROUP" ; process.exit(1);//',
    "GROUP'",
    'GROUP`id`',
    'GROUP#comment',
    'GROUP\\escaped',
    'GROUP[0]',
    'GROUP{a}',
    'x'.repeat(121),
    12345,
  ];

  for (const bad of maliciousInputs) {
    const checked = validateClashTargetGroup(bad);
    assert.equal(checked.valid, false, `Expected invalid for ${JSON.stringify(bad)}`);
    assert.throws(() => normalizeClashTargetGroup(bad));
    assert.throws(() => buildClashOverrideRules({ targetGroup: bad }));
  }

  assert.equal(validateClashTargetGroup(' 🇺🇸 美国-IPLC / Claude ').targetGroup, '🇺🇸 美国-IPLC / Claude');
});

test('buildClashOverrideRules with hardenDns=true includes direct-nameserver, fake-ip-filter, and strips conflicting nameserver-policy/fallback-filter', () => {
  const result = buildClashOverrideRules({ targetGroup: 'US-PIN', hardenDns: true });
  assert.equal(result.hardenDns, true);
  assert.match(result.yaml, /enhanced-mode:\s*fake-ip/);
  assert.match(result.yaml, /respect-rules:\s*true/);
  assert.match(result.yaml, /direct-nameserver:/);
  assert.match(result.yaml, /direct-nameserver-follow-policy:\s*false/);
  assert.match(result.yaml, /fake-ip-filter:/);
  assert.match(result.yaml, /any:53/);
  assert.match(result.yaml, /tcp:\/\/any:53/);
  assert.match(result.yaml, /fallback:\s*\[\]/);

  // Preserves custom fake-ip-filter and strips conflicting nameserver-policy / fallback-filter
  const context = vm.createContext({ config: null });
  vm.runInContext(
    `${result.script}\nconfig = main({ dns: { 'fake-ip-filter': ['*.lan'], fallback: ['223.5.5.5'], 'nameserver-policy': { '+': '223.5.5.5' }, 'fallback-filter': { geoip: true } }, tun: { stack: 'system' }, rules: ['MATCH,DIRECT'] });`,
    context,
  );
  assert.equal(context.config.dns.enable, true);
  assert.equal(context.config.dns['enhanced-mode'], 'fake-ip');
  assert.equal(context.config.dns['respect-rules'], true);
  assert.equal(context.config.dns['direct-nameserver-follow-policy'], false);
  assert.deepEqual(Array.from(context.config.dns['direct-nameserver']), ['https://223.5.5.5/dns-query', 'https://119.29.29.29/dns-query']);
  assert.equal(context.config.dns['nameserver-policy'], undefined);
  assert.equal(context.config.dns['fallback-filter'], undefined);
  assert.deepEqual(Array.from(context.config.dns['fake-ip-filter']), ['*.lan']);
  assert.deepEqual(Array.from(context.config.dns.fallback), []);
  assert.equal(context.config.tun.enable, true);
  assert.equal(context.config.tun.stack, 'system');
  assert.deepEqual(Array.from(context.config.tun['dns-hijack']), ['any:53', 'tcp://any:53']);
  assert.equal(context.config.rules.length, result.rules.length + 1);

  // Provides safe default fake-ip-filter when original config had none
  const defaultFilterCtx = vm.createContext({ config: null });
  vm.runInContext(`${result.script}\nconfig = main({ rules: ['MATCH,DIRECT'] });`, defaultFilterCtx);
  assert.ok(Array.from(defaultFilterCtx.config.dns['fake-ip-filter']).includes('*.lan'));
  assert.ok(Array.from(defaultFilterCtx.config.dns['fake-ip-filter']).includes('+.msftncsi.com'));
});
