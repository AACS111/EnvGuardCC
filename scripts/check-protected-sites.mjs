import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import {
  DEFAULT_PROTECTED_SITES,
  normalizeCustomDomain,
  normalizeProtectedSites,
  protectedSitesSnapshot,
  resolveProtectedDomains,
  resolveProtectedGuardDomains,
} from "./net-core/protected-sites.mjs";
import { assertKernelConfig, buildKernelConfig, CLAUDE_DOMAINS, CLAUDE_GUARD_GROUP, DEFAULT_GROUP, strictKernelConfig } from "./net-core/config.mjs";
import { routingEvidence, routingSummary } from "./net-core/routes.mjs";
import { netCoreView } from "../src/detection/net-core-view.mjs";
import { connectionRecord } from "./net-core/connection-log.mjs";
import { loadProtectedSites, saveProtectedSites, validateNetworkConfig } from "./net-core/runtime.mjs";
import { createGateway } from "./claude-gateway.mjs";
import { loopbackFetch } from "./net-core/loopback-fetch.mjs";

const NODE = { name: "US-1", type: "vless", server: "us.example.com", port: 443, uuid: "00000000-0000-0000-0000-000000000001", tls: true };

test("normalizeCustomDomain 支持裸域名、网址与端口，拒绝 IP 与内网保留域", () => {
  assert.equal(normalizeCustomDomain("Perplexity.AI"), "perplexity.ai");
  assert.equal(normalizeCustomDomain("https://grok.x.ai/chat?q=1#top"), "grok.x.ai");
  assert.equal(normalizeCustomDomain("example.org:443/path"), "example.org");
  assert.equal(normalizeCustomDomain("*.poe.com."), "poe.com");

  for (const invalid of ["", "   ", "1.2.3.4", "::1", "localhost", "app.local", "nas.lan", "notadomain", "bad host.com"]) {
    assert.throws(() => normalizeCustomDomain(invalid));
  }
});

test("预设服务展开：Claude 始终锁定启用，支持按需启用 OpenAI、Google 与自定义网站", () => {
  const onlyClaude = normalizeProtectedSites({ presets: [] });
  assert.deepEqual(onlyClaude.presets, ["claude"]);
  assert.deepEqual(resolveProtectedDomains(onlyClaude), CLAUDE_DOMAINS);

  const combined = normalizeProtectedSites({
    presets: ["openai", "google"],
    customDomains: ["https://perplexity.ai/search", "api.example.org", "perplexity.ai"],
  });
  assert.deepEqual(combined.presets, ["claude", "openai", "google"]);
  assert.deepEqual(combined.customDomains, ["perplexity.ai", "api.example.org"]);

  const domains = resolveProtectedDomains(combined);
  assert.ok(domains.includes("claude.ai"));
  assert.ok(domains.includes("openai.com"));
  assert.ok(domains.includes("chatgpt.com"));
  assert.ok(domains.includes("google.com"));
  assert.ok(domains.includes("googleapis.com"));
  assert.ok(domains.includes("youtube.com"));
  assert.ok(domains.includes("perplexity.ai"));
  assert.ok(domains.includes("api.example.org"));

  const guardDomains = resolveProtectedGuardDomains(combined);
  assert.ok(guardDomains.includes("chatgpt.com"));
  assert.ok(guardDomains.includes("gemini.google.com"));
  assert.ok(guardDomains.includes("perplexity.ai"));
  assert.ok(guardDomains.includes("www.perplexity.ai"));
  assert.ok(guardDomains.includes("api.example.org"));
  assert.ok(!guardDomains.includes("www.api.example.org"));
  assert.ok(!guardDomains.includes("challenges.cloudflare.com"));

  assert.throws(() => normalizeProtectedSites({ presets: ["unknown-service"] }));
});

test("内核配置与严格模式对扩展受保护域名生成置顶路由、QUIC 阻断与 DNS 策略", () => {
  const domains = resolveProtectedDomains({
    presets: ["claude", "openai", "google"],
    customDomains: ["perplexity.ai"],
  });
  const config = buildKernelConfig({
    proxies: [NODE],
    selected: NODE.name,
    secret: "a".repeat(32),
    domains,
    egressMode: "rule",
  });
  assertKernelConfig(config, { domains, egressMode: "rule" });
  assert.ok(config.rules.includes(`DOMAIN-SUFFIX,chatgpt.com,${CLAUDE_GUARD_GROUP}`));
  assert.ok(config.rules.includes(`DOMAIN-SUFFIX,google.com,${CLAUDE_GUARD_GROUP}`));
  assert.ok(config.rules.includes(`DOMAIN-SUFFIX,perplexity.ai,${CLAUDE_GUARD_GROUP}`));
  assert.ok(config.rules.includes("AND,((NETWORK,udp),(DST-PORT,443),(DOMAIN-SUFFIX,chatgpt.com)),REJECT"));
  assert.ok(Object.hasOwn(config.dns["nameserver-policy"], "+.chatgpt.com"));
  assert.ok(Object.hasOwn(config.dns["nameserver-policy"], "+.perplexity.ai"));

  const strict = strictKernelConfig(config, { blockClaude: true, domains });
  assert.ok(strict.rules.includes("DOMAIN-SUFFIX,chatgpt.com,REJECT"));
  assert.ok(strict.rules.includes(`DOMAIN-SUFFIX,perplexity.ai,${DEFAULT_GROUP}`));

  assert.throws(() => validateNetworkConfig({ directDomains: ["perplexity.ai"] }, { domains }), /内网直连域名不得覆盖/);
});

test("路由证据与连接记录识别扩展后的受保护网站", () => {
  const domains = resolveProtectedDomains({ presets: ["claude", "openai"], customDomains: ["perplexity.ai"] });
  const evidence = routingEvidence({
    connections: [
      { id: "c1", metadata: { host: "chatgpt.com" }, chains: [DEFAULT_GROUP, "US-1"] },
      { id: "c2", metadata: { host: "www.perplexity.ai" }, chains: [DEFAULT_GROUP, "US-1"] },
    ],
  }, { group: DEFAULT_GROUP, domains });
  assert.equal(evidence.state, "verified");
  assert.equal(evidence.claude, 2);
  assert.equal(evidence.pinned, 2);

  const record = connectionRecord({
    id: "c3",
    metadata: { host: "api.openai.com", destinationPort: 443 },
    chains: [DEFAULT_GROUP, "US-1"],
  }, Date.now(), false, { domains });
  assert.equal(record?.isClaude, true);
});

test("受保护网站持久化与网关接口读写", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "egcc-sites-"));
  try {
    const initial = await loadProtectedSites(dir);
    assert.deepEqual(initial, DEFAULT_PROTECTED_SITES);

    await saveProtectedSites(dir, { presets: ["claude", "openai", "google"], customDomains: ["grok.com"] });
    const reloaded = await loadProtectedSites(dir);
    assert.deepEqual(reloaded, { presets: ["claude", "openai", "google"], customDomains: ["grok.com"] });

    let current = protectedSitesSnapshot(DEFAULT_PROTECTED_SITES);
    const gateway = createGateway({
      stateDir: dir,
      netCore: {
        report: async () => ({ state: "idle", protectedSites: current }),
        protectedSites: () => current,
        setProtectedSites: async (next) => {
          current = protectedSitesSnapshot(next);
          return { ...current, reloaded: true };
        },
      },
    });
    await new Promise((resolve) => gateway.listen(0, "127.0.0.1", resolve));
    const { port } = gateway.address();
    const base = `http://127.0.0.1:${port}`;
    try {
      const getRes = await loopbackFetch(`${base}/__checkcc/net-core/protected-sites`, {
        headers: { "X-CheckCC-Client": "gateway-ui" },
      });
      assert.equal(getRes.status, 200);
      const getJson = await getRes.json();
      assert.equal(getJson.ok, true);
      assert.deepEqual(getJson.protectedSites.presets, ["claude"]);

      const postRes = await loopbackFetch(`${base}/__checkcc/net-core/protected-sites`, {
        method: "POST",
        headers: { "X-CheckCC-Client": "gateway-ui", "Content-Type": "application/json" },
        body: JSON.stringify({ presets: ["claude", "openai", "google"], customDomains: ["https://perplexity.ai"] }),
      });
      assert.equal(postRes.status, 200);
      const postJson = await postRes.json();
      assert.equal(postJson.ok, true);
      assert.equal(postJson.reloaded, true);
      assert.deepEqual(postJson.protectedSites.presets, ["claude", "openai", "google"]);
      assert.deepEqual(postJson.protectedSites.customDomains, ["perplexity.ai"]);
    } finally {
      await new Promise((resolve) => gateway.close(resolve));
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("路由证据忽略保护开启前已建立的旧连接，只审计保护生效后创建的连接", () => {
  const domains = resolveProtectedDomains({ presets: ["claude", "google"] });
  const tClaude = Date.parse("2026-11-28T10:00:00.000Z");
  const tGoogle = Date.parse("2026-11-28T10:05:00.000Z");
  const protectedSince = new Map();
  for (const domain of domains) {
    protectedSince.set(domain, CLAUDE_DOMAINS.includes(domain) ? tClaude : tGoogle);
  }

  const evidence = routingEvidence({
    connections: [
      // Claude 在 10:00 已开启保护，10:02 建立的连接应计入且验证通过
      { id: "c-claude", metadata: { host: "claude.ai" }, chains: ["US-1", DEFAULT_GROUP], start: "2026-11-28T10:02:00.000Z" },
      // Google 在 10:05 才加入保护，10:02 建立的旧长连接走 AUTO-PROXY 不应计入违规
      { id: "c-google-old-1", metadata: { host: "play.googleapis.com" }, chains: ["US-1", "AUTO-PROXY"], start: "2026-11-28T10:02:00.000Z" },
      { id: "c-google-old-2", metadata: { host: "mtalk.google.com" }, chains: ["US-1", "AUTO-PROXY"], start: "2026-11-28T10:04:59.999Z" },
      // 10:05 之后新建的 Google 连接走 CLAUDE-PIN 应计入已验证
      { id: "c-google-new", metadata: { host: "gemini.google.com" }, chains: ["US-1", DEFAULT_GROUP], start: "2026-11-28T10:05:00.000Z" },
    ],
  }, { group: DEFAULT_GROUP, domains, protectedSince });

  assert.equal(evidence.state, "verified");
  assert.equal(evidence.claude, 2);
  assert.equal(evidence.pinned, 2);
  assert.equal(evidence.violations.length, 0);
  // 2 条保护前旧连接归入普通流量统计
  assert.equal(evidence.traffic.proxied, 2);
  assert.equal(evidence.paths.proxied, 4);

  // 保护生效后才建立且未走专用组的连接仍必须判为违规
  const afterViolation = routingEvidence({
    connections: [
      { id: "c-google-bad", metadata: { host: "play.googleapis.com" }, chains: ["US-1", "AUTO-PROXY"], start: "2026-11-28T10:06:00.000Z" },
    ],
  }, { group: DEFAULT_GROUP, domains, protectedSince });
  assert.equal(afterViolation.state, "violation");
  assert.equal(afterViolation.violations.length, 1);
  assert.equal(afterViolation.direct, 0);

  // 缺少 start 时间戳的连接保持 fail-closed，继续计入审计
  const noStart = routingEvidence({
    connections: [
      { id: "c-no-start", metadata: { host: "play.googleapis.com" }, chains: ["US-1", "AUTO-PROXY"] },
    ],
  }, { group: DEFAULT_GROUP, domains, protectedSince });
  assert.equal(noStart.state, "violation");
  assert.equal(noStart.violations.length, 1);

  // 视图文案在 direct=0 但存在非专用组违规时应展示实际违规数，不再显示 "0 条"
  const view = netCoreView({
    enabled: true,
    state: "running",
    tunEnabled: true,
    tunCaptured: true,
    routing: {
      ...afterViolation,
      sampledAt: new Date().toISOString(),
    },
  }, { locale: "zh" });
  assert.equal(view.violationCount, 1);
  assert.match(view.conclusion.detail, /^1 条连接没有走专用出口/);
  assert.match(routingSummary(afterViolation, { locale: "zh" }), /共 1 条，直连 0 条/);

  // 零值/非法时间戳（含 Go time.Time 零值）必须 fail-closed，不能绕过审计
  for (const badStart of ["0001-01-01T00:00:00Z", "1970-01-01T00:00:00Z", 0, "invalid"]) {
    const res = routingEvidence({
      connections: [
        { id: `c-bad-${String(badStart)}`, metadata: { host: "play.googleapis.com" }, chains: ["US-1", "AUTO-PROXY"], start: badStart },
      ],
    }, { group: DEFAULT_GROUP, domains, protectedSince });
    assert.equal(res.state, "violation");
    assert.equal(res.violations.length, 1);
  }

  // RFC3339Nano 带时区偏移（18:04:59.999+08:00 == 10:04:59.999Z < 10:05:00Z）正确识别为保护前连接
  const nanoPre = routingEvidence({
    connections: [
      { id: "c-nano", metadata: { host: "play.googleapis.com" }, chains: ["US-1", "AUTO-PROXY"], start: "2026-11-28T18:04:59.999123456+08:00" },
    ],
  }, { group: DEFAULT_GROUP, domains, protectedSince });
  assert.equal(nanoPre.violations.length, 0);
  assert.equal(nanoPre.state, "unknown");

  // 重叠域名取最早生效时间（fail-closed）且支持普通对象大小写归一化
  const overlapDomains = ["gemini.google.com", "google.com"];
  const overlap = routingEvidence({
    connections: [
      { id: "c-overlap", metadata: { host: "gemini.google.com" }, chains: ["US-1", "AUTO-PROXY"], start: "2026-11-28T10:02:00.000Z" },
      { id: "c-sibling", metadata: { host: "mtalk.google.com" }, chains: ["US-1", "AUTO-PROXY"], start: "2026-11-28T10:02:00.000Z" },
    ],
  }, {
    group: DEFAULT_GROUP,
    domains: overlapDomains,
    protectedSince: { "Gemini.Google.com": tClaude, "Google.com": tGoogle },
  });
  assert.equal(overlap.state, "violation");
  assert.equal(overlap.violations.length, 1);
  assert.equal(overlap.violations[0].host, "gemini.google.com");
});
