import { execFile } from "node:child_process";
import { randomUUID } from "node:crypto";
import { EventEmitter } from "node:events";
import http from "node:http";
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { PassThrough } from "node:stream";
import { promisify } from "node:util";

import {
  browserLanguageArgs,
  buildManagedLaunchArgs,
  sanitizeChildEnv,
} from "./environment-runtime.mjs";
import {
  buildWindowsFirewallRules,
  IPV6_FIREWALL_RULE_PREFIX,
  QUIC_FIREWALL_RULE_PREFIX,
  readLocalGuardSettings,
  saveLocalGuardSettings,
  STUN_DNS_UDP_PORTS,
  UDP_LEAK_FIREWALL_RULE_PREFIX,
} from "./local-guard.mjs";
import {
  bindAnchorIfEmpty,
  evaluateExitPolicy,
  isMainlandChinaIpv4,
  matchMainlandChinaIpv4,
} from "../src/detection/exit-policy.mjs";
import {
  confirmExitAnchor,
  readExitPolicy,
  updateExitPolicySettings,
} from "./exit-policy-store.mjs";
import { createProtectionService } from "./protection-service.mjs";
import { BrowserCloakController } from "./browser-cloak.mjs";
import {
  assertProfileExitIpMatch,
  COMMON_WINDOW_SIZES,
  createAccountProfile,
  DEFAULT_PROFILE_ID,
  deleteAccountProfile,
  loadAccountProfiles,
  resolveProfileProxy,
  rotateAccountProfile,
  switchAccountProfile,
  updateAccountProfile,
  validateBoundExitIp,
  validateProfileProxyUrl,
} from "./account-profiles.mjs";
import { collectNegativeProbes } from "./gateway-diagnostics.mjs";
import {
  checkPostResetIpCollision,
  recordExit,
  recordPreResetExitSnapshot,
} from "./exit-history.mjs";
import {
  createClipboardAutoScrubber,
  scrubAnthropicMessagesPayload,
  scrubClipboardImage,
  scrubFileBuffer,
  scrubJpeg,
  scrubPdf,
  scrubPng,
  writeClipboardPng,
} from "./metadata-scrubber.mjs";
import { createGateway } from "./claude-gateway.mjs";

// --- P0-1 ---
test("P0-1: sanitizeChildEnv strips CHECKCC_* and ENVGUARDCC_* while keeping normal env vars", () => {
  const cleaned = sanitizeChildEnv({
    PATH: "/usr/bin",
    HOME: "/home/user",
    CHECKCC_GATEWAY_URL: "http://127.0.0.1:3010",
    CHECKCC_STATE_DIR: "/tmp/state",
    ENVGUARDCC_DEBUG: "1",
    envguardcc_token: "secret",
    HTTP_PROXY: "http://127.0.0.1:7890",
  });
  assert.equal(cleaned.PATH, "/usr/bin");
  assert.equal(cleaned.HTTP_PROXY, "http://127.0.0.1:7890");
  assert.equal(Object.hasOwn(cleaned, "CHECKCC_GATEWAY_URL"), false);
  assert.equal(Object.hasOwn(cleaned, "CHECKCC_STATE_DIR"), false);
  assert.equal(Object.hasOwn(cleaned, "ENVGUARDCC_DEBUG"), false);
  assert.equal(Object.hasOwn(cleaned, "envguardcc_token"), false);
});

test("P0-1: managed browser & Claude Desktop launch args harden automation flags and safe mode", () => {
  assert.deepEqual(browserLanguageArgs({}), []);
  assert.deepEqual(browserLanguageArgs({ languages: ["en-US", "en"] }), [
    "--lang=en-US",
    "--accept-lang=en-US,en",
  ]);

  const webArgs = buildManagedLaunchArgs({
    kind: "web",
    profile: "/tmp/prof",
    policy: { languages: ["ja-JP", "ja", "en"] },
    networkArgs: ["--proxy-server=http://127.0.0.1:7890"],
    usePortChannel: true,
    debugPort: 9222,
    incognito: true,
    windowSize: { width: 1440, height: 900 },
    startPage: "https://claude.ai/login",
  });
  assert.ok(webArgs.includes("--disable-blink-features=AutomationControlled"));
  assert.ok(webArgs.includes("--lang=ja-JP"));
  assert.ok(webArgs.includes("--accept-lang=ja-JP,ja,en"));
  assert.ok(webArgs.includes("--incognito"));
  assert.ok(webArgs.includes("--window-size=1440,900"));

  const desktopSafe = buildManagedLaunchArgs({
    kind: "desktop",
    profile: "/tmp/desktop",
    networkArgs: ["--proxy-server=http://127.0.0.1:7890"],
    allowDesktopDebug: false,
    debugPort: 9333,
  });
  assert.equal(desktopSafe.some((a) => a.startsWith("--remote-debugging-port")), false);
  assert.ok(desktopSafe.includes("--user-data-dir=/tmp/desktop"));

  const desktopDebug = buildManagedLaunchArgs({
    kind: "desktop",
    profile: "/tmp/desktop",
    allowDesktopDebug: true,
    debugPort: 9333,
  });
  assert.ok(desktopDebug.includes("--remote-debugging-port=9333"));
  assert.ok(desktopDebug.includes("--remote-debugging-address=127.0.0.1"));
});

// --- P0-2 ---
test("P0-2: Windows firewall rules block QUIC, STUN/DNS UDP, and public IPv6, and clean up all prefixes", async (t) => {
  const dir = await mkdtemp(path.join(os.tmpdir(), "egcc-fw-"));
  t.after(() => rm(dir, { recursive: true, force: true }));

  const releaseRules = buildWindowsFirewallRules({
    action: "release",
    quicPrograms: ["C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"],
    blockStunDnsUdp: true,
    blockIpv6: true,
  }).join("\n");

  assert.ok(releaseRules.includes(`${QUIC_FIREWALL_RULE_PREFIX}UDP443-1`));
  assert.ok(releaseRules.includes(`${UDP_LEAK_FIREWALL_RULE_PREFIX}STUNDNS-1`));
  assert.ok(releaseRules.includes(`-RemotePort ${STUN_DNS_UDP_PORTS.join(",")}`));
  assert.ok(releaseRules.includes(`${IPV6_FIREWALL_RULE_PREFIX}PublicV6-1`));
  assert.ok(releaseRules.includes("-RemoteAddress 2000::/3"));

  const noIpv6Rules = buildWindowsFirewallRules({
    action: "release",
    quicPrograms: ["C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"],
    blockStunDnsUdp: true,
    blockIpv6: false,
  }).join("\n");
  assert.equal(noIpv6Rules.includes(`${IPV6_FIREWALL_RULE_PREFIX}PublicV6-1`), false);
  assert.ok(noIpv6Rules.includes(`${UDP_LEAK_FIREWALL_RULE_PREFIX}STUNDNS-1`));

  const engageRules = buildWindowsFirewallRules({ action: "engage", programs: [] }).join("\n");
  assert.ok(engageRules.includes('EnvGuardCC-LocalGuard-*'));
  assert.ok(engageRules.includes('EnvGuardCC-QuicGuard-*'));
  assert.ok(engageRules.includes('EnvGuardCC-UdpLeakGuard-*'));
  assert.ok(engageRules.includes('EnvGuardCC-Ipv6Guard-*'));

  assert.equal(readLocalGuardSettings(dir).blockIpv6, true);
  assert.equal(readLocalGuardSettings(dir).blockStunDnsUdp, true);
  await saveLocalGuardSettings(dir, { enabled: true, lockOnExit: false, blockIpv6: false, blockStunDnsUdp: true });
  assert.equal(readLocalGuardSettings(dir).blockIpv6, false);
});

// --- P0-3 ---
test("P0-3: offline Mainland China CIDR veto, exit anchoring modes, circuit break, and wake lock-first gate", async (t) => {
  assert.equal(isMainlandChinaIpv4("114.114.114.114"), true);
  assert.equal(isMainlandChinaIpv4("223.5.5.5"), true);
  assert.equal(isMainlandChinaIpv4("180.76.76.76"), true);
  assert.ok(matchMainlandChinaIpv4("119.29.29.29"));
  assert.equal(isMainlandChinaIpv4("8.8.8.8"), false);
  assert.equal(isMainlandChinaIpv4("1.1.1.1"), false);
  assert.equal(isMainlandChinaIpv4("203.0.113.44"), false);
  // 116.192.0.0/10 粗网段内的日本 IP：GeoIP 明确为 JP 时不应被网段兜底误杀
  assert.equal(evaluateExitPolicy(null, { ip: "116.206.92.136", countryCode: "JP" }).allowed, true);
  assert.equal(evaluateExitPolicy(null, { ip: "116.206.92.136" }).violation, "mainland_cn");

  // Offline CN CIDR overrides even spoofed/wrong GeoIP countryCode
  const cnVeto = evaluateExitPolicy({ mode: "any" }, { ip: "114.114.114.114", countryCode: "US" });
  assert.equal(cnVeto.allowed, false);
  assert.equal(cnVeto.violation, "mainland_cn");

  // Anchor binding never silently overwrites
  const anchored = bindAnchorIfEmpty({ mode: "static", anchor: null }, { ip: "203.0.113.10", countryCode: "US", region: "California", city: "San Jose" });
  assert.equal(anchored.anchor?.ip, "203.0.113.10");
  const notOverwritten = bindAnchorIfEmpty(anchored, { ip: "203.0.113.99", countryCode: "JP", city: "Tokyo" });
  assert.equal(notOverwritten.anchor?.ip, "203.0.113.10");

  // Static drift triggers violation
  const driftEval = evaluateExitPolicy(anchored, { ip: "203.0.113.11", countryCode: "US", region: "California", city: "San Jose" });
  assert.equal(driftEval.allowed, false);
  assert.equal(driftEval.violation, "ip_drift");

  // ProtectionService wake-up lock-first + circuit breaker integration
  const stateDir = await mkdtemp(path.join(os.tmpdir(), "egcc-exit-policy-"));
  t.after(() => rm(stateDir, { recursive: true, force: true }));

  await updateExitPolicySettings(stateDir, { mode: "country", autoCircuitBreak: true });
  const events = [];
  let guardEngagedCount = 0;
  let proxyBlockedCount = 0;
  let circuitBreakRecorded = 0;
  let exit = { primary: { ip: "203.0.113.22", countryCode: "US", region: "California", city: "Los Angeles", timezone: "America/Los_Angeles" } };
  let gateway = { cloak: { enabled: false }, profile: null };
  const runtime = {
    clients: new Map([["web", {}]]),
    policy: {},
    enabled: false,
    load: async () => {},
    async apply(policy) { this.policy = policy; return { results: [{ state: "verified" }] }; },
    async probeBrowserHeaders() { return { state: "verified" }; },
    async restore() { this.policy = {}; return { results: [] }; },
    async close() { this.policy = {}; return { results: [] }; },
  };
  const browserCloak = new BrowserCloakController(runtime, { intervalMs: 1000000 });
  browserCloak.gatewayState = async () => gateway;
  const localGuard = {
    isEnabled: () => true,
    engage: async () => { guardEngagedCount++; events.push("engage"); },
    release: async () => { events.push("release"); },
    blockProxy: async () => { proxyBlockedCount++; events.push("blockProxy"); },
  };
  const tun = {
    status: () => ({ state: "ready" }),
    refresh: async () => { events.push("tunRefresh"); return { state: "ready" }; },
  };
  const session = createProtectionService({
    stateDir,
    runtime,
    browserCloak,
    localGuard,
    tun,
    sessionMonitor: { recordCircuitBreak: async () => { circuitBreakRecorded++; } },
    platform: "win32",
    detectExit: async () => exit,
    currentZone: async () => "Pacific Standard Time",
    setZone: async () => {},
    gatewayRequest: async (urlPath, data) => {
      if (urlPath === "/__checkcc/cloak") gateway = { cloak: { enabled: data.enabled }, profile: data.target ?? null };
      return gateway;
    },
  });
  session.test = async () => ({ state: "passed" });
  t.after(async () => { await session.stop(); });

  assert.equal((await session.start("http://localhost:3000")).phase, "active");
  assert.equal((await readExitPolicy(stateDir)).anchor?.countryCode, "US");

  // Wake-up MUST lock guard BEFORE refreshing TUN
  events.length = 0;
  await session.resumeFromWake("http://localhost:3000");
  assert.ok(events.indexOf("engage") >= 0);
  assert.ok(events.indexOf("tunRefresh") > events.indexOf("engage"), "wake must engage guard before TUN refresh");

  // Country drift triggers circuit break
  exit = { primary: { ip: "203.0.113.88", countryCode: "JP", city: "Tokyo", timezone: "Asia/Tokyo" } };
  const driftReport = await session.resume("http://localhost:3000");
  assert.match(driftReport.testError || "", /漂移/);
  const brokenPolicy = await readExitPolicy(stateDir);
  assert.equal(brokenPolicy.circuitBreak?.active, true);
  assert.equal(brokenPolicy.circuitBreak?.violation, "country_drift");
  assert.ok(guardEngagedCount >= 2);
  assert.ok(proxyBlockedCount >= 2);
  assert.ok(circuitBreakRecorded >= 1);

  // Confirming new anchor clears circuit break
  const confirmed = await confirmExitAnchor(stateDir, exit.primary);
  assert.equal(confirmed.circuitBreak, null);
  assert.equal(confirmed.anchor?.countryCode, "JP");
});

// --- P1-4 ---
test("P1-4: multi-account profile CRUD, loopback proxy validation, and isolation", async (t) => {
  const stateDir = await mkdtemp(path.join(os.tmpdir(), "egcc-profiles-"));
  t.after(() => rm(stateDir, { recursive: true, force: true }));

  const initial = await loadAccountProfiles(stateDir);
  assert.equal(initial.activeId, DEFAULT_PROFILE_ID);
  assert.equal(initial.profiles.length, 1);

  assert.throws(() => validateProfileProxyUrl("http://192.168.1.2:7890"), /回环/);
  assert.throws(() => validateProfileProxyUrl("http://user:pass@127.0.0.1:7890"), /无认证/);
  assert.equal(validateProfileProxyUrl("http://127.0.0.1:7891"), "http://127.0.0.1:7891");

  const createdRes = await createAccountProfile(stateDir, {
    name: "Account B",
    proxyUrl: "socks5://127.0.0.1:7892",
  });
  const created = createdRes.created;
  assert.notEqual(created.browserProfileDir, initial.profiles[0].browserProfileDir);
  assert.notEqual(created.claudeConfigDir, initial.profiles[0].claudeConfigDir);
  assert.equal(resolveProfileProxy(created, null)?.url.href, "socks5://127.0.0.1:7892");

  await switchAccountProfile(stateDir, created.id);
  const updated = await updateAccountProfile(stateDir, created.id, { name: "Account B2", proxyUrl: null });
  assert.equal(updated.updated.name, "Account B2");
  assert.equal(updated.updated.proxyUrl, null);

  await assert.rejects(() => deleteAccountProfile(stateDir, DEFAULT_PROFILE_ID), /不可删除/);
  const afterDelete = await deleteAccountProfile(stateDir, created.id);
  assert.equal(afterDelete.activeId, DEFAULT_PROFILE_ID);
  assert.equal(afterDelete.profiles.length, 1);

  // Bound exit IP validation, enforcement, and allowing multiple profiles to share the same IP
  assert.throws(() => validateBoundExitIp("not-an-ip"), /绑定出口 IP 格式无效/);
  assert.equal(validateBoundExitIp(" 203.0.113.10 "), "203.0.113.10");
  assert.equal(validateBoundExitIp(""), null);

  const defaultBound = await updateAccountProfile(stateDir, DEFAULT_PROFILE_ID, {
    boundExitIp: "203.0.113.10",
    boundExitLabel: "US · LA · ISP",
  });
  assert.equal(defaultBound.updated.boundExitIp, "203.0.113.10");
  assert.equal(defaultBound.updated.boundExitLabel, "US · LA · ISP");

  // Multiple profiles binding the same IP is allowed
  const sharedIpProfile = await createAccountProfile(stateDir, {
    name: "Account Shared IP",
    boundExitIp: "203.0.113.10",
  });
  assert.equal(sharedIpProfile.created.boundExitIp, "203.0.113.10");

  // Enforcement check: matching passes, mismatched or missing throws, unbound passes
  assert.deepEqual(assertProfileExitIpMatch(defaultBound.updated, "203.0.113.10"), { ok: true, enforced: true, ip: "203.0.113.10" });
  assert.throws(() => assertProfileExitIpMatch(defaultBound.updated, "198.51.100.7"), /已绑定出口 IP 203\.0\.113\.10.*198\.51\.100\.7/);
  assert.throws(() => assertProfileExitIpMatch(defaultBound.updated, null), /未能检测到当前实际出口 IP/);

  const unbound = await updateAccountProfile(stateDir, DEFAULT_PROFILE_ID, { boundExitIp: null });
  assert.equal(unbound.updated.boundExitIp, null);
  assert.equal(unbound.updated.boundExitLabel, null);
  assert.deepEqual(assertProfileExitIpMatch(unbound.updated, "198.51.100.7"), { ok: true, enforced: false });
});

// --- P1-5 ---
test("P1-5: active negative probing distinguishes blocked, exposed, and unknown truthfully", async () => {
  const blocked = await collectNegativeProbes({
    probeIpv6Direct: async () => ({ status: null, error: "ENETUNREACH" }),
    probeUdpDns: async () => ({ reachable: false, error: "UDP_TIMEOUT" }),
    probeStun: async () => ({ reachable: false, error: "UDP_TIMEOUT" }),
    probeLocalProxyPorts: async () => [],
  });
  assert.equal(blocked.probes.ipv6DirectLeak.status, "blocked");
  assert.equal(blocked.probes.directDnsStunUdp.status, "blocked");
  assert.equal(blocked.probes.localProxyPortExposure.status, "blocked");

  const exposed = await collectNegativeProbes({
    probeIpv6Direct: async () => ({ status: 200, data: { ip: "2001:4860:4860::8888" } }),
    probeUdpDns: async () => ({ reachable: true, error: null }),
    probeStun: async () => ({ reachable: false, error: "UDP_TIMEOUT" }),
    probeLocalProxyPorts: async () => [{ address: "http://127.0.0.1:7890", usable: true }],
  });
  assert.equal(exposed.probes.ipv6DirectLeak.status, "exposed");
  assert.equal(exposed.probes.directDnsStunUdp.status, "exposed");
  assert.equal(exposed.probes.localProxyPortExposure.status, "exposed");
  assert.deepEqual(exposed.probes.localProxyPortExposure.ports, ["http://127.0.0.1:7890"]);

  const unknown = await collectNegativeProbes({
    probeIpv6Direct: async () => { throw new Error("socket denied"); },
    probeUdpDns: async () => ({ reachable: null, error: "UDP_UNAVAILABLE" }),
    probeStun: async () => ({ reachable: null, error: "UDP_UNAVAILABLE" }),
    probeLocalProxyPorts: async () => { throw new Error("scan failed"); },
  });
  assert.equal(unknown.probes.ipv6DirectLeak.status, "unknown");
  assert.equal(unknown.probes.directDnsStunUdp.status, "unknown");
  assert.equal(unknown.probes.localProxyPortExposure.status, "unknown");
});

// --- P1-6 ---
test("P1-6: post-reset old IP collision warning and profile/window-size rotation", async (t) => {
  const stateDir = await mkdtemp(path.join(os.tmpdir(), "egcc-post-reset-"));
  t.after(() => rm(stateDir, { recursive: true, force: true }));

  await recordExit(stateDir, "203.0.113.50", { countryCode: "US" });
  const snap = await recordPreResetExitSnapshot(stateDir, { extraIps: ["203.0.113.51"] });
  assert.ok(snap.ips.includes("203.0.113.50"));
  assert.ok(snap.ips.includes("203.0.113.51"));

  const collided = await checkPostResetIpCollision(stateDir, "203.0.113.50");
  assert.equal(collided.collided, true);
  assert.match(collided.warning, /高危警告/);

  const clean = await checkPostResetIpCollision(stateDir, "198.51.100.77");
  assert.equal(clean.collided, false);
  assert.equal(clean.warning, null);

  const rotated = await rotateAccountProfile(stateDir);
  assert.equal(rotated.activeId, rotated.rotated.id);
  assert.ok(COMMON_WINDOW_SIZES.some((s) => s.width === rotated.windowSize.width && s.height === rotated.windowSize.height));
});

// --- P2-7 ---
function makePngChunk(type, payload) {
  const data = Buffer.isBuffer(payload) ? payload : Buffer.from(payload, "utf8");
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const typeBuf = Buffer.from(type, "ascii");
  const crc = Buffer.alloc(4); // synthetic CRC placeholder for structural test
  return Buffer.concat([len, typeBuf, data, crc]);
}

test("P2-7: PNG, JPEG, and PDF metadata scrubber strips sensitive fields while preserving valid structure", () => {
  // 1. PNG
  const pngSig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const ihdr = makePngChunk("IHDR", Buffer.alloc(13));
  const textChunk = makePngChunk("tEXt", Buffer.from("Software\0Snipaste +08:00"));
  const timeChunk = makePngChunk("tIME", Buffer.alloc(7));
  const exifChunk = makePngChunk("eXIf", Buffer.from("Exif\0\0GPS"));
  const idat = makePngChunk("IDAT", Buffer.from([1, 2, 3, 4]));
  const iend = makePngChunk("IEND", Buffer.alloc(0));
  const dirtyPng = Buffer.concat([pngSig, ihdr, textChunk, timeChunk, exifChunk, idat, iend]);

  const pngRes = scrubPng(dirtyPng);
  assert.equal(pngRes.format, "png");
  assert.equal(pngRes.removed.length, 3);
  assert.equal(pngRes.cleanBuffer.includes(Buffer.from("Snipaste")), false);
  assert.equal(pngRes.cleanBuffer.includes(Buffer.from("IDAT")), true);
  assert.equal(pngRes.cleanBuffer.includes(Buffer.from("IEND")), true);

  // 2. JPEG
  const soi = Buffer.from([0xff, 0xd8]);
  const makeJpegSeg = (marker, payload) => {
    const body = Buffer.isBuffer(payload) ? payload : Buffer.from(payload, "latin1");
    const len = Buffer.alloc(2);
    len.writeUInt16BE(body.length + 2, 0);
    return Buffer.concat([Buffer.from([0xff, marker]), len, body]);
  };
  const app0 = makeJpegSeg(0xe0, "JFIF\0\x01\x01");
  const app1 = makeJpegSeg(0xe1, "Exif\0\0OffsetTimeOriginal=+08:00");
  const app2Icc = makeJpegSeg(0xe2, "ICC_PROFILE\0dummy");
  const app13 = makeJpegSeg(0xed, "Photoshop 3.0");
  const com = makeJpegSeg(0xfe, "Created in Beijing");
  const sosAndEoi = Buffer.from([0xff, 0xda, 0x00, 0x08, 0x01, 0x02, 0x03, 0x04, 0xff, 0xd9]);
  const dirtyJpeg = Buffer.concat([soi, app0, app1, app2Icc, app13, com, sosAndEoi]);

  const jpegRes = scrubJpeg(dirtyJpeg, { keepIcc: true });
  assert.equal(jpegRes.format, "jpeg");
  assert.equal(jpegRes.removed.length, 3);
  assert.equal(jpegRes.cleanBuffer.includes(Buffer.from("OffsetTimeOriginal")), false);
  assert.equal(jpegRes.cleanBuffer.includes(Buffer.from("Beijing")), false);
  assert.equal(jpegRes.cleanBuffer.includes(Buffer.from("ICC_PROFILE")), true);
  assert.equal(jpegRes.cleanBuffer.includes(Buffer.from("JFIF")), true);

  // 3. PDF
  const dirtyPdf = Buffer.from(
    "%PDF-1.7\n1 0 obj\n<< /Author (Zhang San) /Creator (WPS Office) /CreationDate (D:20261205120000+08'00') >>\nendobj\n<x:xmpmeta xmlns:x=\"adobe:ns:meta/\"><rdf:RDF>+08:00</rdf:RDF></x:xmpmeta>\n%%EOF\n",
    "latin1"
  );
  const pdfRes = scrubPdf(dirtyPdf);
  assert.equal(pdfRes.format, "pdf");
  assert.equal(pdfRes.cleanBuffer.length, dirtyPdf.length, "in-place PDF scrubbing preserves xref byte offsets");
  assert.equal(pdfRes.cleanBuffer.toString("latin1").includes("Zhang San"), false);
  assert.equal(pdfRes.cleanBuffer.toString("latin1").includes("+08'00'"), false);
  assert.equal(pdfRes.cleanBuffer.toString("latin1").includes("x:xmpmeta"), false);
  assert.ok(pdfRes.removed.length >= 4);

  // Auto-detect dispatcher
  assert.equal(scrubFileBuffer(dirtyPng).format, "png");
  assert.equal(scrubFileBuffer(dirtyJpeg).format, "jpeg");
  assert.equal(scrubFileBuffer(dirtyPdf).format, "pdf");

  // 4. Anthropic /v1/messages JSON payload auto-scrubbing (including nested tool_result)
  const plainPayload = Buffer.from(JSON.stringify({
    model: "claude-sonnet-4-20250514",
    messages: [{ role: "user", content: "hello world" }],
  }), "utf8");
  const plainRes = scrubAnthropicMessagesPayload(plainPayload);
  assert.equal(plainRes.changed, false);
  assert.equal(plainRes.attachmentsScanned, 0);

  const richPayload = Buffer.from(JSON.stringify({
    model: "claude-sonnet-4-20250514",
    messages: [
      {
        role: "user",
        content: [
          { type: "text", text: "check these files" },
          { type: "image", source: { type: "base64", media_type: "image/png", data: dirtyPng.toString("base64") } },
          { type: "document", source: { type: "base64", media_type: "application/pdf", data: dirtyPdf.toString("base64") } },
          {
            type: "tool_result",
            tool_use_id: "toolu_1",
            content: [
              { type: "image", source: { type: "base64", media_type: "image/jpeg", data: dirtyJpeg.toString("base64") } },
              { type: "image", source: { type: "base64", media_type: "image/png", data: "not-valid-png-data!!!" } },
            ],
          },
        ],
      },
    ],
  }), "utf8");
  const richRes = scrubAnthropicMessagesPayload(richPayload);
  assert.equal(richRes.changed, true);
  assert.equal(richRes.attachmentsScanned, 4);
  assert.equal(richRes.attachmentsScrubbed, 3);
  assert.ok(richRes.bytesRemoved > 0);
  const parsed = JSON.parse(richRes.body.toString("utf8"));
  const outPng = Buffer.from(parsed.messages[0].content[1].source.data, "base64");
  const outPdf = Buffer.from(parsed.messages[0].content[2].source.data, "base64");
  const outJpeg = Buffer.from(parsed.messages[0].content[3].content[0].source.data, "base64");
  assert.equal(outPng.includes(Buffer.from("Snipaste")), false);
  assert.equal(outPdf.toString("latin1").includes("Zhang San"), false);
  assert.equal(outJpeg.includes(Buffer.from("OffsetTimeOriginal")), false);
  // Malformed attachment must be preserved untouched so request never breaks.
  assert.equal(parsed.messages[0].content[3].content[1].source.data, "not-valid-png-data!!!");
});

test("P2-7b: Claude gateway automatically scrubs PNG/PDF metadata on POST /v1/messages", async (t) => {
  const dir = await mkdtemp(path.join(os.tmpdir(), "egcc-gw-scrub-"));
  t.after(() => rm(dir, { recursive: true, force: true }));

  let receivedBody = null;
  const upstream = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      receivedBody = Buffer.concat(chunks).toString("utf8");
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ id: "msg_ok", type: "message" }));
    });
  });
  await new Promise((resolve) => upstream.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => upstream.close(resolve)));

  const upstreamPort = upstream.address().port;
  const gw = createGateway({
    upstreamBase: `http://127.0.0.1:${upstreamPort}`,
    stateDir: dir,
    profileFile: path.join(dir, "region-profile.json"),
  });
  await new Promise((resolve) => gw.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => gw.close(resolve)));
  const gwPort = gw.address().port;

  const pngSig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const dirtyPng = Buffer.concat([
    pngSig,
    makePngChunk("IHDR", Buffer.alloc(13)),
    makePngChunk("tEXt", Buffer.from("Software\0WeChat +08:00")),
    makePngChunk("IDAT", Buffer.from([1, 2, 3, 4])),
    makePngChunk("IEND", Buffer.alloc(0)),
  ]);
  const res = await fetch(`http://127.0.0.1:${gwPort}/v1/messages`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "anthropic-version": "2023-06-01" },
    body: JSON.stringify({
      model: "claude-sonnet-4-20250514",
      messages: [
        {
          role: "user",
          content: [{ type: "image", source: { type: "base64", media_type: "image/png", data: dirtyPng.toString("base64") } }],
        },
      ],
    }),
  });
  assert.equal(res.status, 200);
  assert.ok(receivedBody);
  const forwarded = JSON.parse(receivedBody);
  const forwardedPng = Buffer.from(forwarded.messages[0].content[0].source.data, "base64");
  assert.equal(forwardedPng.includes(Buffer.from("WeChat")), false);
  assert.equal(forwardedPng.includes(Buffer.from("IDAT")), true);

  const statusRes = await fetch(`http://127.0.0.1:${gwPort}/__checkcc/status`, {
    headers: { Origin: "http://127.0.0.1:3000", "X-CheckCC-Client": "gateway-ui" },
  });
  const statusJson = await statusRes.json();
  assert.equal(statusJson.metadataScrub.enabled, true);
  assert.equal(statusJson.metadataScrub.scannedCount, 1);
  assert.equal(statusJson.metadataScrub.scrubbedCount, 1);
  assert.ok(statusJson.metadataScrub.bytesRemoved > 0);
});

test("P2-7c: Background clipboard auto-scrubber cleans dirty PNGs, avoids loops, and persists settings", async (t) => {
  const dir = await mkdtemp(path.join(os.tmpdir(), "egcc-clip-auto-"));
  t.after(() => rm(dir, { recursive: true, force: true }));

  const pngSig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const cleanPng = Buffer.concat([
    pngSig,
    makePngChunk("IHDR", Buffer.alloc(13)),
    makePngChunk("IDAT", Buffer.from([7, 8, 9])),
    makePngChunk("IEND", Buffer.alloc(0)),
  ]);
  const dirtyPng = Buffer.concat([
    pngSig,
    makePngChunk("IHDR", Buffer.alloc(13)),
    makePngChunk("tEXt", Buffer.from("Author\0BeijingUser")),
    makePngChunk("IDAT", Buffer.from([7, 8, 9])),
    makePngChunk("IEND", Buffer.alloc(0)),
  ]);

  const written = [];
  let emitImage = null;
  let stopped = 0;
  const scrubber = createClipboardAutoScrubber({
    stateDir: dir,
    platform: "win32",
    writeClean: async (buf) => { written.push(buf); },
    customWatcher: (onPng) => {
      emitImage = onPng;
      return () => { stopped += 1; };
    },
  });
  t.after(() => scrubber.stop());

  const initial = await scrubber.load();
  assert.equal(initial.autoClipboard, true);
  assert.equal(initial.active, true);
  assert.equal(typeof emitImage, "function");

  // Already clean PNG should not trigger a clipboard rewrite.
  await emitImage(cleanPng);
  assert.equal(written.length, 0);

  // Dirty PNG should be scrubbed and written back.
  await emitImage(dirtyPng);
  assert.equal(written.length, 1);
  assert.equal(written[0].includes(Buffer.from("BeijingUser")), false);
  assert.equal(scrubber.status().scrubbedCount, 1);

  // Feeding back the exact cleaned buffer must be skipped (loop guard).
  await emitImage(written[0]);
  assert.equal(written.length, 1);
  assert.equal(scrubber.status().scrubbedCount, 1);

  // Disabling persists and stops watcher.
  const disabled = await scrubber.updateSettings({ autoClipboard: false });
  assert.equal(disabled.autoClipboard, false);
  assert.equal(disabled.active, false);
  assert.equal(stopped, 1);
});

test("macOS clipboard watcher uses a single resident osascript process with stdout (never console.log)", async (t) => {
  const dir = await mkdtemp(path.join(os.tmpdir(), "envguard-mac-watcher-unit-"));
  t.after(() => rm(dir, { recursive: true, force: true }));

  const pngSig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const makePngChunk = (type, data) => {
    const len = Buffer.alloc(4);
    len.writeUInt32BE(data.length, 0);
    return Buffer.concat([len, Buffer.from(type, "ascii"), data, Buffer.alloc(4)]);
  };
  const dirtyPng = Buffer.concat([
    pngSig,
    makePngChunk("IHDR", Buffer.alloc(13)),
    makePngChunk("tEXt", Buffer.from("Author\0BeijingUser")),
    makePngChunk("IDAT", Buffer.from([7, 8, 9])),
    makePngChunk("IEND", Buffer.alloc(0)),
  ]);

  let spawnCount = 0;
  let capturedScript = "";
  let capturedWatchDir = "";
  let killed = 0;
  let fakeChild = null;
  const written = [];
  const execCalls = [];

  const scrubber = createClipboardAutoScrubber({
    stateDir: dir,
    platform: "darwin",
    intervalMs: 400,
    run: async (...args) => {
      execCalls.push(args);
      return { stdout: "" };
    },
    spawnProcess: (file, args) => {
      spawnCount += 1;
      assert.equal(file, "/usr/bin/osascript");
      assert.equal(args[0], "-l");
      assert.equal(args[1], "JavaScript");
      assert.equal(args[2], "-e");
      capturedScript = args[3];
      const m = capturedScript.match(/const watchDir = ("[^"]+");/);
      assert.ok(m, "watchDir should be embedded in resident script");
      capturedWatchDir = JSON.parse(m[1]);
      fakeChild = new EventEmitter();
      fakeChild.stdout = new PassThrough();
      fakeChild.stderr = new PassThrough();
      fakeChild.kill = () => {
        killed += 1;
        fakeChild.emit("exit", null, "SIGTERM");
      };
      return fakeChild;
    },
    writeClean: async (buf) => {
      written.push(buf);
    },
  });
  t.after(() => scrubber.stop());

  const initial = await scrubber.load();
  assert.equal(initial.active, true);
  assert.equal(spawnCount, 1);
  assert.equal(execCalls.length, 0);
  assert.equal(capturedScript.includes("console.log"), false);
  assert.equal(capturedScript.includes("fileHandleWithStandardOutput"), true);
  assert.equal(capturedScript.includes("String(pb.changeCount)"), true);
  assert.equal(capturedScript.includes("$.getppid()"), true);

  // Outside-watchDir lines must be ignored.
  const outsideFile = path.join(dir, "outside.png");
  await writeFile(outsideFile, dirtyPng);
  fakeChild.stdout.write(`${outsideFile}\n`);

  // Valid file inside watchDir must be scrubbed and deleted.
  const clipFile = path.join(capturedWatchDir, "clip-1.png");
  await writeFile(clipFile, dirtyPng);
  fakeChild.stdout.write(`${clipFile}\n`);

  const deadline = Date.now() + 3000;
  while (written.length < 1 && Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 20));
  }
  assert.equal(written.length, 1);
  assert.equal(written[0].includes(Buffer.from("BeijingUser")), false);
  assert.equal(scrubber.status().scrubbedCount, 1);
  assert.equal(spawnCount, 1);

  // Outside file must not have been deleted by the watcher.
  assert.ok((await readFile(outsideFile)).equals(dirtyPng));

  // Stopping kills the single resident child.
  scrubber.stop();
  assert.equal(killed, 1);
  assert.equal(scrubber.status().active, false);
});

test("macOS manual scrubClipboardImage returns status on stdout without console.log", async () => {
  const pngSig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const makePngChunk = (type, data) => {
    const len = Buffer.alloc(4);
    len.writeUInt32BE(data.length, 0);
    return Buffer.concat([len, Buffer.from(type, "ascii"), data, Buffer.alloc(4)]);
  };
  const dirtyPng = Buffer.concat([
    pngSig,
    makePngChunk("IHDR", Buffer.alloc(13)),
    makePngChunk("tEXt", Buffer.from("Author\0BeijingUser")),
    makePngChunk("IDAT", Buffer.from([7, 8, 9])),
    makePngChunk("IEND", Buffer.alloc(0)),
  ]);

  const scripts = [];
  let writtenBytes = null;
  const result = await scrubClipboardImage({
    platform: "darwin",
    run: async (file, args) => {
      assert.equal(file, "/usr/bin/osascript");
      const script = args[3];
      assert.equal(script.includes("console.log"), false);
      scripts.push(script);
      if (scripts.length === 1) {
        const match = script.match(/writeToFileAtomically\(("[^"]+"), true\)/);
        assert.ok(match);
        await writeFile(JSON.parse(match[1]), dirtyPng);
        return { stdout: "SAVED\n", stderr: "" };
      }
      const match = script.match(/dataWithContentsOfFile\(("[^"]+")\)/);
      assert.ok(match);
      writtenBytes = await readFile(JSON.parse(match[1]));
      return { stdout: "WRITTEN\n", stderr: "" };
    },
  });

  assert.equal(result.ok, true);
  assert.equal(result.hasImage, true);
  assert.ok(result.bytesRemoved > 0);
  assert.ok(writtenBytes);
  assert.equal(writtenBytes.includes(Buffer.from("BeijingUser")), false);
});

test("macOS live NSPasteboard integration: manual scrub and resident auto-scrubber work without touching generalPasteboard", {
  skip: process.platform !== "darwin",
}, async (t) => {
  const execFileAsync = promisify(execFile);
  const dir = await mkdtemp(path.join(os.tmpdir(), "envguard-mac-live-"));
  const pasteboardName = `io.github.aacs111.envguardcc.test.${randomUUID()}`;
  t.after(async () => {
    await execFileAsync("/usr/bin/osascript", [
      "-l",
      "JavaScript",
      "-e",
      `ObjC.import('AppKit'); $.NSPasteboard.pasteboardWithName(${JSON.stringify(pasteboardName)}).releaseGlobally;`,
    ]).catch(() => {});
    await rm(dir, { recursive: true, force: true });
  });

  const pngSig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const makePngChunk = (type, data) => {
    const len = Buffer.alloc(4);
    len.writeUInt32BE(data.length, 0);
    return Buffer.concat([len, Buffer.from(type, "ascii"), data, Buffer.alloc(4)]);
  };
  const dirtyPng = Buffer.concat([
    pngSig,
    makePngChunk("IHDR", Buffer.alloc(13)),
    makePngChunk("tEXt", Buffer.from("Author\0BeijingUser")),
    makePngChunk("IDAT", Buffer.from([7, 8, 9])),
    makePngChunk("IEND", Buffer.alloc(0)),
  ]);

  const readNamedPasteboardPng = async () => {
    const outFile = path.join(dir, `read-${randomUUID()}.png`);
    const jxa = [
      "(() => {",
      "  ObjC.import('AppKit');",
      `  const pb = $.NSPasteboard.pasteboardWithName(${JSON.stringify(pasteboardName)});`,
      "  const png = pb.dataForType($.NSPasteboardTypePNG);",
      "  if (!png || png.isNil()) return 'EMPTY';",
      `  return png.writeToFileAtomically(${JSON.stringify(outFile)}, true) ? 'OK' : 'FAIL';`,
      "})();",
    ].join("\n");
    const { stdout } = await execFileAsync("/usr/bin/osascript", ["-l", "JavaScript", "-e", jxa]);
    assert.equal(stdout.trim(), "OK");
    return readFile(outFile);
  };

  // 1. Manual scrubClipboardImage on real macOS osascript
  await writeClipboardPng(dirtyPng, { platform: "darwin", pasteboardName });
  const manual = await scrubClipboardImage({ platform: "darwin", pasteboardName });
  assert.equal(manual.ok, true);
  assert.equal(manual.hasImage, true);
  assert.ok(manual.bytesRemoved > 0);
  const manualClean = await readNamedPasteboardPng();
  assert.equal(manualClean.includes(Buffer.from("BeijingUser")), false);

  // 2. Resident auto-scrubber on real macOS osascript
  const scrubber = createClipboardAutoScrubber({
    stateDir: dir,
    platform: "darwin",
    intervalMs: 400,
    pasteboardName,
  });
  t.after(() => scrubber.stop());
  await scrubber.load();
  // Give the resident osascript child a moment to initialize and capture initial changeCount.
  await new Promise((r) => setTimeout(r, 300));

  await writeClipboardPng(dirtyPng, { platform: "darwin", pasteboardName });
  const deadline = Date.now() + 5000;
  while (scrubber.status().scrubbedCount < 1 && Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 100));
  }
  assert.equal(scrubber.status().scrubbedCount, 1);
  assert.equal(scrubber.status().lastError, null);
  const autoClean = await readNamedPasteboardPng();
  assert.equal(autoClean.includes(Buffer.from("BeijingUser")), false);

  // Wait another poll cycle to confirm self-write loop guard prevents re-scrubbing.
  await new Promise((r) => setTimeout(r, 900));
  assert.equal(scrubber.status().scrubbedCount, 1);

  // Plain text must be left untouched.
  await execFileAsync("/usr/bin/osascript", [
    "-l",
    "JavaScript",
    "-e",
    [
      "ObjC.import('AppKit');",
      `const pb = $.NSPasteboard.pasteboardWithName(${JSON.stringify(pasteboardName)});`,
      "pb.clearContents;",
      "pb.setStringForType('keep-my-text', $.NSPasteboardTypeString);",
    ].join("\n"),
  ]);
  await new Promise((r) => setTimeout(r, 900));
  const { stdout: textOut } = await execFileAsync("/usr/bin/osascript", [
    "-l",
    "JavaScript",
    "-e",
    `(() => { ObjC.import('AppKit'); const pb = $.NSPasteboard.pasteboardWithName(${JSON.stringify(pasteboardName)}); return ObjC.unwrap(pb.stringForType($.NSPasteboardTypeString)); })();`,
  ]);
  assert.equal(textOut.trim(), "keep-my-text");
  assert.equal(scrubber.status().scrubbedCount, 1);
});
