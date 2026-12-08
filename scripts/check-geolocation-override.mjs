import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { EnvironmentRuntime, validatePolicy } from "./environment-runtime.mjs";
import { BrowserCloakController } from "./browser-cloak.mjs";
import { createGateway } from "./claude-gateway.mjs";
import { targetFromExit } from "./protection-service.mjs";
import { environmentProfile } from "../src/detection/environment-profile.mjs";

test("validatePolicy 接受合法经纬度或 null，拒绝越界与非法地理位置", () => {
  assert.deepEqual(
    validatePolicy({ geolocation: { latitude: 35.6762, longitude: 139.6503 } }),
    { geolocation: { latitude: 35.6762, longitude: 139.6503, accuracy: 150 } },
  );
  assert.deepEqual(
    validatePolicy({ geolocation: { latitude: 37.7749, longitude: -122.4194, accuracy: 250 } }),
    { geolocation: { latitude: 37.7749, longitude: -122.4194, accuracy: 250 } },
  );
  assert.deepEqual(validatePolicy({ geolocation: null }), { geolocation: null });
  for (const invalid of [
    { geolocation: { latitude: 91, longitude: 0 } },
    { geolocation: { latitude: 0, longitude: -181 } },
    { geolocation: { latitude: Number.NaN, longitude: 10 } },
    { geolocation: { latitude: 10, longitude: 20, accuracy: 0 } },
    { geolocation: "35.67,139.65" },
  ]) {
    assert.throws(() => validatePolicy(invalid));
  }
});

test("targetFromExit 与 environmentProfile 正确透传出口 IP 经纬度", () => {
  const target = targetFromExit({
    consistentCountry: true,
    primary: {
      ip: "203.0.113.10",
      countryCode: "JP",
      city: "Tokyo",
      regionName: "Tokyo",
      timezone: "Asia/Tokyo",
      latitude: 35.6895,
      longitude: 139.6917,
      asn: "AS2516",
      org: "KDDI CORPORATION",
    },
  });
  assert.equal(target.latitude, 35.6895);
  assert.equal(target.longitude, 139.6917);

  const profile = environmentProfile({
    language: target.language,
    locale: target.locale,
    timezone: target.timezone,
    latitude: target.latitude,
    longitude: target.longitude,
  });
  assert.deepEqual(profile.geolocation, { latitude: 35.6895, longitude: 139.6917, accuracy: 150 });
  assert.equal(environmentProfile({ language: "en-US", locale: "en-US" }).geolocation, null);
});

test("网关 profile 持久化经纬度，BrowserCloakController 自动同步到受管浏览器 CDP 覆盖并可在停止时清除", async (t) => {
  const stateDir = await mkdtemp(path.join(tmpdir(), "checkcc-geo-override-"));
  const profileFile = path.join(stateDir, "region-profile.json");
  t.after(() => rm(stateDir, { recursive: true, force: true }));

  const gateway = createGateway({ stateDir, profileFile });
  await new Promise((resolve) => gateway.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => gateway.close(resolve)));

  const gatewayUrl = `http://127.0.0.1:${gateway.address().port}`;
  const origin = "http://localhost:3000";
  const headers = { Origin: origin, "X-CheckCC-Client": "gateway-ui", "Content-Type": "application/json" };

  // 1. 写入带经纬度的出口目标（东京）
  const saveTokyo = await fetch(`${gatewayUrl}/__checkcc/cloak`, {
    method: "POST",
    headers,
    body: JSON.stringify({
      enabled: true,
      target: {
        language: "ja-JP",
        locale: "ja-JP",
        timezone: "Asia/Tokyo",
        countryName: "日本",
        city: "Tokyo",
        latitude: 35.6895,
        longitude: 139.6917,
      },
    }),
  });
  assert.equal(saveTokyo.status, 200);

  const statusAfterSave = await (await fetch(`${gatewayUrl}/__checkcc/status`, { headers })).json();
  assert.equal(statusAfterSave.profile.latitude, 35.6895);
  assert.equal(statusAfterSave.profile.longitude, 139.6917);

  // 2. 构造受管浏览器 CDP mock，验证 apply 下发 Emulation.setGeolocationOverride
  const runtime = new EnvironmentRuntime({ stateDir, networkProxy: null });
  const cdpCalls = [];
  const baseline = { languages: ["zh-CN"], locale: "zh-CN" };
  const client = {
    closed: false,
    send: async (method, params) => {
      cdpCalls.push({ method, params });
      if (method === "Browser.getVersion") return { userAgent: "Mozilla/5.0 Chrome/135.0.0.0" };
      if (method === "Page.addScriptToEvaluateOnNewDocument") return { identifier: "script-2" };
      if (method === "Runtime.evaluate" && params.expression.startsWith("({languages:")) {
        return { result: { value: { ...baseline, protected: false } } };
      }
      if (method === "Runtime.evaluate") {
        return {
          result: {
            value: {
              claudePage: true,
              simplified: [],
              traditional: [],
              vendor: [],
              languages: runtime.policy.languages,
              locale: runtime.policy.locale,
              timezone: runtime.policy.timezone,
              offsetMinutes: runtime.policy.offsetMinutes,
              webrtcRelayOnly: true,
              webrtcDisabled: false,
              fontPathsConsistent: true,
            },
          },
        };
      }
      return {};
    },
  };
  runtime.clients.set("web", {
    kind: "web",
    child: { exitCode: null },
    client,
    origin,
    networkKey: null,
    tasks: new Set(),
    sessions: new Map([["session-1", { script: "script-1", baseline }]]),
  });
  runtime.probeBrowserHeaders = async () => ({ state: "verified", detail: "ok" });

  const cloak = new BrowserCloakController(runtime, { gatewayUrl, intervalMs: 60000 });
  t.after(() => cloak.close());

  await cloak.sync(origin, { launch: false, force: true });
  const geoCall = cdpCalls.find((call) => call.method === "Emulation.setGeolocationOverride");
  assert.deepEqual(geoCall?.params, { latitude: 35.6895, longitude: 139.6917, accuracy: 150 });

  // 3. 切换同国家不同城市（大阪），验证 BrowserCloakController 检测到坐标变化并重新下发
  cdpCalls.length = 0;
  await fetch(`${gatewayUrl}/__checkcc/cloak`, {
    method: "POST",
    headers,
    body: JSON.stringify({
      enabled: true,
      target: {
        language: "ja-JP",
        locale: "ja-JP",
        timezone: "Asia/Tokyo",
        countryName: "日本",
        city: "Osaka",
        latitude: 34.6937,
        longitude: 135.5023,
      },
    }),
  });
  await cloak.sync(origin, { launch: false, force: false });
  const osakaCall = cdpCalls.find((call) => call.method === "Emulation.setGeolocationOverride");
  assert.deepEqual(osakaCall?.params, { latitude: 34.6937, longitude: 135.5023, accuracy: 150 });

  // 4. 恢复时调用 Emulation.clearGeolocationOverride
  cdpCalls.length = 0;
  const restored = await runtime.restore();
  assert.equal(restored.results[0].state, "restored");
  assert.ok(cdpCalls.some((call) => call.method === "Emulation.clearGeolocationOverride"));
});
