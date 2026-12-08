import test from "node:test";
import assert from "node:assert/strict";
import { collectDnsDiagnostics, selectPrimaryGeoSource, stabilizeExitPrimary } from "./gateway-diagnostics.mjs";

const upstream = new URL("https://api.anthropic.com/");
const reference = (answers) => ({ status: 200, data: { Status: 0, Answer: answers.map((data) => ({ type: 1, data })) } });

test("proxy DNS diagnostics skip target OS lookup and check CONNECT plus two DoH sources", async () => {
  const visited = [];
  const result = await collectDnsDiagnostics(upstream, {
    inspect: () => ({ mode: "http-connect" }),
    lookupTarget: () => { throw new Error("Target OS lookup must not execute"); },
    requestProbe: async (url, options) => {
      visited.push(url.hostname);
      if (url.hostname === upstream.hostname) return { status: 401 };
      assert.equal(url.searchParams.get("name"), upstream.hostname);
      assert.equal(options.headers.accept, "application/dns-json");
      return reference(["1.1.1.1"]);
    },
  });
  assert.equal(result.localLookupSkipped, true);
  assert.equal(result.error, null);
  assert.equal(result.referenceAgreement, true);
  assert.deepEqual(visited, [upstream.hostname, "cloudflare-dns.com", "dns.google"]);
});

test("failed proxy CONNECT is terminal and never falls back to target OS DNS", async () => {
  const result = await collectDnsDiagnostics(upstream, {
    inspect: () => ({ mode: "http-connect" }),
    lookupTarget: () => { throw new Error("No direct fallback"); },
    requestProbe: async () => ({ status: null, error: "ECONNREFUSED" }),
  });
  assert.equal(result.error, "ECONNREFUSED");
  assert.equal(result.referenceAgreement, null);
});

test("CDN answer differences are reference differences, not proven DNS leakage", async () => {
  const result = await collectDnsDiagnostics(upstream, {
    inspect: () => ({ mode: "http-connect" }),
    requestProbe: async (url) => url.hostname === upstream.hostname ? { status: 200 } : reference([url.hostname === "dns.google" ? "8.8.8.8" : "1.1.1.1"]),
  });
  assert.equal(result.referenceAgreement, false);
  assert.equal(result.error, null);
});

test("fake-IP answers and unavailable DoH data cannot verify DNS consistency", async () => {
  const result = await collectDnsDiagnostics(upstream, {
    inspect: () => ({ mode: "http-connect" }),
    requestProbe: async (url) => url.hostname === upstream.hostname ? { status: 200 } : reference(["198.18.1.2"]),
  });
  assert.equal(result.referenceAgreement, null);
});

test("direct route reports actual system DNS without claiming proxy protection", async () => {
  let lookups = 0;
  const result = await collectDnsDiagnostics(upstream, {
    inspect: () => ({ mode: "direct" }),
    lookupTarget: async (hostname) => { lookups++; return { hostname, addresses: [{ address: "1.1.1.1", family: 4 }], resolvers: ["192.168.1.1"], error: null }; },
    requestProbe: async () => reference(["1.1.1.1"]),
  });
  assert.equal(lookups, 1);
  assert.equal(result.mode, "system");
  assert.equal(result.localLookupSkipped, false);
  assert.equal(result.routeStatus, null);
});

test("selectPrimaryGeoSource prefers sticky provider when available and falls back otherwise", () => {
  const ipwho = { source: "ipwho.is", ip: "155.103.255.247", countryCode: "US", city: "Sheridan" };
  const ipsb = { source: "ip.sb", ip: "155.103.255.247", countryCode: "US", city: "Lanham" };
  assert.equal(selectPrimaryGeoSource([ipwho, ipsb], null)?.source, "ipwho.is");
  assert.equal(selectPrimaryGeoSource([ipwho, ipsb], "ip.sb")?.source, "ip.sb");
  assert.equal(selectPrimaryGeoSource([ipwho, ipsb], "ipwho.is")?.source, "ipwho.is");
  assert.equal(selectPrimaryGeoSource([ipsb], "ipwho.is")?.source, "ip.sb");
  assert.equal(selectPrimaryGeoSource([], "ipwho.is"), null);
});

test("stabilizeExitPrimary preserves city/timezone/source for same IP during transient provider fallback, but updates on IP change", () => {
  const prev = {
    source: "ipwho.is",
    ip: "155.103.255.247",
    countryCode: "US",
    city: "Sheridan",
    regionName: "Wyoming",
    timezone: "America/Denver",
    latitude: 44.7972,
    longitude: -106.9562,
    asn: "AS6079",
    org: "JY Mobile Communications",
    elapsedMs: 300,
  };
  const fallbackSameIp = {
    sources: [{
      source: "ip.sb",
      ip: "155.103.255.247",
      countryCode: "US",
      city: "Lanham",
      regionName: "Maryland",
      timezone: "America/New_York",
      latitude: 38.9673,
      longitude: -76.8619,
      asn: "AS6079",
      org: "JY Mobile Communications",
      elapsedMs: 180,
    }],
    primary: {
      source: "ip.sb",
      ip: "155.103.255.247",
      countryCode: "US",
      city: "Lanham",
      regionName: "Maryland",
      timezone: "America/New_York",
      latitude: 38.9673,
      longitude: -76.8619,
      asn: "AS6079",
      org: "JY Mobile Communications",
      elapsedMs: 180,
    },
    consistentCountry: null,
  };

  const stabilized = stabilizeExitPrimary(fallbackSameIp, prev);
  assert.equal(stabilized.primary.source, "ipwho.is");
  assert.equal(stabilized.primary.city, "Sheridan");
  assert.equal(stabilized.primary.regionName, "Wyoming");
  assert.equal(stabilized.primary.timezone, "America/Denver");
  assert.equal(stabilized.primary.elapsedMs, 180);

  const newIpExit = {
    sources: [{ source: "ip.sb", ip: "198.51.100.8", countryCode: "US", city: "Seattle", regionName: "Washington", timezone: "America/Los_Angeles", elapsedMs: 120 }],
    primary: { source: "ip.sb", ip: "198.51.100.8", countryCode: "US", city: "Seattle", regionName: "Washington", timezone: "America/Los_Angeles", elapsedMs: 120 },
    consistentCountry: null,
  };
  const changed = stabilizeExitPrimary(newIpExit, prev);
  assert.equal(changed.primary.source, "ip.sb");
  assert.equal(changed.primary.city, "Seattle");
  assert.equal(changed.primary.timezone, "America/Los_Angeles");
});
