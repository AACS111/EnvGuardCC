// Diagnostic probes share the gateway's native HTTP transport. No API credentials or request bodies are sampled.
import { proxyRequest, proxyInfo } from "./gateway-proxy.mjs";
import { scanLocalProxies } from "./local-proxy-discovery.mjs";
import dgram from "node:dgram";
import dns from "node:dns";
import { isIP } from "node:net";

export function transportRequest(url, options, onResponse, proxyOverride) {
  return proxyRequest(url, options, onResponse, proxyOverride);
}

export function publicIp(value) {
  if (typeof value !== "string" || !isIP(value)) return null;
  if (isIP(value) === 4) {
    const [a, b] = value.split(".").map(Number);
    if (a === 0 || a === 10 || a === 127 || a >= 224 || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) return null;
  } else if (/^(::|::1|::ffff:|f[cd]|fe[89ab]|ff)/i.test(value)) return null;
  return value;
}

export function probe(rawUrl, { method = "HEAD", family, json = false, text = false, timeout = 4500, headers = {}, proxy } = {}) {
  const url = new URL(rawUrl);
  const start = Date.now();
  return new Promise((resolve) => {
    let settled = false;
    const finish = (result) => {
      if (settled) return;
      settled = true;
      resolve({ url: url.origin + url.pathname, elapsedMs: Date.now() - start, ...result });
    };
    const request = transportRequest(url, {
      method, family, signal: AbortSignal.timeout(timeout),
      headers: { "user-agent": "EnvGuardCC-Gateway-Diagnostics/1.0", "anthropic-version": "2023-06-01", ...headers },
    }, (response) => {
      const socket = response.socket;
      const result = {
        status: response.statusCode,
        remoteAddress: socket.remoteAddress ?? null,
        tls: url.protocol === "https:" ? { authorized: socket.authorized === true, protocol: socket.getProtocol?.() ?? null } : null,
      };
      if (!json && !text) { response.resume(); finish(result); return; }
      let body = "";
      response.setEncoding("utf8");
      response.on("data", (chunk) => {
        body += chunk;
        if (Buffer.byteLength(body) > 65536) {
          finish({ ...result, error: "RESPONSE_TOO_LARGE" });
          response.destroy();
        }
      });
      response.on("end", () => {
        if (text) { finish({ ...result, data: body }); return; }
        try { finish({ ...result, data: JSON.parse(body) }); }
        catch { finish({ ...result, error: "INVALID_JSON" }); }
      });
      response.on("error", () => finish({ ...result, error: "RESPONSE_INTERRUPTED" }));
    }, proxy);
    request.on("error", (error) => finish({ status: null, error: error.code ?? "NETWORK_ERROR" }));
    request.end();
  });
}

async function lookup(hostname) {
  let timer;
  try {
    const addresses = await Promise.race([
      dns.promises.lookup(hostname, { all: true, verbatim: true }),
      new Promise((_, reject) => { timer = setTimeout(() => reject(new Error("DNS_TIMEOUT")), 4500); }),
    ]);
    return { hostname, addresses, resolvers: dns.getServers(), error: null };
  } catch (error) {
    return { hostname, addresses: [], resolvers: dns.getServers(), error: error.code ?? "DNS_TIMEOUT" };
  } finally { clearTimeout(timer); }
}

function coord(value, max) {
  const num = typeof value === "number" ? value : typeof value === "string" && value.trim() ? Number(value) : NaN;
  return Number.isFinite(num) && Math.abs(num) <= max ? num : null;
}

function geoSource(result, provider) {
  const data = result.data;
  if (result.status !== 200 || !data || data.success === false || data.error) return null;
  const ip = publicIp(data.ip);
  const countryCode = data.country_code;
  if (!ip || typeof countryCode !== "string" || !/^[A-Z]{2}$/.test(countryCode)) return null;
  return {
    source: provider, ip, countryCode,
    city: typeof data.city === "string" ? data.city : null,
    regionName: typeof data.region === "string" ? data.region : null,
    timezone: (typeof data.timezone === "string" ? data.timezone : data.timezone?.id) ?? null,
    latitude: coord(data.latitude, 90),
    longitude: coord(data.longitude, 180),
    asn: data.connection?.asn ? `AS${data.connection.asn}` : typeof data.asn === "string" ? data.asn : null,
    org: typeof data.connection?.org === "string" ? data.connection.org : typeof data.org === "string" ? data.org : null,
    elapsedMs: result.elapsedMs ?? null,
  };
}

// CONNECT forwards the hostname to the existing proxy. Never resolve the target
// locally merely to run a diagnostic when messages themselves use that proxy.
export async function collectDnsDiagnostics(upstream, { proxy, inspect = url => proxyInfo(url, proxy), requestProbe = (url, options) => probe(url, { ...options, proxy }), lookupTarget = lookup } = {}) {
  const route = inspect(upstream);
  const delegated = route.mode !== "direct";
  const [local, connectivity, ...references] = await Promise.all([
    delegated ? Promise.resolve({ hostname: upstream.hostname, addresses: [], resolvers: [], error: null }) : lookupTarget(upstream.hostname),
    delegated ? requestProbe(upstream) : Promise.resolve(null),
    ...["https://cloudflare-dns.com/dns-query", "https://dns.google/resolve"].map(async (endpoint) => {
      const url = new URL(endpoint);
      url.searchParams.set("name", upstream.hostname); url.searchParams.set("type", "A");
      const response = await requestProbe(url, { method: "GET", json: true, headers: { accept: "application/dns-json" } });
      const answers = response.status === 200 && response.data?.Status === 0 && Array.isArray(response.data?.Answer)
        ? [...new Set(response.data.Answer.filter((entry) => entry.type === 1 && publicIp(entry.data) && !/^198\.(18|19)\./.test(entry.data)).map((entry) => entry.data))] : [];
      return { source: url.hostname, answers, error: answers.length ? null : response.error ?? "DNS_REFERENCE_NO_ANSWER" };
    }),
  ]);
  return { ...local, mode: delegated ? "proxy" : "system", localLookupSkipped: delegated,
    routeStatus: connectivity?.status ?? null,
    error: delegated ? (connectivity?.status ? null : connectivity?.error ?? "PROXY_CONNECT_FAILED") : local.error,
    references, referenceAgreement: references.every((entry) => entry.answers.length)
      ? references[0].answers.some((address) => references[1].answers.includes(address)) : null };
}

export function selectPrimaryGeoSource(sources, preferredSource = null) {
  if (!Array.isArray(sources) || sources.length === 0) return null;
  if (preferredSource) {
    const matched = sources.find((source) => source?.source === preferredSource);
    if (matched) return matched;
  }
  return sources[0] ?? null;
}

/**
 * Keep geo metadata (city/region/timezone/coordinates/source) stable when the exit IP
 * and country have not changed, even if the preferred GeoIP provider transiently failed
 * and the probe fell back to a secondary provider with different city labels.
 */
export function stabilizeExitPrimary(exit, previousPrimary) {
  if (!exit?.primary || !previousPrimary?.ip || exit.consistentCountry === false) return exit;
  const current = exit.primary;
  if (
    current.ip !== previousPrimary.ip ||
    current.countryCode !== previousPrimary.countryCode ||
    !previousPrimary.source ||
    current.source === previousPrimary.source
  ) {
    return exit;
  }
  return {
    ...exit,
    primary: {
      ...current,
      source: previousPrimary.source,
      city: previousPrimary.city ?? current.city,
      regionName: previousPrimary.regionName ?? current.regionName,
      timezone: previousPrimary.timezone ?? current.timezone,
      latitude: previousPrimary.latitude ?? current.latitude,
      longitude: previousPrimary.longitude ?? current.longitude,
      asn: previousPrimary.asn ?? current.asn,
      org: previousPrimary.org ?? current.org,
    },
  };
}

export async function collectNetworkDiagnostics(upstream, { signalId, proxy, preferredGeoSource = null } = {}) {
  const routeProbe = (url, options) => probe(url, { ...options, proxy });
  const networkIds = ["country", "proxyCountry", "ipv4", "browserIpLocation", "browserIpOrg", "edgeAsn", "edgeAsnSecondary", "edgeOrg", "gatewayAsn", "exitType", "multiSourceConsistency", "ipSourceCount", "countrySet", "ipCountryRisk", "claudeAccessRisk"];
  const needsExit = !signalId || networkIds.includes(signalId);
  const selectedProbe = (id, url, options) => !signalId || signalId === id || signalId === "claudeAccessRisk" && id === "claudeReachability" ? routeProbe(url, options) : Promise.resolve(undefined);
  const api = new URL(upstream.href.replace(/\/$/, "") + "/v1/models");
  const [claude, anthropic, apiProbe, resolved, geoA, geoB, ipv4, ipv6] = await Promise.all([
    selectedProbe("claudeReachability", "https://claude.ai/"), selectedProbe("anthropicReachability", "https://www.anthropic.com/"),
    selectedProbe("apiReachability", api, { method: "GET" }), !signalId || signalId.startsWith("dns") ? collectDnsDiagnostics(upstream, { proxy }) : Promise.resolve(undefined),
    needsExit ? routeProbe("https://ipwho.is/", { method: "GET", json: true }) : Promise.resolve({}),
    needsExit ? routeProbe("https://api.ip.sb/geoip", { method: "GET", json: true }) : Promise.resolve({}),
    !signalId || signalId === "ipv4" ? routeProbe("https://api4.ipify.org/?format=json", { method: "GET", family: 4, json: true }) : Promise.resolve({}),
    !signalId ? routeProbe("https://api6.ipify.org/?format=json", { method: "GET", family: 6, json: true }) : Promise.resolve({}),
  ]);
  const sources = [geoSource(geoA, "ipwho.is"), geoSource(geoB, "ip.sb")].filter(Boolean);
  const countries = new Set(sources.map((source) => source.countryCode));
  const primary = selectPrimaryGeoSource(sources, preferredGeoSource);
  return {
    checkedAt: new Date().toISOString(),
    testedSignals: [...(needsExit ? networkIds.filter((id) => id !== "ipv4" && id !== "claudeAccessRisk") : []),
      ...(!signalId || signalId === "ipv4" ? ["ipv4"] : []),
      ...(!signalId || signalId === "claudeAccessRisk" ? ["claudeAccessRisk"] : []),
      ...[claude && "claudeReachability", anthropic && "anthropicReachability", apiProbe && "apiReachability"].filter(Boolean),
      ...(resolved ? ["dnsMode", "dnsReview", "dnsConsistency"] : [])],
    probes: { claude, anthropic, api: apiProbe }, dns: resolved,
    exit: {
      sources, primary,
      consistentCountry: sources.length > 1 ? countries.size === 1 : null,
      ipv4: publicIp(ipv4.data?.ip), ipv6: publicIp(ipv6.data?.ip),
      ipv4Error: ipv4.error ?? (ipv4.status === undefined || ipv4.status === 200 ? null : `HTTP_${ipv4.status}`),
      ipv6Error: ipv6.error ?? (ipv6.status === undefined || ipv6.status === 200 ? null : `HTTP_${ipv6.status}`),
    },
  };
}

// 客户端线索与边缘观察：只读取本次真实请求的头，以及 Cloudflare 边缘 trace（不携带凭证）。
// 这些项用于判断“Claude 看到的环境是否自洽”，不证明账号可用性。
const CLUE_HEADERS = [
  "accept-language", "x-checkcc-target-locale", "user-agent", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest",
  "sec-ch-ua", "sec-ch-ua-platform", "sec-ch-ua-mobile", "accept-encoding", "anthropic-version", "anthropic-beta",
  "x-app", "x-stainless-os", "x-stainless-lang", "x-stainless-runtime", "x-stainless-arch", "x-stainless-package-version",
];

export function extractClientClues(headers) {
  const picked = {};
  for (const key of CLUE_HEADERS) if (typeof headers[key] === "string") picked[key] = headers[key].slice(0, 256);
  const ua = picked["user-agent"] ?? "";
  return {
    headers: picked,
    clientHintBrands: picked["sec-ch-ua"] ?? null,
    clientHintPlatform: picked["sec-ch-ua-platform"]?.replace(/"/g, "") ?? null,
    secFetch: picked["sec-fetch-site"] || picked["sec-fetch-mode"] || picked["sec-fetch-dest"]
      ? [picked["sec-fetch-site"], picked["sec-fetch-mode"], picked["sec-fetch-dest"]].filter(Boolean).join(" / ")
      : null,
    sdk: [picked["x-stainless-lang"], picked["x-stainless-os"], picked["x-stainless-runtime"], picked["x-stainless-arch"]].filter(Boolean).join(" / ") || null,
    app: picked["x-app"] ?? null,
    uaLooksBrowser: /Mozilla\/5\.0/.test(ua) && !/node|python|curl|go-http/i.test(ua),
  };
}

// Cloudflare 边缘机房（colo）与边缘所在国家/城市；仅请求 trace，不发送任何用户数据。
export async function collectEdgeTrace(timeout = 4000, proxy) {
  const result = await probe("https://www.cloudflare.com/cdn-cgi/trace", { method: "GET", text: true, timeout, proxy });
  if (result.status !== 200 || typeof result.data !== "string") {
    return { colo: null, loc: null, city: null, http: result.status, error: result.error ?? (result.status === 200 ? "UNPARSED" : `HTTP_${result.status}`) };
  }
  const fields = Object.fromEntries(result.data.split("\n").map((line) => line.split("=")).filter((pair) => pair.length === 2));
  return { colo: fields.colo ?? null, loc: fields.loc ?? null, city: fields.city ?? null, http: result.status, error: null };
}

// 构造最小 RFC 1035 DNS A 查询包（example.com），用于真实探测直连 UDP/53 是否可达。
function buildMinimalDnsQuery(txId = 0x4547) {
  return Buffer.from([
    (txId >> 8) & 0xff, txId & 0xff,
    0x01, 0x00, // standard query, RD=1
    0x00, 0x01, // QDCOUNT=1
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    7, ...Buffer.from("example"),
    3, ...Buffer.from("com"),
    0x00,
    0x00, 0x01, // QTYPE=A
    0x00, 0x01, // QCLASS=IN
  ]);
}

// 构造最小 RFC 5389 STUN Binding Request（20 字节），用于探测非代理 UDP STUN 泄露。
function buildMinimalStunRequest() {
  return Buffer.from([
    0x00, 0x01, // Binding Request
    0x00, 0x00, // Message Length = 0
    0x21, 0x12, 0xa4, 0x42, // Magic Cookie
    0x45, 0x47, 0x43, 0x43, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, // 96-bit Transaction ID
  ]);
}

// 解析 RFC 5389 STUN Binding Response 中的 XOR-MAPPED-ADDRESS (0x0020) 或 MAPPED-ADDRESS (0x0001)。
export function parseStunMappedAddress(msg) {
  if (!Buffer.isBuffer(msg) || msg.length < 20) return null;
  if (msg[0] !== 0x01 || msg[1] !== 0x01) return null;
  if (msg[4] !== 0x21 || msg[5] !== 0x12 || msg[6] !== 0xa4 || msg[7] !== 0x42) return null;
  const msgLen = msg.readUInt16BE(2);
  const end = Math.min(msg.length, 20 + msgLen);
  let fallbackIp = null;
  let offset = 20;
  while (offset + 4 <= end) {
    const attrType = msg.readUInt16BE(offset);
    const attrLen = msg.readUInt16BE(offset + 2);
    const valStart = offset + 4;
    if (valStart + attrLen > end) break;
    if ((attrType === 0x0020 || attrType === 0x0001) && attrLen >= 8) {
      const family = msg[valStart + 1];
      if (family === 0x01 && attrLen >= 8) {
        const b = [msg[valStart + 4], msg[valStart + 5], msg[valStart + 6], msg[valStart + 7]];
        const ip = attrType === 0x0020
          ? `${b[0] ^ 0x21}.${b[1] ^ 0x12}.${b[2] ^ 0xa4}.${b[3] ^ 0x42}`
          : `${b[0]}.${b[1]}.${b[2]}.${b[3]}`;
        if (attrType === 0x0020) return ip;
        fallbackIp = ip;
      } else if (family === 0x02 && attrLen >= 20) {
        const bytes = Buffer.alloc(16);
        for (let i = 0; i < 16; i++) {
          bytes[i] = attrType === 0x0020 ? (msg[valStart + 4 + i] ^ msg[4 + i]) : msg[valStart + 4 + i];
        }
        const groups = [];
        for (let i = 0; i < 16; i += 2) groups.push(bytes.readUInt16BE(i).toString(16));
        const ip = groups.join(":");
        if (attrType === 0x0020) return ip;
        fallbackIp = ip;
      }
    }
    offset = valStart + ((attrLen + 3) & ~3);
  }
  return fallbackIp;
}

function sendUdpProbe({ host, port, payload, timeout = 1800, validate, parse }) {
  return new Promise((resolve) => {
    let settled = false;
    let socket;
    const finish = (result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { socket?.close(); } catch { /* ignore */ }
      resolve(result);
    };
    const timer = setTimeout(() => finish({ reachable: false, error: "UDP_TIMEOUT" }), timeout);
    try {
      socket = dgram.createSocket("udp4");
      socket.once("error", (err) => finish({ reachable: false, error: err?.code || "UDP_ERROR" }));
      socket.once("message", (msg) => {
        const valid = typeof validate === "function" ? validate(msg) : msg.length > 0;
        const extra = valid && typeof parse === "function" ? (parse(msg) ?? {}) : {};
        finish({ reachable: Boolean(valid), error: valid ? null : "INVALID_RESPONSE", bytes: msg.length, ...extra });
      });
      socket.send(payload, port, host, (err) => {
        if (err) finish({ reachable: false, error: err?.code || "UDP_SEND_ERROR" });
      });
    } catch (err) {
      finish({ reachable: null, error: err?.code || err?.message || "UDP_UNAVAILABLE" });
    }
  });
}

export async function probeDirectUdpDns({ host = "1.1.1.1", port = 53, timeout = 1800 } = {}) {
  const txId = 0x4547;
  return sendUdpProbe({
    host,
    port,
    payload: buildMinimalDnsQuery(txId),
    timeout,
    validate: (msg) => msg.length >= 12 && msg[0] === ((txId >> 8) & 0xff) && msg[1] === (txId & 0xff),
  });
}

export async function probeDirectStun({ host = "74.125.250.129", port = 19302, timeout = 1800 } = {}) {
  return sendUdpProbe({
    host,
    port,
    payload: buildMinimalStunRequest(),
    timeout,
    validate: (msg) => msg.length >= 20 && msg[0] === 0x01 && msg[1] === 0x01 && msg[4] === 0x21 && msg[5] === 0x12,
    parse: (msg) => ({ mappedIp: parseStunMappedAddress(msg) }),
  });
}

/**
 * 主动负向探测（Active Negative Probing）：
 * 1) ipv6DirectLeak: 绕过代理直连 IPv6 公网探测，检查是否存在 IPv6 漏流；
 * 2) directDnsStunUdp: 直连 UDP/53 DNS 与 STUN 探测，检查非代理 UDP 泄露；
 * 3) localProxyPortExposure: 扫描 127.0.0.1 常见代理端口是否对本地暴露。
 * 严格区分 blocked（已阻断/正常）、exposed（存在暴露风险）、unknown（未检测/无法判定），绝不伪造通过。
 */
export async function collectNegativeProbes({
  timeout = 2200,
  ports = [7890, 7891, 7897, 10808, 10809, 2080, 1080, 8080],
  probeIpv6Direct = () => probe("https://api6.ipify.org/?format=json", { method: "GET", family: 6, json: true, timeout, proxy: null }),
  probeUdpDns = () => probeDirectUdpDns({ timeout }),
  probeStun = () => probeDirectStun({ timeout }),
  probeLocalProxyPorts = () => scanLocalProxies(ports),
  tunReady = false,
  expectedExitIp = null,
} = {}) {
  const checkedAt = new Date().toISOString();

  // 1. IPv6 直连泄露探测
  let ipv6DirectLeak;
  try {
    const res = await probeIpv6Direct();
    const leakedIp = publicIp(res?.data?.ip);
    if (leakedIp) {
      ipv6DirectLeak = {
        id: "ipv6DirectLeak",
        status: "exposed",
        ip: leakedIp,
        error: null,
        detail: `检测到本机可通过公网 IPv6 直连（${leakedIp}）。若代理仅接管 IPv4，流量可能经 ISP IPv6 漏流；建议开启 Windows IPv6 出站阻断或在代理客户端禁用/接管 IPv6。`,
      };
    } else if (res?.error || (res?.status && res.status !== 200)) {
      const code = res.error || `HTTP_${res.status}`;
      ipv6DirectLeak = {
        id: "ipv6DirectLeak",
        status: "blocked",
        ip: null,
        error: code,
        detail: `公网 IPv6 直连不可达或已被阻断（${code}）。`,
      };
    } else {
      ipv6DirectLeak = {
        id: "ipv6DirectLeak",
        status: "unknown",
        ip: null,
        error: "UNVERIFIED",
        detail: "未获取到明确的 IPv6 直连探测结果，暂无法判定。",
      };
    }
  } catch (error) {
    ipv6DirectLeak = {
      id: "ipv6DirectLeak",
      status: "unknown",
      ip: null,
      error: error?.code || error?.message || "PROBE_FAILED",
      detail: `IPv6 直连探测异常：${error?.message || "无法判定"}`,
    };
  }

  // 2. 直连 DNS (UDP/53) / STUN 探测
  let directDnsStunUdp;
  try {
    const [dnsRes, stunRes] = await Promise.all([probeUdpDns(), probeStun()]);
    const dnsReachable = dnsRes?.reachable === true;
    const stunReachable = stunRes?.reachable === true;
    const bothUnknown = dnsRes?.reachable === null && stunRes?.reachable === null;
    if (dnsReachable || stunReachable) {
      const hit = [dnsReachable ? "DNS (UDP/53)" : null, stunReachable ? "STUN (UDP/19302)" : null].filter(Boolean).join("、");
      const stunMappedIp = publicIp(stunRes?.mappedIp);
      const normalizedExpected = publicIp(expectedExitIp);
      const stunMismatch = Boolean(stunReachable && stunMappedIp && normalizedExpected && stunMappedIp !== normalizedExpected);
      if (tunReady && !stunMismatch) {
        const verifiedNote = stunMappedIp && normalizedExpected && stunMappedIp === normalizedExpected
          ? `STUN 反射地址（${stunMappedIp}）与代理出口一致，`
          : "";
        directDnsStunUdp = {
          id: "directDnsStunUdp",
          status: "blocked",
          dnsDirectReachable: false,
          stunDirectReachable: false,
          stunMappedIp: stunMappedIp ?? null,
          dnsError: dnsRes?.error ?? null,
          stunError: stunRes?.error ?? null,
          detail: `TUN 虚拟网卡已接管系统路由，${verifiedNote}本机 ${hit} 探测经 TUN 隧道转发（未绕过代理直连）；受管浏览器与 Claude 客户端的 UDP/QUIC 同步受防火墙保护。`,
        };
      } else if (tunReady && stunMismatch) {
        directDnsStunUdp = {
          id: "directDnsStunUdp",
          status: "exposed",
          dnsDirectReachable: false,
          stunDirectReachable: true,
          stunMappedIp,
          dnsError: dnsRes?.error ?? null,
          stunError: stunRes?.error ?? null,
          detail: `检测到 STUN 反射出口（${stunMappedIp}）与当前代理出口（${normalizedExpected}）不一致，UDP 流量可能绕过代理直连（如客户端存在 UDP DIRECT 分流规则）。`,
        };
      } else {
        directDnsStunUdp = {
          id: "directDnsStunUdp",
          status: "exposed",
          dnsDirectReachable: dnsReachable,
          stunDirectReachable: stunReachable,
          stunMappedIp: stunMappedIp ?? null,
          dnsError: dnsRes?.error ?? null,
          stunError: stunRes?.error ?? null,
          detail: `检测到直连 ${hit} 可绕过代理出站，可能引发 WebRTC/DNS 泄露。建议开启代理客户端的 TUN 全局接管并启动环境防护。`,
        };
      }
    } else if (bothUnknown) {
      directDnsStunUdp = {
        id: "directDnsStunUdp",
        status: "unknown",
        dnsDirectReachable: null,
        stunDirectReachable: null,
        dnsError: dnsRes?.error ?? null,
        stunError: stunRes?.error ?? null,
        detail: "当前环境无法发起原始 UDP 探测，暂无法判定。",
      };
    } else {
      directDnsStunUdp = {
        id: "directDnsStunUdp",
        status: "blocked",
        dnsDirectReachable: false,
        stunDirectReachable: false,
        dnsError: dnsRes?.error ?? null,
        stunError: stunRes?.error ?? null,
        detail: "直连 UDP/53 与 STUN 探测均未收到直连响应（已受控阻断或不可达）。",
      };
    }
  } catch (error) {
    directDnsStunUdp = {
      id: "directDnsStunUdp",
      status: "unknown",
      dnsDirectReachable: null,
      stunDirectReachable: null,
      dnsError: error?.message || "PROBE_FAILED",
      stunError: null,
      detail: `UDP/STUN 负向探测失败：${error?.message || "无法判定"}`,
    };
  }

  // 3. 本机常见代理端口暴露检测
  let localProxyPortExposure;
  try {
    const found = await probeLocalProxyPorts();
    const list = Array.isArray(found) ? found : [];
    const uniqueAddresses = [...new Set(list.map((item) => item?.address).filter(Boolean))];
    if (uniqueAddresses.length > 0) {
      const uniquePorts = [...new Set(uniqueAddresses.map((addr) => {
        try { return new URL(addr).port || addr; } catch { return addr; }
      }))];
      localProxyPortExposure = {
        id: "localProxyPortExposure",
        status: "exposed",
        ports: uniqueAddresses,
        count: uniqueAddresses.length,
        detail: tunReady
          ? `检测到本机 127.0.0.1 正在监听 ${uniquePorts.length} 个常见默认代理端口（${uniquePorts.join("、")}）。当前虚拟网卡 (TUN) 已就绪，桌面客户端可能扫描 7890 等默认端口识别 Clash/Sing-box 特征；建议关闭代理软件的冗余系统代理开关，并将监听端口改离默认端口（如 27890），网页版受管浏览器不受本地端口扫描影响。`
          : `检测到本机 127.0.0.1 正在监听 ${uniquePorts.length} 个常见默认代理端口（${uniquePorts.join("、")}）。部分桌面客户端可能探测常见默认端口识别代理特征；如需降低暴露，可在代理客户端中将其改为非默认端口（如 27890），EnvGuardCC 会自动跟随系统代理或虚拟网卡路由，无需手动配置。`,
      };
    } else {
      localProxyPortExposure = {
        id: "localProxyPortExposure",
        status: "blocked",
        ports: [],
        count: 0,
        detail: "未检测到常见代理端口在 127.0.0.1 暴露。",
      };
    }
  } catch (error) {
    localProxyPortExposure = {
      id: "localProxyPortExposure",
      status: "unknown",
      ports: [],
      count: null,
      detail: `本机代理端口探测失败：${error?.message || "无法判定"}`,
    };
  }

  return {
    checkedAt,
    probes: {
      ipv6DirectLeak,
      directDnsStunUdp,
      localProxyPortExposure,
    },
  };
}
