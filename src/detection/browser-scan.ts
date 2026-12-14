// EnvGuardCC 的浏览器侧完整扫描：环境快照 + WebRTC 泄漏 + 多源出口情报 + 可达性实测。
// 输出按 signalConfig 的 50 项顺序排列，便于与 Claude 网关侧逐项对比。
import { collectBrowserEnvironment, collectBrowserSignals, makeSignal, makeSignalScore, sameIpAddress, type BrowserEnvironmentSnapshot } from "./client-engine";
import { detectionConfig, getSignalConfig } from "./config";
import { collectBrowserIpIntel, collectBrowserReachability, haversineKm, probeGeolocation, probeWebrtc, RISK_COUNTRIES, type BrowserIpIntelligence, type BrowserReachability, type GeolocationProbe, type WebrtcProbe } from "./browser-probes";
import type { DetectorLocaleText } from "./locale";
import type { LocaleCode } from "@/i18n/messages";
import type { RegionCode, SignalResult } from "./types";
import * as rules from "./signal-rules";
import { activeRuntimePolicy } from "./environment-runtime";
import { policyAffectsSignal } from "./environment-actions";
import { exitNetworkType } from "./network-type";

export function evaluateWebrtcExitConsistency(
  publicIps: string[],
  ipIntel: Pick<BrowserIpIntelligence, "ipv4" | "ipv6" | "primary"> | null,
): boolean | null {
  const knownExits = [ipIntel?.ipv4, ipIntel?.ipv6, ipIntel?.primary?.ip].filter((ip): ip is string => Boolean(ip));
  if (knownExits.length === 0) return null;
  return publicIps.every((ip) => knownExits.some((exitIp) => sameIpAddress(ip, exitIp)));
}

export type BrowserScan = {
  signals: SignalResult[];
  snapshot: BrowserEnvironmentSnapshot;
  webrtc: WebrtcProbe;
  ipIntel: BrowserIpIntelligence | null;
  reachability: BrowserReachability | null;
};

export async function runBrowserScan(region: RegionCode, locale: LocaleCode, text: DetectorLocaleText, signalId?: string): Promise<BrowserScan> {
  const snapshot = collectBrowserEnvironment(text);
  // 四项并行：WebRTC 候选、出口情报、可达性、浏览器地理位置权限/坐标；任一失败都不阻塞其它信号。
  const ipIntelSignals = [
    "country", "proxyCountry", "multiSourceConsistency", "ipSourceCount", "countrySet", "ipCountryRisk", "exitType",
    "ipv4", "browserIpLocation", "browserIpOrg", "claudeAccessRisk", "webrtcConsistency", "geolocation",
  ];
  const [webrtc, ipIntel, reachability, geolocation] = await Promise.all([
    !signalId || signalId.startsWith("webrtc") ? probeWebrtc() : Promise.resolve({ supported: false, candidates: 0, publicIps: [], hostCount: 0, srflxCount: 0, mdnsCount: 0, error: null } as WebrtcProbe),
    !signalId || ipIntelSignals.includes(signalId) || signalId.startsWith("webrtc") ? collectBrowserIpIntel(locale).catch(() => null) : Promise.resolve(null),
    !signalId || ["claudeReachability", "anthropicReachability", "claudeAccessRisk"].includes(signalId) ? collectBrowserReachability().catch(() => null) : Promise.resolve(null),
    !signalId || signalId === "geolocation" ? probeGeolocation().catch(() => ({ supported: false, permission: "unknown", latitude: null, longitude: null, accuracy: null, error: null } as GeolocationProbe)) : Promise.resolve(null),
  ]);

  const base = collectBrowserSignals(region, text, detectionConfig, snapshot, { webrtc, signalId }).signals;
  if (webrtc.error) {
    for (const sample of base.filter((signal) => signal.id.startsWith("webrtc"))) {
      sample.value = webrtc.supported ? webrtc.error : locale.startsWith("zh") ? "浏览器不支持 WebRTC，无法采样" : "WebRTC unavailable in this browser";
      sample.assessment = webrtc.supported ? "error" : "not_applicable";
    }
  } else if (webrtc.publicIps.length === 0) {
    for (const id of ["webrtcFirstIp", "webrtcRegion"]) {
      const sample = base.find((signal) => signal.id === id);
      if (sample) { sample.value = locale.startsWith("zh") ? "无公网候选地址，无需地域核对" : "No public candidates; region comparison unnecessary"; sample.assessment = "ok"; }
    }
  }
  const byId = new Map(base.map((signal) => [signal.id, signal]));
  const label = text.signalLabels;
  const value = text.signalValues;
  const countries = ipIntel?.countries ?? [];
  const riskyCountries = countries.filter((code) => RISK_COUNTRIES.includes(code));
  const primary = ipIntel?.primary ?? null;
  const languageVariant = byId.get("languageVariant");
  if (languageVariant) languageVariant.settingValue = snapshot.languages.join(", ");
  const consistency = byId.get("webrtcConsistency");
  if (consistency && webrtc.supported && !webrtc.error) {
    const noCandidates = webrtc.publicIps.length === 0;
    const matches = evaluateWebrtcExitConsistency(webrtc.publicIps, ipIntel);
    Object.assign(consistency, {
      value: noCandidates ? (locale.startsWith("zh") ? "无公网候选地址，无需出口核对" : "No public candidates; exit comparison unnecessary") : matches === null ? (locale.startsWith("zh") ? "候选地址已采样，出口数据不足" : "Candidates sampled; exit data unavailable") : matches ? (locale.startsWith("zh") ? "候选地址与出口一致" : "Candidates match exit") : (locale.startsWith("zh") ? "候选地址与出口不同" : "Candidates differ from exit"),
      assessment: noCandidates || matches === true ? "ok" : matches === false ? "warning" : "unknown",
      ...(!noCandidates && matches === null ? { observation: "inconclusive" } : {}),
    });
  }
  const webrtcRegion = byId.get("webrtcRegion");
  if (webrtcRegion && webrtc.publicIps.length) { webrtcRegion.assessment = "unknown"; webrtcRegion.observation = "inconclusive"; }
  const networkDetail = locale.startsWith("zh")
    ? "浏览器侧三家 IP 情报源实测；只代表本机浏览器网络出口，不代表 Claude 实际看到的出口。"
    : "Measured by three browser-side IP providers; reflects this browser's exit only, not necessarily what Claude sees.";
  const notInBrowser = locale.startsWith("zh") ? "需切换到 Claude 环境实测" : "Requires the Claude environment";
  const notMeasured = value.notMeasured;

  const put = (id: string, signal: SignalResult) => byId.set(id, signal);

  if (ipIntel) {
    if (primary?.countryCode) {
      const risky = riskyCountries.length > 0;
      put("country", makeSignalScore("country", label.country, primary.countryName, 18, risky ? 1 : 0, text, detectionConfig));
      put("country", { ...byId.get("country")!, detail: networkDetail, environment: "browser" });
    }
    const consistent = ipIntel.okSources.length >= 2 ? countries.length === 1 : null;
    put("proxyCountry", {
      ...makeSignal("proxyCountry", label.proxyCountry, countries.join(" / ") || notMeasured, 0, false, text, detectionConfig),
      assessment: consistent === true ? "ok" : consistent === false ? "warning" : countries.length ? "not_applicable" : "unknown",
      environment: "browser",
    });
    put("ipv4", makeSignal("ipv4", label.ipv4, ipIntel.ipv4 ?? ipIntel.ipv6 ?? notMeasured, 0, false, text, detectionConfig));
    put("browserIpLocation", makeSignal("browserIpLocation", label.browserIpLocation, [primary?.countryName, primary?.regionName, primary?.city].filter(Boolean).join(" / ") || notMeasured, 0, false, text, detectionConfig));
    put("browserIpOrg", makeSignal("browserIpOrg", label.browserIpOrg, [primary?.asn, primary?.org].filter(Boolean).join(" · ") || notMeasured, 0, false, text, detectionConfig));
    put("multiSourceConsistency", {
      ...makeSignalScore("multiSourceConsistency", label.multiSourceConsistency, consistent === null ? notMeasured : consistent ? `${countries.join("/")}` : `${countries.join("/")}`, 15, consistent === false ? 1 : 0, text, detectionConfig),
      assessment: consistent === null ? "unknown" : consistent ? "ok" : "error",
      detail: locale.startsWith("zh") ? "至少两源一致才算通过；不一致说明出口可能分流。" : "Needs at least two agreeing providers; conflicts suggest split routing.",
      environment: "browser",
    });
    put("ipSourceCount", {
      ...makeSignal("ipSourceCount", label.ipSourceCount, `${ipIntel.okSources.length} / ${ipIntel.sources.length}`, 0, false, text, detectionConfig),
      assessment: ipIntel.okSources.length > 0 ? "ok" : "unknown",
      environment: "browser",
    });
    put("countrySet", makeSignal("countrySet", label.countrySet, countries.join(" / ") || notMeasured, 0, false, text, detectionConfig));
    put("ipCountryRisk", {
      ...makeSignalScore(
        "ipCountryRisk",
        label.ipCountryRisk,
        riskyCountries.length ? riskyCountries.join(" / ") : (countries.length ? (locale.startsWith("zh") ? "中低风险国家" : "Lower-risk countries") : notMeasured),
        18,
        riskyCountries.length ? 1 : 0,
        text,
        detectionConfig,
      ),
      assessment: riskyCountries.length ? "error" : countries.length ? "ok" : "unknown",
      detail: locale.startsWith("zh") ? "命中高风险出口国家名单（CN/RU/IR/KP/SY/CU）时为规则命中，不是封号概率。" : "A hit against the high-risk exit list (CN/RU/IR/KP/SY/CU); a rule hit, not a ban probability.",
      environment: "browser",
    });
    const exitAsn = primary?.asn ?? (primary?.ip
      ? ipIntel.okSources.find((source) => sameIpAddress(source.ip, primary.ip) && source.asn != null)?.asn ?? null
      : null);
    const networkType = exitNetworkType(primary?.org, locale, exitAsn);
    put("exitType", {
      ...makeSignalScore("exitType", label.exitType, networkType.label, 13, networkType.kind === "datacenter" ? 1 : 0, text, detectionConfig),
      assessment: networkType.kind === "datacenter" ? "warning" : networkType.kind === "residential" ? "ok" : "unknown",
      detail: networkType.detail,
      environment: "browser",
    });
  }
  if (reachability) {
    const probeMap: Array<[string, { ok: boolean; elapsedMs: number | null; error: string | null }]> = [
      ["claudeReachability", reachability.claude],
      ["anthropicReachability", reachability.anthropic],
    ];
    const restricted = locale.startsWith("zh") ? "浏览器跨站探测受限（CORS/网络），不计分；以客户端网关结果为准" : "Browser cross-site probe restricted (CORS/network); not scored; use the client gateway result";
    for (const [id, probe] of probeMap) {
      put(id, {
        ...makeSignalScore(id, label[id], probe.ok ? `${probe.elapsedMs} ms` : restricted, id === "claudeReachability" ? 6 : 0, 0, text, detectionConfig),
        assessment: probe.ok ? "ok" : "not_applicable",
        detail: probe.ok
          ? (locale.startsWith("zh") ? "这里从本地检测页发起不带登录凭证的 no-cors 请求；opaque 响应不提供状态码。网关探测结果独立显示。" : "A credential-free no-cors request from the local checker; an opaque response exposes no status. Gateway evidence is separate.")
          : (locale.startsWith("zh") ? "本地检测页无法确认跨站可达性；TypeError 可能来自 CORP/COEP、扩展、重定向或网络，不能据此判定网站不可达。本项不计分，以客户端网关的 HTTP 响应为准。" : "The local page cannot confirm cross-site reachability. CORP/COEP, extensions, redirects or network errors can throw TypeError; this does not prove unreachability. The item is not scored; use the gateway HTTP response."),
        environment: "browser",
      });
    }
  }
  const riskyExit = riskyCountries.length > 0;
  const accessRisk = riskyExit;
  const completeAccessEvidence = Boolean(primary?.countryCode);
  const reachRestricted = Boolean(reachability?.claude && !reachability.claude.ok);
  put("claudeAccessRisk", {
    ...makeSignalScore("claudeAccessRisk", label.claudeAccessRisk, accessRisk ? (locale.startsWith("zh") ? "浏览器出口命中风险国家" : "Browser exit hits a risk country") : (!completeAccessEvidence ? (locale.startsWith("zh") ? "网络采样不完整，无法判定访问风险" : "Network evidence incomplete; access risk is inconclusive") : (locale.startsWith("zh") ? "未命中访问风险规则" : "No access-risk rule hit")), 16, accessRisk ? 1 : 0, text, detectionConfig),
    assessment: accessRisk ? "error" : completeAccessEvidence ? "ok" : "unknown",
    ...(!accessRisk && !completeAccessEvidence ? { observation: "inconclusive" as const } : {}),
    detail: locale.startsWith("zh") ? `结合实际出口国家与浏览器探测的启发式结论。${reachRestricted ? "浏览器跨站探测受限，不参与本项，按出口国家判断。" : ""}跨站脚本请求失败不能证明网站不可达，不因此增加访问风险分；缺少证据也不标记通过。实际命中风险出口国家时仍保留加分。此项不证明账号可用性。` : `Heuristic using exit-country evidence and the browser probe. ${reachRestricted ? "The browser cross-site probe is restricted and does not participate; country evidence is used." : ""} A failed cross-site script does not prove unreachability or add access-risk points; missing evidence is not a pass. Actual risky-exit evidence retains its points. This does not verify account access.`,
    environment: "browser",
  });

  const activePolicy = activeRuntimePolicy();
  if (geolocation) {
    const zh = locale.startsWith("zh");
    const fmt = (lat: number, lon: number) => `${lat.toFixed(4)}, ${lon.toFixed(4)}`;
    const policyGeo = activePolicy.geolocation;
    if (!geolocation.supported) {
      put("geolocation", {
        ...makeSignal("geolocation", label.geolocation, zh ? "浏览器不支持 Geolocation 接口" : "Geolocation API unavailable", 0, false, text, detectionConfig),
        assessment: "not_applicable",
        environment: "browser",
      });
    } else if (geolocation.permission === "granted" && geolocation.latitude !== null && geolocation.longitude !== null) {
      const coordsText = fmt(geolocation.latitude, geolocation.longitude);
      if (typeof primary?.latitude === "number" && typeof primary?.longitude === "number") {
        const km = Math.round(haversineKm(geolocation.latitude, geolocation.longitude, primary.latitude, primary.longitude));
        const consistent = km <= 150;
        put("geolocation", {
          ...makeSignalScore("geolocation", label.geolocation, zh ? `${coordsText}（距出口约 ${km} km，${consistent ? "一致" : "与出口不一致"}）` : `${coordsText} (~${km} km from exit, ${consistent ? "aligned" : "mismatch"})`, 0, consistent ? 0 : 1, text, detectionConfig),
          assessment: consistent ? "ok" : "warning",
          detail: zh
            ? (consistent ? "浏览器已授权定位，当前坐标与出口 IP 所在区域一致。" : `浏览器实际定位（${coordsText}）与出口 IP 位置（${fmt(primary.latitude, primary.longitude)}）相距约 ${km} km，可能通过 Wi-Fi/系统定位暴露真实物理位置。请使用受管浏览器并开启环境防护，或关闭该站点的定位权限。`)
            : (consistent ? "Browser geolocation is granted and matches the exit IP region." : `Browser geolocation (${coordsText}) is ~${km} km away from exit IP (${fmt(primary.latitude, primary.longitude)}). Use the managed browser with protection enabled or revoke location permission.`),
          environment: "browser",
        });
      } else {
        put("geolocation", {
          ...makeSignal("geolocation", label.geolocation, zh ? `${coordsText}（出口坐标缺失，无法核对）` : `${coordsText} (exit coordinates unavailable)`, 0, false, text, detectionConfig),
          assessment: "unknown",
          observation: "inconclusive",
          detail: zh ? "已读取浏览器坐标，但出口 IP 未返回经纬度，暂无法核对一致性。" : "Browser coordinates read, but exit IP coordinates are unavailable for comparison.",
          environment: "browser",
        });
      }
    } else if (geolocation.permission === "granted" && geolocation.error) {
      put("geolocation", {
        ...makeSignal("geolocation", label.geolocation, zh ? `定位已授权但读取失败（${geolocation.error}）` : `Location granted but read failed (${geolocation.error})`, 0, false, text, detectionConfig),
        assessment: "unknown",
        observation: "unavailable",
        environment: "browser",
      });
    } else if (policyGeo) {
      const coordsText = fmt(policyGeo.latitude, policyGeo.longitude);
      put("geolocation", {
        ...makeSignal("geolocation", label.geolocation, zh ? `已对齐出口 IP 坐标（${coordsText}）` : `Aligned to exit IP (${coordsText})`, 0, false, text, detectionConfig),
        assessment: "ok",
        detail: zh ? "受管浏览器已通过原生 CDP 覆写 Geolocation，受保护站点获取定位时将返回出口 IP 坐标，不读取真实物理位置。" : "Managed browser overrides Geolocation via native CDP; protected sites receive exit IP coordinates instead of physical location.",
        environment: "browser",
      });
    } else {
      const denied = geolocation.permission === "denied";
      put("geolocation", {
        ...makeSignal("geolocation", label.geolocation, zh ? (denied ? "定位权限已拒绝（未暴露物理位置）" : "权限未放行（需询问，未静默暴露）") : (denied ? "Location denied (physical location not exposed)" : "Prompt required (no silent exposure)"), 0, false, text, detectionConfig),
        assessment: "ok",
        detail: zh ? "当前页面未获得静默定位权限；开启环境防护后，受管浏览器会自动将受保护站点读到的定位覆盖为出口 IP 坐标。" : "No silent location access on this page; with protection enabled, the managed browser overrides geolocation to the exit IP coordinates.",
        environment: "browser",
      });
    }
  }

  // 按配置顺序输出；浏览器侧无法测的项明确标注需要切换环境。
  const signals = Object.entries(detectionConfig.signals)
    .filter(([, config]) => config.enabled)
    .sort(([, a], [, b]) => a.order - b.order)
    .map(([id, config]) => {
      const found = byId.get(id);
      if (found) return { ...found, ...(found.value === notMeasured || found.value === notInBrowser ? { assessment: "unknown" as const } : {}), environment: "browser" as const };
      const claudeOnly = config.environment === "claude";
      return {
        id, label: label[id] ?? config.labelKey, value: claudeOnly ? notInBrowser : notMeasured,
        score: 0, weight: config.weight, contribution: 0, source: config.source,
        assessment: "unknown" as const, environment: "browser" as const,
      };
    });

  if (activePolicy.webrtcDisabled && typeof window !== "undefined" && !window.RTCPeerConnection && !(window as unknown as { webkitRTCPeerConnection?: unknown }).webkitRTCPeerConnection) {
    const sample = signals.find((signal) => signal.id === "webrtcLeak");
    if (sample) Object.assign(sample, { value: locale.startsWith("zh") ? "WebRTC 已屏蔽（浏览器接口）" : "WebRTC blocked at browser interface", assessment: "ok", score: 0, contribution: 0 });
  }
  for (const signal of signals) if (policyAffectsSignal(activePolicy, signal.id)) {
    signal.cloaked = true;
    signal.detail = `${signal.detail ?? ""} ${locale.startsWith("zh") ? "本次采样来自已启用接口屏蔽的当前浏览器；不代表 Claude 桌面端也已接入，桌面端以执行报告为准。" : "Sampled from the current browser with interface protection enabled. Desktop coverage requires its own execution report."}`;
  }
  const testedAt = new Date().toISOString();
  for (const signal of signals) if (getSignalConfig(signal.id)?.environment !== "claude") {
    signal.testedAt = testedAt;
    if (signal.assessment === "unknown" && !signal.observation) signal.observation = signal.value === notMeasured ? "unavailable" : "inconclusive";
  }
  const linked = signalId?.startsWith("webrtc") ? signals.filter((sample) => sample.id.startsWith("webrtc")).map((sample) => sample.id) : signalId && ["language", "languageVariant"].includes(signalId) ? ["language", "languageVariant"] : signalId && ["timezone", "timezoneOffset"].includes(signalId) ? ["timezone", "timezoneOffset"] : [signalId];
  return { signals: signalId ? signals.filter((signal) => linked.includes(signal.id)) : signals, snapshot, webrtc, ipIntel, reachability };
}

// 浏览器侧能否独立判定该项（用于对比视图区分“未测得”与“确实一致”）。
export function browserMeasurable(id: string) {
  return getSignalConfig(id)?.environment !== "claude";
}

export { rules };
