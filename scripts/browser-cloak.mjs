// Shares the API gateway's state; it never takes account content or credentials from renderer pages.
import { environmentProfile } from "../src/detection/environment-profile.mjs";

export class BrowserCloakController {
  fingerprint = null; report = null; origin = null; pending = null; timer = null; epoch = 0;
  constructor(runtime, { gatewayUrl = "http://127.0.0.1:3010", intervalMs = 10000, acquire = () => true, release = () => {}, getAuthToken = () => null } = {}) { this.runtime = runtime; this.gatewayUrl = gatewayUrl; this.intervalMs = intervalMs; this.acquire = acquire; this.release = release; this.getAuthToken = getAuthToken; }
  async gatewayState(origin) {
    const token = this.getAuthToken?.();
    const response = await fetch(this.gatewayUrl + "/__checkcc/status", { headers: { Origin: origin, "X-CheckCC-Client": "gateway-ui", ...(token ? { "X-CheckCC-Token": token } : {}) }, signal: AbortSignal.timeout(2500) });
    const value = await response.json();
    if (!response.ok || value.version !== 1 || typeof value.cloak?.enabled !== "boolean") throw new Error("无法读取网关模拟保护状态。");
    return value;
  }
  key(state) { return JSON.stringify([state.cloak.enabled, state.cloak.updatedAt, state.profile?.updatedAt, state.profile?.language, state.profile?.locale, state.profile?.latitude ?? null, state.profile?.longitude ?? null, state.proxy?.mode, state.proxy?.source, state.proxy?.address]); }
  invalidate() { this.fingerprint = null; this.report = null; }
  detach() { clearInterval(this.timer); this.timer = null; this.origin = null; this.fingerprint = null; this.report = null; }
  async sync(origin, { launch = false, force = false } = {}) {
    if (!/^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin)) throw new Error("只接受本机页面。");
    const opEpoch = this.epoch;
    if (this.pending) {
      await this.pending.catch(() => {});
      if (opEpoch !== this.epoch) return this.report;
      return this.sync(origin, { launch, force });
    }
    this.pending = this.run(origin, { launch, force, opEpoch }).catch(async (error) => {
      if (opEpoch === this.epoch) {
        this.invalidate();
        await this.runtime.suspend().catch(() => {});
      }
      throw error;
    });
    try { return await this.pending; } finally { this.pending = null; }
  }
  async run(origin, { launch, force, opEpoch }) {
    const state = await this.gatewayState(origin);
    if (opEpoch !== this.epoch) return this.report;
    const browserProxyHref = (launch || this.runtime.clients.size > 0) && typeof this.runtime.resolveNetworkProxy === "function"
      ? ((await this.runtime.resolveNetworkProxy().catch(() => null))?.url?.href ?? "")
      : "";
    if (opEpoch !== this.epoch) return this.report;
    const fingerprint = this.key(state) + "|" + browserProxyHref;
    const connected = [...this.runtime.clients.keys()].sort().join(",") + this.runtime.enabled;
    const cached = !force && this.fingerprint === fingerprint + connected && this.report;
    if (cached && (!state.cloak.enabled || (!launch && this.runtime.clients.size === 0))) return this.report;
    let execution;
    let requestProbe = null;
    if (!state.cloak.enabled) {
      execution = await this.runtime.suspend();
    } else {
      if (!state.profile?.language || !state.profile?.locale) throw new Error("请先配置网关出口语言与区域。");
      await this.runtime.load();
      if (opEpoch !== this.epoch) return this.report;
      const language = state.profile.language === "en" ? "en-US" : state.profile.language;
      // 声明面参数一律由单一画像派生（语言/区域/时区/偏移/地理位置），避免三处各自拼接产生矛盾。
      const profile = environmentProfile({ language, locale: state.profile.locale, timezone: state.profile.timezone ?? null, latitude: state.profile.latitude ?? null, longitude: state.profile.longitude ?? null });
      const policy = { fontMode: "none", vendorFontLimit: 0, ...this.runtime.policy, webrtcDisabled: false, webrtcRelayOnly: true, languages: profile.languages, locale: profile.locale, ...(profile.timezone ? { timezone: profile.timezone, offsetMinutes: profile.offsetMinutes } : {}), geolocation: profile.geolocation };
      const kinds = [...this.runtime.clients.keys()];
      if (launch && !kinds.includes("web")) kinds.unshift("web");
      const needsApply = !cached || kinds.some((kind) => !this.runtime.clients.has(kind));
      execution = needsApply ? await this.runtime.apply(policy, origin, kinds) : await this.runtime.inspectCurrent();
      if (!kinds.includes("web")) execution.results.unshift({ target: "web", state: "unverified", detail: "独立浏览器未运行，可点击接入浏览器模拟保护。", pages: 0 });
      requestProbe = await this.runtime.probeBrowserHeaders(this.gatewayUrl);
      const browser = execution.results.find((item) => item.target === "web");
      if (browser?.state === "verified" && requestProbe.state !== "verified" && !requestProbe.skippedNoLocalTab) { browser.state = "unverified"; browser.detail = requestProbe.detail; }
    }
    if (opEpoch !== this.epoch) return this.report;
    const after = await this.gatewayState(origin);
    if (opEpoch !== this.epoch) return this.report;
    if (this.key(after) !== this.key(state)) throw new Error("网关配置在接入期间发生变化，浏览器已撤销覆盖，请重试。");
    const webInstance = this.runtime.clients.get("web");
    const actualWebNetworkKey = webInstance ? (webInstance.networkKey ?? "") : browserProxyHref;
    const afterProxyHref = this.runtime.clients.size > 0 && typeof this.runtime.resolveNetworkProxy === "function"
      ? ((await this.runtime.resolveNetworkProxy().catch(() => null))?.url?.href ?? "")
      : actualWebNetworkKey;
    this.report = { ...execution, enabled: state.cloak.enabled, gatewayUpdatedAt: state.cloak.updatedAt, requestProbe };
    // Never cache a drifted proxy fingerprint: if the browser launched with an older proxy
    // (or pure TUN) while proxy availability changed mid-launch, clear fingerprint so the next
    // sync immediately reconciles and relaunches on the new proxy.
    const proxyDrifted = Boolean(webInstance) && (afterProxyHref !== actualWebNetworkKey || browserProxyHref !== actualWebNetworkKey);
    this.fingerprint = proxyDrifted
      ? null
      : this.key(after) + "|" + actualWebNetworkKey + [...this.runtime.clients.keys()].sort().join(",") + this.runtime.enabled;
    this.origin = origin;
    if (!this.timer && opEpoch === this.epoch) {
      this.timer = setInterval(() => {
        if (this.pending || !this.origin || !this.acquire()) return;
        void this.sync(this.origin).catch(async (error) => {
          this.fingerprint = null;
          this.report = { enabled: false, policy: {}, results: [{ target: "web", state: "failed", detail: error.message, pages: 0 }], appliedAt: new Date().toISOString(), requestProbe: null };
        }).finally(() => this.release());
      }, this.intervalMs);
      this.timer.unref();
    }
    return this.report;
  }
  async close() {
    this.epoch += 1;
    this.detach();
    while (this.pending) {
      await this.pending.catch(() => {});
    }
    this.detach();
  }
}
