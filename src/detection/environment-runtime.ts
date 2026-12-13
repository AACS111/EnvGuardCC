"use client";

import { installRuntimePolicy, restoreRuntimePolicy, verifyRuntimePolicyFailures, migrateRuntimePolicy } from "./runtime-policy.mjs";
import { getRuntimeToken, helperRequest, helperUrl } from "./local-helper";
import { isAppWindowHidden, subscribeAppVisibility } from "./page-visibility";
import type { RuntimePolicy } from "./environment-actions";

type TargetExecution = { target: string; state: string; detail: string; pages: number };
export type EnvironmentExecution = { policy: RuntimePolicy; results: TargetExecution[]; appliedAt: string };
export type BrowserCloakExecution = EnvironmentExecution & { enabled: boolean; gatewayUpdatedAt: string | null; requestProbe: { state: string; receivedLanguage?: string; sampledAt?: string; detail: string } | null };
const storageKey = "checkcc.applied-environment.v1";
const linkedKey = "checkcc.browser-gateway-linked.v1";
let helperToken: string | null = null;
let rejectedRuntimeToken: string | null = null;
let tokenRefresh: Promise<string> | null = null;
let revision = 0;
let mutating = false;

export function activeRuntimePolicy(): RuntimePolicy {
  return (globalThis as unknown as Record<symbol, { policy: RuntimePolicy }>)[Symbol.for("checkcc.runtime-policy.v1")]?.policy ?? {};
}

export function installStoredEnvironment() {
  try { if (localStorage.getItem(linkedKey)) return; const policy = JSON.parse(localStorage.getItem(storageKey) ?? "null"); if (policy && typeof policy === "object") { const migrated = migrateRuntimePolicy(policy); installRuntimePolicy(migrated); localStorage.setItem(storageKey, JSON.stringify(migrated)); } } catch { /* Stored settings are optional; an invalid setting is not a pass. */ }
}

async function refreshHelperToken(failedToken?: string | null): Promise<string> {
  const runtimeToken = getRuntimeToken();
  if (failedToken && runtimeToken && failedToken === runtimeToken) rejectedRuntimeToken = runtimeToken;
  if (helperToken && helperToken !== failedToken && helperToken !== rejectedRuntimeToken) return helperToken;
  if (!tokenRefresh) {
    helperToken = null;
    tokenRefresh = helperRequest("/session?tokenOnly=1")
      .then(({ token }) => {
        helperToken = token;
        return token;
      })
      .finally(() => {
        tokenRefresh = null;
      });
  }
  return tokenRefresh;
}

async function executeHelper(path: string, body: object, retry = true, forcedToken?: string): Promise<EnvironmentExecution> {
  const token = forcedToken ?? await browserToken();
  const response = await fetch(`${helperUrl}${path}`, {
    method: "POST", headers: { "Content-Type": "application/json", "X-CheckCC-Client": "repair-ui", "X-CheckCC-Token": token },
    body: JSON.stringify(body), signal: AbortSignal.timeout(45000), cache: "no-store",
  });
  const result = await response.json();
  if (response.status === 403 && retry) { const nextToken = await refreshHelperToken(token); return executeHelper(path, body, false, nextToken); }
  if (!response.ok) throw new Error(result.error ?? `HTTP ${response.status}`);
  return result;
}

function applyLocalExecution<T extends EnvironmentExecution>(result: T): T {
  const previous = activeRuntimePolicy();
  try {
    const observed = installRuntimePolicy(result.policy);
    const failures = verifyRuntimePolicyFailures(result.policy, observed);
    if (failures.length) throw new Error(`当前浏览器指定接口的采样结果未达到所选条件（未通过：${failures.join(", ")}）。`);
    localStorage.setItem(storageKey, JSON.stringify(result.policy));
    result.results.unshift({ target: "local", state: "verified", detail: "当前检测页面的浏览器接口已应用并采样通过。", pages: 1 });
  } catch (error) {
    installRuntimePolicy(previous);
    result.results.unshift({ target: "local", state: "failed", detail: error instanceof Error ? error.message : String(error), pages: 0 });
  }
  return result;
}

export async function applyEnvironment(delta: RuntimePolicy) {
  const version = ++revision; mutating = true;
  try { const result = await executeHelper("/environment", { policy: delta }); if (version !== revision) throw new Error("配置已变化，忽略旧的脚本执行结果。"); localStorage.removeItem(linkedKey); return applyLocalExecution(result); }
  finally { if (version === revision) mutating = false; }
}

export async function synchronizeBrowserCloak(options: { launch?: boolean; force?: boolean } = {}) {
  const explicit = options.launch || options.force;
  const version = explicit ? ++revision : revision;
  if (explicit) mutating = true;
  try {
    const result = await executeHelper("/browser-cloak", options) as BrowserCloakExecution;
    if (version !== revision) throw new Error("浏览器配置已发生变化，忽略旧同步结果。");
    if (typeof result.enabled !== "boolean") throw new Error("本机助手不支持浏览器迷惑层，请重启开发服务。");
    localStorage.setItem(linkedKey, "true");
    if (result.enabled) return applyLocalExecution(result);
    restoreRuntimePolicy(); localStorage.removeItem(storageKey);
    result.results.unshift({ target: "local", state: "restored", detail: "当前浏览器已跟随网关关闭接口覆盖。", pages: 1 });
    return result;
  } finally { if (explicit && version === revision) mutating = false; }
}

export function watchBrowserCloak(listener: (report: BrowserCloakExecution | null) => void) {
  let stopped = false, busy = false;
  const sync = async () => {
    if (busy || stopped || mutating) return;
    if (!localStorage.getItem(linkedKey)) { listener(null); return; }
    busy = true;
    const version = revision;
    try { const report = await synchronizeBrowserCloak(); if (!stopped) listener(report); }
    catch (error) {
      if (version !== revision || stopped) return;
      restoreRuntimePolicy(); localStorage.removeItem(storageKey);
      if (!stopped) listener({ enabled: false, policy: {}, appliedAt: new Date().toISOString(), gatewayUpdatedAt: null, requestProbe: null, results: [{ target: "local", state: "failed", detail: error instanceof Error ? error.message : String(error), pages: 0 }] });
    } finally { busy = false; }
  };
  let hiddenTick = 0;
  void sync();
  const timer = setInterval(() => {
    if (isAppWindowHidden()) {
      hiddenTick = (hiddenTick + 1) % 4;
      if (hiddenTick !== 0) return;
    } else {
      hiddenTick = 0;
    }
    void sync();
  }, 2500);
  const unsubVisibility = subscribeAppVisibility(() => {
    if (!isAppWindowHidden()) {
      hiddenTick = 0;
      void sync();
    }
  });
  return () => { stopped = true; clearInterval(timer); unsubVisibility(); };
}

export async function restoreEnvironment() {
  const version = ++revision; mutating = true;
  let result: EnvironmentExecution;
  try { result = await executeHelper("/environment/restore", {}); }
  catch (error) { result = { policy: {}, appliedAt: new Date().toISOString(), results: [{ target: "remote", state: "failed", detail: error instanceof Error ? error.message : String(error), pages: 0 }] }; }
  if (version !== revision) return result;
  try { restoreRuntimePolicy(); localStorage.removeItem(storageKey); localStorage.removeItem(linkedKey); }
  finally { if (version === revision) mutating = false; }
  result.results.unshift({ target: "local", state: "restored", detail: "当前浏览器已恢复原始接口。", pages: 1 });
  return result;
}

// 本地浏览器清单：仅存在性探测；「接入」= 用该浏览器拉起受管实例（不影响日常配置）。
export type LocalBrowser = { id: string; name: string; family: string; supported: boolean; installed: boolean; path: string | null };
export type BrowserCatalog = {
  browsers: LocalBrowser[];
  excluded: string[];
  preferred: string | null;
  active: { id: string; name: string; path: string } | null;
};

async function browserToken() {
  if (tokenRefresh) return tokenRefresh;
  if (!helperToken) {
    const runtimeToken = getRuntimeToken();
    const usableRuntimeToken = runtimeToken && runtimeToken !== rejectedRuntimeToken ? runtimeToken : null;
    helperToken = usableRuntimeToken ?? (await refreshHelperToken());
  }
  return helperToken;
}

export async function readBrowsers(retry = true, forcedToken?: string): Promise<BrowserCatalog> {
  const token = forcedToken ?? await browserToken();
  const response = await fetch(`${helperUrl}/browsers`, { headers: { "X-CheckCC-Client": "repair-ui", "X-CheckCC-Token": token }, cache: "no-store", signal: AbortSignal.timeout(8000) });
  const value = await response.json();
  if (response.status === 403 && retry) { const nextToken = await refreshHelperToken(token); return readBrowsers(false, nextToken); }
  if (!response.ok) throw new Error(value.error ?? `HTTP ${response.status}`);
  return value as BrowserCatalog;
}

export async function saveBrowsers(preference: { excluded?: string[]; preferred?: string | null }): Promise<BrowserCatalog> {
  return await executeHelper("/browsers", preference) as unknown as BrowserCatalog;
}
