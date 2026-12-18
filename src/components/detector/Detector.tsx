"use client";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ProtectionWorkspace, type Baseline } from "./ProtectionWorkspace";
import { useProtection } from "./useProtection";
import { measurementStatus, measurementPoints } from "@/detection/measurement-status";
import type { SimulationJob } from "@/detection/simulation";
import { useSimulation } from "./useSimulation";
import { SignalTable } from "./SignalTable";
import { RepairDialog } from "./RepairDialog";
import { currentSimulation, simulationSignals, nativeClientSignals } from "@/detection/simulation-evidence";
import { mergePointSignals, mergePointCheckSignals, requestSignalSimulation } from "@/detection/single-signal";
import { signalPolicy, signalTestKind } from "@/detection/signal-policy";
import { activeRuntimePolicy, synchronizeBrowserCloak, watchBrowserCloak, type BrowserCloakExecution } from "@/detection/environment-runtime";
import { installRuntimePolicy, restoreRuntimePolicy } from "@/detection/runtime-policy.mjs";
import { protectionRequest, repairLocalGuardHosts, repairLocalGuardService } from "@/detection/protection";
import { fetchSessionMonitor, generateHealthReport, type SessionMonitorSnapshot } from "@/detection/session-monitor";
import { isAppWindowHidden, subscribeAppVisibility } from "@/detection/page-visibility";
import { proxyRequest } from "@/detection/external-proxy";
import { buildGatewayCheck } from "@/detection/gateway-check";
import { BrowserPickerDialog } from "./BrowserPickerDialog";
import { environmentScores } from "@/detection/environment-evidence";
import { verificationScores, verificationItem } from "@/detection/verification-score";
import { defaultSignals, normalizeRegion, type SignalView } from "@/detection/client-engine";
import { runBrowserScan, type BrowserScan } from "@/detection/browser-scan";
import { buildExitTarget, type ExitGeo } from "@/detection/exit-geo";
import { checkGateway, readGateway, setGatewayCloak, type CloakState, type GatewayCheck } from "@/detection/gateway-check";
import { detectorLocaleText } from "@/detection/locale";
import { detectionConfig } from "@/detection/config";
import type { LocaleCode } from "@/i18n/messages";
import type { SignalResult } from "@/detection/types";
import type { RepairChoice } from "@/detection/repair-options";

const baselineKey = "checkcc.protection-baseline.v1";
const storageKeys = [...orderedIds().map((id) => `checkcc.repair-target.v1.${id}`), "checkcc.applied-environment.v1", "checkcc.browser-gateway-linked.v1", "checkcc.repair-targets.v1"];
function orderedIds() { return Object.entries(detectionConfig.signals).filter(([, config]) => config.enabled).sort(([, a], [, b]) => a.order - b.order).map(([id]) => id); }

export function Detector({ locale = "zh" }: { locale?: LocaleCode }) {
  const zh = locale.startsWith("zh");
  const detectorText = detectorLocaleText[locale];
  const region = "auto";
  const protection = useProtection();
  const selfTest = useSimulation();
  const [browserScan, setBrowserScan] = useState<BrowserScan | null>(null);
  const [claudeCheck, setClaudeCheck] = useState<GatewayCheck | null>(null);
  const [optimization, setOptimization] = useState<CloakState | null>(null);
  const [pointBusy, setPointBusy] = useState<string | null>(null);
  const [pointResults, setPointResults] = useState<Record<string, { signal: SignalResult; simulation: boolean; profileUpdatedAt?: string | null; cloakUpdatedAt?: string | null }>>({});
  const [exitGeo, setExitGeo] = useState<ExitGeo | null>(null);
  const [proxyAddress, setProxyAddress] = useState<string | null>(null);
  const proxyRevision = useRef(0);
  const [checkError, setCheckError] = useState("");
  // 浏览器迷惑层报告：未接入就是 null，界面把它显示成「未验证」而不是通过。
  const [browserCloak, setBrowserCloak] = useState<BrowserCloakExecution | null>(null);
  const [sessionMonitor, setSessionMonitor] = useState<SessionMonitorSnapshot | null>(null);
  const [linkingBrowser, setLinkingBrowser] = useState(false);
  const [browserPickerOpen, setBrowserPickerOpen] = useState(false);
  const [detailSignalId, setDetailSignalId] = useState<string | null>(null);
  const [baseline, setBaseline] = useState<Baseline | null>(null);
  const [filter, setFilter] = useState("all");
  const [search, setSearch] = useState("");
  const [running, setRunning] = useState(false);
  const [manualChecking, setManualChecking] = useState(false);
  const [completedSample, setCompletedSample] = useState<{ id: string; runId?: string } | null>(null);
  const [sampleRetry, setSampleRetry] = useState(0);
  const [transitioning, setTransitioning] = useState(false);
  const [powerAction, setPowerAction] = useState<"start" | "stop" | null>(null);
  const powerLock = useRef(false);
  const powerVersion = useRef(0);
  const activationBaseline = useRef<Baseline | null>(null);
  const scanLock = useRef(false);
  const scanTask = useRef<(Promise<void> & { runId?: string }) | null>(null);
  const scanVersion = useRef(0);
  const cloakBusy = protection.busy;
  const gatewayConnecting = !protection.connected;
  const loading = manualChecking || pointBusy !== null;
  const target = protection.report?.enabled && protection.report.target ? protection.report.target : buildExitTarget(exitGeo);
  const measurementsStale = Boolean(protection.report?.enabled && (protection.report.phase === "restart_required" || !protection.report.runId));
  const browserSignals = useMemo(() => measurementsStale ? [] : browserScan?.signals ?? [], [browserScan, measurementsStale]);
  const simulationJob = measurementsStale ? null : currentSimulation(selfTest.job, optimization, selfTest.error);
  const claudeSignals = useMemo(() => measurementsStale ? [] : simulationSignals(nativeClientSignals(claudeCheck?.signals ?? [], claudeCheck?.cloak?.updatedAt === optimization?.updatedAt && claudeCheck?.report?.profile?.updatedAt === optimization?.target?.updatedAt), simulationJob, optimization, locale).map((signal) => {
    const point = pointResults[signal.id];
    return point && (!point.simulation || optimization?.enabled && point.profileUpdatedAt === optimization.target?.updatedAt && point.cloakUpdatedAt === optimization.updatedAt) ? point.signal : signal;
  }), [claudeCheck, simulationJob, optimization, locale, pointResults, measurementsStale]);

  const refreshProxy = useCallback(async (signal?: AbortSignal) => {
    const revision = ++proxyRevision.current;
    const address = await proxyRequest().then(report => report.address, () => null);
    if (!signal?.aborted && revision === proxyRevision.current) setProxyAddress(address);
  }, []);

  useEffect(() => {
    if (!protection.connected) return;
    const controller = new AbortController();
    void refreshProxy(controller.signal);
    return () => controller.abort();
  }, [protection.connected, refreshProxy]);

  const refreshExit = useCallback(async () => {
    const { geo } = await checkGateway(locale, "country");
    setExitGeo(geo);
    return geo;
  }, [locale]);

  const onProxyAddress = useCallback((address: string | null) => {
    proxyRevision.current++;
    setProxyAddress(address);
  }, []);

  const onProxyChanged = () => {
    setExitGeo(null);
    setPointResults({});
    void refreshExit().catch(() => {});
    void fetchSessionMonitor().then((snap) => setSessionMonitor(snap)).catch(() => {});
  };
  // 内核状态只读轮询：失败保留真实错误，不静默回退为“未启用”。
  const runAll = useCallback((options: { background?: boolean; isCurrent?: () => boolean; runId?: string } = {}) => {
    if (scanTask.current && (!options.runId || scanTask.current.runId === options.runId)) return scanTask.current;
    const version = ++scanVersion.current;
    const current = () => version === scanVersion.current && (options.isCurrent?.() ?? true);
    scanLock.current = true; setRunning(true);
    if (!options.background) setCheckError("");
    const task: Promise<void> & { runId?: string } = (async () => { try {
      if (options.runId) {
        const report = await synchronizeBrowserCloak();
        if (!current()) return;
        setBrowserCloak(report);
      }
      const [browser, gateway] = await Promise.all([runBrowserScan(normalizeRegion("auto"), locale, detectorText), checkGateway(locale)]);
      if (!current()) return;
      if (gateway.error) throw new Error(gateway.error);
      setBrowserScan(browser); setClaudeCheck(gateway); setOptimization(gateway.cloak); setPointResults({});
      const gatewayGeo = gateway.geo;
      if (gatewayGeo) {
        setExitGeo(previous => previous?.ip && previous.ip === gatewayGeo.ip
          ? { ...gatewayGeo, networkEvidence: gatewayGeo.networkEvidence ?? previous.networkEvidence }
          : gatewayGeo);
      }
      setCompletedSample({ id: crypto.randomUUID(), runId: options.runId });
    } catch (error) { if (current() && !options.background) setCheckError(error instanceof Error ? error.message : String(error)); throw error; }
    finally { if (version === scanVersion.current) { scanTask.current = null; scanLock.current = false; setRunning(false); } }
    })();
    task.runId = options.runId;
    scanTask.current = task;
    return task;
  }, [locale, detectorText]);
  const scanRef = useRef(runAll);
  const selfTestRef = useRef(selfTest);
  useEffect(() => { scanRef.current = runAll; selfTestRef.current = selfTest; }, [runAll, selfTest]);
  useEffect(() => {
    const loadBaseline = () => { try { const saved = JSON.parse(localStorage.getItem(baselineKey) ?? "null"); if (saved?.at && Array.isArray(saved.browser) && Array.isArray(saved.claude)) setBaseline(saved); } catch { /* An invalid snapshot is not evidence. */ } };
    const timer = setTimeout(() => { loadBaseline(); void refreshExit().catch(() => {}); }, 0);
    return () => clearTimeout(timer);
  }, [refreshExit]);
  useEffect(() => {
    if (!protection.connected || protection.report?.enabled || protection.report?.desiredEnabled || protection.busy) return;
    let cancelled = false, attempts = 0;
    const scan = async () => {
      if (cancelled) return;
      if (scanLock.current || powerLock.current) { timer = setTimeout(() => void scan(), 1000); return; }
      try { await scanRef.current({ background: true, isCurrent: () => !cancelled }); }
      catch { if (!cancelled) timer = setTimeout(() => void scan(), Math.min(30000, 3000 * 2 ** Math.min(attempts++, 3))); }
    };
    let timer = setTimeout(() => void scan(), 0);
    return () => { cancelled = true; clearTimeout(timer); };
  }, [protection.connected, protection.report?.enabled, protection.report?.desiredEnabled, protection.busy]);
  useEffect(() => {
    if (!baseline || protection.report?.phase !== "idle" || !protection.connected || transitioning || protection.busy) return;
    const timer = setTimeout(() => {
      if (!localStorage.getItem("checkcc.protection-local-pending.v1")) return;
      if (Object.keys(baseline.policy).length) installRuntimePolicy(baseline.policy); else restoreRuntimePolicy();
      for (const [key, value] of Object.entries(baseline.storage)) { if (value === null) localStorage.removeItem(key); else localStorage.setItem(key, value); }
      localStorage.removeItem("checkcc.protection-local-pending.v1");
      activationBaseline.current = null;
    }, 0);
    return () => clearTimeout(timer);
  }, [baseline, protection.report?.phase, protection.connected, transitioning, protection.busy]);
  const lastSampledRun = useRef<string | null>(null);
  const sampleLock = useRef(false);
  useEffect(() => {
    const id = protection.report?.runId;
    if (!id || lastSampledRun.current === id || !protection.report?.enabled || !protection.connected || !["passed", "failed"].includes(protection.report.testState ?? "") || transitioning || protection.busy || protection.report.phase === "starting" || protection.report.phase === "stopping") return;
    let cancelled = false;
    const sample = async () => {
      if (cancelled) return;
      if (powerLock.current || scanLock.current || sampleLock.current) { timer = setTimeout(() => void sample(), 500); return; }
      sampleLock.current = true;
      try {
        await selfTestRef.current.refresh();
        if (cancelled) return;
        await scanRef.current({ background: true, isCurrent: () => !cancelled, runId: id });
        if (!cancelled) lastSampledRun.current = id;
      } catch { if (!cancelled) timer = setTimeout(() => setSampleRetry(value => value + 1), Math.min(30000, 3000 * 2 ** Math.min(sampleRetry, 3))); }
      finally { sampleLock.current = false; }
    };
    let timer = setTimeout(() => void sample(), 0);
    return () => { cancelled = true; clearTimeout(timer); };
  }, [protection.report?.runId, protection.report?.enabled, protection.report?.phase, protection.report?.testState, protection.connected, protection.busy, transitioning, sampleRetry]);

  const runSignal = async (id: string, choice?: RepairChoice) => {
    if (protection.report?.phase === "restart_required") throw new Error(zh ? "出口已变化，请先重新启动保护。" : "The exit changed. Restart protection first.");
    const policy = signalPolicy(id);
    if (loading || sampleLock.current || scanLock.current || policy.scope !== "browser" && (cloakBusy || gatewayConnecting)) throw new Error(zh ? "已有测试进行中，请稍候。" : "A test is already running.");
    scanLock.current = true;
    setPointBusy(id);
    setCheckError("");
    try {
      if (policy.scope !== "claude") {
        const scan = await runBrowserScan(normalizeRegion(region), locale, detectorText, id);
        const sample = scan.signals.find((item) => item.id === id);
        if (sample) setBrowserScan((previous) => ({ ...scan, signals: scan.signals.reduce((signals, current) => mergePointSignals(signals, current), previous?.signals ?? []) }));
      }
      if (policy.scope !== "browser") {
        let result: GatewayCheck;
        let sample: SignalResult | undefined;
        let relatedSamples: SignalResult[] = [];
        let probe: SimulationJob | null = null;
        if (signalTestKind(id) === "simulation" && optimization?.enabled) {
          const status = await readGateway("/__checkcc/status");
          let nextTarget = status.cloak?.target ?? target;
          if (!nextTarget?.language) {
            const geo = exitGeo ?? await refreshExit();
            if (geo) setExitGeo(geo);
            nextTarget = buildExitTarget(geo);
          }
          if (!nextTarget?.language) throw new Error(zh ? "请先识别出口地区或配置网关语言。" : "Identify the exit or configure gateway language first.");
          if (choice) nextTarget = { ...nextTarget, ...(id === "locale" ? { locale: choice.value } : { language: choice.value.split(",")[0].trim() }) };
          const cloak = choice ? await setGatewayCloak(true, nextTarget) : status.cloak;
          setOptimization(cloak ?? null);
          probe = await requestSignalSimulation(id, Boolean(choice));
          const after = await readGateway("/__checkcc/status");
          setOptimization(after.cloak ?? null);
          result = buildGatewayCheck(after, locale);
          const observed = simulationSignals(result.signals, probe, after.cloak ?? null, locale);
          sample = observed.find((item) => item.id === id);
          if (choice) relatedSamples = observed.filter((item) => item.sampleKind === "simulation" && probe?.signalResults[item.id]?.state === "passed");
          if (!currentSimulation(probe, after.cloak ?? null) || probe.state !== "passed" || sample?.sampleKind !== "simulation") throw new Error(zh ? "单项模拟未通过或配置已变更，请重新测试。" : "Simulation failed or configuration changed; retry this signal.");
        } else {
          result = await checkGateway(locale, id);
          setOptimization(result.cloak ?? null);
          sample = result.signals.find((item) => item.id === id);
          if (result.error) throw new Error(result.error);
        }
        if (sample) {
          const measured = sample;
          setClaudeCheck((previous) => ({ ...result, signals: mergePointCheckSignals(previous, result, probe ? undefined : measured) }));
          setPointResults((previous) => {
            const next = { ...previous };
            if (!probe) for (const refreshed of result.signals.filter((item) => result.report?.testedSignals?.includes(item.id))) next[refreshed.id] = { signal: refreshed, simulation: false };
            for (const refreshed of relatedSamples) next[refreshed.id] = { signal: refreshed, simulation: true, profileUpdatedAt: probe?.profileUpdatedAt, cloakUpdatedAt: probe?.cloakUpdatedAt };
            next[id] = { signal: measured, simulation: Boolean(probe), profileUpdatedAt: probe?.profileUpdatedAt, cloakUpdatedAt: probe?.cloakUpdatedAt };
            return next;
          });
        }
      }
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      setCheckError(message);
      const config = detectionConfig.signals[id];
      const failure: SignalResult = { id, label: detectorText.signalLabels[id] ?? config.labelKey, value: message, detail: message, score: 0, contribution: 0, weight: config.weight, source: policy.scope === "browser" ? "browser" : "gateway", assessment: "error" };
      if (policy.scope === "browser") setBrowserScan((previous) => previous ? { ...previous, signals: mergePointSignals(previous.signals, failure) } : previous);
      else setPointResults((previous) => ({ ...previous, [id]: { signal: failure, simulation: false } }));
      throw error;
    } finally {
      scanLock.current = false;
      setPointBusy(null);
    }
  };


  // 展示用信号：Claude 侧结果覆盖同名项，浏览器独有项保留。
  const signals = useMemo<SignalView[]>(() => {
    const map = new Map<string, SignalView>();
    for (const signal of browserSignals) map.set(signal.id, { ...signal, state: "done" });
    for (const signal of claudeSignals) {
      const existing = map.get(signal.id);
      if (detectionConfig.signals[signal.id]?.environment === "browser") {
        if (!existing) map.set(signal.id, { ...signal, value: zh ? "请先检测浏览器环境" : "Run browser checks first", assessment: "unknown", source: "browser", state: "pending" });
        continue;
      }
      map.set(signal.id, { ...signal, contribution: Math.max(existing?.contribution ?? 0, signal.contribution), label: detectionConfig.signals[signal.id]?.environment === "claude" ? signal.label : detectorText.signalLabels[signal.id] ?? signal.label, state: "done", ...(existing && existing.source === "browser" && !signal.cloaked ? { value: signal.value } : {}) });
    }
    return orderedIds().map((id) => map.get(id)).filter((signal): signal is SignalView => Boolean(signal));
  }, [browserSignals, claudeSignals, detectorText, zh]);


  const scores = useMemo(() => verificationScores(browserScan ? browserSignals : null, claudeCheck?.report ? claudeSignals : null), [browserScan, browserSignals, claudeCheck, claudeSignals]);

  const allSignals = signals.length ? signals : orderedIds().map((id) => {
    const signal = defaultSignals.find((item) => item.id === id);
    return { ...signal, id, label: detectorText.signalLabels[id] ?? id, value: null, detail: "", contribution: 0, score: 0, assessment: "unknown", source: "browser", weight: detectionConfig.signals[id].weight, state: "pending" } as SignalView;
  });
  const visibleSignals = allSignals.filter((signal) => {
    const status = measurementStatus(signal.id, browserSignals.find(item => item.id === signal.id), claudeSignals.find(item => item.id === signal.id));
    const result = verificationItem(signal.id, browserSignals.find(item => item.id === signal.id), claudeSignals.find(item => item.id === signal.id));
    const pending = result === "pending" || status === "error";
    const points = measurementPoints(signal.id, browserSignals.find(item => item.id === signal.id), claudeSignals.find(item => item.id === signal.id));
    const match = filter === "all" || filter === "issues" && (points > 0 || result === "failed") || filter === "pending" && pending || filter === "passed" && result === "passed";
    return match && (signal.label + " " + (signal.value ?? "")).toLocaleLowerCase().includes(search.toLocaleLowerCase());
  });
  const detailSignal = detailSignalId ? allSignals.find((signal) => signal.id === detailSignalId) : null;
  const observedRun = useRef<string | null>(null);
  useEffect(() => {
    const report = protection.report;
    const maximum = scores.coverage.combined.maximum;
    if (!report?.enabled || report.testing || !["passed", "failed"].includes(report.testState ?? "") || !report.runId || completedSample?.runId !== report.runId || running || observedRun.current === completedSample.id || scores.combined === null || maximum <= 0 || !browserScan || !claudeCheck?.report) return;
    observedRun.current = completedSample.id;
    void protectionRequest("observe", { runId: report.runId, sampleId: completedSample.id, score: Math.max(0, Math.min(100, 100 * (1 - scores.combined / maximum))), verificationScore: scores.combined, verificationMaximum: maximum }).then(() => protection.refresh()).catch(() => { observedRun.current = null; });
  }, [protection, completedSample, scores, running, browserScan, claudeCheck]);

  const refreshChecks = async (enabled: boolean) => {
    await Promise.all([refreshExit(), enabled ? protectionRequest("test").then(() => protection.refresh()) : runAll({ background: true })]);
  };
  const toggleProtection = async (stop = false) => {
    const retrying = powerLock.current || protection.busy || protection.report?.phase === 'starting' || protection.report?.phase === 'stopping';
    const attempt = ++powerVersion.current;
    powerLock.current = true;
    scanVersion.current++; scanTask.current = null; scanLock.current = false; setRunning(false); setPointResults({}); setPointResults({});
    const restarting = !stop && (retrying || protection.report?.phase === "restart_required");
    const stopping = stop || (!restarting && (protection.report?.enabled || protection.report?.phase === "restore_failed"));
    setPowerAction(stopping ? "stop" : "start");
    setTransitioning(true); setCheckError("");
    try {
      // Capture reversible page settings before any asynchronous scan. Retries
      // share this baseline even when the first scan has not returned yet.
      if (!stopping && !activationBaseline.current) {
        if (localStorage.getItem('checkcc.protection-local-pending.v1')) {
          const saved = JSON.parse(localStorage.getItem(baselineKey) ?? 'null') as Baseline | null;
          if (!saved?.policy || !saved.storage) throw new Error(zh ? '原始配置备份不可用，请先关闭保护并重试恢复。' : 'The original settings backup is unavailable. Stop protection and retry restoration first.');
          activationBaseline.current = saved;
        }
        if (!activationBaseline.current) {
          const saved: Baseline = { at: new Date().toISOString(), browser: browserSignals, claude: claudeSignals, score: environmentScores(browserSignals, claudeSignals).combined, policy: activeRuntimePolicy(), storage: Object.fromEntries(storageKeys.map(key => [key, localStorage.getItem(key)])) };
          localStorage.setItem(baselineKey, JSON.stringify(saved));
          localStorage.setItem('checkcc.protection-local-pending.v1', 'true');
          activationBaseline.current = saved; setBaseline(saved);
        }
      }
      if (stopping) {
        // 后台恢复保护会话修改过的环境配置。
        const report = await protection.act("stop");
        if (attempt !== powerVersion.current) return;
        if (report.phase === "restore_failed") throw new Error(report.issues.join("；"));
        const original = activationBaseline.current ?? baseline;
        if (original) {
          if (Object.keys(original.policy).length) installRuntimePolicy(original.policy); else restoreRuntimePolicy();
          for (const [key, value] of Object.entries(original.storage)) { if (value === null) localStorage.removeItem(key); else localStorage.setItem(key, value); }
        }
        localStorage.removeItem("checkcc.protection-local-pending.v1");
        activationBaseline.current = null;
      } else if (restarting) {
        await protection.act("restart");
      } else {
        const [browser, gateway] = await Promise.all([runBrowserScan(normalizeRegion(region), locale, detectorText), checkGateway(locale)]);
        if (attempt !== powerVersion.current) return;
        if (!gateway.report) throw new Error(gateway.error ?? "网关未连接。");
        const saved: Baseline = { ...activationBaseline.current!, browser: browser.signals, claude: gateway.signals, score: environmentScores(browser.signals, gateway.signals).combined };
        activationBaseline.current = saved;
        localStorage.setItem(baselineKey, JSON.stringify(saved)); setBaseline(saved);
        localStorage.setItem("checkcc.protection-local-pending.v1", "true");
        await protection.act("start");
      }
      if (attempt !== powerVersion.current) return;
      setPowerAction(null);
      if (stopping) {
        await selfTest.refresh();
      }
      void refreshChecks(!stopping).catch(() => {});
    } catch (error) {
      if (attempt !== powerVersion.current) return;
      const reason = error instanceof Error ? error.message : String(error);
      setCheckError(reason);
    }
    finally { if (attempt === powerVersion.current) { powerLock.current = false; setPowerAction(null); setTransitioning(false); } }
  };
  const recheck = async () => {
    if (powerLock.current || manualChecking || transitioning || protection.busy) return;
    setManualChecking(true); setCheckError("");
    try {
      const report = protection.report;
      // 自动启动或后台恢复只应用配置、不立即检测：还没有 runId 时普通扫描不会产生得分。
      // 先补一轮验证测试，得分由 runId 下发后的采样流程回填。
      if (report?.enabled && report.phase !== "restart_required" && !report.runId) {
        if (!report.testing) await protectionRequest("test");
        await Promise.all([protection.refresh(), refreshExit()]);
        return;
      }
      await Promise.all([runAll({ runId: report?.runId ?? undefined }), refreshExit()]);
    }
    catch (error) { setCheckError(error instanceof Error ? error.message : String(error)); }
    finally { setManualChecking(false); }
  };
  // 接入并验证浏览器：带 launch 才会拉起受管浏览器；完成后重扫，让浏览器侧信号按新声明刷新。
  const linkBrowser = async (options: { rethrow?: boolean } = {}) => {
    setLinkingBrowser(true);
    try {
      const report = await synchronizeBrowserCloak({ launch: true, force: true });
      setBrowserCloak(report);
      const web = report.results.find((item) => item.target === 'web');
      if (web?.state === 'failed') throw new Error(web.detail || '受管浏览器启动失败。');
      setCheckError("");
      await recheck();
    } catch (error) {
      setCheckError(error instanceof Error ? error.message : String(error));
      if (options.rethrow) throw error;
    } finally { setLinkingBrowser(false); }
  };
  useEffect(() => watchBrowserCloak((report) => setBrowserCloak(report)), []);
  useEffect(() => {
    if (!protection.connected) return;
    let active = true;
    const poll = () => {
      if (isAppWindowHidden()) return;
      void fetchSessionMonitor().then((snap) => { if (active) setSessionMonitor(snap); }).catch(() => {});
    };
    poll();
    const timer = setInterval(poll, 5000);
    const unsubVisibility = subscribeAppVisibility(() => {
      if (!isAppWindowHidden()) poll();
    });
    return () => { active = false; clearInterval(timer); unsubVisibility(); };
  }, [protection.connected, protection.report?.enabled, protection.report?.phase]);
  const handleGenerateHealthReport = useCallback(async () => {
    const result = await generateHealthReport();
    setSessionMonitor(result.snapshot);
    return result;
  }, []);
  return <>
    <ProtectionWorkspace error={checkError || protection.error} locale={locale} report={protection.report} connected={protection.connected} powerAction={powerAction} checking={manualChecking} busy={cloakBusy || transitioning} scores={scores} geo={exitGeo} target={target} baseline={baseline} browser={browserSignals} claude={claudeSignals} signals={allSignals} filter={filter} search={search} onFilter={setFilter} onSearch={setSearch} onToggle={() => void toggleProtection()} onStop={() => void toggleProtection(true)} onMonitor={(enabled, intervalMs) => { void protection.act("monitor", { enabled, intervalMs }).catch(() => {}); }} onRefresh={() => { void refreshProxy(); void recheck(); }} onRepair={() => { void protection.act("resume").catch(() => {}); }} onSelect={setDetailSignalId} proxyAddress={proxyAddress} onProxyAddress={onProxyAddress} onProxyChanged={onProxyChanged} browserCloak={browserCloak} linkingBrowser={linkingBrowser} onLinkBrowser={() => void linkBrowser()} onOpenBrowserPicker={() => setBrowserPickerOpen(true)}
      sessionMonitor={sessionMonitor}
      onGenerateHealthReport={handleGenerateHealthReport}
      onEnableTun={() => protection.act('enable-tun')}
      onRepairHosts={async () => { await repairLocalGuardHosts(); await protection.refresh(); }}
      onRepairService={async () => { await repairLocalGuardService(); await protection.refresh(); }}
      onProtectionRefresh={() => protection.refresh()}
      cards={<SignalTable signals={visibleSignals} browser={browserSignals} claude={claudeSignals} locale={locale} onSelect={setDetailSignalId} />} />
    {browserPickerOpen && <BrowserPickerDialog locale={locale} busy={transitioning} onClose={() => setBrowserPickerOpen(false)} onSaved={() => {}} onLink={async () => { await linkBrowser({ rethrow: true }); }} />}
    {detailSignal && <RepairDialog key={detailSignal.id} signal={detailSignal} browser={browserSignals.find((item) => item.id === detailSignal.id)} claude={claudeSignals.find((item) => item.id === detailSignal.id)} signals={allSignals} locale={locale} target={target} protectionEnabled={protection.report?.enabled} loading={loading || transitioning || cloakBusy || protection.report?.phase === "restart_required"} onClose={() => setDetailSignalId(null)} onRecheck={() => runSignal(detailSignal.id)} onRuntimeRecheck={runAll} onApplyGateway={(choice) => runSignal(detailSignal.id, choice)} />}
  </>;
}
