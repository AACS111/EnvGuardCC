import { readFile, writeFile, mkdir, rm } from 'node:fs/promises';
import path from 'node:path';
import { sameTimezone, timezoneSupported } from './system-timezone.mjs';
import { ProtectionSession } from './protection-session.mjs';
import { recordExit } from './exit-history.mjs';
import { selectedProxy } from './gateway-proxy.mjs';
import { collectNetworkDiagnostics } from './gateway-diagnostics.mjs';
import { assertClaudeSupportedExit } from '../src/detection/claude-regions.mjs';
import { isHostingExit } from '../src/detection/exit-quality.mjs';
import {
  confirmExitAnchor,
  ensureExitAnchorBound,
  evaluateAndBindExitPolicy,
  evaluateExitPolicy,
  readExitPolicy,
  recordExitCircuitBreak,
  updateExitPolicySettings,
} from './exit-policy-store.mjs';
import { setTimeout as pause } from 'node:timers/promises';
import { isWindowsGuardServiceMaintenanceError } from './windows-guard-service.mjs';
const regions = JSON.parse(await readFile(new URL('../src/detection/region-data.json', import.meta.url), 'utf8'));
const { COUNTRY_LANGUAGES, COUNTRY_TIMEZONES, FALLBACK_COUNTRY_NAMES, WINDOWS_ZONES } = regions;

const optionalFile = async (file) => { try { return await readFile(file, 'utf8'); } catch (error) { if (error.code === 'ENOENT') return null; throw error; } };
const saveFile = async (file, raw) => { if (raw === null) await rm(file, { force: true }); else { await mkdir(path.dirname(file), { recursive: true }); await writeFile(file, raw, { mode: 0o600 }); } };
async function gateway(endpoint, data, origin = 'http://localhost:3000', signal, authToken = null) {
  const baseUrl = process.env.CHECKCC_GATEWAY_URL || 'http://127.0.0.1:3010';
  const response = await fetch(baseUrl + endpoint, {
    method: data ? 'POST' : 'GET', headers: { Origin: origin, 'X-CheckCC-Client': 'gateway-ui', ...(authToken ? { 'X-CheckCC-Token': authToken } : {}), ...(data ? { 'Content-Type': 'application/json' } : {}) },
    body: data ? JSON.stringify(data) : undefined, signal: signal ? AbortSignal.any([signal, AbortSignal.timeout(10000)]) : AbortSignal.timeout(10000),
  });
  const result = await response.json();
  if (!response.ok) throw new Error(result.error ?? `HTTP ${response.status}`);
  return result;
}

export function targetFromExit(exit) {
  if (!exit?.primary?.ip || exit.consistentCountry === false) throw new Error('出口情报缺失或国家信息冲突，无法自动适配。');
  const geo = exit.primary;
  const language = COUNTRY_LANGUAGES[geo.countryCode]?.[0];
  if (!language) throw new Error('当前出口国家暂无可靠的语言适配规则。');
  const timezone = geo.timezone ?? COUNTRY_TIMEZONES[geo.countryCode] ?? null;
  const validCoord = (value, max) => typeof value === 'number' && Number.isFinite(value) && Math.abs(value) <= max ? value : null;
  return {
    ip: geo.ip, countryCode: geo.countryCode, countryName: FALLBACK_COUNTRY_NAMES[geo.countryCode] ?? geo.countryCode,
    geoSource: geo.source ?? null,
    region: geo.region ?? geo.regionName ?? null,
    city: geo.city, timezone, windowsTimezone: WINDOWS_ZONES[timezone] ?? null, language, locale: language,
    latitude: validCoord(geo.latitude, 90),
    longitude: validCoord(geo.longitude, 180),
    // 云机房/托管 IP 即使国家正确也可能被 Claude 拒绝；界面据此给出警告。
    asn: geo.asn ?? null, org: geo.org ?? null, isp: geo.isp ?? null, domain: geo.domain ?? null,
    hosting: typeof geo.hosting === "boolean" ? geo.hosting : isHostingExit(geo),
  };
}

const DEFAULT_WAKE_GRACE_MS = 15_000;

export function createProtectionService({ stateDir, runtime, browserCloak, currentZone, setZone, restoreTimezone, canTest, detectExit, localGuard, tun, claudeLocaleSettings, sessionMonitor, platform = process.platform, authToken = null, defaultOrigin = null, gatewayRequest, onTunDropped = null, readPolicy = readExitPolicy, recordCircuitBreak = recordExitCircuitBreak, now = Date.now, wakeGraceMs = DEFAULT_WAKE_GRACE_MS } = {}) {
  const resolveOrigin = (explicitOrigin) => {
    if (explicitOrigin) return explicitOrigin;
    if (typeof defaultOrigin === 'function') return defaultOrigin() || 'http://localhost:3000';
    if (typeof defaultOrigin === 'string' && defaultOrigin) return defaultOrigin;
    return 'http://localhost:3000';
  };
  const sendGateway = gatewayRequest ?? ((endpoint, data, origin, signal) => gateway(endpoint, data, resolveOrigin(origin), signal, authToken));
  const exitContextFromTarget = (target) => target?.ip ? {
    ip: target.ip,
    countryCode: target.countryCode ?? null,
    city: target.city ?? null,
    org: target.org ?? target.asn ?? target.isp ?? null,
    networkType: target.hosting === true ? 'datacenter' : 'unknown',
  } : null;
  const profileFile = path.join(stateDir, 'region-profile.json');
  const timezoneBackup = path.join(stateDir, 'timezone-backup.json');
  const policyFile = path.join(stateDir, 'environment-policy.json');
  let browserIssues = [];
  let guardError = null;
  let guardErrorCode = null;
  let guardErrorVersion = 0;
  const setGuardError = (nextError, nextCode = null) => {
    guardError = nextError;
    guardErrorCode = nextError ? (nextCode || null) : null;
    guardErrorVersion++;
  };
  const isGuardServiceUnavailable = () => Boolean(
    guardError && isWindowsGuardServiceMaintenanceError(guardError, guardErrorCode),
  );
  let guardPending = true;
  let guardArmed = false;
  let circuitBreakActive = false;
  let unpersistedCircuitBreak = false;
  let circuitBreakInFlight = 0;
  let circuitBreakEpoch = 0;
  let engagePromise = null;
  let tunnelCheck;
  let tunnelRecoveryVersion;
  let sleepSuspended = false;
  let displayOff = false;
  let wakeGraceUntil = 0;
  let recoveryRunner = resume => resume();
  const tunReady = () => tun?.status().state === 'ready';
  const isPowerTransition = (tunSnapshot = tun?.status?.()) => Boolean(
    sleepSuspended
    || displayOff
    || now() < wakeGraceUntil
    || tunSnapshot?.wakeTransition
    || tunSnapshot?.missingReason === 'network_offline'
  );
  const requireTun = async () => {
    const { state, error } = await tun.refresh();
    const networkLabel = platform === 'win32' ? ' Windows 网络状态' : '系统网络状态';
    if (state !== 'ready') throw new Error(state === 'error' ? `无法确认虚拟网卡路由，请检查${networkLabel}${error ? `（${error}）` : ''}。` : '请先在代理客户端开启虚拟网卡并启用自动路由。');
  };
  let releaseEpoch = 0;
  let engageEpoch = -1;
  let engagePreferCache = true;
  let engageIsConditional = false;
  const releaseGuard = async (options) => {
    const myReleaseEpoch = ++releaseEpoch;
    try {
      await localGuard?.release(options);
      if (myReleaseEpoch === releaseEpoch) {
        guardArmed = false;
        sleepSuspended = false;
        setGuardError(null);
      }
    } catch (error) {
      if (myReleaseEpoch === releaseEpoch) {
        setGuardError(error.message, error?.serviceCode ?? error?.cause?.serviceCode ?? null);
      }
      throw new Error('本地防误连放行失败：' + error.message, { cause: error });
    }
  };
  const engageGuard = (options) => {
    const callerHasCondition = typeof options?.canEngage === 'function';
    const callerCanEngage = callerHasCondition ? options.canEngage : () => true;
    if (!callerCanEngage()) return Promise.resolve({ skipped: true });
    const preferCache = options?.preferCachedTargets !== false;
    if (
      engagePromise &&
      engageEpoch === releaseEpoch &&
      !engageIsConditional &&
      !(preferCache === false && engagePreferCache)
    ) {
      return engagePromise;
    }
    guardPending = true;
    const myReleaseEpoch = releaseEpoch;
    const prev = engagePromise;
    const nextOptions = options
      ? { ...options, canEngage: () => myReleaseEpoch === releaseEpoch && callerCanEngage() }
      : { canEngage: () => myReleaseEpoch === releaseEpoch };
    engageEpoch = myReleaseEpoch;
    engagePreferCache = preferCache;
    engageIsConditional = callerHasCondition;
    const current = (async () => {
      try {
        if (prev) await prev.catch(() => {});
        if (!nextOptions.canEngage()) return { skipped: true };
        await localGuard?.engage(nextOptions);
        const applied = Boolean(nextOptions.canEngage());
        if (applied) guardArmed = true;
        if (myReleaseEpoch === releaseEpoch) setGuardError(null);
        return { skipped: !applied };
      } catch (error) {
        if (myReleaseEpoch === releaseEpoch) {
          setGuardError(error.message, error?.serviceCode ?? error?.cause?.serviceCode ?? null);
        }
        throw error;
      } finally {
        if (engagePromise === current) {
          guardPending = false;
          engagePromise = null;
          engageIsConditional = false;
        }
      }
    })();
    engagePromise = current;
    return current;
  };
  const browserErrors = report => [...report.results.filter(result => result.state !== "verified").map(result => result.detail), ...(report.requestProbe?.state !== "verified" && !report.requestProbe?.skippedNoLocalTab ? [report.requestProbe?.detail || "浏览器实际请求尚未验证。"] : [])];
  const session = new ProtectionSession({
    stateDir, canTest,
    tunStatus: tun && (() => ({ ...tun.status(), guardError, guardErrorCode, guardPending, guardArmed, sleepSuspended, displayOff, powerTransition: isPowerTransition() })),
    beforeActivate: async () => {
      if (session.isCircuitBreakActive()) {
        throw new Error('当前处于出口硬熔断锁定状态，请先切回合规节点并确认出口锚点后再放行。');
      }
      if (tun) {
        if (platform === 'win32' && !guardArmed) await engageGuard();
        await requireTun();
      }
      else await releaseGuard({ blockQuic: platform === 'win32' });
    },
    afterApply: async ({ signal } = {}) => {
      if (session.isCircuitBreakActive()) {
        throw new Error('当前处于出口硬熔断锁定状态，请先切回合规节点并确认出口锚点后再放行。');
      }
      if (!tun) return;
      await requireTun();
      signal?.throwIfAborted();
      await releaseGuard({
        canUnblock: () => tunReady() && !signal?.aborted && !session.isCircuitBreakActive(),
        blockQuic: platform === 'win32',
        tunOnly: platform === 'win32',
      });
    },
    beforeRestore: async ({ shutdown = false }) => {
      if (tun && !shutdown) await engageGuard();
    },
    beforeTest: async () => {
      if (sleepSuspended || guardArmed) {
        if (tun && !tunReady()) {
          throw new Error('虚拟网卡尚未就绪，防误连门禁保持锁定。');
        }
        if (!stopped && session.desiredEnabled && !circuitBreakActive) {
          tunnelRecoveryVersion = session.intentVersion;
          setTimeout(() => {
            if (stopped || !session.desiredEnabled) return;
            void (tun
              ? session.checkTun(recoveryRunner)
              : recoveryRunner(() => session.resume(session.origin, { background: true }))
            ).catch(() => {});
          }, 0).unref?.();
        }
        throw new Error('唤醒后防误连门禁尚未放行，正在重新核验出口并恢复通道。');
      }
    },
    onStarted: async (target) => {
      const exitContext = exitContextFromTarget(target);
      const tunState = tun?.status?.().state ?? 'unknown';
      if (sessionMonitor?.snapshot?.().active) {
        await sessionMonitor.sampleNow?.({ currentExit: exitContext, tunState });
      } else {
        await sessionMonitor?.startSession?.({ currentExit: exitContext, tunState });
      }
    },
    onExitChanged: async (previousTarget, nextTarget) => {
      await sessionMonitor?.notifyExitChanged?.(
        exitContextFromTarget(previousTarget),
        exitContextFromTarget(nextTarget),
      );
      let policy;
      try {
        policy = await readExitPolicy(stateDir);
      } catch (error) {
        await session.triggerExitCircuitBreak(
          { violation: 'corrupt_policy', reason: error.message },
          { closeBrowser: true },
        ).catch(() => {});
        throw error;
      }
      const evaluation = evaluateExitPolicy(policy, nextTarget);
      if (!evaluation.allowed && policy.autoCircuitBreak !== false) {
        await session.triggerExitCircuitBreak(evaluation, { closeBrowser: policy.closeBrowserOnBreak });
      }
    },
    onStopped: async ({ shutdown = false, preserveIntent = false, rollback = false } = {}) => {
      if (!preserveIntent) sleepSuspended = false;
      if (preserveIntent || rollback) return;
      await sessionMonitor?.stopSession?.({ reason: shutdown ? 'shutdown' : 'manual' });
    },
    detect: async () => {
      if (unpersistedCircuitBreak) {
        circuitBreakActive = true;
        await engageGuardSafely('出口硬熔断锁定');
        throw new Error('当前处于出口硬熔断锁定状态，请先切回合规节点并确认出口锚点后再放行。');
      }
      const exit = detectExit ? await detectExit() : (await collectNetworkDiagnostics(new URL(process.env.CHECKCC_UPSTREAM || 'https://api.anthropic.com'), { signalId: 'country', proxy: selectedProxy({ stateDir }) })).exit;
      if (exit?.primary) {
        let prePolicy;
        try {
          prePolicy = await readPolicy(stateDir);
        } catch (error) {
          await session.triggerExitCircuitBreak(
            { violation: 'corrupt_policy', reason: error.message },
            { closeBrowser: true, stopSession: false },
          ).catch(() => {});
          throw error;
        }
        if (prePolicy?.circuitBreak?.active) {
          circuitBreakActive = true;
          await engageGuardSafely('出口硬熔断锁定');
          throw new Error(prePolicy.circuitBreak.reason || '当前处于出口硬熔断锁定状态，请先切回合规节点并确认出口锚点后再放行。');
        }
        const preCheck = evaluateExitPolicy({ mode: 'any', anchor: null }, exit.primary);
        const unsupportedDrift = preCheck.violation === 'unsupported_region'
          && Boolean(prePolicy?.anchor || session.state.enabled);
        if (preCheck.violation === 'mainland_cn' || unsupportedDrift) {
          if (prePolicy?.autoCircuitBreak !== false) {
            await session.triggerExitCircuitBreak(preCheck, { closeBrowser: Boolean(prePolicy?.closeBrowserOnBreak), stopSession: false });
          }
          assertClaudeSupportedExit(exit.primary);
        }
      }
      const target = targetFromExit(exit);
      let evaluation;
      try {
        if (readPolicy === readExitPolicy) {
          evaluation = await evaluateAndBindExitPolicy(stateDir, { ...exit.primary, ...target });
        } else {
          const policy = await readPolicy(stateDir);
          if (policy?.circuitBreak?.active) {
            evaluation = {
              allowed: false,
              violation: 'circuit_break_active',
              reason: policy.circuitBreak.reason || '当前处于出口硬熔断锁定状态，请先切回合规节点并确认出口锚点后再放行。',
              policy,
            };
          } else {
            const evalRes = evaluateExitPolicy(policy, { ...exit.primary, ...target });
            if (evalRes.allowed && evalRes.needsAnchorBind) {
              await ensureExitAnchorBound(stateDir, { ...exit.primary, ...target });
            }
            evaluation = { ...evalRes, policy };
          }
        }
      } catch (error) {
        await session.triggerExitCircuitBreak(
          { violation: 'corrupt_policy', reason: error.message },
          { closeBrowser: true, stopSession: false },
        ).catch(() => {});
        throw error;
      }
      if (!evaluation.allowed) {
        if (evaluation.violation === 'circuit_break_active') {
          circuitBreakActive = true;
          await engageGuardSafely('出口硬熔断锁定');
          throw new Error(evaluation.reason || '当前处于出口硬熔断锁定状态，请先切回合规节点并确认出口锚点后再放行。');
        }
        const unsupportedDrift = evaluation.violation === 'unsupported_region'
          && Boolean(evaluation.anchor || session.state.enabled);
        if (evaluation.policy?.autoCircuitBreak !== false && (evaluation.violation === 'mainland_cn' || evaluation.violation?.endsWith('_drift') || unsupportedDrift)) {
          await session.triggerExitCircuitBreak(evaluation, { closeBrowser: evaluation.policy.closeBrowserOnBreak, stopSession: false });
        }
        assertClaudeSupportedExit(exit.primary);
        throw new Error(evaluation.reason || '当前出口不符合已配置的出口锚定策略。');
      }
      assertClaudeSupportedExit(exit.primary);
      await recordExit(stateDir, target.ip, { countryCode: target.countryCode }).catch(() => {});
      return target;
    },
    snapshot: async () => {
      await runtime.load();
      const status = await sendGateway('/__checkcc/status');
      return { timezone: timezoneSupported(platform) ? await currentZone() : null, timezoneBackup: await optionalFile(timezoneBackup), profile: await optionalFile(profileFile), policyFile: await optionalFile(policyFile), gatewayEnabled: status.cloak.enabled, policy: structuredClone(runtime.policy), runtimeEnabled: runtime.enabled };
    },
    apply: async (target, origin) => {
      const issues = [];
      await sendGateway('/__checkcc/cloak', { enabled: true, target }, origin);
      if (timezoneSupported(platform)) {
        const zone = platform === 'win32' ? target.windowsTimezone : target.timezone;
        if (!zone) issues.push('当前地区暂无系统时区映射，需手动处理。');
        else try {
          // macOS must also disable automatic timezone selection, even if its
          // current zone already matches. setZone durably saves the original first.
          if (platform === 'darwin' || await currentZone() !== zone) await setZone(zone);
          const actual = await currentZone();
          if (!sameTimezone(actual, zone)) issues.push(`系统时区未应用：当前 ${actual || '未知'}，目标 ${zone}。`);
        } catch (error) { issues.push('系统时区适配失败：' + error.message); }
      }
      if (claudeLocaleSettings && (target.locale || target.language)) {
        try { await claudeLocaleSettings.apply(target.locale || target.language); }
        catch (error) { issues.push('Claude Code 语言同步失败：' + error.message); }
      }
      // Prepare the policy and update connected clients. A new browser is only
      // launched through the user's explicit browser entry point.
      const report = await browserCloak.sync(origin, { launch: false, force: true });
      browserIssues = browserErrors(report);
      issues.push(...browserIssues);
      if (platform === 'win32' && tun?.status?.().ipv6DirectRoute?.exposed && localGuard?.getBlockIpv6?.() === false) {
        issues.push('检测到本机存在公网 IPv6 直连路由且已关闭 IPv6 防火墙阻断，Claude CLI 等进程可能经 IPv6 绕过 TUN 泄漏。');
      }
      return issues;
    },
    restore: async (baseline, origin, { shutdown = false, skipGuardShutdown = false } = {}) => {
      const issues = [];
      // Attempt every restoration even when another target is unavailable.
      const attempt = async (name, operation) => { try { await operation(); } catch (error) { issues.push(name + '：' + error.message); } };
      await attempt('停止浏览器同步', () => browserCloak.close());
      await attempt('网关停止', () => sendGateway('/__checkcc/cloak', { enabled: false }, origin));
      await attempt('浏览器恢复', async () => {
        const shouldCloseBrowser = shutdown || Boolean(localGuard?.isEnabled());
        const report = await (shouldCloseBrowser ? runtime.close() : runtime.restore());
        for (const result of report.results) if (result.state === 'failed' || result.state === 'unverified') issues.push(result.detail);
      });
      await attempt('浏览器配置恢复', async () => {
        if (!shutdown && baseline.runtimeEnabled && Object.keys(baseline.policy).length) {
          const previous = await runtime.apply(baseline.policy, origin, [...runtime.clients.keys()]);
          for (const result of previous.results) if (result.state === 'failed') issues.push(result.detail);
        } else {
          runtime.policy = baseline.policy; runtime.enabled = baseline.runtimeEnabled;
        }
      });
      await attempt('浏览器配置文件恢复', () => saveFile(policyFile, Object.hasOwn(baseline, 'policyFile') ? baseline.policyFile : JSON.stringify(baseline.policy)));
      await attempt('系统时区恢复', async () => {
        if (restoreTimezone) { await restoreTimezone(); return; }
        if (baseline.timezone && !sameTimezone(await currentZone(), baseline.timezone)) await setZone(baseline.timezone);
        await saveFile(timezoneBackup, baseline.timezoneBackup);
      });
      await attempt('网关配置恢复', async () => {
        await saveFile(profileFile, baseline.profile);
        await sendGateway('/__checkcc/cloak', { enabled: baseline.gatewayEnabled }, origin);
      });
      if (claudeLocaleSettings) {
        await attempt('Claude Code 语言恢复', () => claudeLocaleSettings.restore());
      }
      if (localGuard) {
        if (shutdown && !skipGuardShutdown) {
          if (localGuard.getLockOnExit?.()) {
            await attempt('本地防误连保持锁定', () => localGuard.engage());
          } else {
            await attempt('本地防误连释放', () => localGuard.release());
          }
        } else if (!shutdown && !tun && localGuard.isEnabled()) {
          await attempt('本地防误连启用', () => localGuard.engage());
        }
      }
      return issues;
    },
    test: async ({ signal } = {}) => {
      signal?.throwIfAborted();
      let job = await sendGateway('/__checkcc/simulation', {}, undefined, signal);
      const deadline = Date.now() + 120000;
      while (job.running && Date.now() < deadline) {
        await pause(500, undefined, { signal });
        signal?.throwIfAborted();
        job = await sendGateway('/__checkcc/simulation', undefined, undefined, signal);
      }
      if (job.running) throw new Error('本轮模拟测试超时。');
      return job;
    },
  });
  session.armGuard = () => session.serialize(engageGuard);
  const engageGuardSafely = async (scene, options) => {
    try {
      const res = await engageGuard(options);
      if (res?.skipped) return { ok: false, skipped: true, error: null };
      return { ok: true, error: null };
    } catch (error) {
      const reason = error?.message || String(error || '未知错误');
      const issue = `${scene}时防误连合闸失败：${reason}`;
      session.event(issue);
      session.updateIssues([...(session.state.issues ?? []), issue]);
      return { ok: false, error: reason };
    }
  };
  let lastBypassRemediationAt = 0;
  session.remediateDirectBypass = async (findings = []) => {
    if (stopped || !Array.isArray(findings) || findings.length === 0) return { ok: false, skipped: true };
    const activeOrStarting = isProtectionActiveOrStarting();
    if (tun && tunReady() && !activeOrStarting) return { ok: false, skipped: true };
    const now = Date.now();
    if (!activeOrStarting && now - lastBypassRemediationAt < 15_000) return { ok: false, skipped: true };
    const first = findings[0];
    const target = first?.remote ? `${first.remote}${first.port ? `:${first.port}` : ''}` : '公网地址';
    if (activeOrStarting) {
      const triggerVersion = session.intentVersion;
      const sameBypassIntent = () => !stopped && triggerVersion === session.intentVersion;
      releaseEpoch++;
      session.cancelActiveWork?.();
      let blockProxyErr = null;
      const [engaged] = await Promise.all([
        engageGuardSafely('检测到绕过直连', { preferCachedTargets: false, canEngage: sameBypassIntent }),
        sameBypassIntent() ? Promise.resolve().then(() => localGuard?.blockProxy?.()).catch((err) => { blockProxyErr = err; }) : Promise.resolve(),
        sameBypassIntent() ? Promise.resolve().then(() => onTunDropped?.()).catch(() => {}) : Promise.resolve(),
      ]);
      const stillSameIntent = sameBypassIntent();
      let stopError = null;
      if (stillSameIntent && (session.state.enabled || session.pending)) {
        try {
          const stoppedReport = await session.stop({ preserveIntent: false });
          if (stoppedReport?.phase === 'restore_failed') {
            stopError = new Error(stoppedReport.issues?.join('；') || '关闭保护放行未完成');
          }
        } catch (err) {
          stopError = err;
        }
      }
      if (sameBypassIntent()) {
        if (stopError) {
          session.event(`检测到 Claude 绕过代理直连（${target}），尝试中止保护失败：${stopError?.message || stopError}`);
        } else if (engaged.ok && !engaged.skipped) {
          const proxyNote = blockProxyErr ? `（代理阻断异常：${blockProxyErr?.message || blockProxyErr}）` : '';
          session.event(`检测到 Claude 绕过代理直连（${target}），已关闭保护放行并重新合闸，尝试断开现有连接${proxyNote}`);
        }
      }
      return engaged;
    }
    lastBypassRemediationAt = now;
    const canStillRemediate = () => !stopped && !(tun && tunReady()) && !isProtectionActiveOrStarting();
    const [engaged] = await Promise.all([
      engageGuardSafely('检测到绕过直连', { preferCachedTargets: false, canEngage: canStillRemediate }),
      canStillRemediate() ? localGuard?.blockProxy?.() : Promise.resolve(),
    ]);
    if (engaged.ok && !engaged.skipped && canStillRemediate()) {
      session.event(`检测到 Claude 绕过代理直连（${target}），已重新合闸，并尝试断开现有连接`);
    }
    return engaged;
  };
  const isProtectionActiveOrStarting = () => session.state.enabled || session.state.phase === 'starting';
  let tunLoss = null;
  const handleTunMissing = () => {
    if (tunLoss) return tunLoss;
    const relayCut = Promise.resolve().then(() => onTunDropped?.()).catch(() => {});
    if (!isProtectionActiveOrStarting()) return relayCut;
    const version = session.intentVersion;
    const sameIntent = () => !stopped && session.intentVersion === version;
    const tunSnapshot = tun?.status?.();
    const powerRelated = isPowerTransition(tunSnapshot);
    const offlineOnly = tunSnapshot?.missingReason === 'network_offline';
    tunLoss = (async () => {
      const engagedPromise = engageGuardSafely(
        powerRelated ? '息屏/休眠网络切换' : '虚拟网卡掉线',
        { canEngage: () => sameIntent() && !tunReady() },
      );
      const blocked = localGuard?.blockProxy?.();
      const browserCut = session.state.enabled && !powerRelated
        ? Promise.resolve(browserCloak?.close?.()).catch(() => {}).then(() => runtime?.close?.()).catch(() => {})
        : Promise.resolve();
      const [engaged] = await Promise.all([
        engagedPromise,
        blocked,
        browserCut,
        relayCut,
      ]);
      // 已执行阻断的会话需要完整恢复，即使 TUN 在等待期间已经重新就绪。
      if (!sameIntent() || !session.desiredEnabled || !session.state.enabled) return;
      if (powerRelated) {
        const baseNotice = offlineOnly && !sleepSuspended && !displayOff && now() >= wakeGraceUntil
          ? '系统网络暂时中断，防误连门禁已锁定，网络与虚拟网卡恢复后将自动重连'
          : '息屏/休眠期间虚拟网卡暂未就绪，防误连门禁已锁定，恢复后将自动重连';
        const notice = engaged.ok
          ? baseNotice
          : engaged.skipped
            ? '息屏/休眠期间虚拟网卡状态已变化，等待重新核验'
            : `${baseNotice}（防误连合闸失败：${engaged.error}，请立即检查权限或安全软件 hosts 保护）`;
        session.event(notice);
        void sessionMonitor?.notifyTunPaused?.(`${notice}。`)?.catch?.(() => {});
      } else {
        const notice = engaged.ok
          ? '虚拟网卡路由中断，已停止放行，等待重新核验'
          : engaged.skipped
            ? '虚拟网卡路由状态已变化，已跳过本轮防误连合闸，等待重新核验'
            : `虚拟网卡路由中断，但防误连合闸失败（${engaged.error}），请立即检查权限或安全软件 hosts 保护`;
        session.event(notice);
        void sessionMonitor?.notifyTunDropped?.(`${notice}。`)?.catch?.(() => {});
      }
      const suspended = session.stop({ preserveIntent: true });
      tunnelRecoveryVersion = session.intentVersion;
      await suspended;
    })().finally(() => { tunLoss = null; });
    return tunLoss;
  };
  let stopped = false;
  let tunnelRecheckPending = false;
  const stopTunSubscription = tun?.subscribe?.(({ state }) => {
    // 严格防误杀：仅确认 TUN 断开/路由消失 (state === 'missing') 时立刻合上防误连；
    // 单次探测超时或抖动 (state === 'error') 不中断保护连接。
    if (stopped) return;
    if (state === 'missing') {
      void handleTunMissing()?.catch(() => {});
      void session.checkTun(recoveryRunner).catch(() => {});
    } else if (state === 'ready' && (tunnelCheck || (tunnelRecoveryVersion === session.intentVersion && session.desiredEnabled))) {
      void session.checkTun(recoveryRunner).catch(() => {});
    }
  }) ?? null;
  session.setTunRecoveryRunner = fn => {
    if (typeof fn === 'function') recoveryRunner = fn;
  };
  session.stopTunWatch = () => {
    stopped = true;
    tunnelRecheckPending = false;
    stopTunSubscription?.();
    tun?.stopWatch?.();
  };
  session.checkTun = async (runRecovery = recoveryRunner) => {
    if (!tun || stopped) return;
    if (typeof runRecovery === 'function') recoveryRunner = runRecovery;
    if (tunnelCheck) {
      tunnelRecheckPending = true;
      return tunnelCheck;
    }
    tunnelCheck = (async () => {
      await tun.refresh();
      if (tunLoss) await tunLoss;
      const { state } = tun.status();
      if (state === 'missing') {
        await handleTunMissing();
        return;
      }
      if (state !== 'ready') {
        // state === 'error' / 'checking'：普通探测超时或抖动，不触发误杀断网阻断。
        return;
      }
      if (session.operationCount > 0) {
        await session.serialize(async () => {});
      }
      if (stopped || tun.status().state !== 'ready') return;
      if (tunnelRecoveryVersion !== session.intentVersion || !session.desiredEnabled ||
          isGuardServiceUnavailable() ||
          (session.state.phase !== 'idle' && !sleepSuspended) || session.operationCount || !session.canTest()) return;
      const resumed = await recoveryRunner(() => session.resume(session.origin, { background: true }));
      if (resumed.enabled && resumed.testState !== 'failed') {
        sleepSuspended = false;
        tunnelRecoveryVersion = undefined;
        session.event('虚拟网卡路由已恢复，已自动开启环境防护');
        void sessionMonitor?.notifyTunRecovered?.('虚拟网卡路由已恢复，已自动开启环境防护。')?.catch?.(() => {});
      }
    })().finally(() => {
      tunnelCheck = undefined;
      if (tunnelRecheckPending && !stopped) {
        tunnelRecheckPending = false;
        void session.checkTun(recoveryRunner).catch(() => {});
      }
    });
    return tunnelCheck;
  };
  session.setDisplayPower = (on) => {
    if (stopped) return session.report();
    const isOn = Boolean(on);
    if (!isOn) {
      displayOff = true;
      return session.report();
    }
    displayOff = false;
    wakeGraceUntil = Math.max(wakeGraceUntil, now() + wakeGraceMs);
    if (tun && (sleepSuspended || (tunnelRecoveryVersion === session.intentVersion && session.desiredEnabled))) {
      void session.checkTun(recoveryRunner).catch(() => {});
    }
    return session.report();
  };
  session.suspendForSleep = async () => {
    if (stopped || (!session.state.enabled && !session.desiredEnabled && session.state.phase !== 'starting')) return session.report();
    sleepSuspended = true;
    wakeGraceUntil = Math.max(wakeGraceUntil, now() + wakeGraceMs);
    releaseEpoch++;
    session.cancelActiveWork?.();
    if (tun && session.desiredEnabled) {
      tunnelRecoveryVersion = session.intentVersion;
    }
    const [engaged] = await Promise.all([
      engageGuardSafely('系统休眠'),
      localGuard?.blockProxy?.(),
      Promise.resolve().then(() => onTunDropped?.()).catch(() => {}),
    ]);
    if (engaged.ok && !engaged.skipped) {
      session.event('系统即将休眠，已提前合上防误连保护，唤醒后将在虚拟网卡就绪时自动恢复');
    }
    return session.report();
  };
  session.resumeFromWake = async (origin) => {
    displayOff = false;
    wakeGraceUntil = Math.max(wakeGraceUntil, now() + wakeGraceMs);
    if (stopped || (!session.state.enabled && !session.desiredEnabled)) {
      sleepSuspended = false;
      return session.report();
    }
    sleepSuspended = true;
    // 唤醒先锁门禁：无论休眠前是否成功合闸，唤醒瞬间先强制锁定本地防误连与代理阻断，
    // 待 TUN 路由与出口锚定复检通过后再放行，避免唤醒瞬间长连接直连漏流。
    const [engaged] = await Promise.all([
      engageGuardSafely('系统唤醒'),
      localGuard?.blockProxy?.(),
    ]);
    if (engaged.ok) {
      session.event('系统唤醒：已先锁定防误连门禁，正在复检虚拟网卡与出口锚定');
    }
    if (tun) {
      await tun.refresh();
      const { state } = tun.status();
      if (state === 'missing') {
        // 唤醒瞬间虚拟网卡/Wi-Fi 可能仍在重连：门禁已锁定，保持 sleepSuspended 等待 TUN 就绪自动放行，
        // 不按运行期「TUN 掉线」计为异常，也不强关正在等待恢复的会话。
        if (session.desiredEnabled) tunnelRecoveryVersion = session.intentVersion;
        void sessionMonitor?.notifyTunPaused?.('系统唤醒中，虚拟网卡尚未就绪，防误连门禁保持锁定，就绪后自动恢复。')?.catch?.(() => {});
        return session.report();
      }
      if (state !== 'ready') {
        if (session.desiredEnabled) tunnelRecoveryVersion = session.intentVersion;
        return session.report();
      }
    }
    const resumed = await recoveryRunner(() => session.resume(origin || session.origin, { background: true }));
    if (resumed.enabled && resumed.testState !== 'failed') {
      sleepSuspended = false;
      tunnelRecoveryVersion = undefined;
    } else if (session.desiredEnabled) {
      tunnelRecoveryVersion = session.intentVersion;
    }
    return resumed;
  };
  session.triggerExitCircuitBreak = async (evaluation, { closeBrowser = false, stopSession = true } = {}) => {
    circuitBreakInFlight++;
    const myTriggerEpoch = ++circuitBreakEpoch;
    circuitBreakActive = true;
    try {
      const reason = evaluation?.reason || '检测到出口偏离锚点或命中中国大陆网段，已触发硬熔断。';
      session.event(`出口硬熔断：${reason}`);
      releaseEpoch++;
      if (stopSession) session.cancelActiveWork?.();
      let persistFailed = false;
      await recordCircuitBreak(stateDir, evaluation || { violation: 'drift', reason }).catch(() => {
        persistFailed = true;
        unpersistedCircuitBreak = true;
      });
      const runtimeClosePromise = closeBrowser
        ? Promise.resolve(runtime?.close?.()).catch((error) => ({
            results: [{ target: 'web', state: 'failed', detail: error?.message || String(error) }],
          }))
        : Promise.resolve(null);
      const tasks = [
        engageGuardSafely('出口硬熔断'),
        localGuard?.blockProxy?.(),
        Promise.resolve().then(() => onTunDropped?.()).catch(() => {}),
        sessionMonitor?.recordCircuitBreak?.(evaluation || { violation: 'drift', reason })?.catch?.(() => {}),
        runtimeClosePromise,
      ];
      const [engaged, , , , runtimeCloseResult] = await Promise.all(tasks);
      const breakerIssues = [];
      if (!engaged.ok && engaged.skipped) {
        const skippedIssue = '出口硬熔断时防误连合闸被跳过，请立即检查通道门禁状态。';
        session.event(skippedIssue);
        breakerIssues.push(skippedIssue);
      }
      for (const item of runtimeCloseResult?.results || []) {
        if (item?.state !== 'failed') continue;
        const closeIssue = `出口硬熔断关闭受管实例（${item.target || 'unknown'}）失败：${item.detail || '未知错误'}`;
        session.event(closeIssue);
        breakerIssues.push(closeIssue);
      }
      if (stopSession && (session.state.enabled || session.state.phase === 'starting')) {
        await session.stop({ preserveIntent: false }).catch(() => {});
      }
      if (breakerIssues.length) {
        const mergedIssues = [...new Set([...(session.state.issues ?? []), ...breakerIssues])];
        if (session.state.enabled && ['active', 'partial'].includes(session.state.phase)) {
          session.updateIssues(mergedIssues);
        } else {
          session.state.issues = mergedIssues;
        }
      }
      let policy;
      try {
        policy = await readPolicy(stateDir);
      } catch (readErr) {
        unpersistedCircuitBreak = true;
        circuitBreakActive = true;
        throw readErr;
      }
      if (persistFailed || !policy?.circuitBreak?.active) {
        if (myTriggerEpoch === circuitBreakEpoch) {
          unpersistedCircuitBreak = true;
        }
      } else if (myTriggerEpoch === circuitBreakEpoch) {
        unpersistedCircuitBreak = false;
      }
      if (circuitBreakInFlight === 1) {
        if (myTriggerEpoch === circuitBreakEpoch) {
          circuitBreakActive = unpersistedCircuitBreak || Boolean(policy?.circuitBreak?.active);
        } else {
          const latest = await readPolicy(stateDir).catch(() => null);
          circuitBreakActive = unpersistedCircuitBreak || (latest ? Boolean(latest.circuitBreak?.active) : true);
        }
      }
      circuitBreakEpoch++;
      return policy;
    } finally {
      if (circuitBreakInFlight === 1) circuitBreakEpoch++;
      circuitBreakInFlight--;
    }
  };
  const originalRecover = session.recover.bind(session);
  session.recover = async (...args) => {
    await session.getExitPolicy().catch(() => {});
    return originalRecover(...args);
  };
  session.getExitPolicy = async () => {
    const epochBefore = circuitBreakEpoch;
    try {
      const policy = await readPolicy(stateDir);
      if (circuitBreakInFlight === 0 && epochBefore === circuitBreakEpoch) {
        circuitBreakActive = unpersistedCircuitBreak || Boolean(policy?.circuitBreak?.active);
      }
      return policy;
    } catch (error) {
      circuitBreakActive = true;
      throw error;
    }
  };
  session.updateExitPolicy = async (patch) => {
    const policy = await updateExitPolicySettings(stateDir, patch);
    circuitBreakEpoch++;
    if (!policy?.circuitBreak?.active && (patch?.clearAnchor === true || patch?.circuitBreak?.active === false)) {
      unpersistedCircuitBreak = false;
    }
    circuitBreakActive = unpersistedCircuitBreak || Boolean(policy?.circuitBreak?.active);
    return policy;
  };
  session.confirmExitAnchor = async (exit) => {
    const policy = await confirmExitAnchor(stateDir, exit);
    circuitBreakEpoch++;
    if (!policy?.circuitBreak?.active) {
      unpersistedCircuitBreak = false;
    }
    circuitBreakActive = unpersistedCircuitBreak || Boolean(policy?.circuitBreak?.active);
    return policy;
  };
  session.isCircuitBreakActive = () => circuitBreakActive || circuitBreakInFlight > 0;
  session.isGuardExpectedBlocked = () => Boolean(guardArmed || sleepSuspended);
  session.refreshBrowser = report => {
    const remaining = session.report().issues.filter(issue => !browserIssues.includes(issue));
    browserIssues = browserErrors(report);
    session.updateIssues([...remaining, ...browserIssues]);
  };
  session.getGuardErrorVersion = () => guardErrorVersion;
  session.clearGuardError = (expectedVersion = null) => {
    if (expectedVersion === null || expectedVersion === guardErrorVersion) {
      guardError = null;
      guardErrorCode = null;
      guardErrorVersion++;
    }
  };
  return session;
}
