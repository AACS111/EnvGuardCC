import { readFile, writeFile, mkdir, rm } from 'node:fs/promises';
import path from 'node:path';
import { sameTimezone, timezoneSupported } from './system-timezone.mjs';
import { ProtectionSession } from './protection-session.mjs';
import { recordExit } from './exit-history.mjs';
import { selectedProxy } from './gateway-proxy.mjs';
import { collectNetworkDiagnostics } from './gateway-diagnostics.mjs';
import { assertClaudeSupportedExit } from '../src/detection/claude-regions.mjs';
import { isHostingExit } from '../src/detection/exit-quality.mjs';
import { setTimeout as pause } from 'node:timers/promises';
const regions = JSON.parse(await readFile(new URL('../src/detection/region-data.json', import.meta.url), 'utf8'));
const { COUNTRY_LANGUAGES, COUNTRY_TIMEZONES, FALLBACK_COUNTRY_NAMES, WINDOWS_ZONES } = regions;

const optionalFile = async (file) => { try { return await readFile(file, 'utf8'); } catch (error) { if (error.code === 'ENOENT') return null; throw error; } };
const saveFile = async (file, raw) => { if (raw === null) await rm(file, { force: true }); else { await mkdir(path.dirname(file), { recursive: true }); await writeFile(file, raw, { mode: 0o600 }); } };
const gatewayUrl = process.env.CHECKCC_GATEWAY_URL || 'http://127.0.0.1:3010';
async function gateway(endpoint, data, origin = 'http://localhost:3000', signal) {
  const response = await fetch(gatewayUrl + endpoint, {
    method: data ? 'POST' : 'GET', headers: { Origin: origin, 'X-CheckCC-Client': 'gateway-ui', ...(data ? { 'Content-Type': 'application/json' } : {}) },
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
  return {
    ip: geo.ip, countryCode: geo.countryCode, countryName: FALLBACK_COUNTRY_NAMES[geo.countryCode] ?? geo.countryCode,
    city: geo.city, timezone, windowsTimezone: WINDOWS_ZONES[timezone] ?? null, language, locale: language,
    // 云机房/托管 IP 即使国家正确也可能被 Claude 拒绝；界面据此给出警告。
    asn: geo.asn ?? null, org: geo.org ?? null, isp: geo.isp ?? null, domain: geo.domain ?? null,
    hosting: typeof geo.hosting === "boolean" ? geo.hosting : isHostingExit(geo),
  };
}

export function createProtectionService({ stateDir, runtime, browserCloak, currentZone, setZone, restoreTimezone, canTest, detectExit, localGuard, tun, platform = process.platform, gatewayRequest = gateway }) {
  const profileFile = path.join(stateDir, 'region-profile.json');
  const timezoneBackup = path.join(stateDir, 'timezone-backup.json');
  const policyFile = path.join(stateDir, 'environment-policy.json');
  const gateway = gatewayRequest;
  let browserIssues = [];
  let guardError = null;
  let guardPending = true;
  let tunnelCheck;
  let tunnelRecoveryVersion;
  const tunReady = () => tun?.status().state === 'ready';
  const requireTun = async () => {
    const { state } = await tun.refresh();
    if (state !== 'ready') throw new Error(state === 'error' ? '无法确认虚拟网卡路由，请检查系统网络状态。' : '请先在代理客户端开启虚拟网卡并启用自动路由。');
  };
  const releaseGuard = async (options) => {
    try { await localGuard?.release(options); guardError = null; }
    catch (error) { throw new Error('本地防误连放行失败：' + error.message, { cause: error }); }
  };
  const engageGuard = async () => {
    guardPending = true;
    try { await localGuard?.engage(); guardError = null; }
    catch (error) { guardError = error.message; throw error; }
    finally { guardPending = false; }
  };
  const browserErrors = report => [...report.results.filter(result => result.state !== "verified").map(result => result.detail), ...(report.requestProbe?.state !== "verified" ? [report.requestProbe?.detail || "浏览器实际请求尚未验证。"] : [])];
  const session = new ProtectionSession({
    stateDir, canTest,
    tunStatus: tun && (() => ({ ...tun.status(), guardError, guardPending })),
    beforeActivate: async () => {
      if (tun) await requireTun();
      else await releaseGuard();
    },
    afterApply: async ({ signal } = {}) => {
      if (!tun) return;
      await requireTun();
      signal?.throwIfAborted();
      await releaseGuard({ canUnblock: () => tunReady() && !signal?.aborted });
    },
    beforeRestore: async ({ shutdown = false }) => {
      if (tun && !shutdown) await engageGuard();
    },
    detect: async () => {
      const exit = detectExit ? await detectExit() : (await collectNetworkDiagnostics(new URL(process.env.CHECKCC_UPSTREAM || 'https://api.anthropic.com'), { signalId: 'country', proxy: selectedProxy({ stateDir }) })).exit;
      const target = targetFromExit(exit);
      assertClaudeSupportedExit(exit.primary);
      await recordExit(stateDir, target.ip, { countryCode: target.countryCode }).catch(() => {});
      return target;
    },
    snapshot: async () => {
      await runtime.load();
      const status = await gateway('/__checkcc/status');
      return { timezone: timezoneSupported(platform) ? await currentZone() : null, timezoneBackup: await optionalFile(timezoneBackup), profile: await optionalFile(profileFile), policyFile: await optionalFile(policyFile), gatewayEnabled: status.cloak.enabled, policy: structuredClone(runtime.policy), runtimeEnabled: runtime.enabled };
    },
    apply: async (target, origin) => {
      const issues = [];
      await gateway('/__checkcc/cloak', { enabled: true, target }, origin);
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
      // Prepare the policy and update connected clients. A new browser is only
      // launched through the user's explicit browser entry point.
      const report = await browserCloak.sync(origin, { launch: false, force: true });
      browserIssues = browserErrors(report);
      issues.push(...browserIssues);
      return issues;
    },
    restore: async (baseline, origin, { shutdown = false } = {}) => {
      const issues = [];
      // Attempt every restoration even when another target is unavailable.
      const attempt = async (name, operation) => { try { await operation(); } catch (error) { issues.push(name + '：' + error.message); } };
      await attempt('停止浏览器同步', () => browserCloak.close());
      await attempt('网关停止', () => gateway('/__checkcc/cloak', { enabled: false }, origin));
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
        await gateway('/__checkcc/cloak', { enabled: baseline.gatewayEnabled }, origin);
      });
      if (localGuard) {
        if (shutdown) {
          await attempt('本地防误连释放', () => localGuard.release());
        } else if (!tun && localGuard.isEnabled()) {
          await attempt('本地防误连启用', () => localGuard.engage());
        }
      }
      return issues;
    },
    test: async ({ signal } = {}) => {
      signal?.throwIfAborted();
      let job = await gateway('/__checkcc/simulation', {}, undefined, signal);
      const deadline = Date.now() + 120000;
      while (job.running && Date.now() < deadline) {
        await pause(500, undefined, { signal });
        signal?.throwIfAborted();
        job = await gateway('/__checkcc/simulation', undefined, undefined, signal);
      }
      if (job.running) throw new Error('本轮模拟测试超时。');
      return job;
    },
  });
  session.armGuard = () => session.serialize(engageGuard);
  session.checkTun = async (runRecovery = resume => resume()) => {
    if (!tun) return;
    tunnelCheck ??= (async () => {
      await tun.refresh();
      if (!tunReady()) {
        if (!session.state.enabled) return;
        const blocked = localGuard?.blockProxy?.();
        if (!session.desiredEnabled) return blocked;
        session.event('虚拟网卡路由不可用，已停止放行，等待路由恢复');
        const suspended = session.stop({ preserveIntent: true });
        // 之后的手动关闭、重启或退出会让本次自动恢复失效。
        tunnelRecoveryVersion = session.intentVersion;
        await Promise.all([suspended, blocked]);
        return;
      }
      if (tunnelRecoveryVersion !== session.intentVersion || !session.desiredEnabled ||
          session.state.phase !== 'idle' || session.operationCount || !session.canTest()) return;
      const resumed = await runRecovery(() => session.resume(session.origin, { background: true }));
      if (resumed.enabled) {
        tunnelRecoveryVersion = undefined;
        session.event('虚拟网卡路由已恢复，已自动开启环境防护');
      }
    })().finally(() => { tunnelCheck = undefined; });
    return tunnelCheck;
  };
  session.refreshBrowser = report => {
    const remaining = session.report().issues.filter(issue => !browserIssues.includes(issue));
    browserIssues = browserErrors(report);
    session.updateIssues([...remaining, ...browserIssues]);
  };
  return session;
}
