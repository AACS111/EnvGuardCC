"use client";
import Image from 'next/image';
import { DocumentationDialog } from './DocumentationDialog';
import { HealthReportDialog } from './HealthReportDialog';
import { MonitorHistoryDialog } from './MonitorHistoryDialog';
import { AppUpdateNotice } from './AppUpdateNotice';
import { WorkspaceIcon, type WorkspaceIconName } from './WorkspaceIcon';
import { WorkspaceSettingsDialog } from './WorkspaceSettingsDialog';
import { AccountProfilesDialog, type AccountDialogMode } from './AccountProfilesDialog';
import { NegativeProbesPanel } from './NegativeProbesPanel';
import { VpsRecommendDialog } from './VpsRecommendDialog';
import { ClaudeSubscriptionDialog } from './ClaudeSubscriptionDialog';
import {
  accountProfilesRequest,
  confirmExitAnchorRequest,
  exitPolicyRequest,
  type AccountProfilesState,
  type ExitPolicyConfig,
} from '@/detection/anti-ban';
import { BrowserCloakStatus } from './BrowserCloakStatus';
import { ClaudeDesktopLaunch } from './ClaudeDesktopLaunch';
import { ProtectionFlow } from './ProtectionFlow';
import type { BrowserCloakExecution } from '@/detection/environment-runtime';
import { isAppWindowHidden, subscribeAppVisibility } from '@/detection/page-visibility';
import { describeExit } from '@/detection/exit-quality.mjs';
import { measurementStatus, measurementPoints } from '@/detection/measurement-status';
import { signalPolicy } from '@/detection/signal-policy';
import { partitionIssues, requirementLabel, signalRequirement } from '@/detection/signal-requirement';
import { verificationScores, verificationItem, verificationSampleStatus, environmentRiskEstimates } from '@/detection/verification-score';
import { EnvironmentIcon } from './EnvironmentIcon';
import { ScoreMeter } from './ScoreMeter';
import { exitNetworkType } from '@/detection/network-type';
import { proxyPort } from '@/detection/external-proxy';
import { useEffect, useRef, useState, useSyncExternalStore } from 'react';
import type { SignalView } from '@/detection/client-engine';
import { windowsTimezoneFor, type ExitGeo, type ExitTarget } from '@/detection/exit-geo';
import { copyText } from '@/detection/local-helper';
import { repairLocalGuardService, type ProtectionReport } from '@/detection/protection';
import { formatMonitorDuration, generateHealthReport, resetSessionMonitorHistory, type HealthReportResponse, type SessionMonitorSnapshot } from '@/detection/session-monitor';
import type { LocaleCode } from '@/i18n/messages';
import type { ReactNode } from 'react';

export type Baseline = { at: string; browser: SignalView[]; claude: SignalView[]; score: number | null; policy: Record<string, unknown>; storage: Record<string, string | null> };
type Props = {
  locale: LocaleCode; report: ProtectionReport | null; connected: boolean; busy: boolean; checking?: boolean; powerAction?: "start" | "stop" | null; error?: string;
  scores: ReturnType<typeof verificationScores>;
  geo: ExitGeo | null; target: ExitTarget | null; baseline: Baseline | null;
  browser: SignalView[]; claude: SignalView[]; signals: SignalView[]; cards: ReactNode;
  filter: string; search: string; onFilter: (value: string) => void; onSearch: (value: string) => void;
  onToggle: () => void; onStop: () => void; onMonitor: (enabled: boolean, intervalMs: number) => void; onRefresh: () => void; onRepair?: () => void; onSelect: (id: string) => void;
  onEnableTun: () => Promise<unknown>;
  onRepairHosts?: () => Promise<unknown>;
  onRepairService?: () => Promise<unknown>;
  onProtectionRefresh?: () => Promise<unknown> | void;
  proxyAddress: string | null;
  onProxyAddress: (address: string | null) => void;
  onProxyChanged: () => void;
  browserCloak?: BrowserCloakExecution | null; linkingBrowser?: boolean; onLinkBrowser?: () => void; onOpenBrowserPicker?: () => void;
  sessionMonitor?: SessionMonitorSnapshot | null;
  onGenerateHealthReport?: () => Promise<HealthReportResponse>;
};
type WorkspaceNotice = { id: string; message: string; tone: 'info' | 'warning' | 'error'; action?: { label: string; onClick: () => void } };

function TunAlert({ tun, hostsHealth, busy, text, onEnable, onRepairHosts, onRepairService, onReady }: {
  tun: NonNullable<ProtectionReport['tun']>;
  hostsHealth?: ProtectionReport['hostsHealth'];
  busy: boolean;
  text: (cn: string, en: string) => string;
  onEnable: () => Promise<unknown>;
  onRepairHosts?: () => Promise<unknown>;
  onRepairService?: () => Promise<unknown>;
  onReady: () => void;
}) {
  const [enabling, setEnabling] = useState(false);
  const [repairing, setRepairing] = useState(false);
  const [copiedPath, setCopiedPath] = useState(false);
  const copyTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const [failure, setFailure] = useState('');
  const needsGuardService = Boolean(tun.guardError?.includes('Windows 防误连系统服务') || tun.guardErrorCode);
  useEffect(() => () => {
    if (copyTimer.current) clearTimeout(copyTimer.current);
  }, []);
  const checking = tun.state === 'checking';
  const guardMsg = tun.guardError || '';
  const isGuardServiceOutdated = Boolean(
    needsGuardService && (tun.guardErrorCode === 'EGCC_SERVICE_OUTDATED' || guardMsg.includes('版本已过期')),
  );
  const isSecuritySoftware = hostsHealth?.lockReason === 'security_software'
    || hostsHealth?.errorCode === 'HOSTS_LOCKED_BY_SECURITY_SOFTWARE'
    || (/\bhosts\b|写入\s*hosts/i.test(guardMsg) && /HOSTS_LOCKED_BY_SECURITY_SOFTWARE|写入\s*hosts\s*失败.*(?:被安全软件锁定|拒绝访问|Access(?: is)? Denied)|EACCES|EPERM/i.test(guardMsg));
  const hasResidualHosts = !tun.guardPending && Boolean(hostsHealth?.hasResidualBlock || hostsHealth?.hasDuplicateBlock);
  const hasReadError = Boolean(hostsHealth?.readError);
  const canRepairHosts = Boolean(onRepairHosts && (hasResidualHosts || hasReadError || isSecuritySoftware || /\bhosts\b|写入\s*hosts/i.test(guardMsg)));
  const hostsPath = hostsHealth?.path || 'C:\\Windows\\System32\\drivers\\etc\\hosts';
  const title = enabling ? text('正在开启虚拟网卡并复检', 'Enabling TUN and checking routes')
    : repairing && needsGuardService
      ? (isGuardServiceOutdated
          ? text('正在更新防误连系统服务', 'Updating Windows guard service')
          : text('正在安装或修复防误连系统服务', 'Installing or repairing Windows guard service'))
      : repairing ? text('正在修复 hosts 与防火墙状态', 'Repairing hosts and firewall state')
        : checking ? text('正在检查虚拟网卡路由', 'Checking TUN routing')
          : isSecuritySoftware ? text('hosts 写入被安全软件或系统权限阻止', 'hosts write blocked by security software or permissions')
            : isGuardServiceOutdated ? text('检测到新版本，需同步更新防误连服务', 'New version detected — update guard service')
              : tun.guardError ? text('本地防误连拦截未完整生效', 'Local blocking is incomplete')
                : hasResidualHosts ? text('检测到 hosts 存在残留或重复拦截规则', 'Leftover or duplicate EnvGuardCC rules detected in hosts')
                  : hasReadError ? text('无法读取 hosts 文件状态', 'Unable to inspect hosts file')
                    : tun.state === 'missing' ? text('虚拟网卡未开启或尚未接管路由', 'TUN is off or does not have an active route')
                    : tun.state === 'error' ? text('无法确认虚拟网卡路由', 'Could not verify TUN routing')
                      : text('本地防误连拦截未完整生效', 'Local blocking is incomplete');
  const enable = async () => {
    setFailure('');
    setEnabling(true);
    try { await onEnable(); onReady(); }
    catch (error) { setFailure(error instanceof Error ? error.message : String(error)); }
    finally { setEnabling(false); }
  };
  const repairHosts = async () => {
    if (!onRepairHosts) return;
    setFailure('');
    setRepairing(true);
    try { await onRepairHosts(); onReady(); }
    catch (error) { setFailure(error instanceof Error ? error.message : String(error)); }
    finally { setRepairing(false); }
  };
  const repairService = async () => {
    setFailure('');
    setRepairing(true);
    try {
      await (onRepairService ? onRepairService() : repairLocalGuardService());
      onReady();
    } catch (error) {
      setFailure(error instanceof Error ? error.message : String(error));
    } finally {
      setRepairing(false);
    }
  };
  const copyHostsPath = async () => {
    if (await copyText(hostsPath)) {
      setCopiedPath(true);
      if (copyTimer.current) clearTimeout(copyTimer.current);
      copyTimer.current = setTimeout(() => setCopiedPath(false), 2000);
    }
  };
  const showTunEnable = !checking && tun.state !== 'ready';
  const tone = checking || enabling || repairing ? 'info' : (isGuardServiceOutdated && !failure) ? 'warning' : 'error';
  return <div className="workspace-notices" data-tone={tone}>
    <div className="workspace-alert workspace-tun-alert" data-tone={tone}>
      <p role={tone === 'info' ? 'status' : 'alert'}>
        <strong>{title}</strong><br />
        {repairing && needsGuardService
          ? text(
              '请留意并确认弹出的 Windows 管理员授权（UAC）窗口；如果弹窗未出现在最前，请点击任务栏闪烁的盾牌图标。',
              'Confirm the Windows Administrator (UAC) prompt. If it is behind other windows, check the flashing shield icon on your taskbar.',
            )
          : isSecuritySoftware
            ? text(
                `${guardMsg || '写入 hosts 被安全软件（如火绒/360）拦截。'} 请在安全软件中放行修改或在可信区添加路径后点击重试（${hostsPath}）。`,
                `${guardMsg || 'Modifying hosts was blocked by security software.'} Allow the change in your security software and retry (${hostsPath}).`,
              )
            : isGuardServiceOutdated
              ? text(
                  '当前已安装的 Windows 防误连系统服务仍为旧版本。点击右侧按钮并确认一次管理员授权即可完成同步，更新后将自动恢复防护状态。',
                  'The installed Windows guard service is from an older version. Click the button on the right and approve one administrator prompt to sync it; protection will resume automatically afterward.',
                )
              : tun.guardError
                ? text(`本机拦截设置失败：${tun.guardError}`, `Local blocking could not be configured: ${tun.guardError}`)
                : hasResidualHosts
                  ? text(
                      `检测到 ${hostsPath} 仍残留或重复存在 EnvGuardCC 拦截条目${hostsHealth?.readOnly ? '且文件为只读属性' : ''}，可能影响正常访问或配置同步。`,
                      `Leftover or duplicate EnvGuardCC entries remain in ${hostsPath}${hostsHealth?.readOnly ? ' (read-only)' : ''}.`,
                    )
                  : hasReadError
                    ? text(
                        `无法读取 ${hostsPath}（${hostsHealth?.readError}），请检查安全软件拦截或权限后重试修复。`,
                        `Failed to read ${hostsPath} (${hostsHealth?.readError}). Check permissions or security software and retry repair.`,
                      )
                  : text('Claude 等受保护站点需要虚拟网卡和环境防护同时开启。', 'Protected sites such as Claude require both TUN and environment protection.')}
        {!tun.guardError && !hasResidualHosts && !hasReadError && tun.state === 'error' && tun.error && <><br />{text(`诊断详情：${tun.error}`, `Details: ${tun.error}`)}</>}
        {failure && failure !== tun.guardError && <><br />{failure}</>}
      </p>
      {(needsGuardService || canRepairHosts || showTunEnable) && <div className="workspace-proxy-actions" style={{ margin: 0 }}>
        {needsGuardService && <button type="button" className="workspace-alert__action" disabled={busy || repairing} aria-busy={repairing} onClick={() => void repairService()}>
          {repairing
            ? (isGuardServiceOutdated ? text('等待管理员授权并更新服务…', 'Waiting for approval and updating…') : text('等待授权并检查服务…', 'Waiting for approval and checking the service…'))
            : (isGuardServiceOutdated ? text('更新防误连服务', 'Update guard service') : text('安装或修复防误连服务', 'Install or repair guard service'))}
        </button>}
        {!needsGuardService && canRepairHosts && <button type="button" className="workspace-alert__action" disabled={busy || repairing} aria-busy={repairing} onClick={() => void repairHosts()}>
          {repairing ? text('正在修复 hosts…', 'Repairing hosts…') : isSecuritySoftware ? text('放行后重试修复', 'Retry Hosts Repair') : text('一键修复 hosts', 'Repair hosts')}
        </button>}
        {!needsGuardService && isSecuritySoftware && <button type="button" className="repair-button" onClick={() => void copyHostsPath()}>
          {copiedPath ? text('已复制 hosts 路径', 'Path Copied') : text('复制 hosts 路径', 'Copy hosts path')}
        </button>}
        {!needsGuardService && showTunEnable && <button type="button" className="workspace-alert__action" disabled={busy || enabling} aria-busy={enabling} onClick={() => void enable()}>
          {enabling ? text('正在开启并复检…', 'Enabling and checking…') : text('一键开启虚拟网卡', 'Enable TUN')}
        </button>}
      </div>}
    </div>
  </div>;
}

const NOTICE_DISMISS_KEY = 'envguardcc.dismissed-workspace-notices';
const REPOSITORY = 'https://github.com/AACS111/EnvGuardCC';
const EMPTY_DISMISSED: string[] = [];
let dismissedRaw: string | null = null;
let dismissedCache: string[] = EMPTY_DISMISSED;
const dismissedListeners = new Set<() => void>();

function readDismissedNotices(): string[] {
  if (typeof window === 'undefined') return EMPTY_DISMISSED;
  const raw = window.localStorage.getItem(NOTICE_DISMISS_KEY);
  if (raw === dismissedRaw) return dismissedCache;
  dismissedRaw = raw;
  try {
    const parsed = JSON.parse(raw ?? '[]');
    dismissedCache = Array.isArray(parsed) ? parsed.filter((id): id is string => typeof id === 'string') : EMPTY_DISMISSED;
  } catch { dismissedCache = EMPTY_DISMISSED; }
  return dismissedCache;
}

function subscribeDismissedNotices(listener: () => void): () => void {
  dismissedListeners.add(listener);
  const onStorage = (event: StorageEvent) => {
    if (event.key === NOTICE_DISMISS_KEY) { dismissedRaw = null; listener(); }
  };
  window.addEventListener('storage', onStorage);
  return () => { dismissedListeners.delete(listener); window.removeEventListener('storage', onStorage); };
}

function restoreDismissedNotices(): void {
  try { window.localStorage.removeItem(NOTICE_DISMISS_KEY); } catch { /* 忽略 */ }
  dismissedRaw = null;
  dismissedCache = EMPTY_DISMISSED;
  for (const listener of dismissedListeners) listener();
}

function dismissNotice(id: string): void {
  const next = [...new Set([...readDismissedNotices(), id])];
  try { window.localStorage.setItem(NOTICE_DISMISS_KEY, JSON.stringify(next)); } catch { /* 忽略 */ }
  dismissedRaw = null;
  for (const listener of dismissedListeners) listener();
}

const serverDismissedNotices = () => EMPTY_DISMISSED;

const time = (value: string | null | undefined) => value ? new Date(value).toLocaleTimeString([], { hour12: false }) : '—';
const compactNavigation = () => window.matchMedia('(max-width: 540px)').matches;
const subscribeNavigation = (onChange: () => void) => {
  const media = window.matchMedia('(max-width: 540px)');
  media.addEventListener('change', onChange);
  return () => media.removeEventListener('change', onChange);
};

export function ProtectionWorkspace(props: Props) {
  const { locale, report, connected, scores, geo, target, baseline, signals, cards } = props;
  const stopping = props.powerAction === "stop" || report?.phase === "stopping";
  const starting = props.powerAction === "start" || report?.phase === "starting";
  const checking = Boolean(props.checking) && !stopping && !starting;
  // 检测期间不再锁住全局按钮：只有启停与恢复这类会改系统状态的操作才算忙碌。
  const busy = props.busy || stopping || starting;
  const zh = locale.startsWith('zh');
  const text = (cn: string, en: string) => zh ? cn : en;
  const dismissedNotices = useSyncExternalStore(subscribeDismissedNotices, readDismissedNotices, serverDismissedNotices);
  const displayedExitIp = report?.target?.ip ?? geo?.ip;
  const port = connected ? proxyPort(props.proxyAddress) : null;
  const currentExitGeo = geo?.ip && geo.ip === displayedExitIp ? geo : null;
  const exitOperator = currentExitGeo?.org ?? currentExitGeo?.asn;
  const networkType = exitNetworkType(currentExitGeo?.org, locale, currentExitGeo?.asn, displayedExitIp, currentExitGeo?.networkEvidence);
  const [tab, setTab] = useState('basic');
  const mainScrollRef = useRef<HTMLDivElement>(null);
  const contentScrollRef = useRef<HTMLDivElement>(null);
  const resetScrollPosition = () => {
    if (contentScrollRef.current) contentScrollRef.current.scrollTop = 0;
    if (mainScrollRef.current) mainScrollRef.current.scrollTop = 0;
    if (typeof document !== 'undefined') {
      document.documentElement.scrollTop = 0;
      document.body.scrollTop = 0;
      if (document.scrollingElement) document.scrollingElement.scrollTop = 0;
    }
    if (typeof window !== 'undefined') window.scrollTo({ top: 0 });
  };
  useEffect(() => {
    resetScrollPosition();
    const raf = typeof requestAnimationFrame === 'function' ? requestAnimationFrame(resetScrollPosition) : 0;
    return () => { if (raf && typeof cancelAnimationFrame === 'function') cancelAnimationFrame(raf); };
  }, [tab]);
  const selectTab = (nextTab: string) => {
    setTab(nextTab);
    resetScrollPosition();
  };
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [accountMenuOpen, setAccountMenuOpen] = useState(false);
  const [accountDialogMode, setAccountDialogMode] = useState<AccountDialogMode | null>(null);
  const [profilesState, setProfilesState] = useState<AccountProfilesState | null>(null);
  const accountMenuRef = useRef<HTMLDivElement>(null);
  const [exitPolicy, setExitPolicy] = useState<ExitPolicyConfig | null>(null);
  const [confirmingAnchor, setConfirmingAnchor] = useState(false);
  const [anchorError, setAnchorError] = useState('');
  const [docsOpen, setDocsOpen] = useState(false);
  const [subscriptionOpen, setSubscriptionOpen] = useState(false);
  const [vpsOpen, setVpsOpen] = useState(false);
  const [healthOpen, setHealthOpen] = useState(false);
  const [monitorHistoryOpen, setMonitorHistoryOpen] = useState(false);
  const [healthLoading, setHealthLoading] = useState(false);
  const [healthError, setHealthError] = useState('');
  const [healthData, setHealthData] = useState<HealthReportResponse | null>(null);
  const [resettingMonitor, setResettingMonitor] = useState(false);
  const [monitorOverride, setMonitorOverride] = useState<SessionMonitorSnapshot | null>(null);
  const [onlyChanges, setOnlyChanges] = useState(true);
  const [compareSide, setCompareSide] = useState<'browser' | 'claude'>('browser');
  const [compareView, setCompareView] = useState<'monitor' | 'diff'>('monitor');
  const [noticesExpanded, setNoticesExpanded] = useState(false);
  useEffect(() => {
    if (!connected) return;
    let alive = true;
    void exitPolicyRequest().then((value) => { if (alive) setExitPolicy(value); }).catch(() => {});
    return () => { alive = false; };
  }, [connected, report?.lastTestAt, report?.phase, settingsOpen]);
  useEffect(() => {
    if (!connected) return;
    let alive = true;
    void accountProfilesRequest()
      .then((res) => { if (alive) setProfilesState(res); })
      .catch(() => {});
    return () => { alive = false; };
  }, [connected, accountMenuOpen]);
  useEffect(() => {
    if (!accountMenuOpen) return;
    const onPointerDown = (event: PointerEvent) => {
      if (accountMenuRef.current && !accountMenuRef.current.contains(event.target as Node)) {
        setAccountMenuOpen(false);
      }
    };
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setAccountMenuOpen(false);
    };
    document.addEventListener('pointerdown', onPointerDown);
    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('pointerdown', onPointerDown);
      document.removeEventListener('keydown', onKeyDown);
    };
  }, [accountMenuOpen]);
  const handleConfirmAnchorFromBanner = async () => {
    if (confirmingAnchor) return;
    setConfirmingAnchor(true);
    setAnchorError('');
    try {
      const updated = await confirmExitAnchorRequest();
      setExitPolicy(updated);
      props.onProxyChanged();
      await props.onProtectionRefresh?.();
    } catch (failure) {
      setAnchorError(failure instanceof Error ? failure.message : String(failure));
    } finally {
      setConfirmingAnchor(false);
    }
  };
  const runHealthCheck = async () => {
    setHealthOpen(true);
    setHealthLoading(true);
    setHealthError('');
    try {
      const runner = props.onGenerateHealthReport ?? generateHealthReport;
      const response = await runner();
      setHealthData(response);
    } catch (failure) {
      setHealthError(failure instanceof Error ? failure.message : String(failure));
    } finally {
      setHealthLoading(false);
    }
  };
  const handleResetMonitor = async () => {
    if (!connected || resettingMonitor) return;
    setResettingMonitor(true);
    try {
      const fresh = await resetSessionMonitorHistory();
      setMonitorOverride(fresh);
      setHealthData(null);
    } catch {
      // ignore transient helper error
    } finally {
      setResettingMonitor(false);
    }
  };
  const monitor = (monitorOverride && (!props.sessionMonitor?.updatedAt || (monitorOverride.updatedAt && monitorOverride.updatedAt >= props.sessionMonitor.updatedAt)))
    ? monitorOverride
    : (props.sessionMonitor ?? healthData?.snapshot ?? null);
  const [monitorNow, setMonitorNow] = useState(() => Date.now());
  useEffect(() => {
    if (!monitor?.active || !monitor.startedAt) return;
    const tick = () => {
      if (!isAppWindowHidden()) setMonitorNow(Date.now());
    };
    const timer = setInterval(tick, 1000);
    const unsubVisibility = subscribeAppVisibility(tick);
    return () => {
      clearInterval(timer);
      unsubVisibility();
    };
  }, [monitor?.active, monitor?.startedAt]);
  const liveMonitorDurationMs = (() => {
    if (!monitor) return 0;
    if (monitor.active && monitor.startedAt) {
      const startMs = Date.parse(monitor.startedAt);
      if (Number.isFinite(startMs)) return Math.max(monitor.durationMs, monitorNow - startMs);
    }
    return monitor.durationMs;
  })();
  const monitorRiskTotal = (monitor?.riskCount ?? 0) + (monitor?.warningCount ?? 0);
  const interceptionCounts = monitor?.interceptions?.counts ?? {
    total: 0,
    gatekeeper: 0,
    firewall_quic: 0,
    firewall_guard: 0,
    direct_bypass: 0,
  };
  const tunStateText = (state?: SessionMonitorSnapshot['tunState']) =>
    state === 'ready' ? text('已就绪', 'Ready')
      : state === 'missing' ? text('未就绪', 'Missing')
        : state === 'error' ? text('异常', 'Error')
          : state === 'checking' ? text('检测中', 'Checking')
            : text('未知', 'Unknown');
  const eventLevelText = (level: 'info' | 'warning' | 'risk') =>
    level === 'risk' ? text('风险', 'Risk') : level === 'warning' ? text('提醒', 'Warn') : text('信息', 'Info');
  const powerButton = useRef<HTMLButtonElement>(null);
  const compact = useSyncExternalStore(subscribeNavigation, compactNavigation, () => false);
  const protectionEnabled = Boolean(report?.enabled);
  const tun = connected ? report?.tun : undefined;
  const tunUnavailable = Boolean(tun && tun.state !== 'ready');
  const turnOff = stopping || (!starting && (protectionEnabled || report?.phase === 'restore_failed'));
  const action = starting ? text('启动中', 'Starting') : stopping ? text('重试关闭', 'Retry stop') : turnOff ? text('关闭环境防护', 'Stop environment protection') : text('启动环境防护', 'Start environment protection');
  const tabs = [['basic', text('概览', 'Overview')], ['tests', text('测试项目', 'Test items')], ['compare', text('保护对比', 'Comparison')]];
  const measured = signals.filter(signal => measurementStatus(signal.id, props.browser.find(item => item.id === signal.id), props.claude.find(item => item.id === signal.id)) === 'measured').length;
  const points = (signal: SignalView) => measurementPoints(signal.id, props.browser.find(item => item.id === signal.id), props.claude.find(item => item.id === signal.id));
  const failed = (signal: SignalView) => measurementStatus(signal.id, props.browser.find(item => item.id === signal.id), props.claude.find(item => item.id === signal.id)) === 'error';
  const result = (signal: SignalView) => verificationItem(signal.id, props.browser.find(item => item.id === signal.id), props.claude.find(item => item.id === signal.id));
  const issues = signals.filter(signal => points(signal) > 0 || result(signal) === 'failed');
  // 异常分三层：只有「可保护」才是保护失效；字体/Emoji 与链路问题单独呈现，避免误认为保护没生效。
  const { actionable, environment: environmentLimits, link: linkLimits } = partitionIssues(issues);
  const beyondProtection = [...environmentLimits, ...linkLimits];
  const risks = environmentRiskEstimates(props.browser, props.claude);
  const coverageText = (side: keyof typeof scores.coverage) => { const count = scores.coverage[side]; return text(`通过 ${count.passed} / ${count.possible} · 未判定 ${count.pending} · 未通过 ${count.failed}`, `Passed ${count.passed} / ${count.possible} · Unresolved ${count.pending} · Not passed ${count.failed}`); };
  const comparisonRows = signals.filter(signal => {
    const scope = signalPolicy(signal.id).scope;
    return scope === 'both' || scope === compareSide;
  }).map(signal => {
    const before = baseline?.[compareSide].find(item => item.id === signal.id);
    const after = props[compareSide].find(item => item.id === signal.id);
    const beforeStatus = verificationSampleStatus(before);
    const afterStatus = verificationSampleStatus(after);
    const sampled = (sample?: SignalView) => Boolean(sample?.value && sample.testedAt && Number.isFinite(Date.parse(sample.testedAt)));
    const hasBaseline = sampled(before) && (beforeStatus === 'passed' || beforeStatus === 'failed');
    const hasCurrent = sampled(after) && (afterStatus === 'passed' || afterStatus === 'failed');
    return { signal, before, after, afterStatus, hasBaseline, changed: hasBaseline && hasCurrent && before?.value !== after?.value };
  });
  const changedRows = comparisonRows.filter(row => row.changed);
  const attentionRows = comparisonRows.filter(row => row.afterStatus === 'failed' || (row.afterStatus === 'pending' && row.after?.testedAt));
  const missingRows = comparisonRows.filter(row => !row.hasBaseline);
  const unchangedRows = comparisonRows.filter(row => row.hasBaseline && !row.changed && row.afterStatus !== 'failed' && row.afterStatus !== 'pending');
  const value = (sample?: SignalView) => !sample ? text('未采样', 'Not sampled') : sample.assessment === 'not_applicable' ? text('不适用', 'N/A') : sample.testedAt && sample.value ? sample.value : text('未采样', 'Not sampled');
  const diffList = (items: typeof comparisonRows, empty: string) => items.length ? <div className="workspace-diff-list">{items.map(({ signal, before, after, afterStatus, hasBaseline }) => <div key={signal.id} className="workspace-diff-row"><h3>{signal.label}</h3><div className="workspace-diff-values"><span>{value(before)}</span><span aria-hidden="true">→</span><strong>{value(after)}</strong></div><div className="workspace-diff-actions"><span className="workspace-result" data-result={afterStatus}>{!hasBaseline ? text('缺少基线', 'Missing baseline') : afterStatus === 'passed' ? text('通过', 'Passed') : afterStatus === 'failed' ? text('未通过', 'Not passed') : afterStatus === 'not_applicable' ? text('不适用', 'N/A') : text('待确认', 'Unverified')}</span><button type="button" className="workspace-text-link" onClick={() => props.onSelect(signal.id)} aria-haspopup="dialog">{text('查看检测详情', 'View evidence')} →</button></div></div>)}</div> : <p className="workspace-meta">{empty}</p>;
  const issueSides = (signal: SignalView) => {
    const scope = signalPolicy(signal.id).scope;
    const browser = props.browser.find(item => item.id === signal.id);
    const client = props.claude.find(item => item.id === signal.id);
    const abnormal = (sample?: SignalView) => verificationSampleStatus(sample) === 'failed';
    return <span className="workspace-issue-sides">{scope !== 'claude' && abnormal(browser) && <span data-environment="browser"><EnvironmentIcon client={false} label={text('浏览器异常', 'Browser flagged')} /></span>}{scope !== 'browser' && abnormal(client) && <span data-environment="client"><EnvironmentIcon client label={text('客户端异常', 'Client flagged')} /></span>}</span>;
  };
  const restartNotice = report?.phase === 'restart_required' ? text('出口已变化，旧检测结果已过期。请先关闭保护，再启动保护，按最新出口 IP 生成匹配配置。', 'The exit changed and previous results are stale. Stop protection, then start it again to generate settings for the latest exit IP.') : null;
  const error = props.error;

  const hostingWarning = props.target?.hosting
    ? text(`当前出口是云机房/托管 IP（${describeExit(props.target)}），Claude 可能拒绝登录；建议切换到住宅/原生 IP 节点。`, `The exit is a cloud/hosting IP (${describeExit(props.target)}); Claude may refuse login. Prefer a residential/native-IP node.`)
    : '';
  const targetTimezone = report?.target?.timezone ?? props.target?.timezone ?? null;
  const systemTimezone = report?.systemTimezone ?? null;
  const timezoneMismatch = Boolean(protectionEnabled && !starting && !stopping && !report?.systemTimezonePending && systemTimezone && targetTimezone && systemTimezone !== targetTimezone && systemTimezone !== windowsTimezoneFor(targetTimezone));
  const timezoneNotice = timezoneMismatch
    ? { id: 'system-timezone', message: text(`系统时区是 ${systemTimezone}，目标是 ${targetTimezone}；系统时区与出口地区不匹配，请重新应用修复。`, `System timezone is ${systemTimezone}, target is ${targetTimezone}. The system timezone does not match the exit region. Reapply protection to fix it.`), tone: 'error' as const, action: props.onRepair ? { label: text('重新应用并修复', 'Reapply and fix'), onClick: () => props.onRepair?.() } : undefined }
    : null;
  const noticeItems = ([
    error ? { id: 'protection-error', message: error, tone: 'error' as const } : null,
    timezoneNotice,
    report?.systemTimezoneError && !starting && !stopping ? { id: 'timezone-unavailable', message: text('暂时无法读取系统时区，后台将自动重试；时区一致性尚未确认。', 'System timezone is temporarily unavailable and will be retried; timezone alignment is unverified.'), tone: 'warning' as const } : null,
    !connected ? { id: 'disconnected', message: text('本机服务未连接，请先启动本机服务。', 'Local service disconnected. Start the local service first.'), tone: 'error' as const } : null,
    report?.phase === 'restore_failed'
      ? {
          id: 'restore-failed',
          message: text('配置恢复未完成，备份已保留。请点击“重试恢复”或“关闭环境防护”重试。', 'Restoration incomplete. Backup retained; select Retry restore or Stop environment protection.'),
          tone: 'error' as const,
          action: { label: text('重试恢复', 'Retry restore'), onClick: props.onStop },
        }
      : null,
    report?.alarm ? { id: 'score-alarm', message: text('验证得分较上次有效检测下降至少40%，请查看异常项目。', 'Verification score dropped at least 40% since the previous valid check. Review the flagged items.'), tone: 'error' as const } : null,
    restartNotice ? { id: 'restart-required', message: restartNotice, tone: 'error' as const } : null,
    hostingWarning ? { id: 'hosting-exit', message: hostingWarning, tone: 'warning' as const } : null,
    report?.unmanagedClaudeDesktop?.detected
      ? {
          id: 'unmanaged-claude-desktop',
          message: text(
            report.unmanagedClaudeDesktop.message || '检测到非 EGCC 受管启动的 Claude Desktop，建议关闭后通过 EnvGuardCC 启动以对齐出口与语言。',
            report.unmanagedClaudeDesktop.hasZhCnLang
              ? 'Unmanaged Claude Desktop detected (launched with --lang=zh-CN). Exit it and relaunch via EnvGuardCC to align exit region and language.'
              : 'Unmanaged Claude Desktop detected (outside EGCC managed profile). Close it and relaunch via EnvGuardCC.',
          ),
          tone: 'warning' as const,
        }
      : null,
  ] as (WorkspaceNotice | null)[]).filter((item): item is WorkspaceNotice => item !== null && !(item.tone === 'warning' && dismissedNotices.includes(item.id)));
  const noticeTone = noticeItems.some((item) => item.tone === 'error') ? 'error' : noticeItems.some((item) => item.tone === 'warning') ? 'warning' : 'info';

  const circuitBreakActive = Boolean(connected && exitPolicy?.circuitBreak?.active);
  const guardUnverified = Boolean(tun?.guardPending || tun?.guardError || tun?.state === 'checking');
  const guardBlocking = Boolean(tun?.guardArmed || tun?.sleepSuspended);
  const protectionHealthy = Boolean(
    connected
    && protectionEnabled
    && !tunUnavailable
    && !tun?.guardError
    && !guardBlocking
    && !circuitBreakActive
    && report?.phase !== 'restart_required'
    && report?.phase !== 'restore_failed'
    && !timezoneMismatch,
  );
  const flowHasError = Boolean(error || !connected || tunUnavailable || tun?.guardError || circuitBreakActive || report?.phase === 'restore_failed' || report?.phase === 'restart_required' || timezoneMismatch);
  const flowTone = flowHasError ? 'danger' : protectionEnabled && !guardBlocking ? 'ok' : 'muted';
  const flowStatusTitle = !connected
    ? text('本机服务未连接', 'Local service disconnected')
    : starting
      ? text('正在启动环境防护…', 'Starting environment protection…')
      : stopping
        ? text('正在关闭并恢复配置…', 'Stopping and restoring settings…')
        : circuitBreakActive
          ? (guardUnverified
              ? text('出口硬熔断已触发 · 本地拦截状态待确认', 'Exit circuit breaker tripped · local guard unverified')
              : text('出口硬熔断已触发 · 防误连已合闸', 'Exit circuit breaker tripped · local guard engaged'))
        : protectionEnabled && !tunUnavailable && guardBlocking
          ? text('正在复检并恢复防护通道…', 'Verifying and restoring protected tunnel…')
          : protectionEnabled && !tunUnavailable
            ? (timezoneMismatch ? text('防护已开启 · 时区待对齐', 'Protection on · timezone mismatch') : text('环境防护已开启', 'Environment protection active'))
            : tun ? text('尚未满足站点放行条件', 'Site access requirements not met') : text('环境防护未开启 · 防误连拦截中', 'Protection off · local guard active');
  const flowStatusSubtitle = circuitBreakActive
    ? (guardUnverified
        ? (tun?.guardError
            ? text('当前出口已触发硬熔断，但本地防误连合闸未完整生效，请先处理上方拦截异常并切换合规节点。', 'Exit circuit breaker tripped, but local blocking is incomplete. Resolve the local guard issue above and switch to a compliant node.')
            : text('当前出口已触发硬熔断，正在核验本地防误连状态；请切回合规节点并确认新锚点后再恢复。', 'Exit circuit breaker tripped and local guard verification is pending. Switch to a compliant node and confirm the anchor to recover.'))
        : text('当前出口偏离锚点或位于不支持地区，已拦截直连；请切回合规节点并确认新锚点后再恢复。', 'Exit drifted or hit an unsupported region and direct traffic is blocked. Switch to a compliant node and confirm the anchor to recover.'))
    : protectionEnabled && !tunUnavailable && guardBlocking
    ? text('防误连门禁保持拦截，等待虚拟网卡与出口锚定复检通过后自动放行', 'Local guard remains engaged until TUN and exit verification succeed')
    : protectionEnabled && !tunUnavailable
      ? text('已同步目标环境与当前网络出口，可随时查看检测结果', 'Target environment and current network exit are synced')
      : tun ? text('虚拟网卡和环境防护均就绪后，才会放行 Claude 等受保护站点。', 'Protected sites such as Claude require both an active TUN and environment protection.')
        : text('未开启防护时阻止 Claude 误连，开启后自动放行并适配环境', 'Blocks unguarded Claude access while off; enables and adapts when on');
  const exitLabel = report?.target?.countryName ?? geo?.countryName ?? null;
  const localAccounts = monitor?.identities?.accounts ?? [];
  const primaryLocalAccount = localAccounts[0] ?? null;
  const activeProfile =
    profilesState?.profiles.find((p) => p.id === profilesState.activeId) ??
    profilesState?.profiles[0] ??
    null;
  const sidebarAccountPrimary =
    activeProfile && !activeProfile.builtin
      ? activeProfile.name
      : primaryLocalAccount
        ? (primaryLocalAccount.email || primaryLocalAccount.displayName || text('本地账号记录', 'Local account'))
        : !monitor?.identities
          ? text('读取账号中…', 'Reading account…')
          : (activeProfile?.name || text('未登录账号', 'No account'));
  const sidebarAccountSecondary = localAccounts.length > 1
    ? text(`本机检测到 ${localAccounts.length} 个账号`, `${localAccounts.length} local accounts`)
    : activeProfile && !activeProfile.builtin
      ? ([activeProfile.boundExitIp, primaryLocalAccount?.email].filter(Boolean).join(' · ') || text('当前账号配置', 'Active profile'))
      : primaryLocalAccount
        ? ([primaryLocalAccount.email ? primaryLocalAccount.displayName : null, primaryLocalAccount.billingType, primaryLocalAccount.seatTier].filter(Boolean).join(' · ') || text('切换或管理账号', 'Switch or manage accounts'))
        : text('切换或管理账号', 'Switch or manage accounts');
  const currentAccountCheck = healthData?.report?.accountCheck ?? healthData?.snapshot?.accountCheck ?? monitor?.accountCheck ?? null;
  const handleAccountCheckUpdated = (updated: HealthReportResponse) => {
    setHealthData(updated);
    if (updated.snapshot) setMonitorOverride(updated.snapshot);
  };
  const openAccountProfile = (profileId: string) => {
    setAccountMenuOpen(false);
    setAccountDialogMode({ kind: 'profile', profileId });
  };
  const openCreateAccount = () => {
    setAccountMenuOpen(false);
    setAccountDialogMode({ kind: 'create' });
  };
  const sidebarAccountTitle = primaryLocalAccount
    ? [activeProfile?.name, primaryLocalAccount.email, primaryLocalAccount.displayName].filter(Boolean).join(' · ')
    : sidebarAccountPrimary;
  const sidebarAccountInitial = (sidebarAccountPrimary.replace(/^[^A-Za-z0-9\u4e00-\u9fa5]+/, '').slice(0, 1) || 'A').toUpperCase();

  return <section className="protection-workspace">
    <header className="workspace-global">
      <div className="workspace-brand"><Image className="workspace-brandmark" src="/envguardcc-icon.png" alt="" width={32} height={32} /><strong>EnvGuardCC</strong></div>
      <div className="workspace-header-actions">
        <button type="button" className="repair-button workspace-mobile-tool" aria-label={text('账号信息与多账号配置', 'Account info & profiles')} aria-haspopup="dialog" onClick={() => openAccountProfile(activeProfile?.id ?? 'default')}><WorkspaceIcon name="browser" /><span>{text('账号', 'Account')}</span></button>
        <button type="button" className="repair-button workspace-mobile-settings" aria-label={text('设置', 'Settings')} aria-haspopup="dialog" onClick={() => setSettingsOpen(true)}><WorkspaceIcon name="settings" /></button>
        <span className="workspace-connection" data-connected={connected}><span aria-hidden="true" />{connected ? text('本机服务已连接', 'Local service connected') : text('本机服务未连接', 'Local service disconnected')}</span>
        <button type="button" className="repair-button" disabled={busy || checking} aria-busy={checking} onClick={props.onRefresh}>{checking ? text('检测中…', 'Checking…') : text('检测', 'Check')}</button>
        <button ref={powerButton} type="button" className="repair-button workspace-power" data-enabled={protectionEnabled} onClick={turnOff ? props.onStop : props.onToggle} disabled={tunUnavailable && !turnOff && !starting} aria-busy={stopping || starting} aria-label={text('环境防护：', 'Environment protection: ') + action}>{action}</button>
      </div>
    </header>
    <aside className="workspace-sidebar">
      <div className="workspace-side-label">{text('工作台', 'Workspace')}</div>
      <div className="workspace-tabs" role="tablist" aria-orientation={compact ? 'horizontal' : 'vertical'} aria-label={text('工作区页面', 'Workspace pages')}>
        {tabs.map(([id, label], index) => <button key={id} id={`tab-${id}`} type="button" role="tab" aria-selected={tab === id} aria-controls={`panel-${id}`} tabIndex={tab === id ? 0 : -1} onClick={() => selectTab(id)} onKeyDown={(event) => {
          const next = event.key === 'ArrowDown' || event.key === 'ArrowRight' ? (index + 1) % tabs.length : event.key === 'ArrowUp' || event.key === 'ArrowLeft' ? (index + tabs.length - 1) % tabs.length : event.key === 'Home' ? 0 : event.key === 'End' ? tabs.length - 1 : null;
          if (next !== null) { event.preventDefault(); selectTab(tabs[next][0]); document.getElementById(`tab-${tabs[next][0]}`)?.focus(); }
        }}><WorkspaceIcon name={id as WorkspaceIconName} /><span className="workspace-tab-label">{label}</span>{id === 'tests' && <span className="workspace-nav-count">{signals.length}</span>}</button>)}
      </div>
      <div className="workspace-side-footer">
        <button type="button" className="workspace-text-link" aria-haspopup="dialog" onClick={() => setSubscriptionOpen(true)}><WorkspaceIcon name="subscription" />{text('Claude 订阅', 'Claude plans')}</button>
        <button type="button" className="workspace-text-link" aria-haspopup="dialog" onClick={() => setVpsOpen(true)}><WorkspaceIcon name="server" />{text('自建节点推荐', 'Self-host a node')}</button>
        <AppUpdateNotice locale={locale} connected={connected} protectionEnabled={protectionEnabled} />
        <button type="button" className="workspace-text-link" aria-haspopup="dialog" onClick={() => setSettingsOpen(true)}><WorkspaceIcon name="settings" />{text('设置', 'Settings')}</button>
        <div ref={accountMenuRef} className="workspace-side-account-wrap">
          {accountMenuOpen && (
            <div className="workspace-account-menu" role="menu" aria-label={text('账号列表', 'Accounts')}>
              <div className="workspace-account-menu__list">
                {profilesState?.profiles.length ? (
                  profilesState.profiles.map((profile) => {
                    const isProfileActive = profile.id === profilesState.activeId;
                    const displayLabel = profile.builtin
                      ? (primaryLocalAccount?.email || primaryLocalAccount?.displayName || text('账号 1', 'Account 1'))
                      : profile.name;
                    return (
                      <button
                        key={profile.id}
                        type="button"
                        role="menuitem"
                        className="workspace-account-menu__item"
                        data-active={isProfileActive ? 'true' : undefined}
                        title={displayLabel}
                        onClick={() => openAccountProfile(profile.id)}
                      >
                        <span className="workspace-account-menu__name">{displayLabel}</span>
                      </button>
                    );
                  })
                ) : (
                  <p className="workspace-account-menu__empty">
                    {connected ? text('正在读取账号列表…', 'Loading accounts…') : text('本机服务未连接', 'Service disconnected')}
                  </p>
                )}
              </div>
              <div className="workspace-account-menu__footer">
                <button
                  type="button"
                  role="menuitem"
                  className="workspace-account-menu__add"
                  disabled={!connected}
                  onClick={openCreateAccount}
                >
                  <span aria-hidden="true">+</span>
                  <span>{text('新增账号', 'Add account')}</span>
                </button>
              </div>
            </div>
          )}
          <button
            type="button"
            className="workspace-side-account"
            data-alert={localAccounts.length > 1 ? 'true' : undefined}
            data-open={accountMenuOpen ? 'true' : undefined}
            title={sidebarAccountTitle}
            aria-haspopup="menu"
            aria-expanded={accountMenuOpen}
            onClick={() => setAccountMenuOpen((open) => !open)}
          >
            <span className="workspace-side-account__avatar" aria-hidden="true">{sidebarAccountInitial}</span>
            <span className="workspace-side-account__text">
              <span className="workspace-side-account__primary">{sidebarAccountPrimary}</span>
              <span className="workspace-side-account__secondary">{sidebarAccountSecondary}</span>
            </span>
            <span className="workspace-side-account__chevron" aria-hidden="true">⌄</span>
          </button>
        </div>
      </div>
    </aside>
    <div ref={mainScrollRef} className="workspace-main">
      <div ref={contentScrollRef} className="workspace-content">
        {(tunUnavailable || tun?.guardError || (!tun?.guardPending && (report?.hostsHealth?.hasResidualBlock || report?.hostsHealth?.hasDuplicateBlock || report?.hostsHealth?.readError))) && <TunAlert tun={tun ?? { state: 'ready', guardError: null }} hostsHealth={report?.hostsHealth ?? null} busy={busy} text={text} onEnable={props.onEnableTun} onRepairHosts={props.onRepairHosts} onRepairService={props.onRepairService} onReady={() => requestAnimationFrame(() => powerButton.current?.focus())} />}
        {connected && exitPolicy?.circuitBreak?.active && (
          <div className="workspace-alert" data-tone="error" role="alert" style={{ marginBottom: 12 }}>
            <strong>
              {guardUnverified
                ? text('出口硬熔断已触发（本地防误连状态待确认）', 'Exit Circuit Breaker Tripped (Local Guard Unverified)')
                : text('出口硬熔断已触发（防误连已自动合闸）', 'Exit Circuit Breaker Tripped (Local Guard Engaged)')}
            </strong>
            <p style={{ margin: '4px 0 8px' }}>{exitPolicy.circuitBreak.reason}</p>
            <div className="workspace-proxy-actions">
              <button type="button" className="repair-button repair-button--primary" disabled={confirmingAnchor || busy} onClick={() => void handleConfirmAnchorFromBanner()}>
                {confirmingAnchor ? text('确认中…', 'Confirming…') : text('确认切换新锚点并解除熔断', 'Confirm New Anchor & Reset Breaker')}
              </button>
              <button type="button" className="repair-button" onClick={() => setSettingsOpen(true)}>
                {text('出口锚定设置', 'Exit Policy Settings')}
              </button>
            </div>
            {anchorError && <p className="workspace-state" style={{ margin: '8px 0 0' }} role="alert">{anchorError}</p>}
          </div>
        )}
        <header className="workspace-page-heading">
          <div>
            <h1>{tabs.find(([id]) => id === tab)?.[1]}</h1>
            <div className="workspace-flow-status" data-tone={flowTone}><span aria-hidden="true" />{flowStatusTitle}</div>
            <p className="workspace-flow-description">{flowStatusSubtitle}</p>
          </div>
          <ProtectionFlow
            locale={locale}
            connected={connected}
            protectionEnabled={protectionEnabled && !tunUnavailable && !circuitBreakActive}
            circuitBreakActive={circuitBreakActive}
            guardUnverified={guardUnverified}
            guardBlocking={guardBlocking}
            starting={starting}
            stopping={stopping}
            timezoneMismatch={timezoneMismatch}
            hasError={Boolean(error || tunUnavailable || tun?.guardError || circuitBreakActive || report?.phase === 'restore_failed' || report?.phase === 'restart_required')}
            exitLabel={exitLabel}
            exitCity={report?.target?.city ?? geo?.city ?? null}
            exitCountryCode={report?.target?.countryCode ?? geo?.countryCode ?? null}
            exitIp={displayedExitIp ?? null}
            proxyPort={port}
            targetTimezone={targetTimezone}
            systemTimezone={systemTimezone}
            browserCloak={props.browserCloak ?? null}
            onOpenProxy={() => setSettingsOpen(true)}
            onOpenTests={() => setTab('tests')}
            onOpenCompare={() => setTab('compare')}
          />
        </header>
        {noticeItems.length > 0 && (
          <div className="workspace-alert-summary" data-tone={noticeTone} role={noticeTone === 'error' ? 'alert' : 'status'} aria-live={noticeTone === 'error' ? 'assertive' : 'polite'}>
            <div className="workspace-alert-summary__bar">
              <div className="workspace-alert-summary__title">
                <span className="workspace-alert-summary__dot" aria-hidden="true" />
                <span>
                  {noticeItems.length === 1
                    ? noticeItems[0].message
                    : text(`${noticeItems.length} 项运行提醒：${noticeItems[0].message}`, `${noticeItems.length} notices: ${noticeItems[0].message}`)}
                </span>
              </div>
              <div className="workspace-alert-summary__actions">
                {noticeItems[0].action && (
                  <button type="button" className="workspace-alert__action" onClick={noticeItems[0].action.onClick}>
                    {noticeItems[0].action.label}
                  </button>
                )}
                {noticeItems.length === 1 && noticeItems[0].tone === 'warning' && (
                  <button type="button" className="workspace-alert__dismiss" aria-label={text('不再提示这条提醒', 'Dismiss this notice')} title={text('不再提示', 'Dismiss')} onClick={() => dismissNotice(noticeItems[0].id)}>×</button>
                )}
                {noticeItems.length > 1 && (
                  <button type="button" className="workspace-alert__action" aria-expanded={noticesExpanded} onClick={() => setNoticesExpanded((open) => !open)}>
                    {noticesExpanded ? text('收起 ▴', 'Hide ▴') : text(`查看全部 (${noticeItems.length}) ▾`, `All (${noticeItems.length}) ▾`)}
                  </button>
                )}
              </div>
            </div>
            {noticesExpanded && noticeItems.length > 1 && (
              <div className="workspace-alert-summary__list">
                {noticeItems.map((notice) => (
                  <div key={notice.id} className="workspace-alert-summary__item">
                    <p>{notice.message}</p>
                    {notice.action && <button type="button" className="workspace-alert__action" onClick={notice.action.onClick}>{notice.action.label}</button>}
                    {notice.tone === 'warning' && <button type="button" className="workspace-alert__dismiss" aria-label={text('不再提示这条提醒', 'Dismiss this notice')} title={text('不再提示', 'Dismiss')} onClick={() => dismissNotice(notice.id)}>×</button>}
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
        <div id="panel-basic" role="tabpanel" aria-labelledby="tab-basic" tabIndex={0} hidden={tab !== 'basic'}>
          <section className="workspace-panel workspace-hero">
            <div className="workspace-hero__content">
              <span className="netcore-pill" data-tone={protectionHealthy ? 'ok' : (!connected || protectionEnabled || circuitBreakActive || report?.phase === 'restore_failed') ? 'danger' : 'muted'}>
                {!connected
                  ? text('本机服务未连接', 'Local service disconnected')
                  : protectionHealthy
                    ? text('环境防护运行中', 'Environment protection is on')
                    : protectionEnabled
                      ? text('防护存在异常', 'Protection degraded')
                      : text('环境防护未开启', 'Environment protection is off')}
              </span>
              <h2>{!connected
                ? text('本机服务未连接', 'Local service disconnected')
                : starting
                  ? text('正在启动环境防护', 'Starting environment protection')
                  : stopping
                    ? text('正在关闭并恢复配置', 'Stopping and restoring settings')
                    : report?.phase === 'restore_failed'
                      ? text('配置恢复未完成，请重试关闭', 'Restoration incomplete; retry stop')
                      : circuitBreakActive
                        ? (guardUnverified
                            ? text('出口硬熔断已触发，本地防误连状态待确认', 'Exit circuit breaker tripped · local guard unverified')
                            : text('出口硬熔断已触发，已合闸拦截', 'Exit circuit breaker tripped'))
                        : protectionEnabled
                          ? (protectionHealthy
                              ? (noticeItems.length ? text(`防护已开启，有 ${noticeItems.length} 项运行提醒`, `Protection is on, with ${noticeItems.length} notices`) : text('防护已开启，查看检测结果确认状态', 'Protection is on; review results to verify'))
                              : tunUnavailable
                                ? text('保护已开启，但虚拟网卡未就绪', 'Protection is on, but TUN is not ready')
                                : report?.phase === 'restart_required'
                                  ? text('出口已变化，请重启保护以重新适配', 'Exit changed; restart protection')
                                  : text('防护存在异常，请查看上方运行提醒', 'Protection degraded; check notices above'))
                          : text('开启防护，适配当前出口环境', 'Enable protection for your current exit')}</h2>
              {monitor && (monitor.active || monitor.startedAt || monitor.recentEvents.length > 0) && (
                <dl className="workspace-hero-metrics" aria-label={text('实时监测摘要', 'Real-time monitoring summary')}>
                  <div>
                    <dt>{text('监测时长', 'Duration')}</dt>
                    <dd>{formatMonitorDuration(liveMonitorDurationMs, zh)}</dd>
                  </div>
                  <div>
                    <dt>{text('出口漂移', 'Exit drift')}</dt>
                    <dd data-alert={monitor.exitChangeCount > 0 ? 'true' : undefined}>
                      {text(`${monitor.exitChangeCount} 次`, `${monitor.exitChangeCount}`)}
                      {monitor.exitChangeCount > 0 ? text('（异常）', ' (Drift)') : ''}
                    </dd>
                  </div>
                  <div>
                    <dt>{text('TUN 掉线', 'TUN drops')}</dt>
                    <dd data-alert={monitor.tunDropCount > 0 ? 'true' : undefined}>
                      {text(`${monitor.tunDropCount} 次`, `${monitor.tunDropCount}`)}
                      {monitor.tunDropCount > 0 ? text('（异常）', ' (Dropped)') : ''}
                    </dd>
                  </div>
                  <div>
                    <dt>{text('QUIC 防护', 'QUIC guard')}</dt>
                    <dd>{monitor.quicBlockedPrograms > 0 ? text(`${monitor.quicBlockedPrograms} 项已拦截`, `${monitor.quicBlockedPrograms} blocked`) : text('未配置', 'None')}</dd>
                  </div>
                  {interceptionCounts.total > 0 && (
                    <div>
                      <dt>{text('拦截 / 绕行', 'Blocked / bypass')}</dt>
                      <dd data-alert={interceptionCounts.direct_bypass > 0 ? 'true' : undefined}>
                        {text(`已拦截 ${interceptionCounts.total} 次`, `${interceptionCounts.total} hits`)}
                        {interceptionCounts.direct_bypass > 0 ? text(`（绕行 ${interceptionCounts.direct_bypass}）`, ` (${interceptionCounts.direct_bypass} bypass)`) : ''}
                      </dd>
                    </div>
                  )}
                  <div>
                    <dt>{text('风险事件', 'Alerts')}</dt>
                    <dd data-alert={monitor.riskCount > 0 ? 'true' : monitor.warningCount > 0 ? 'warn' : undefined}>
                      {monitorRiskTotal}
                      {monitor.riskCount > 0 ? text('（高风险）', ' (Risk)') : monitor.warningCount > 0 ? text('（注意）', ' (Warn)') : text('（正常）', ' (Clean)')}
                    </dd>
                  </div>
                  {monitor.identities && (
                    <div>
                      <dt>{text('本机账号 / ant-did', 'Accounts / ant-did')}</dt>
                      <dd data-alert={monitor.identities.totalAccounts > 1 ? 'true' : undefined}>
                        {monitor.identities.clean
                          ? text('已清理干净', 'Clean')
                          : (() => {
                              const antDid = monitor.identities.deviceIds.find((d) => d.key === 'ant_did');
                              const acctPart = text(`${monitor.identities.totalAccounts} 个账号`, `${monitor.identities.totalAccounts} acct`);
                              const idPart = antDid
                                ? `ant-did ${antDid.value.slice(0, 8)}…`
                                : text(`${monitor.identities.totalDeviceIds} 项设备 ID`, `${monitor.identities.totalDeviceIds} IDs`);
                              return `${acctPart} · ${idPart}`;
                            })()}
                      </dd>
                    </div>
                  )}
                </dl>
              )}
            </div>
            <div className="workspace-hero__actions">
              <button
                type="button"
                className="repair-button"
                disabled={!connected || healthLoading}
                aria-haspopup="dialog"
                aria-busy={healthLoading}
                onClick={() => void runHealthCheck()}
              >
                {healthLoading ? text('检测中…', 'Checking…') : text('健康检测', 'Health check')}
              </button>
              <button type="button" className="repair-button" onClick={() => { props.onFilter('all'); props.onSearch(''); setTab('tests'); }}>{text('查看检测结果', 'View results')} →</button>
            </div>
          </section>
          <section className="workspace-score" aria-label={text('环境验证得分', 'Environment verification scores')}>
            <div className="workspace-section-heading"><h2>{text('环境检测得分', 'Environment check scores')}</h2><button type="button" className="workspace-text-link" onClick={() => setTab('tests')}>{text('查看检测项', 'View test items')} →</button></div>
            <div className="workspace-score-sides">{(['browser', 'claude'] as const).map(side => {
              const count = scores.coverage[side];
              return <div key={side}>
                <div className="workspace-score-heading"><h3><EnvironmentIcon client={side === 'claude'} label={side === 'browser' ? text('浏览器', 'Browser') : text('客户端', 'Client')} />{side === 'browser' ? text('浏览器', 'Browser') : text('客户端', 'Client')}</h3>{count.failed > 0 && <button type="button" className="workspace-failure-link" onClick={() => { props.onFilter('issues'); props.onSearch(''); setTab('tests'); }}>{text(`${count.failed} 项未通过`, `${count.failed} not passed`)} →</button>}</div>
                <ScoreMeter normalized value={count.passed + count.failed > 0 ? scores[side] : null} label={text('加权检测得分', 'Weighted check score')} pending={text('尚未检测', 'Not tested')} summary={coverageText(side)} maximum={count.maximum} />
              </div>;
            })}</div>
            <div className="workspace-score-explanation"><p>{text('按项目权重折算，满分 100；未判定项暂计半分。检测得分不能推算账号封禁概率。', 'Weighted score out of 100; unresolved items receive half credit. Scores do not predict account bans.')}</p><p>{text(`可由环境防护处理的异常：${actionable.length}；保护范围外项目单独列示。`, `Protectable issues: ${actionable.length}; items outside protection are listed separately.`)}</p></div>
          </section>
          <div className="workspace-overview-grid">
            <section className="workspace-panel workspace-summary-card">
              <div className="workspace-section-heading">
                <h3><WorkspaceIcon name="globe" />{text('当前出口与目标环境', 'Current Exit & Target Environment')}</h3>
                <div className="workspace-header-actions">
                  <button className="workspace-text-link" type="button" disabled={busy || checking} aria-busy={checking} onClick={props.onRefresh}>{checking ? text('检测中…', 'Checking…') : text('刷新', 'Refresh')}</button>
                  <button type="button" className="workspace-text-link" aria-haspopup="dialog" onClick={() => setSettingsOpen(true)}>{text('出口设置', 'Exit settings')} →</button>
                </div>
              </div>
              <div className="workspace-overview-subgrid">
                <div className="workspace-overview-subcard">
                  <span className="workspace-overview-subcard__label">{text('网络出口', 'Network exit')}</span>
                  <div className="workspace-summary-value" style={{ margin: '2px 0' }}>{report?.target?.countryName ?? geo?.countryName ?? text('未识别', 'Unknown')}{(report?.target?.city ?? geo?.city) ? ` · ${report?.target?.city ?? geo?.city}` : ''}</div>
                  <span className="workspace-overview-subcard__ip">{displayedExitIp ?? text('尚未采样', 'Not sampled')}</span>
                  <p title={networkType.detail}>
                    {port ? `${text('端口', 'Port')} ${port}` : ''}
                    {port && (networkType.kind !== 'unknown' || exitOperator) ? ' · ' : ''}
                    {networkType.kind !== 'unknown' && <span className={networkType.kind === 'datacenter' ? 'workspace-field-warning' : undefined}>{networkType.label}</span>}
                    {networkType.kind !== 'unknown' && exitOperator && ' · '}{exitOperator}
                  </p>
                </div>
                <div className="workspace-overview-subcard">
                  <span className="workspace-overview-subcard__label">{text('目标对齐环境', 'Target environment')}</span>
                  <div className="workspace-summary-value" style={{ margin: '2px 0', fontSize: 16 }}>{report?.target?.timezone ?? target?.timezone ?? '—'}</div>
                  <p>{text('系统时区', 'System timezone')} {systemTimezone ?? '—'}{timezoneMismatch && <span className="workspace-field-warning"> · {text('与目标不一致', 'Mismatch')}</span>}</p>
                  <p>{text('语言 / 区域', 'Language / locale')} {report?.target?.language ?? target?.language ?? '—'}</p>
                </div>
              </div>
            </section>
            <section className="workspace-panel workspace-summary-card workspace-browser-card">
              <h3><WorkspaceIcon name="browser" />{text('受管客户端与浏览器', 'Managed Client & Browser')}</h3>
              <BrowserCloakStatus report={props.browserCloak ?? null} locale={locale} />
              <div className="workspace-browser-actions">
                <button type="button" className="repair-button repair-button--primary" disabled={busy || props.linkingBrowser || !props.onLinkBrowser} onClick={() => props.onLinkBrowser?.()}>{props.linkingBrowser ? text('启动中…', 'Starting…') : text('启动保护浏览器', 'Launch protected browser')}</button>
                <button type="button" className="repair-button" disabled={busy || !props.onOpenBrowserPicker} onClick={props.onOpenBrowserPicker} aria-haspopup="dialog">{text('选择浏览器', 'Choose browser')}</button>
                <ClaudeDesktopLaunch locale={locale} connected={connected} protectionEnabled={protectionHealthy} />
              </div>
            </section>
          </div>
          <section className="workspace-panel"><div className="workspace-section-heading"><h2>{text('需要关注', 'Needs attention')}<span className="workspace-heading-count">{actionable.length}</span></h2><button type="button" className="repair-button repair-button--quiet" onClick={() => { props.onFilter('issues'); props.onSearch(''); selectTab('tests'); }}>{text('查看全部', 'View all')} →</button></div>{actionable.length ? <div className="workspace-issue-list">{actionable.slice(0, 6).map((signal) => <button type="button" key={signal.id} onClick={() => props.onSelect(signal.id)}><span className="workspace-issue-name">{signal.label}{issueSides(signal)}</span><span>{failed(signal) ? text("检测失败", "Failed") : text('未通过', 'Not passed')} →</span></button>)}</div> : <p>{measured ? text('可保护项暂无异常', 'No protectable items flagged') : text('尚未检测，请启动保护或刷新环境。', 'Start protection or refresh to run tests.')}</p>}
            {beyondProtection.length > 0 && <details className="workspace-details" data-beyond-protection={beyondProtection.length}>
              <summary>{text(`保护范围外 · ${beyondProtection.length}`, `Outside protection · ${beyondProtection.length}`)}</summary>
              <p className="workspace-meta">{text('这些项不是声明面能改的：字体/Emoji 是系统事实，出口与可达性取决于节点和网络。', 'These are not declaration-layer items: fonts and emoji are system facts; exit and reachability depend on the node and network.')}</p>
              <ul>{beyondProtection.map((signal) => <li key={signal.id}><button type="button" className="workspace-issue-name" onClick={() => props.onSelect(signal.id)}>{signal.label}</button><span className="workspace-meta">{requirementLabel(zh, signalRequirement(signal.id))}</span></li>)}</ul>
            </details>}</section>
          <details className="workspace-panel workspace-details"><summary>{text('能力范围与检测方法', 'Scope and detection methods')}</summary><p>{text('字体 / Emoji 渲染取决于系统；出口类型取决于节点。检测结果仅反映本次采样。', 'Fonts and emoji depend on the system; exit type depends on the node. Results reflect this sample only.')}</p><dl className="workspace-fields">{(['browser', 'claude'] as const).map(side => <div key={side}><dt>{side === 'browser' ? text('浏览器环境风险估计', 'Estimated browser environment risk') : text('客户端环境风险估计', 'Estimated client environment risk')}</dt><dd>{risks[side].value === null ? '—' : `${risks[side].value}%`} · {text('已测权重', 'Measured weight')} {risks[side].observedWeight} / {risks[side].totalWeight}</dd></div>)}</dl><p>{text('环境风险估计是检测指标，非真实封禁概率。', 'Estimated environment risk is a detection indicator, not a ban probability.')}</p></details>
          {Boolean(report?.issues.length) && <details className="workspace-panel workspace-details"><summary>{text('执行详情', 'Operation details')} · {report!.issues.length}</summary><ul>{report!.issues.map((issue, index) => <li key={index}>{issue}</li>)}</ul></details>}
        </div>
        <div id="panel-tests" role="tabpanel" aria-labelledby="tab-tests" tabIndex={0} hidden={tab !== 'tests'}>
          <section className="workspace-panel workspace-test-overview"><div className="workspace-section-heading"><h2>{text('检测结果', 'Test results')}</h2><span className="netcore-pill">{text(`检测目录 · ${signals.length} 项`, `Test catalog · ${signals.length} items`)}</span></div><div className="workspace-test-coverage">{(['browser', 'claude'] as const).map(side => <div key={side}><strong>{side === 'browser' ? text('浏览器', 'Browser') : text('客户端', 'Client')}</strong><span>{coverageText(side)}</span></div>)}</div><p>{text('绿色表示通过，红色表示未通过；未判定与不适用分别标注。', 'Green indicates passed; red indicates not passed. Unresolved and inapplicable results are labeled separately.')}</p></section>
          <NegativeProbesPanel locale={locale} connected={connected} />
          <div className="workspace-toolbar"><div className="workspace-filters" role="group" aria-label={text('检测状态筛选', 'Filter tests')}>{[['all',text('全部','All')],['issues',text('异常','Issues')],['pending',text('未判定','Unresolved')],['passed',text('通过','Passed')]].map(([id,label]) => <button key={id} className="repair-button repair-button--quiet" type="button" aria-pressed={props.filter === id} onClick={() => props.onFilter(id)}>{label}</button>)}</div><input type="search" aria-label={text('搜索检测项','Search tests')} placeholder={text('搜索检测项','Search tests')} value={props.search} onChange={(event) => props.onSearch(event.target.value)} /></div>
          <div className="workspace-test-summary"><p className="workspace-meta">{text(`已测 ${measured} / ${signals.length} · 可保护 ${actionable.length} · 保护范围外 ${beyondProtection.length} · 未判定 ${signals.length - measured}`, `Measured ${measured} / ${signals.length} · Protectable ${actionable.length} · Outside ${beyondProtection.length} · Unresolved ${signals.length - measured}`)}</p><div className="workspace-legend" aria-label={text('检测状态图例', 'Test status legend')}><span data-kind="measured">{text('原生通过', 'Native pass')}</span><span data-kind="simulated">{text('保护后通过', 'Protected pass')}</span><span data-kind="flagged">{text('异常', 'Flagged')}</span><span data-kind="pending">{text('未判定', 'Unresolved')}</span><span className="workspace-source-legend" data-environment="browser"><EnvironmentIcon client={false} label={text('浏览器', 'Browser')} />{text('浏览器', 'Browser')}</span><span className="workspace-source-legend" data-environment="client"><EnvironmentIcon client label={text('客户端', 'Client')} />{text('客户端', 'Client')}</span></div></div>
          {cards}
        </div>
        <div id="panel-compare" role="tabpanel" aria-labelledby="tab-compare" tabIndex={0} hidden={tab !== 'compare'}>
          <div className="workspace-toolbar" style={{ marginBottom: 4 }}>
            <div className="workspace-segmented" role="tablist" aria-label={text('保护对比视图', 'Comparison views')}>
              <button type="button" role="tab" aria-selected={compareView === 'monitor'} onClick={() => setCompareView('monitor')}>{text('实时运行监测', 'Live Monitor')}</button>
              <button type="button" role="tab" aria-selected={compareView === 'diff'} onClick={() => setCompareView('diff')}>{text('前后基线对比', 'Baseline Diff')}</button>
            </div>
          </div>
          {compareView === 'monitor' && (
          <section className="workspace-panel workspace-monitor-panel" aria-labelledby="monitor-panel-heading">
            <div className="workspace-section-heading">
              <div className="workspace-monitor-panel__title">
                <h2 id="monitor-panel-heading">{text('实时环境监测', 'Real-time Environment Monitor')}</h2>
                <span className="netcore-pill" data-tone={monitor?.active ? 'ok' : 'muted'}>
                  {monitor?.active ? text('实时监测中', 'Monitoring live') : text('待启动监测', 'Standby')}
                </span>
              </div>
              <div className="workspace-monitor-panel__actions">
                <button
                  type="button"
                  className="repair-button"
                  disabled={!connected || resettingMonitor}
                  aria-busy={resettingMonitor}
                  onClick={() => void handleResetMonitor()}
                >
                  {resettingMonitor ? text('清空中…', 'Clearing…') : text('清空监测历史', 'Clear history')}
                </button>
                <button
                  type="button"
                  className="repair-button repair-button--primary"
                  disabled={!connected || healthLoading}
                  aria-haspopup="dialog"
                  aria-busy={healthLoading}
                  onClick={() => void runHealthCheck()}
                >
                  {healthLoading ? text('生成报告中…', 'Generating…') : text('健康检测', 'Health check')}
                </button>
              </div>
            </div>
            <dl className="workspace-monitor-grid">
              <div className="workspace-monitor-stat">
                <dt>{text('出口 IP 与漂移', 'Exit IP & drift')}</dt>
                <dd>{monitor?.currentExit?.ip ?? displayedExitIp ?? '—'}</dd>
                <dd className="workspace-monitor-stat__note" data-alert={(monitor?.exitChangeCount ?? 0) > 0 ? 'true' : undefined}>
                  {text(`漂移 ${monitor?.exitChangeCount ?? 0} 次`, `Drift: ${monitor?.exitChangeCount ?? 0}`)}
                  {(monitor?.exitChangeCount ?? 0) > 0 ? text(' · 异常', ' · Alert') : text(' · 稳定', ' · Stable')}
                </dd>
              </div>
              <div className="workspace-monitor-stat">
                <dt>{text('TUN 路由与掉线', 'TUN route & drops')}</dt>
                <dd>{tunStateText(monitor?.tunState ?? tun?.state)}</dd>
                <dd className="workspace-monitor-stat__note" data-alert={(monitor?.tunDropCount ?? 0) > 0 ? 'true' : undefined}>
                  {text(`掉线 ${monitor?.tunDropCount ?? 0} 次`, `Drops: ${monitor?.tunDropCount ?? 0}`)}
                  {(monitor?.tunDropCount ?? 0) > 0 ? text(' · 异常', ' · Alert') : text(' · 正常', ' · OK')}
                </dd>
              </div>
              <div className="workspace-monitor-stat">
                <dt>{text('QUIC 防火墙规则', 'QUIC firewall rules')}</dt>
                <dd>{text(`${monitor?.quicBlockedPrograms ?? 0} 个程序`, `${monitor?.quicBlockedPrograms ?? 0} apps`)}</dd>
                <dd className="workspace-monitor-stat__note" data-alert={interceptionCounts.direct_bypass > 0 ? 'true' : undefined}>
                  {interceptionCounts.total > 0
                    ? text(
                        `已拦截 ${interceptionCounts.total} 次${interceptionCounts.direct_bypass > 0 ? ` · 绕行 ${interceptionCounts.direct_bypass} 次` : ''}`,
                        `${interceptionCounts.total} intercepted${interceptionCounts.direct_bypass > 0 ? ` · ${interceptionCounts.direct_bypass} bypass` : ''}`,
                      )
                    : (monitor?.quicBlockedPrograms ?? 0) > 0
                      ? text('UDP/443 已拦截', 'UDP/443 blocked')
                      : text('尚未生效', 'Not active')}
                </dd>
              </div>
              <div className="workspace-monitor-stat">
                <dt>{text('并发进程 (当前 / 峰值)', 'Claude processes (cur / peak)')}</dt>
                <dd data-alert={(monitor?.claudeProcessPeak ?? 0) >= 5 ? 'true' : undefined}>
                  {monitor?.claudeProcessCount ?? 0} / {monitor?.claudeProcessPeak ?? 0}
                </dd>
                <dd className="workspace-monitor-stat__note" data-alert={(monitor?.claudeProcessPeak ?? 0) >= 5 ? 'true' : undefined}>
                  {monitor?.claudeInstances
                    ? text(
                        `桌面端 ${monitor.claudeInstances.desktop} · Claude Code ${monitor.claudeInstances.claudeCode} · 受管网页 ${monitor.claudeInstances.web}${
                          monitor.claudePeakInstances && (monitor.claudeProcessPeak ?? 0) > (monitor.claudeProcessCount ?? 0)
                            ? `（峰：桌 ${monitor.claudePeakInstances.desktop} / Code ${monitor.claudePeakInstances.claudeCode} / 网 ${monitor.claudePeakInstances.web}）`
                            : ''
                        }`,
                        `Desktop ${monitor.claudeInstances.desktop} · Code ${monitor.claudeInstances.claudeCode} · Web ${monitor.claudeInstances.web}${
                          monitor.claudePeakInstances && (monitor.claudeProcessPeak ?? 0) > (monitor.claudeProcessCount ?? 0)
                            ? ` (peak: D ${monitor.claudePeakInstances.desktop} / C ${monitor.claudePeakInstances.claudeCode} / W ${monitor.claudePeakInstances.web})`
                            : ''
                        }`,
                      )
                    : (monitor?.claudeProcessPeak ?? 0) >= 5
                      ? text('超过高并发阈值', 'Above threshold')
                      : text('并发正常', 'Normal')}
                </dd>
              </div>
              <div className="workspace-monitor-stat">
                <dt>{text('非受管桌面端', 'Unmanaged desktop')}</dt>
                <dd data-alert={monitor?.unmanagedDesktopActive || (monitor?.unmanagedDesktopCount ?? 0) > 0 ? 'true' : undefined}>
                  {monitor?.unmanagedDesktopActive ? text('运行中', 'Active') : text('未检测到', 'None')}
                </dd>
                <dd className="workspace-monitor-stat__note" data-alert={monitor?.unmanagedDesktopActive || (monitor?.unmanagedDesktopCount ?? 0) > 0 ? 'true' : undefined}>
                  {text(`累计 ${monitor?.unmanagedDesktopCount ?? 0} 次`, `Detected: ${monitor?.unmanagedDesktopCount ?? 0}`)}
                </dd>
              </div>
              <div className="workspace-monitor-stat">
                <dt style={{ display: 'flex', justifyContent: 'space-between', gap: 6 }}>
                  <span>{text('本机账号指纹', 'Account fingerprints')}</span>
                  <button type="button" className="workspace-text-link" style={{ fontSize: 11 }} onClick={() => openAccountProfile(activeProfile?.id ?? 'default')}>{text('详情 →', 'Details →')}</button>
                </dt>
                <dd data-alert={(monitor?.fingerprintAccountsSeen ?? 0) > 1 ? 'true' : undefined}>
                  {text(`${monitor?.fingerprintAccountsSeen ?? 0} 个`, `${monitor?.fingerprintAccountsSeen ?? 0}`)}
                </dd>
                <dd className="workspace-monitor-stat__note" data-alert={(monitor?.fingerprintAccountsSeen ?? 0) > 1 ? 'true' : undefined}>
                  {monitor?.identities?.clean
                    ? text('已清理干净', 'Clean')
                    : (monitor?.fingerprintAccountsSeen ?? 0) > 1
                      ? text('存在多号共享风险', 'Multi-account risk')
                      : text(
                          `设备标识 ${monitor?.identities?.totalDeviceIds ?? 0} 项`,
                          `${monitor?.identities?.totalDeviceIds ?? 0} device IDs`,
                        )}
                </dd>
              </div>
            </dl>
            {Boolean(monitor?.environmentConflicts?.length) && (
              <div className="workspace-conflicts" role="status">
                <h3>{text('多网卡 / 代理环境提醒', 'Network & Proxy Environment Notices')}</h3>
                <ul>
                  {monitor!.environmentConflicts!.map((item) => (
                    <li key={item.id} data-level={item.level}>
                      <strong>{zh ? item.title : (item.titleEn || item.title)}</strong>
                      <span>{zh ? item.detail : (item.detailEn || item.detail)}</span>
                    </li>
                  ))}
                </ul>
              </div>
            )}
            <div className="workspace-monitor-timeline">
              <div className="workspace-monitor-timeline__heading">
                <h3>{text('近期监测事件', 'Recent monitoring events')}</h3>
                <button type="button" className="repair-button" aria-haspopup="dialog" onClick={() => setMonitorHistoryOpen(true)}>
                  {text('查看历史记录', 'View history')}
                </button>
              </div>
              {monitor?.recentEvents.length ? (
                <ol className="workspace-monitor-events">
                  {monitor.recentEvents.slice(0, 30).map((event) => (
                    <li key={event.id}>
                      <time dateTime={event.at}>{time(event.at)}</time>
                      <span className="workspace-monitor-level" data-level={event.level}>
                        {eventLevelText(event.level)}
                      </span>
                      <div className="workspace-monitor-event-text">
                        <strong>{event.title}</strong>
                        {event.detail && <span>{event.detail}</span>}
                      </div>
                    </li>
                  ))}
                </ol>
              ) : (
                <p className="workspace-meta">
                  {text('开启环境防护后将自动记录出口漂移、TUN 掉线、进程并发与非受管桌面端事件。', 'Start environment protection to record exit drift, TUN drops, concurrency, and unmanaged desktop events.')}
                </p>
              )}
            </div>
          </section>
          )}
          {compareView === 'diff' && (
          <>
          <section className="workspace-panel workspace-compare-overview"><div className="workspace-section-heading"><h2>{text('本次保护带来的变化', 'Changes during this protection session')}</h2><span className="netcore-pill">{text('同一会话', 'Same session')}</span></div><div className="workspace-compare-period"><div><span>{text('启动前 · 基线', 'Before activation · baseline')}</span><strong>{time(baseline?.at)}</strong></div><span aria-hidden="true">→</span><div><span>{text('当前检测', 'Current check')}</span><strong>{time(report?.lastTestAt)}</strong></div></div><div className="workspace-compare-counts"><div><span>{text('检测到变化', 'Changed')}</span><strong>{baseline ? changedRows.length : '—'}</strong></div><div><span>{text('仍需关注', 'Needs attention')}</span><strong>{attentionRows.length}</strong></div><div><span>{text('缺少基线', 'Missing baseline')}</span><strong>{missingRows.length}</strong></div></div><p>{text('仅对比前后均有采样的实测值；变化数量不代表保护成功率。', 'Only sampled measurements can establish a change; change counts are not a success rate.')}</p></section>
          <div className="workspace-toolbar"><div className="workspace-filters" role="group" aria-label={text('对比环境', 'Comparison environment')}>{(['browser', 'claude'] as const).map(side => <button key={side} type="button" className="repair-button" aria-pressed={compareSide === side} onClick={() => setCompareSide(side)}>{side === 'browser' ? text('浏览器', 'Browser') : text('客户端', 'Client')}</button>)}</div><label className="workspace-monitor"><input type="checkbox" role="switch" checked={onlyChanges} onChange={event => setOnlyChanges(event.target.checked)} />{text('只看差异与未通过项', 'Only changes and unresolved items')}</label></div>
          {!baseline && <section className="workspace-panel"><p>{text('启动保护后查看前后对比。', 'Start protection to capture a baseline and compare results.')}</p></section>}
          <section className="workspace-panel"><div className="workspace-section-heading"><h2>{text('已检测到的变化', 'Observed changes')}</h2><span className="netcore-pill" data-tone="ok">{text('前后均有采样', 'Both sides sampled')}</span></div>{diffList(changedRows, text('当前没有前后均已采样的变化。', 'No changes with both measurements available.'))}</section>
          <section className="workspace-panel"><div className="workspace-section-heading"><h2>{text('仍需关注', 'Needs attention')}</h2><span className="netcore-pill" data-tone="warn">{text('能力范围与未通过项', 'Scope and unresolved items')}</span></div>{diffList(attentionRows, text('当前没有需关注的项目。', 'No items require attention.'))}</section>
          <details className="workspace-panel workspace-details"><summary>{text('缺少基线', 'Missing baseline')} · {missingRows.length}</summary><p>{text('启动前没有有效采样，无法判断是否发生变化。', 'No valid sample before activation; changes cannot be determined.')}</p>{diffList(missingRows, text('所有项目均有基线。', 'All items have a baseline.'))}</details>
          {onlyChanges ? <details className="workspace-panel workspace-details"><summary>{text('未变化项目', 'Unchanged items')} · {unchangedRows.length}</summary>{diffList(unchangedRows, text('没有未变化项目。', 'No unchanged items.'))}</details> : <section className="workspace-panel"><h2>{text('未变化项目', 'Unchanged items')}</h2>{diffList(unchangedRows, text('没有未变化项目。', 'No unchanged items.'))}</section>}
          <details className="workspace-panel workspace-details"><summary>{text('检测与恢复记录','Test and restoration history')}{report?.history.length ? ` · ${report.history.length}` : ''}</summary>{report?.history.length ? <ol className="workspace-history">{report.history.map((event, index) => <li key={`${event.at}-${index}`}><time dateTime={event.at}>{time(event.at)}</time><span>{event.message}</span></li>)}</ol> : <p>{text('暂无记录','No events yet')}</p>}</details>
          </>
          )}
        </div>
        <footer className="workspace-footer"><span>{text('本机会话 · 检测结果仅反映采样时的环境', 'Local session · results reflect the sampled environment')}</span><span>{text('环境设置与实际验证分别呈现', 'Configuration and verification are shown separately')}</span></footer>
      </div>
    </div>
    {settingsOpen && <WorkspaceSettingsDialog locale={locale} onClose={() => setSettingsOpen(false)} report={report} connected={connected} busy={busy} onMonitor={props.onMonitor} onProxyAddress={props.onProxyAddress} onProxyChanged={props.onProxyChanged} dismissedNoticeCount={dismissedNotices.length} onRestoreNotices={restoreDismissedNotices} repositoryUrl={REPOSITORY} onOpenDocs={() => { setSettingsOpen(false); setDocsOpen(true); }} />}
    {accountDialogMode && (
      <AccountProfilesDialog
        locale={locale}
        connected={connected}
        mode={accountDialogMode}
        initialState={profilesState}
        identities={monitor?.identities}
        accountCheck={currentAccountCheck}
        onProfilesChanged={(next) => {
          const prevActive = profilesState?.profiles.find((p) => p.id === profilesState.activeId) ?? profilesState?.profiles[0];
          const nextActive = next.profiles.find((p) => p.id === next.activeId) ?? next.profiles[0];
          if (
            profilesState?.activeId !== next.activeId
            || prevActive?.boundExitIp !== nextActive?.boundExitIp
            || prevActive?.proxyUrl !== nextActive?.proxyUrl
          ) {
            setMonitorOverride(null);
            setHealthData(null);
          }
          setProfilesState(next);
        }}
        onProfileSwitched={(next) => {
          setProfilesState(next);
          setMonitorOverride(null);
          setHealthData(null);
          props.onProxyChanged();
        }}
        onAccountCheckUpdated={handleAccountCheckUpdated}
        onClose={() => setAccountDialogMode(null)}
      />
    )}
    {docsOpen && <DocumentationDialog locale={locale} onClose={() => setDocsOpen(false)} />}
    {subscriptionOpen && <ClaudeSubscriptionDialog locale={locale} onClose={() => setSubscriptionOpen(false)} />}
    {vpsOpen && <VpsRecommendDialog locale={locale} onClose={() => setVpsOpen(false)} />}
    {monitorHistoryOpen && <MonitorHistoryDialog locale={locale} onClose={() => setMonitorHistoryOpen(false)} />}
    {healthOpen && <HealthReportDialog locale={locale} loading={healthLoading} error={healthError} data={healthData} onReportUpdated={handleAccountCheckUpdated} onRefresh={() => void runHealthCheck()} onClose={() => setHealthOpen(false)} />}
  </section>;
}
