import { helperRequest } from './local-helper';

export type SessionMonitorExit = {
  ip: string;
  countryCode: string | null;
  city: string | null;
  org: string | null;
  networkType: 'residential' | 'datacenter' | 'unknown';
};

export type SessionMonitorEvent = {
  id: string;
  at: string;
  level: 'info' | 'warning' | 'risk';
  kind: string;
  title: string;
  detail: string;
};

export type NetworkInterceptionType =
  | 'gatekeeper'
  | 'firewall_quic'
  | 'firewall_guard'
  | 'direct_bypass';

export type NetworkInterceptionItem = {
  id: string;
  at: string;
  type: NetworkInterceptionType;
  proto: string;
  target: string;
  local?: string;
  detail: string;
};

export type NetworkInterceptionCounts = {
  total: number;
  gatekeeper: number;
  firewall_quic: number;
  firewall_guard: number;
  direct_bypass: number;
};

export type NetworkInterceptionSummary = {
  counts: NetworkInterceptionCounts;
  items: NetworkInterceptionItem[];
};

export type LocalClaudeAccount = {
  accountUuid: string;
  organizationUuid: string | null;
  email: string | null;
  displayName: string | null;
  billingType: string | null;
  seatTier: string | null;
  boundDeviceId: string | null;
  sources: string[];
};

export type LocalClaudeDeviceIdKey =
  | 'ant_did'
  | 'device_registry'
  | 'machine_id'
  | 'user_id'
  | 'ccd_salt'
  | 'telemetry_salt'
  | 'msix_helium'
  | 'wsl_claude';

export type LocalClaudeDeviceId = {
  id: string;
  key: LocalClaudeDeviceIdKey;
  label: string;
  labelEn: string;
  value: string;
  rawValue?: string | null;
  sentTo: string;
  sentToEn: string;
  source: string;
  accountUuid?: string | null;
};

export type LocalClaudeIdentities = {
  scannedAt: string;
  accounts: LocalClaudeAccount[];
  deviceIds: LocalClaudeDeviceId[];
  totalAccounts: number;
  totalDeviceIds: number;
  clean: boolean;
};

export type HealthReportCategory =
  | 'network'
  | 'tun'
  | 'firewall'
  | 'process'
  | 'desktop'
  | 'fingerprint'
  | 'account'
  | 'history'
  | 'power';

export type ClaudeAccountCheckResult = {
  checkedAt: string;
  proxyAddress: string | null;
  alive: boolean;
  httpStatus: number;
  email: string | null;
  organizationUuid: string | null;
  organizationName: string | null;
  organizationCount: number;
  createdAt: string | null;
  accountAgeDays: number | null;
  capabilities: string[];
  hasChatCapability: boolean;
  plan: string;
  billingType: string | null;
  rateLimitTier: string | null;
  activeFlags: string[];
  subscriptionStatus: string | null;
  billingInterval: string | null;
  subscriptionChannel: string | null;
  holdNotice: string | null;
  holdNoticeChecked: boolean;
  accessBlock: string | null;
  kycStatus: string;
  kycCreatedAt: string | null;
  kycVerificationUrl: string | null;
};

export type BootWakeAudit = {
  scannedAt: string;
  lastBootAt: string | null;
  claudeAutostartEnabled: boolean;
  autostartEntries: Array<{ source: string; name: string; value: string }>;
  claudeStartedBeforeGuard: boolean;
  earliestClaudeStartedAt: string | null;
  protectionStartedAt: string | null;
  leadSeconds: number;
  wakeEvents: Array<{ at: string; id: number }>;
};

export type ClaudeHistoryRiskEvent = {
  at: string;
  kind: string;
  label: string;
  labelEn?: string;
  source: string;
};

export type ClaudeHistoryAudit = {
  scannedAt: string;
  windowDays: number;
  hasClaudeData: boolean;
  sourcesScanned: {
    desktopLogFiles: number;
    codeDebugFiles: number;
    codeSessionFiles: number;
    codeBackupFiles: number;
    desktopProfiles: number;
  };
  activitySpan: {
    earliestAt: string | null;
    latestAt: string | null;
    activeDays: number;
    numStartups: number | null;
  };
  riskEvents: ClaudeHistoryRiskEvent[];
  networkErrorSummary: {
    total: number;
    byCode: Record<string, number>;
    samples: Array<{ at: string; code: string; source: string }>;
  };
  zhLocaleTraces: Array<{ at: string; source: string; detail: string }>;
  historicalAccounts: Array<{
    accountUuid: string;
    maskedEmail: string | null;
    firstSeenAt: string;
    lastSeenAt: string;
    sources: string[];
  }>;
  sharedMachineIds: Array<{
    machineId: string;
    accountUuids: string[];
    sources: string[];
  }>;
  crossClientMismatch: boolean;
  sessionStats: {
    totalSessions: number;
    peakConcurrentSessions: number;
    peakConcurrentAt: string | null;
    peakHourlyEvents: number;
    peakHourlyAt: string | null;
  };
  activeDesktopProfiles: Array<{ label: string; dirPath: string }>;
};

export type ClaudeInstanceBreakdown = {
  desktop: number;
  claudeCode: number;
  web: number;
};

export type ExitTrailPoint = {
  at: string;
  ip: string;
  countryCode: string | null;
  city: string | null;
  org: string | null;
  networkType: 'residential' | 'datacenter' | 'unknown';
};

export type EnvironmentConflictItem = {
  id: string;
  level: 'info' | 'warning';
  title: string;
  titleEn?: string;
  detail: string;
  detailEn?: string;
};

export type RiskDomainCheckItem = {
  domain: string;
  status: 'tun_fakeip' | 'proxy_configured' | 'direct_risk' | 'unreachable';
  resolvedIps: string[];
  detail: string;
  detailEn?: string;
};

export type RiskDomainCheckResult = {
  checkedAt: string;
  allProxied: boolean;
  directRiskCount: number;
  unreachableCount: number;
  items: RiskDomainCheckItem[];
};

export type DesktopExposureAudit = {
  scannedAt: string;
  platform: string;
  checked?: {
    hosts: boolean;
    apiBase: boolean;
    osLocale: boolean;
    ntp: boolean;
    proxyPorts: boolean;
    mitmCerts: boolean;
    posture: boolean;
  };
  customHosts: {
    suspiciousEntries: Array<{ line: number; ip: string; host: string }>;
    totalNonCommentEntries: number;
  };
  apiBase: {
    overrides: Array<{ key: string; source: string; host: string; maskedValue: string }>;
  };
  osLocale: {
    geoId: number | null;
    geoCountry: string | null;
    geoName: string | null;
    systemLocale: string | null;
    currentCulture: string | null;
    userLanguages: string[];
    osRegionMismatch: boolean;
    regionSignals: string[];
    ntpHosts: string[];
    cnNtpHosts: string[];
  };
  mitmCerts: {
    matches: Array<{ tool: string; subject: string; store: string }>;
  };
  posture: {
    rdpDetected: boolean;
    sshdRunning: boolean;
    vmDetected: boolean;
    vmHint: string | null;
    testSigning: boolean;
    kernelDebug: boolean;
    secureBootEnabled: boolean | null;
  };
  proxyExposure: {
    addresses: string[];
    ports: string[];
    hasDefaultPorts: boolean;
    systemProxyEnabled: boolean;
    systemProxyServer: string | null;
    redundantSystemProxy: boolean;
  };
};

export type SessionMonitorSnapshot = {
  active: boolean;
  startedAt: string | null;
  stoppedAt: string | null;
  updatedAt: string | null;
  durationMs: number;
  currentExit: SessionMonitorExit | null;
  exitTrail?: ExitTrailPoint[];
  exitChangeCount: number;
  tunDropCount: number;
  tunState: 'ready' | 'missing' | 'error' | 'checking' | 'unknown';
  quicBlockedPrograms: number;
  timezoneSynced: boolean | null;
  unmanagedDesktopCount: number;
  unmanagedDesktopActive: boolean;
  unmanagedDesktopHasZhCn?: boolean;
  claudeProcessCount: number;
  claudeProcessPeak: number;
  claudeInstances?: ClaudeInstanceBreakdown;
  claudePeakInstances?: ClaudeInstanceBreakdown;
  claudePeakAt?: string;
  fingerprintAccountsSeen: number;
  warningCount: number;
  riskCount: number;
  interceptions?: NetworkInterceptionSummary;
  environmentConflicts?: EnvironmentConflictItem[];
  identities?: LocalClaudeIdentities;
  claudeHistory?: ClaudeHistoryAudit;
  bootWake?: BootWakeAudit;
  accountCheck?: ClaudeAccountCheckResult;
  desktopExposure?: DesktopExposureAudit;
  recentEvents: SessionMonitorEvent[];
};

export type HealthReportFinding = {
  id: string;
  severity: 'high' | 'medium' | 'info';
  category?: HealthReportCategory;
  categoryLabel?: string;
  categoryLabelEn?: string;
  title: string;
  titleEn?: string;
  evidence: string;
  evidenceEn?: string;
  suggestion: string;
  suggestionEn?: string;
  evidenceList?: string[];
};

export type HealthReportPassedCheck = {
  id: string;
  category?: HealthReportCategory;
  categoryLabel?: string;
  categoryLabelEn?: string;
  title: string;
  titleEn?: string;
  detail: string;
  detailEn?: string;
  evidenceList?: string[];
};

export type HealthReport = {
  generatedAt: string;
  verdict: 'clean' | 'attention' | 'high_risk';
  summary: string;
  summaryEn?: string;
  interceptions?: NetworkInterceptionSummary;
  exitTrail?: ExitTrailPoint[];
  environmentConflicts?: EnvironmentConflictItem[];
  identities?: LocalClaudeIdentities;
  claudeHistory?: ClaudeHistoryAudit;
  bootWake?: BootWakeAudit;
  accountCheck?: ClaudeAccountCheckResult;
  desktopExposure?: DesktopExposureAudit;
  localFindings: HealthReportFinding[];
  passedChecks: HealthReportPassedCheck[];
  externalFactorsNote: string;
  externalFactorsNoteEn?: string;
  markdown: string;
};

export type HealthReportResponse = {
  snapshot: SessionMonitorSnapshot;
  report: HealthReport;
};

export function fetchSessionMonitor(): Promise<SessionMonitorSnapshot> {
  return helperRequest<SessionMonitorSnapshot>('/session-monitor');
}

export async function fetchSessionMonitorHistory(): Promise<{ events: SessionMonitorEvent[] }> {
  const session = await helperRequest('/session?tokenOnly=1');
  return helperRequest<{ events: SessionMonitorEvent[] }>('/session-monitor/history', session.token, {});
}

export async function generateHealthReport(): Promise<HealthReportResponse> {
  const session = await helperRequest('/session?tokenOnly=1');
  return helperRequest<HealthReportResponse>('/session-monitor/report', session.token, {});
}

export async function resetSessionMonitorHistory(): Promise<SessionMonitorSnapshot> {
  const session = await helperRequest('/session?tokenOnly=1');
  return helperRequest<SessionMonitorSnapshot>('/session-monitor/reset', session.token, { reason: 'manual' });
}

export async function runRiskDomainCheck(): Promise<RiskDomainCheckResult> {
  const session = await helperRequest('/session?tokenOnly=1');
  return helperRequest<RiskDomainCheckResult>('/session-monitor/domain-check', session.token, {});
}

export async function runClaudeAccountCheck(): Promise<HealthReportResponse> {
  const session = await helperRequest('/session?tokenOnly=1');
  return helperRequest<HealthReportResponse>('/session-monitor/account-check', session.token, {});
}

export function formatMonitorDuration(durationMs: number, zh: boolean): string {
  const totalSeconds = Math.max(0, Math.floor((durationMs || 0) / 1000));
  const hours = Math.floor(totalSeconds / 3600);
  const minutes = Math.floor((totalSeconds % 3600) / 60);
  const seconds = totalSeconds % 60;
  if (hours > 0) return zh ? `${hours}时${minutes}分` : `${hours}h ${minutes}m`;
  if (minutes > 0) return zh ? `${minutes}分${seconds}秒` : `${minutes}m ${seconds}s`;
  return zh ? `${seconds}秒` : `${seconds}s`;
}
