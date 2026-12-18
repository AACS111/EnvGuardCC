import { getRuntimeToken, helperRequest } from './local-helper';
import type { ExitPolicyConfig } from './exit-policy.mjs';

export type { ExitPolicyConfig };

export type AccountProfile = {
  id: string;
  name: string;
  builtin: boolean;
  proxyUrl: string | null;
  clashGroup?: string | null;
  clashNode?: string | null;
  boundExitIp: string | null;
  boundExitLabel: string | null;
  windowSize: { width: number; height: number } | null;
  browserProfileDir: string;
  claudeConfigDir: string;
  createdAt: string;
  updatedAt: string;
};

export type ClashProxyGroup = {
  name: string;
  now: string | null;
  nodes: string[];
};

export type ClashProxiesResponse = {
  available: boolean;
  controller: string | null;
  groups: ClashProxyGroup[];
  reason?: string;
};

export type AccountProfilesState = {
  activeId: string;
  profiles: AccountProfile[];
  created?: AccountProfile;
  updated?: AccountProfile;
  active?: AccountProfile;
};

export type NegativeProbeStatus = 'blocked' | 'exposed' | 'unknown';

export type NegativeProbeItem = {
  id: string;
  status: NegativeProbeStatus;
  detail: string;
  ip?: string | null;
  error?: string | null;
  dnsDirectReachable?: boolean | null;
  stunDirectReachable?: boolean | null;
  ports?: string[];
  count?: number | null;
};

export type NegativeProbesReport = {
  checkedAt: string;
  probes: {
    ipv6DirectLeak: NegativeProbeItem;
    directDnsStunUdp: NegativeProbeItem;
    localProxyPortExposure: NegativeProbeItem;
  };
};

export type PostResetCheckResult = {
  collided: boolean;
  currentIp: string | null;
  previousIps: string[];
  recordedAt: string | null;
  warning: string | null;
};

export type ScrubRemovedItem = {
  kind: string;
  label: string;
  bytes: number;
};

export type MetadataScrubResult = {
  ok?: boolean;
  empty?: boolean;
  hasImage?: boolean;
  message?: string;
  format?: 'png' | 'jpeg' | 'pdf';
  originalBytes?: number;
  cleanedBytes?: number;
  bytesRemoved?: number;
  removed?: ScrubRemovedItem[];
  cleanBase64?: string;
};

export type ClipboardAutoScrubStatus = {
  supported: boolean;
  autoClipboard: boolean;
  keepIcc: boolean;
  active: boolean;
  scrubbedCount: number;
  bytesRemoved: number;
  lastScrubbedAt: string | null;
  lastRemoved: ScrubRemovedItem[];
  lastError: string | null;
};

export type GatewayAutoScrubStatus = {
  enabled: boolean;
  scannedCount: number;
  scrubbedCount: number;
  bytesRemoved: number;
  lastScrubbedAt: string | null;
  lastRemoved: ScrubRemovedItem[];
};

export type MetadataScrubStatusResponse = {
  clipboard: ClipboardAutoScrubStatus;
  gateway: GatewayAutoScrubStatus | null;
};

async function getHelperToken(): Promise<string> {
  const injectedToken = getRuntimeToken();
  if (injectedToken) return injectedToken;
  const { token } = await helperRequest('/session?tokenOnly=1');
  return token;
}

export async function exitPolicyRequest(): Promise<ExitPolicyConfig> {
  return helperRequest<ExitPolicyConfig>('/exit-policy');
}

export async function updateExitPolicyRequest(patch: {
  mode?: ExitPolicyConfig['mode'];
  autoCircuitBreak?: boolean;
  closeBrowserOnBreak?: boolean;
  clearAnchor?: boolean;
}): Promise<ExitPolicyConfig> {
  const token = await getHelperToken();
  return helperRequest<ExitPolicyConfig>('/exit-policy', token, patch);
}

export async function confirmExitAnchorRequest(exit?: Record<string, unknown>): Promise<ExitPolicyConfig> {
  const token = await getHelperToken();
  return helperRequest<ExitPolicyConfig>('/exit-policy', token, { action: 'confirm-anchor', ...(exit ? { exit } : {}) });
}

export async function accountProfilesRequest(): Promise<AccountProfilesState> {
  return helperRequest<AccountProfilesState>('/account-profiles');
}

export async function clashProxiesRequest(): Promise<ClashProxiesResponse> {
  return helperRequest<ClashProxiesResponse>('/clash-proxies');
}

export async function accountProfilesAction<T = AccountProfilesState>(payload: Record<string, unknown>): Promise<T> {
  const token = await getHelperToken();
  return helperRequest<T>('/account-profiles', token, payload);
}

export async function runNegativeProbesRequest(): Promise<NegativeProbesReport> {
  const token = await getHelperToken();
  return helperRequest<NegativeProbesReport>('/negative-probes', token, {});
}

export async function checkPostResetRequest(): Promise<PostResetCheckResult> {
  return helperRequest<PostResetCheckResult>('/post-reset/check');
}

export async function snapshotPostResetRequest(extraIps: string[] = []): Promise<{ recordedAt: string | null; ips: string[] }> {
  const token = await getHelperToken();
  return helperRequest('/post-reset/snapshot', token, { extraIps });
}

export async function rotatePostResetProfileRequest(): Promise<AccountProfilesState & { rotated: AccountProfile; windowSize: { width: number; height: number } }> {
  const token = await getHelperToken();
  return helperRequest('/post-reset/rotate-profile', token, {});
}

export async function scrubFileMetadataRequest(payload: { filename: string; dataBase64: string; keepIcc?: boolean }): Promise<MetadataScrubResult> {
  const token = await getHelperToken();
  return helperRequest<MetadataScrubResult>('/metadata-scrub/file', token, payload);
}

export async function scrubClipboardMetadataRequest(): Promise<MetadataScrubResult> {
  const token = await getHelperToken();
  return helperRequest<MetadataScrubResult>('/metadata-scrub/clipboard', token, {});
}

export async function metadataScrubStatusRequest(): Promise<MetadataScrubStatusResponse> {
  return helperRequest<MetadataScrubStatusResponse>('/metadata-scrub/status');
}

export async function updateMetadataScrubSettingsRequest(patch: {
  autoClipboard?: boolean;
  keepIcc?: boolean;
}): Promise<{ clipboard: ClipboardAutoScrubStatus }> {
  const token = await getHelperToken();
  return helperRequest<{ clipboard: ClipboardAutoScrubStatus }>('/metadata-scrub/settings', token, patch);
}
