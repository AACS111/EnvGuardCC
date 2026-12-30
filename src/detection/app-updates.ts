import { gatewayHeaders, gatewayUrl } from './local-helper';

export type UpdateStrategy = 'core' | 'nsis' | 'portable' | 'macos-app' | 'manual';

export type AppUpdate = {
  currentVersion: string | null;
  platform: string;
  arch: string;
  checkedAt: string;
  status: 'available' | 'current' | 'pending' | 'unsupported' | 'no-release' | 'error';
  latestVersion?: string;
  releasesUrl: string | null;
  releaseUrl?: string;
  notes?: string;
  downloadUrl?: string;
  assetName?: string;
  installMode?: string;
  strategy?: UpdateStrategy;
  canAutoUpdate?: boolean;
  packageSize?: number;
  fullPackageSize?: number;
  sha256?: string;
  candidateUrls?: string[];
  signatureVerified?: boolean;
  signatureRequired?: boolean;
  signatureWarning?: string;
  error?: 'rate-limit' | 'invalid-release' | 'configuration' | 'network';
};

export type UpdatePhase =
  | 'idle'
  | 'downloading'
  | 'verifying'
  | 'extracting'
  | 'pausing_protection'
  | 'closing_claude'
  | 'restoring_config'
  | 'handing_off'
  | 'error'
  | 'cancelled';

export type UpdateOutcome = {
  status: 'updated' | 'rolled_back' | 'failed';
  mode?: string;
  fromVersion?: string;
  version?: string;
  failedVersion?: string;
  restoredVersion?: string;
  resumeProtection?: boolean;
  reason?: string;
  error?: string;
  at?: string;
};

export type DesktopUpdateStatus = {
  phase: UpdatePhase;
  busy: boolean;
  canCancel: boolean;
  installMode?: string;
  currentVersion?: string | null;
  targetVersion?: string | null;
  strategy?: UpdateStrategy | null;
  downloadedBytes: number;
  totalBytes: number;
  progress: number;
  speedBytesPerSec: number;
  stepMessage: string;
  error: string | null;
  wasProtected?: boolean;
  lastOutcome: UpdateOutcome | null;
};

type DesktopUpdaterBridge = {
  getUpdateStatus?: () => Promise<DesktopUpdateStatus>;
  startAppUpdate?: (options: { confirmed: boolean }) => Promise<DesktopUpdateStatus>;
  cancelAppUpdate?: () => Promise<{ cancelled: boolean; status?: DesktopUpdateStatus }>;
  dismissUpdateOutcome?: () => Promise<DesktopUpdateStatus>;
};

function desktopBridge(): DesktopUpdaterBridge | null {
  if (typeof window === 'undefined') return null;
  const candidate = (window as unknown as { envGuardDesktop?: DesktopUpdaterBridge }).envGuardDesktop;
  return candidate && typeof candidate.getUpdateStatus === 'function' ? candidate : null;
}

export function hasDesktopUpdater(): boolean {
  const bridge = desktopBridge();
  return Boolean(bridge?.startAppUpdate && bridge?.getUpdateStatus);
}

export async function readAppUpdate(force = false): Promise<AppUpdate> {
  const response = await fetch(`${gatewayUrl}/__checkcc/updates${force ? '?force=1' : ''}`, {
    headers: gatewayHeaders(),
    signal: AbortSignal.timeout(15000),
    cache: 'no-store',
  });
  if (!response.ok) throw new Error('更新检查服务暂不可用。');
  return response.json();
}

export async function readDesktopUpdateStatus(): Promise<DesktopUpdateStatus | null> {
  const bridge = desktopBridge();
  if (!bridge?.getUpdateStatus) return null;
  return bridge.getUpdateStatus();
}

export async function startDesktopAppUpdate(): Promise<DesktopUpdateStatus> {
  const bridge = desktopBridge();
  if (!bridge?.startAppUpdate) throw new Error('当前环境不支持应用内自动更新。');
  return bridge.startAppUpdate({ confirmed: true });
}

export async function cancelDesktopAppUpdate(): Promise<DesktopUpdateStatus | null> {
  const bridge = desktopBridge();
  if (!bridge?.cancelAppUpdate) return null;
  const res = await bridge.cancelAppUpdate();
  return res?.status ?? null;
}

export async function dismissDesktopUpdateOutcome(): Promise<DesktopUpdateStatus | null> {
  const bridge = desktopBridge();
  if (!bridge?.dismissUpdateOutcome) return null;
  return bridge.dismissUpdateOutcome();
}
