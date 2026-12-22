import { getRuntimeToken, helperRequest, helperUrl } from './local-helper';

export type HostsHealth = {
  path: string;
  exists: boolean | null;
  hasGuardBlock: boolean | null;
  guardBlockCount?: number;
  hasDuplicateBlock?: boolean;
  hasResidualBlock: boolean;
  readOnly: boolean | null;
  readError?: string | null;
  lockReason: 'readonly' | 'security_software' | 'permission' | 'read_denied' | 'read_failed' | null;
  errorCode: string | null;
};
export type ProtectionTarget = { ip: string; countryCode: string; countryName: string; city: string | null; timezone: string | null; windowsTimezone: string | null; language: string; locale: string };
export type ProtectionReport = {
  phase: 'idle' | 'starting' | 'active' | 'partial' | 'restart_required' | 'stopping' | 'restore_failed';
  enabled: boolean; target: ProtectionTarget | null; issues: string[];
  /** 当前系统时区（由本机助手读取），用于和 target.timezone 对照。 */
  systemTimezone?: string | null;
  systemTimezoneError?: string | null;
  systemTimezonePending?: boolean;
  tun?: { state: 'checking' | 'ready' | 'missing' | 'error'; error?: string | null; guardError?: string | null; guardErrorCode?: string | null; guardPending?: boolean; guardArmed?: boolean; sleepSuspended?: boolean };
  hostsHealth?: HostsHealth | null;
  unmanagedClaudeDesktop?: { detected: boolean; hasZhCnLang?: boolean; count?: number; pids?: number[]; message?: string | null } | null;
  desiredEnabled?: boolean;
  /** 保护关闭时的 Claude 阻断：active 表示已生效，error 表示未能建立及原因。 */
  history: { at: string; message: string }[]; lastTestAt: string | null; nextTestAt: string | null;
  runId: string | null; score: number | null; alarm: boolean; monitoring: boolean;
  verificationScore?: number; scoreReference?: number | null; scoreDropPercent?: number;
  intervalMs: number;
  testing?: boolean; testState?: string; testError?: string | null;
};

export async function protectionRequest(action?: string, data: object = {}, signal?: AbortSignal): Promise<ProtectionReport> {
  const injectedToken = getRuntimeToken();
  const token = action ? (injectedToken ?? (await helperRequest('/session?tokenOnly=1')).token) : injectedToken;
  const controller = new AbortController();
  const abort = () => controller.abort(signal?.reason);
  signal?.addEventListener('abort', abort, { once: true });
  if (signal?.aborted) abort();
  const timer = setTimeout(() => controller.abort(new DOMException('保护操作超时，请重试。', 'TimeoutError')), ['start', 'restart', 'stop', 'test', 'resume'].includes(action ?? '') ? 180000 : action === 'enable-tun' ? 25000 : 5000);
  try {
    const response = await fetch(`${helperUrl}/protection`, {
      method: action ? 'POST' : 'GET',
      headers: { 'X-CheckCC-Client': 'repair-ui', ...(token ? { 'X-CheckCC-Token': token } : {}), ...(action ? { 'Content-Type': 'application/json' } : {}) },
      body: action ? JSON.stringify({ action, ...data }) : undefined,
      signal: controller.signal, cache: 'no-store',
    });
    const result = await response.json().catch(() => null);
    if (!response.ok) {
      const errorMessage = result && typeof result === 'object' && 'error' in result && typeof result.error === 'string'
        ? result.error
        : null;
      throw new Error(errorMessage ?? `HTTP ${response.status}`);
    }
    if (!result || typeof result !== 'object') {
      throw new Error('本机服务返回了无效的响应格式。');
    }
    return result as ProtectionReport;
  } finally { clearTimeout(timer); signal?.removeEventListener('abort', abort); }
}

export async function repairLocalGuardHosts(): Promise<{ ok: boolean; report?: ProtectionReport }> {
  const injectedToken = getRuntimeToken();
  const token = injectedToken ?? (await helperRequest('/session?tokenOnly=1')).token;
  return helperRequest<{ ok: boolean; report?: ProtectionReport }>('/local-guard', token, { action: 'repair-hosts' });
}

export async function repairLocalGuardService(): Promise<Record<string, unknown>> {
  const injectedToken = getRuntimeToken();
  const token = injectedToken ?? (await helperRequest('/session?tokenOnly=1')).token;
  return helperRequest<Record<string, unknown>>('/local-guard/service', token, {});
}
