import { helperRequest } from './local-helper';

export type ProxySettings =
  | { mode: 'auto' }
  | { mode: 'custom'; address: string; hasAuth?: boolean };

export type ExitSample = {
  primary: { ip: string; countryCode: string; city?: string; asn?: string; org?: string; elapsedMs?: number };
  checkedAt: string;
  consistentCountry: boolean | null;
};

export type ExternalProxyReport = {
  settings: ProxySettings;
  state: 'configured' | 'system-route' | 'unavailable';
  source: string;
  address: string | null;
  detail?: string;
  exit: ExitSample | null;
  exitError?: string | null;
  directExit?: ExitSample | null;
  directExitError?: string | null;
  history: { samples: number; changes: number; windowHours: number };
};

type ProxyAction =
  | { action: 'probe' }
  | { action: 'save'; settings: { mode: 'auto' } | { mode: 'custom'; address: string } };

const defaultPorts: Record<string, string> = { 'http:': '80', 'https:': '443', 'socks5:': '1080' };

export function proxyPort(address: string | null): string | null {
  if (!address) return null;
  try {
    const url = new URL(address);
    return url.port || defaultPorts[url.protocol] || null;
  } catch { return null; }
}

export async function proxyRequest<T = ExternalProxyReport>(body?: ProxyAction): Promise<T> {
  if (!body) return helperRequest<T>('/proxy');
  const { token } = await helperRequest('/session?tokenOnly=1');
  return helperRequest<T>('/proxy', token, body);
}
