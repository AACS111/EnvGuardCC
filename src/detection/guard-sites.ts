import { helperRequest } from './local-helper';

export type GuardSitePreset = {
  id: string;
  locked: boolean;
  name: { zh: string; en: string };
  description: { zh: string; en: string };
  suffixes: string[];
};

export type GuardSitesState = {
  presets: string[];
  customDomains: string[];
  lockOnExit: boolean;
  blockIpv6?: boolean;
  blockStunDnsUdp?: boolean;
  allowDesktopDebug?: boolean;
  availablePresets: GuardSitePreset[];
};

export async function guardSitesRequest(body?: {
  presets?: string[];
  customDomains?: string[];
  lockOnExit?: boolean;
  blockIpv6?: boolean;
  blockStunDnsUdp?: boolean;
  allowDesktopDebug?: boolean;
}): Promise<GuardSitesState> {
  if (!body) return helperRequest<GuardSitesState>('/guard-sites');
  const { token } = await helperRequest('/session?tokenOnly=1');
  return helperRequest<GuardSitesState>('/guard-sites', token, body);
}
