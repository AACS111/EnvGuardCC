export type ExitAnchorMode = "any" | "country" | "region" | "city" | "static";

export interface ExitAnchor {
  ip: string | null;
  countryCode: string | null;
  region: string | null;
  city: string | null;
  org: string | null;
  boundAt: string;
}

export interface ExitCircuitBreakState {
  active: boolean;
  triggeredAt: string;
  violation: string;
  reason: string;
  observedExit: ExitAnchor | null;
}

export interface ExitPolicyConfig {
  mode: ExitAnchorMode;
  autoCircuitBreak: boolean;
  closeBrowserOnBreak: boolean;
  anchor: ExitAnchor | null;
  circuitBreak: ExitCircuitBreakState | null;
}

export interface ExitPolicyEvaluation {
  allowed: boolean;
  violation: string | null;
  severity: "critical" | null;
  reason: string | null;
  matchedCidr: string | null;
  anchor: ExitAnchor | null;
  current: ExitAnchor | null;
  needsAnchorBind: boolean;
}

export declare const EXIT_ANCHOR_MODES: readonly ExitAnchorMode[];
export declare const CN_IPV4_CIDRS: readonly string[];
export declare function ipv4ToInt(rawIp: string): number | null;
export declare function matchMainlandChinaIpv4(rawIp: string): string | null;
export declare function isMainlandChinaIpv4(rawIp: string): boolean;
export declare function isMainlandChinaExit(exit: { ip?: string | null; countryCode?: string | null } | null | undefined): boolean;
export declare function createAnchorFromExit(exit: Record<string, unknown> | null | undefined, boundAt?: string): ExitAnchor | null;
export declare function defaultExitPolicy(): ExitPolicyConfig;
export declare function normalizeExitPolicy(input: unknown): ExitPolicyConfig;
export declare function bindAnchorIfEmpty(policy: ExitPolicyConfig, exit: Record<string, unknown> | null | undefined): ExitPolicyConfig;
export declare function evaluateExitPolicy(policy: ExitPolicyConfig, exit: Record<string, unknown> | null | undefined): ExitPolicyEvaluation;
