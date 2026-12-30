export declare const DEFAULT_CLASH_TARGET_GROUP: string;

export declare const CLASH_OVERRIDE_DOMAINS: readonly string[];

export type ClashTargetGroupValidation =
  | { valid: true; targetGroup: string }
  | { valid: false; error: string };

export type ClashOverrideRulesResult = {
  targetGroup: string;
  hardenDns: boolean;
  domains: string[];
  quicRules: string[];
  routeRules: string[];
  rules: string[];
  yaml: string;
  script: string;
};

export function validateClashTargetGroup(
  value: unknown,
  options?: { locale?: string },
): ClashTargetGroupValidation;

export function normalizeClashTargetGroup(value: unknown): string;

export function buildClashOverrideRules(options?: {
  targetGroup?: unknown;
  hardenDns?: boolean;
}): ClashOverrideRulesResult;
