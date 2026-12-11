// EnvGuardCC 的本机助手客户端，用于连接仅监听回环地址的 check-cc 修复服务并读写系统时区。
const runtimePorts = typeof window === "undefined" ? undefined : (window as Window & { __CHECKCC_PORTS__?: { helper: number; gateway: number } }).__CHECKCC_PORTS__;
export const helperUrl = `http://127.0.0.1:${runtimePorts?.helper ?? 3001}`;

export type HelperCapabilities = { timezoneRead: boolean; timezoneWrite: boolean; timezoneFormat: "iana" | "windows"; timezoneAuthorization: boolean; browserLaunch: boolean; desktopLaunch: boolean; desktopMode: "standard" | "managed"; desktopScripts: boolean; desktopReason: string };
export type HelperSession = { capabilities?: HelperCapabilities; token: string; timezone: string; canRestore: boolean; platform: string; profile?: unknown };
export type GuardServiceStatus = {
  supported: boolean;
  state: "ready" | "notInstalled" | "updateRequired" | "unavailable" | "unsupported";
  installedVersion: string | null;
  currentVersion: string | null;
  bundleMatches: boolean;
  serviceRunning: boolean;
  detail: string;
};
export const gatewayUrl = `http://127.0.0.1:${runtimePorts?.gateway ?? 3010}`;

export function getRuntimeToken(): string | undefined {
  if (typeof window === "undefined") return undefined;
  const token = (window as Window & { __CHECKCC_TOKEN__?: string }).__CHECKCC_TOKEN__;
  return typeof token === "string" && token.length > 0 ? token : undefined;
}

export function gatewayHeaders(extra?: Record<string, string>): Record<string, string> {
  const token = getRuntimeToken();
  return {
    "X-CheckCC-Client": "gateway-ui",
    ...(token ? { "X-CheckCC-Token": token } : {}),
    ...(extra ?? {}),
  };
}

export async function helperRequest<T = HelperSession>(path: string, token?: string, body?: object): Promise<T> {
  const effectiveToken = token ?? getRuntimeToken();
  const response = await fetch(`${helperUrl}${path}`, {
    method: body ? "POST" : "GET",
    headers: {
      "X-CheckCC-Client": "repair-ui",
      ...(effectiveToken ? { "X-CheckCC-Token": effectiveToken } : {}),
      ...(body ? { "Content-Type": "application/json", "X-CheckCC-Token": effectiveToken ?? "" } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(body ? (path.startsWith("/timezone") || path === "/guard-service" ? 120000 : 45000) : 8000),
    cache: "no-store",
  });
  const result = await response.json();
  if (!response.ok) throw new Error(result.error ?? `HTTP ${response.status}`);
  return result;
}

export async function guardServiceStatusRequest(): Promise<GuardServiceStatus> {
  return helperRequest<GuardServiceStatus>("/guard-service");
}

export async function guardServiceActionRequest(action: "install" | "uninstall"): Promise<GuardServiceStatus> {
  const token = getRuntimeToken() ?? (await helperRequest("/session?tokenOnly=1")).token;
  return helperRequest<GuardServiceStatus>("/guard-service", token, { action });
}

export function browserSettingsAddress() {
  const ua = navigator.userAgent;
  if (/Edg\//.test(ua)) return "edge://settings/languages";
  if (/Firefox\//.test(ua)) return "about:preferences#general";
  return "chrome://settings/languages";
}

export async function copyText(value: string) {
  try {
    await navigator.clipboard.writeText(value);
    return true;
  } catch {
    return false;
  }
}
