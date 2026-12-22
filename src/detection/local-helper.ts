// EnvGuardCC 的本机助手客户端，用于连接仅监听回环地址的 check-cc 修复服务并读写系统时区。
const runtimePorts = typeof window === "undefined" ? undefined : (window as Window & { __CHECKCC_PORTS__?: { helper: number; gateway: number } }).__CHECKCC_PORTS__;
export const helperUrl = `http://127.0.0.1:${runtimePorts?.helper ?? 3001}`;

export type HelperCapabilities = { timezoneRead: boolean; timezoneWrite: boolean; timezoneFormat: "iana" | "windows"; timezoneAuthorization: boolean; browserLaunch: boolean; desktopLaunch: boolean; desktopMode: "standard" | "managed"; desktopScripts: boolean; desktopReason: string };
export type HelperSession = { capabilities?: HelperCapabilities; token: string; timezone: string; canRestore: boolean; platform: string; profile?: unknown };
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
  let response: Response;
  try {
    response = await fetch(`${helperUrl}${path}`, {
      method: body ? "POST" : "GET",
      headers: {
        "X-CheckCC-Client": "repair-ui",
        ...(effectiveToken ? { "X-CheckCC-Token": effectiveToken } : {}),
        ...(body ? { "Content-Type": "application/json", "X-CheckCC-Token": effectiveToken ?? "" } : {}),
      },
      body: body ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(body ? (path === "/local-guard/service" ? 180000 : path.startsWith("/timezone") ? 120000 : 45000) : 8000),
      cache: "no-store",
    });
  } catch (error) {
    if (error instanceof DOMException && (error.name === "TimeoutError" || /signal timed out/i.test(error.message))) {
      throw new Error("请求本机服务超时，请稍后重试。");
    }
    throw error;
  }
  const result = await response.json().catch(() => null);
  if (!response.ok) {
    const errorMessage = result && typeof result === "object" && "error" in result && typeof result.error === "string"
      ? result.error
      : null;
    throw new Error(errorMessage ?? `HTTP ${response.status}`);
  }
  if (result === null || typeof result !== "object") {
    throw new Error("本机服务返回了无效的响应格式。");
  }
  return result as T;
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
