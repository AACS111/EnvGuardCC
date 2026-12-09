// EnvGuardCC 前端 Google OAuth 客户端与字段说明元数据。
// 与本机助手 (127.0.0.1:3001) 的 /google-oauth 接口通信，读取配置、发起同意授权、查看返回字段与退出登录。
import { getRuntimeToken, helperUrl } from "./local-helper";

export type GoogleOAuthConfig = {
  configured: boolean;
  source: "environment" | "local" | "none";
  clientId: string;
  hasClientSecret: boolean;
  clientSecretMasked: string;
  updatedAt: string | null;
  scopes: string[];
  revokeUrl: string;
};

export type GoogleOAuthFlow = {
  status: "idle" | "pending" | "exchanging" | "succeeded" | "cancelled" | "error";
  authUrl: string | null;
  redirectUri: string | null;
  startedAt: string | null;
  completedAt: string | null;
  error: string | null;
  opened: boolean;
};

export type GoogleAccountProfile = {
  sub: string;
  email: string;
  email_verified: boolean | null;
  name: string;
  given_name: string;
  family_name: string;
  picture: string;
  locale: string;
  hd: string;
};

export type GoogleOAuthInspection = {
  requestedScopes: string[];
  grantedScopes: string[];
  userinfo: Record<string, unknown>;
  idTokenHeader: Record<string, unknown> | null;
  idTokenClaims: Record<string, unknown> | null;
  tokenMeta: {
    token_type: string;
    expires_in: number | null;
    has_id_token: boolean;
    has_access_token: boolean;
    has_refresh_token: boolean;
  };
  viaProxy: {
    mode: string;
    source: string;
    address: string | null;
  };
  completedAt: string;
};

export type GoogleAccountRecord = {
  provider: "google";
  registeredAt: string;
  lastLoginAt: string;
  loginCount: number;
  profile: GoogleAccountProfile;
  inspection: GoogleOAuthInspection;
};

export type GoogleOAuthSnapshot = {
  config: GoogleOAuthConfig;
  flow: GoogleOAuthFlow;
  account: GoogleAccountRecord | null;
};

export type GoogleFieldMeta = {
  key: keyof GoogleAccountProfile;
  labelZh: string;
  labelEn: string;
  descriptionZh: string;
  descriptionEn: string;
};

export const GOOGLE_PROFILE_FIELDS: GoogleFieldMeta[] = [
  {
    key: "sub",
    labelZh: "Google 唯一账号 ID (sub)",
    labelEn: "Google unique user ID (sub)",
    descriptionZh: "跨登录稳定的唯一用户标识，用于绑定 EnvGuardCC / Claude 账号。",
    descriptionEn: "Stable unique identifier used to bind your Google account.",
  },
  {
    key: "email",
    labelZh: "邮箱地址 (email)",
    labelEn: "Email address (email)",
    descriptionZh: "Google 账号主邮箱地址。",
    descriptionEn: "Primary email address of your Google account.",
  },
  {
    key: "email_verified",
    labelZh: "邮箱验证状态 (email_verified)",
    labelEn: "Email verified (email_verified)",
    descriptionZh: "Google 是否已验证该邮箱归属。",
    descriptionEn: "Whether Google has verified ownership of this email address.",
  },
  {
    key: "name",
    labelZh: "显示姓名 (name)",
    labelEn: "Display name (name)",
    descriptionZh: "Google 个人资料中的完整姓名。",
    descriptionEn: "Full name from your Google profile.",
  },
  {
    key: "given_name",
    labelZh: "名字 (given_name)",
    labelEn: "Given name (given_name)",
    descriptionZh: "Google 个人资料中的名。",
    descriptionEn: "First / given name from your Google profile.",
  },
  {
    key: "family_name",
    labelZh: "姓氏 (family_name)",
    labelEn: "Family name (family_name)",
    descriptionZh: "Google 个人资料中的姓。",
    descriptionEn: "Last / family name from your Google profile.",
  },
  {
    key: "picture",
    labelZh: "头像链接 (picture)",
    labelEn: "Profile picture URL (picture)",
    descriptionZh: "公开可访问的 Google 头像地址。",
    descriptionEn: "URL of your Google profile avatar.",
  },
  {
    key: "locale",
    labelZh: "语言偏好 (locale)",
    labelEn: "Preferred locale (locale)",
    descriptionZh: "Google 账号界面语言（并非所有账号都会返回）。",
    descriptionEn: "Account language preference (not always returned by Google).",
  },
  {
    key: "hd",
    labelZh: "组织域名 (hd)",
    labelEn: "Hosted domain (hd)",
    descriptionZh: "仅 Google Workspace 企业/学校账号会返回所属域名。",
    descriptionEn: "Returned only for Google Workspace organization/school accounts.",
  },
];

export const GOOGLE_NOT_REQUESTED_ITEMS: Array<{ zh: string; en: string }> = [
  { zh: "Google 账号密码与两步验证密钥", en: "Google password and 2FA secrets" },
  { zh: "Gmail 邮件正文、主题与收件箱", en: "Gmail messages, subjects, and inbox" },
  { zh: "Google Drive 网盘文件与共享文档", en: "Google Drive files and shared docs" },
  { zh: "Google 日历日程与通讯录联系人", en: "Google Calendar events and contacts" },
  { zh: "手机号、支付方式与定位历史", en: "Phone number, billing methods, and location history" },
];

async function helperToken(): Promise<string> {
  const injected = getRuntimeToken();
  if (injected) return injected;
  const response = await fetch(`${helperUrl}/session?tokenOnly=1`, {
    headers: { "X-CheckCC-Client": "repair-ui" },
    signal: AbortSignal.timeout(5000),
    cache: "no-store",
  });
  const data = await response.json();
  if (!response.ok || typeof data?.token !== "string") {
    throw new Error(data?.error ?? `HTTP ${response.status}`);
  }
  return data.token;
}

async function googleOAuthRequest(path: string, body?: object): Promise<GoogleOAuthSnapshot> {
  const token = await helperToken();
  const response = await fetch(`${helperUrl}${path}`, {
    method: body ? "POST" : "GET",
    headers: {
      "X-CheckCC-Client": "repair-ui",
      "X-CheckCC-Token": token,
      ...(body ? { "Content-Type": "application/json" } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(15000),
    cache: "no-store",
  });
  const data = await response.json();
  if (!response.ok) throw new Error(data?.error ?? `HTTP ${response.status}`);
  return data as GoogleOAuthSnapshot;
}

export function readGoogleOAuth(): Promise<GoogleOAuthSnapshot> {
  return googleOAuthRequest("/google-oauth");
}

export function saveGoogleOAuthConfig(payload: { clientId: string; clientSecret?: string; clearSecret?: boolean }): Promise<GoogleOAuthSnapshot> {
  return googleOAuthRequest("/google-oauth/config", payload);
}

export function clearGoogleOAuthConfig(): Promise<GoogleOAuthSnapshot> {
  return googleOAuthRequest("/google-oauth/config", { action: "clear" });
}

export function startGoogleOAuth(options?: { open?: boolean }): Promise<GoogleOAuthSnapshot> {
  return googleOAuthRequest("/google-oauth/start", { open: options?.open !== false });
}

export function cancelGoogleOAuth(): Promise<GoogleOAuthSnapshot> {
  return googleOAuthRequest("/google-oauth/cancel", {});
}

export function logoutGoogleOAuth(): Promise<GoogleOAuthSnapshot> {
  return googleOAuthRequest("/google-oauth/logout", {});
}
