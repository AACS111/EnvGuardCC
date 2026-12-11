// EnvGuardCC 本机 Google OAuth 2.0 / OIDC 服务：
// 模拟 Claude "Continue with Google"（openid email profile）同意授权流程，
// 作为本机 EnvGuardCC 账号登录/注册，并完整展示 Google 返回的身份与协议字段。
// 遵循开源原则：不硬编码任何私有凭据，凭据来自环境变量或用户本机配置。
import http from "node:http";
import { createHash, randomBytes } from "node:crypto";
import { mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import { spawn } from "node:child_process";
import { proxyRequest, selectedProxy } from "./gateway-proxy.mjs";

export const GOOGLE_AUTH_ENDPOINT = "https://accounts.google.com/o/oauth2/v2/auth";
export const GOOGLE_TOKEN_ENDPOINT = "https://oauth2.googleapis.com/token";
export const GOOGLE_USERINFO_ENDPOINT = "https://openidconnect.googleapis.com/v1/userinfo";
export const GOOGLE_REVOKE_CONNECTIONS_URL = "https://myaccount.google.com/connections";
export const CLAUDE_LIKE_SCOPES = ["openid", "email", "profile"];
const FLOW_TIMEOUT_MS = 5 * 60 * 1000;

function base64UrlEncode(buffer) {
  return Buffer.from(buffer).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function base64UrlDecodeJson(segment) {
  if (typeof segment !== "string" || !segment) return null;
  const padded = segment.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (segment.length % 4)) % 4);
  return JSON.parse(Buffer.from(padded, "base64").toString("utf8"));
}

export function decodeJwtUnverified(token) {
  if (typeof token !== "string") return { header: null, payload: null };
  const parts = token.split(".");
  if (parts.length !== 3) return { header: null, payload: null };
  try {
    return {
      header: base64UrlDecodeJson(parts[0]),
      payload: base64UrlDecodeJson(parts[1]),
    };
  } catch {
    return { header: null, payload: null };
  }
}

export function maskSecret(value) {
  if (typeof value !== "string" || !value) return "";
  if (value.length <= 6) return "••••••";
  return `${value.slice(0, 3)}••••••${value.slice(-3)}`;
}

export function normalizeClientId(value) {
  return typeof value === "string" ? value.trim() : "";
}

export function normalizeClientSecret(value) {
  return typeof value === "string" ? value.trim() : "";
}

function validClientId(value) {
  return typeof value === "string" && value.length >= 12 && value.length <= 256 && !/\s/.test(value);
}

function escapeHtml(text) {
  return String(text ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function callbackHtml({ ok, title, detail }) {
  const accent = ok ? "#315f42" : "#a12f2f";
  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>${escapeHtml(title)} · EnvGuardCC</title>
<style>
  body { margin: 0; min-height: 100vh; display: grid; place-items: center; background: #f2f0ec; color: #302f2c; font-family: "Segoe UI", "Microsoft YaHei", "PingFang SC", system-ui, sans-serif; }
  main { max-width: 460px; margin: 24px; padding: 24px 28px; border: 1px solid #e2ded8; border-radius: 12px; background: #fffefa; box-shadow: 0 4px 16px rgba(48, 47, 44, .06); }
  h1 { margin: 0 0 8px; font-size: 20px; color: ${accent}; }
  p { margin: 0; font-size: 14px; line-height: 1.6; color: #716e68; }
</style>
</head>
<body>
  <main>
    <h1>${escapeHtml(title)}</h1>
    <p>${escapeHtml(detail)}</p>
  </main>
</body>
</html>`;
}

export function openExternalUrl(url, { platform = process.platform, run = spawn } = {}) {
  try {
    let child;
    if (platform === "win32") {
      child = run("rundll32.exe", ["url.dll,FileProtocolHandler", url], { detached: true, stdio: "ignore", windowsHide: true });
    } else if (platform === "darwin") {
      child = run("open", [url], { detached: true, stdio: "ignore" });
    } else {
      child = run("xdg-open", [url], { detached: true, stdio: "ignore" });
    }
    child?.on?.("error", () => {});
    child?.unref?.();
    return true;
  } catch {
    return false;
  }
}

function defaultProxyFor(getLocalProxy) {
  const localProxy = typeof getLocalProxy === "function" ? getLocalProxy() : null;
  if (localProxy && typeof localProxy === "string") {
    try {
      return { url: new URL(localProxy), source: "netcore" };
    } catch { /* ignore invalid proxy string */ }
  }
  try {
    return selectedProxy();
  } catch {
    return null;
  }
}

function httpJsonRequest(urlString, { method = "GET", headers = {}, body = null, timeoutMs = 15000, proxy = undefined } = {}) {
  return new Promise((resolve, reject) => {
    const url = new URL(urlString);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(new Error("请求 Google 接口超时。")), timeoutMs);
    const req = proxyRequest(url, { method, headers, signal: controller.signal }, (res) => {
      const chunks = [];
      res.on("data", (chunk) => chunks.push(chunk));
      res.on("end", () => {
        clearTimeout(timer);
        const raw = Buffer.concat(chunks).toString("utf8");
        let parsed = null;
        try { parsed = raw ? JSON.parse(raw) : null; } catch { /* non-json body */ }
        resolve({ status: res.statusCode ?? 0, data: parsed, raw });
      });
      res.on("error", (error) => { clearTimeout(timer); reject(error); });
    }, proxy);
    req.on("error", (error) => { clearTimeout(timer); reject(error); });
    if (body) req.write(body);
    req.end();
  });
}

async function readJsonFile(filePath) {
  try {
    const content = await readFile(filePath, "utf8");
    const parsed = JSON.parse(content);
    return parsed && typeof parsed === "object" ? parsed : null;
  } catch (error) {
    if (error.code === "ENOENT") return null;
    throw error;
  }
}

async function writeJsonFile(filePath, value) {
  await mkdir(path.dirname(filePath), { recursive: true });
  const tmp = `${filePath}.${randomBytes(6).toString("hex")}.tmp`;
  try {
    await writeFile(tmp, JSON.stringify(value, null, 2), { mode: 0o600 });
    await rename(tmp, filePath);
  } finally {
    await rm(tmp, { force: true }).catch(() => {});
  }
}

export function createGoogleOAuthService({
  stateDir,
  env = process.env,
  getLocalProxy = null,
  endpoints = {},
  openBrowser = openExternalUrl,
  requestJson = httpJsonRequest,
  timeoutMs = FLOW_TIMEOUT_MS,
} = {}) {
  const configFile = path.join(stateDir, "google-oauth-config.json");
  const accountFile = path.join(stateDir, "google-account.json");
  const authEndpoint = endpoints.auth || GOOGLE_AUTH_ENDPOINT;
  const tokenEndpoint = endpoints.token || GOOGLE_TOKEN_ENDPOINT;
  const userinfoEndpoint = endpoints.userinfo || GOOGLE_USERINFO_ENDPOINT;

  let activeFlow = null; // { id, state, nonce, verifier, redirectUri, authUrl, startedAt, server, timer, status, error, opened }
  let lastFlowSummary = { status: "idle", authUrl: null, redirectUri: null, startedAt: null, completedAt: null, error: null, opened: false };
  let accountQueue = Promise.resolve();
  const serializeAccount = (task) => {
    const next = accountQueue.then(task, task);
    accountQueue = next.catch(() => {});
    return next;
  };

  async function resolveCredentials() {
    const envId = normalizeClientId(env.CHECKCC_GOOGLE_OAUTH_CLIENT_ID);
    const envSecret = normalizeClientSecret(env.CHECKCC_GOOGLE_OAUTH_CLIENT_SECRET);
    if (envId) {
      return {
        source: "environment",
        clientId: envId,
        clientSecret: envSecret,
      };
    }
    const stored = await readJsonFile(configFile);
    if (stored && validClientId(stored.clientId)) {
      return {
        source: "local",
        clientId: normalizeClientId(stored.clientId),
        clientSecret: normalizeClientSecret(stored.clientSecret),
        updatedAt: typeof stored.updatedAt === "string" ? stored.updatedAt : null,
      };
    }
    return { source: "none", clientId: "", clientSecret: "", updatedAt: null };
  }

  async function getPublicConfig() {
    const creds = await resolveCredentials();
    return {
      configured: Boolean(creds.clientId),
      source: creds.source,
      clientId: creds.clientId,
      hasClientSecret: Boolean(creds.clientSecret),
      clientSecretMasked: maskSecret(creds.clientSecret),
      updatedAt: creds.updatedAt ?? null,
      scopes: [...CLAUDE_LIKE_SCOPES],
      revokeUrl: GOOGLE_REVOKE_CONNECTIONS_URL,
    };
  }

  async function saveConfig({ clientId, clientSecret, clearSecret = false } = {}) {
    const normalizedId = normalizeClientId(clientId);
    if (!validClientId(normalizedId)) {
      throw new Error("请输入有效的 Google OAuth Client ID（通常以 .apps.googleusercontent.com 结尾）。");
    }
    const existing = await readJsonFile(configFile).catch((error) => {
      if (error instanceof SyntaxError) return null;
      throw error;
    });
    const nextSecret = clearSecret
      ? ""
      : (typeof clientSecret === "string" && clientSecret.trim() ? clientSecret.trim() : normalizeClientSecret(existing?.clientSecret));
    await writeJsonFile(configFile, {
      clientId: normalizedId,
      clientSecret: nextSecret,
      updatedAt: new Date().toISOString(),
    });
    return snapshot();
  }

  async function clearConfig() {
    await rm(configFile, { force: true });
    return snapshot();
  }

  async function readAccount() {
    return readJsonFile(accountFile);
  }

  async function closeActiveServer({ force = true, flowId = null } = {}) {
    const flow = activeFlow;
    if (!flow) return;
    if (flowId && flow.id !== flowId) return;
    activeFlow = null;
    if (flow.timer) clearTimeout(flow.timer);
    if (flow.server?.listening) {
      if (force) flow.server.closeAllConnections?.();
      await new Promise((resolve) => flow.server.close(() => resolve()));
    }
  }

  async function cancelFlow(reason = "已取消本次 Google 授权。") {
    const hadActive = Boolean(activeFlow);
    await closeActiveServer();
    if (hadActive || lastFlowSummary.status === "pending") {
      lastFlowSummary = {
        ...lastFlowSummary,
        status: "cancelled",
        error: reason,
        completedAt: new Date().toISOString(),
      };
    }
    return snapshot();
  }

  async function logout() {
    await closeActiveServer();
    await serializeAccount(() => rm(accountFile, { force: true }));
    lastFlowSummary = { status: "idle", authUrl: null, redirectUri: null, startedAt: null, completedAt: null, error: null, opened: false };
    return snapshot();
  }

  async function exchangeCodeAndPersist(flow, code) {
    const creds = await resolveCredentials();
    if (!creds.clientId) throw new Error("Google OAuth Client ID 未配置。");
    const proxy = defaultProxyFor(getLocalProxy);
    const form = new URLSearchParams({
      code,
      client_id: creds.clientId,
      redirect_uri: flow.redirectUri,
      grant_type: "authorization_code",
      code_verifier: flow.verifier,
    });
    if (creds.clientSecret) form.set("client_secret", creds.clientSecret);

    const tokenRes = await requestJson(tokenEndpoint, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
      body: form.toString(),
      proxy,
    });
    if (tokenRes.status < 200 || tokenRes.status >= 300 || !tokenRes.data?.access_token) {
      const desc = tokenRes.data?.error_description || tokenRes.data?.error || `HTTP ${tokenRes.status}`;
      throw new Error(`向 Google 交换令牌失败：${desc}`);
    }

    const tokenData = tokenRes.data;
    const userinfoRes = await requestJson(userinfoEndpoint, {
      method: "GET",
      headers: { Authorization: `Bearer ${tokenData.access_token}`, Accept: "application/json" },
      proxy,
    });
    if (userinfoRes.status < 200 || userinfoRes.status >= 300 || !userinfoRes.data || typeof userinfoRes.data !== "object") {
      const desc = userinfoRes.data?.error_description || userinfoRes.data?.error || `HTTP ${userinfoRes.status}`;
      throw new Error(`读取 Google UserInfo 失败：${desc}`);
    }

    const userinfo = userinfoRes.data;
    const userinfoSub = typeof userinfo.sub === "string" ? userinfo.sub.trim() : "";
    if (!userinfoSub) {
      throw new Error("Google UserInfo 缺少有效的用户标识（sub），已拒绝本次登录。");
    }
    const decodedIdToken = decodeJwtUnverified(tokenData.id_token);
    const claims = decodedIdToken.payload && typeof decodedIdToken.payload === "object" ? decodedIdToken.payload : null;
    if (tokenData.id_token) {
      if (!claims || claims.nonce !== flow.nonce) {
        throw new Error("Google 返回的 id_token 缺少有效 nonce 或校验不一致，已拒绝本次登录。");
      }
      const validAud = claims.aud === creds.clientId || (Array.isArray(claims.aud) && claims.aud.includes(creds.clientId));
      if (!validAud) {
        throw new Error("Google 返回的 id_token aud 与当前 Client ID 不一致，已拒绝本次登录。");
      }
      if (claims.sub !== userinfoSub) {
        throw new Error("Google UserInfo 与 id_token 的用户标识（sub）不一致，已拒绝本次登录。");
      }
    }

    return serializeAccount(async () => {
      if (activeFlow?.id !== flow.id) {
        throw new Error("本次 Google 授权流程已取消或被新流程取代。");
      }
      const now = new Date().toISOString();
      const existing = await readAccount();
      const sub = userinfoSub;
      const sameAccount = Boolean(existing?.profile?.sub && sub && existing.profile.sub === sub);
      const grantedScopes = typeof tokenData.scope === "string"
        ? tokenData.scope.split(/\s+/).filter(Boolean)
        : [...CLAUDE_LIKE_SCOPES];

      const accountRecord = {
        provider: "google",
        registeredAt: sameAccount && existing.registeredAt ? existing.registeredAt : now,
        lastLoginAt: now,
        loginCount: sameAccount && Number.isInteger(existing.loginCount) ? existing.loginCount + 1 : 1,
        profile: {
          sub,
          email: typeof userinfo.email === "string" ? userinfo.email : (typeof claims?.email === "string" ? claims.email : ""),
          email_verified: typeof userinfo.email_verified === "boolean" ? userinfo.email_verified : (typeof claims?.email_verified === "boolean" ? claims.email_verified : null),
          name: typeof userinfo.name === "string" ? userinfo.name : (typeof claims?.name === "string" ? claims.name : ""),
          given_name: typeof userinfo.given_name === "string" ? userinfo.given_name : (typeof claims?.given_name === "string" ? claims.given_name : ""),
          family_name: typeof userinfo.family_name === "string" ? userinfo.family_name : (typeof claims?.family_name === "string" ? claims.family_name : ""),
          picture: typeof userinfo.picture === "string" ? userinfo.picture : (typeof claims?.picture === "string" ? claims.picture : ""),
          locale: typeof userinfo.locale === "string" ? userinfo.locale : (typeof claims?.locale === "string" ? claims.locale : ""),
          hd: typeof userinfo.hd === "string" ? userinfo.hd : (typeof claims?.hd === "string" ? claims.hd : ""),
        },
        inspection: {
          requestedScopes: [...CLAUDE_LIKE_SCOPES],
          grantedScopes,
          userinfo,
          idTokenHeader: decodedIdToken.header,
          idTokenClaims: claims,
          tokenMeta: {
            token_type: typeof tokenData.token_type === "string" ? tokenData.token_type : "Bearer",
            expires_in: Number.isFinite(tokenData.expires_in) ? tokenData.expires_in : null,
            has_id_token: Boolean(tokenData.id_token),
            has_access_token: Boolean(tokenData.access_token),
            has_refresh_token: Boolean(tokenData.refresh_token),
          },
          viaProxy: proxy ? { mode: "http-connect", source: proxy.source, address: proxy.url.origin } : { mode: "direct", source: "direct", address: null },
          completedAt: now,
        },
      };
      await writeJsonFile(accountFile, accountRecord);
      return accountRecord;
    });
  }

  async function startFlow({ open = true } = {}) {
    const creds = await resolveCredentials();
    if (!creds.clientId) {
      throw new Error("请先配置 Google OAuth Client ID，再启动 Google 同意授权。");
    }
    await closeActiveServer();

    const state = base64UrlEncode(randomBytes(24));
    const nonce = base64UrlEncode(randomBytes(24));
    const verifier = base64UrlEncode(randomBytes(32));
    const challenge = base64UrlEncode(createHash("sha256").update(verifier).digest());

    const flow = {
      id: randomBytes(8).toString("hex"),
      state,
      nonce,
      verifier,
      redirectUri: "",
      authUrl: "",
      startedAt: new Date().toISOString(),
      server: null,
      timer: null,
      opened: false,
      handled: false,
    };

    const callbackServer = http.createServer(async (req, res) => {
      const sendHtml = (status, html, closeAfter = false) => {
        if (closeAfter) {
          res.once("finish", () => { void closeActiveServer({ force: false, flowId: flow.id }); });
        }
        res.writeHead(status, {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-store",
          ...(closeAfter ? { Connection: "close" } : {}),
        });
        res.end(html);
      };
      try {
        const reqUrl = new URL(req.url || "/", flow.redirectUri || "http://127.0.0.1");
        if (req.method !== "GET" || reqUrl.pathname !== "/oauth/google/callback") {
          return sendHtml(404, callbackHtml({ ok: false, title: "无效回调路径", detail: "请返回 EnvGuardCC 重新发起授权。" }));
        }
        if (flow.handled || activeFlow?.id !== flow.id) {
          return sendHtml(409, callbackHtml({ ok: false, title: "授权回调已处理", detail: "本次授权回调已完成或已失效，请返回 EnvGuardCC。" }));
        }
        flow.handled = true;
        const returnedState = reqUrl.searchParams.get("state");
        const errorParam = reqUrl.searchParams.get("error");
        const errorDesc = reqUrl.searchParams.get("error_description");
        const code = reqUrl.searchParams.get("code");

        if (!returnedState || returnedState !== flow.state) {
          if (activeFlow?.id === flow.id) {
            lastFlowSummary = { ...lastFlowSummary, status: "error", error: "OAuth state 校验失败，已忽略该回调。", completedAt: new Date().toISOString() };
          }
          sendHtml(400, callbackHtml({ ok: false, title: "安全校验失败", detail: "OAuth state 不匹配，请回到 EnvGuardCC 重新发起登录。" }), true);
          return;
        }
        if (errorParam) {
          const cancelled = errorParam === "access_denied";
          const message = cancelled
            ? "你在 Google 同意页取消了授权。"
            : `Google 返回错误：${errorParam}${errorDesc ? `（${errorDesc}）` : ""}`;
          if (activeFlow?.id === flow.id) {
            lastFlowSummary = { ...lastFlowSummary, status: cancelled ? "cancelled" : "error", error: message, completedAt: new Date().toISOString() };
          }
          sendHtml(200, callbackHtml({ ok: false, title: cancelled ? "已取消授权" : "授权未完成", detail: `${message} 可以关闭此页面并返回 EnvGuardCC。` }), true);
          return;
        }
        if (!code) {
          if (activeFlow?.id === flow.id) {
            lastFlowSummary = { ...lastFlowSummary, status: "error", error: "回调中缺少授权码（code）。", completedAt: new Date().toISOString() };
          }
          sendHtml(400, callbackHtml({ ok: false, title: "缺少授权码", detail: "未从 Google 收到授权码，请返回 EnvGuardCC 重试。" }), true);
          return;
        }

        lastFlowSummary = { ...lastFlowSummary, status: "exchanging", error: null };
        await exchangeCodeAndPersist(flow, code);
        if (activeFlow?.id === flow.id) {
          lastFlowSummary = { ...lastFlowSummary, status: "succeeded", error: null, completedAt: new Date().toISOString() };
        }
        sendHtml(200, callbackHtml({ ok: true, title: "Google 授权成功", detail: "已获取 Google 返回的身份信息并同步到 EnvGuardCC，现在可以关闭此标签页。" }), true);
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        if (activeFlow?.id === flow.id) {
          lastFlowSummary = { ...lastFlowSummary, status: "error", error: message, completedAt: new Date().toISOString() };
        }
        sendHtml(500, callbackHtml({ ok: false, title: "获取 Google 信息失败", detail: `${message} 请返回 EnvGuardCC 查看详情或检查网络代理。` }), true);
      }
    });

    await new Promise((resolve, reject) => {
      callbackServer.once("error", reject);
      callbackServer.listen(0, "127.0.0.1", resolve);
    });
    const addr = callbackServer.address();
    const callbackPort = typeof addr === "object" && addr ? addr.port : 0;
    flow.redirectUri = `http://127.0.0.1:${callbackPort}/oauth/google/callback`;

    const authUrl = new URL(authEndpoint);
    authUrl.searchParams.set("client_id", creds.clientId);
    authUrl.searchParams.set("redirect_uri", flow.redirectUri);
    authUrl.searchParams.set("response_type", "code");
    authUrl.searchParams.set("scope", CLAUDE_LIKE_SCOPES.join(" "));
    authUrl.searchParams.set("state", state);
    authUrl.searchParams.set("nonce", nonce);
    authUrl.searchParams.set("code_challenge", challenge);
    authUrl.searchParams.set("code_challenge_method", "S256");
    authUrl.searchParams.set("prompt", "consent select_account");
    authUrl.searchParams.set("access_type", "online");
    flow.authUrl = authUrl.toString();
    flow.server = callbackServer;
    flow.timer = setTimeout(() => {
      if (activeFlow?.id !== flow.id) return;
      lastFlowSummary = {
        ...lastFlowSummary,
        status: "error",
        error: "等待 Google 同意授权超时（5 分钟），请重新发起。",
        completedAt: new Date().toISOString(),
      };
      void closeActiveServer();
    }, timeoutMs);
    flow.timer.unref?.();

    activeFlow = flow;
    flow.opened = open ? Boolean(openBrowser(flow.authUrl)) : false;
    lastFlowSummary = {
      status: "pending",
      authUrl: flow.authUrl,
      redirectUri: flow.redirectUri,
      startedAt: flow.startedAt,
      completedAt: null,
      error: null,
      opened: flow.opened,
    };
    return snapshot();
  }

  async function snapshot() {
    return {
      config: await getPublicConfig(),
      flow: { ...lastFlowSummary },
      account: await readAccount(),
    };
  }

  async function close() {
    await closeActiveServer();
  }

  return {
    snapshot,
    saveConfig,
    clearConfig,
    startFlow,
    cancelFlow,
    logout,
    close,
  };
}
