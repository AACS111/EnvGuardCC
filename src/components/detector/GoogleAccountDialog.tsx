"use client";
// Google 账号注册/登录与授权信息自查弹窗：
// 以与 Claude "Continue with Google" 相同的 OIDC (openid email profile) 同意流程，
// 完成本机 EnvGuardCC 账号登录，并如实展示 Google 返回的全部字段与原始协议载荷。
import { useEffect, useRef, useState } from "react";
import type { LocaleCode } from "@/i18n/messages";
import { copyText } from "@/detection/local-helper";
import {
  GOOGLE_NOT_REQUESTED_ITEMS,
  GOOGLE_PROFILE_FIELDS,
  cancelGoogleOAuth,
  clearGoogleOAuthConfig,
  logoutGoogleOAuth,
  readGoogleOAuth,
  saveGoogleOAuthConfig,
  startGoogleOAuth,
  type GoogleOAuthSnapshot,
} from "@/detection/google-oauth";
import { isDialogBackdropEvent } from "./RepairDialog";

type Props = {
  locale: LocaleCode;
  connected: boolean;
  initialSnapshot?: GoogleOAuthSnapshot | null;
  onUpdated?: (snapshot: GoogleOAuthSnapshot) => void;
  onClose: () => void;
};

function formatDateTime(value: string | null | undefined, zh: boolean): string {
  if (!value) return "—";
  const parsed = Date.parse(value);
  if (!Number.isFinite(parsed)) return value;
  return new Intl.DateTimeFormat(zh ? "zh-CN" : "en-US", {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  }).format(new Date(parsed));
}

function formatFieldValue(value: unknown, zh: boolean): { text: string; empty: boolean } {
  if (typeof value === "boolean") return { text: value ? (zh ? "已验证 (true)" : "Verified (true)") : (zh ? "未验证 (false)" : "Unverified (false)"), empty: false };
  if (typeof value === "string" && value.trim()) return { text: value, empty: false };
  return { text: zh ? "Google 未返回此字段" : "Not returned by Google", empty: true };
}

const GOOGLE_CONSOLE_LINKS = {
  projectCreate: "https://console.cloud.google.com/projectcreate",
  authOverview: "https://console.cloud.google.com/auth/overview",
  authAudience: "https://console.cloud.google.com/auth/audience",
  createClient: "https://console.cloud.google.com/auth/clients/create",
};

function parseGoogleClientJson(raw: string): { clientId: string; clientSecret: string } | null {
  try {
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    const section = (parsed.installed ?? parsed.web ?? parsed) as Record<string, unknown> | undefined;
    if (!section || typeof section !== "object") return null;
    const clientId = typeof section.client_id === "string" ? section.client_id.trim() : "";
    const clientSecret = typeof section.client_secret === "string" ? section.client_secret.trim() : "";
    if (!clientId) return null;
    return { clientId, clientSecret };
  } catch {
    return null;
  }
}

export function GoogleAccountDialog({ locale, connected, initialSnapshot = null, onUpdated, onClose }: Props) {
  const zh = locale.startsWith("zh");
  const text = (cn: string, en: string) => (zh ? cn : en);
  const dialog = useRef<HTMLDialogElement>(null);
  const configRef = useRef<HTMLDetailsElement>(null);
  const jsonInputRef = useRef<HTMLInputElement>(null);
  const backdropPointerDown = useRef(false);

  const [snapshot, setSnapshot] = useState<GoogleOAuthSnapshot | null>(initialSnapshot);
  const [clientId, setClientId] = useState(initialSnapshot?.config.clientId ?? "");
  const [clientSecret, setClientSecret] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [configOpen, setConfigOpen] = useState(!initialSnapshot?.config.configured);
  const onUpdatedRef = useRef(onUpdated);
  useEffect(() => { onUpdatedRef.current = onUpdated; }, [onUpdated]);

  const applySnapshot = (next: GoogleOAuthSnapshot, syncInputs = false) => {
    setSnapshot(next);
    onUpdatedRef.current?.(next);
    if (syncInputs) {
      setClientId(next.config.clientId ?? "");
      setConfigOpen(!next.config.configured);
    }
  };

  useEffect(() => {
    const element = dialog.current;
    const previousFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const previousOverflow = document.body.style.overflow;
    if (element && !element.open) element.showModal();
    document.body.style.overflow = "hidden";
    return () => {
      if (element?.open) element.close();
      document.body.style.overflow = previousOverflow;
      if (previousFocus?.isConnected) previousFocus.focus({ preventScroll: true });
    };
  }, []);

  useEffect(() => {
    if (!connected) return;
    let cancelled = false;
    void (async () => {
      try {
        const latest = await readGoogleOAuth();
        if (!cancelled) {
          setSnapshot(latest);
          onUpdatedRef.current?.(latest);
          setClientId(latest.config.clientId ?? "");
          setConfigOpen(!latest.config.configured);
        }
      } catch (cause) {
        if (!cancelled) setError(cause instanceof Error ? cause.message : String(cause));
      }
    })();
    return () => { cancelled = true; };
  }, [connected]);

  const flowStatus = snapshot?.flow.status ?? "idle";
  const polling = connected && (flowStatus === "pending" || flowStatus === "exchanging");

  useEffect(() => {
    if (!polling) return;
    let cancelled = false;
    const timer = window.setInterval(() => {
      void (async () => {
        try {
          const latest = await readGoogleOAuth();
          if (cancelled) return;
          setSnapshot(latest);
          onUpdatedRef.current?.(latest);
          if (latest.flow.status === "succeeded") {
            setNotice(zh
              ? "已完成 Google 同意授权并登录 EnvGuardCC，下方已展示 Google 返回的全部字段。"
              : "Google consent completed and signed into EnvGuardCC. All returned fields are shown below.");
          } else if (latest.flow.status === "cancelled" || latest.flow.status === "error") {
            setError(latest.flow.error || (zh ? "Google 授权未完成。" : "Google authorization did not complete."));
          }
        } catch {
          /* 轮询瞬断忽略，等待下一次刷新 */
        }
      })();
    }, 1000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [polling, zh]);

  const handleSaveConfig = async (event: React.FormEvent) => {
    event.preventDefault();
    if (busy || !connected) return;
    setBusy(true); setError(""); setNotice("");
    try {
      const next = await saveGoogleOAuthConfig({ clientId, clientSecret });
      applySnapshot(next, false);
      setClientSecret("");
      setConfigOpen(false);
      setNotice(text("Google OAuth 凭据已保存到本机配置目录。", "Google OAuth credentials saved locally."));
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause));
    } finally {
      setBusy(false);
    }
  };

  const handleClearConfig = async () => {
    if (busy || !connected) return;
    setBusy(true); setError(""); setNotice("");
    try {
      const next = await clearGoogleOAuthConfig();
      applySnapshot(next, true);
      setClientSecret("");
      setNotice(text("已清除本机保存的 Google OAuth 凭据。", "Local Google OAuth credentials cleared."));
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause));
    } finally {
      setBusy(false);
    }
  };

  const handleStart = async () => {
    if (busy || !connected) return;
    setBusy(true); setError(""); setNotice("");
    try {
      const next = await startGoogleOAuth({ open: true });
      applySnapshot(next, false);
      setNotice(next.flow.opened
        ? text("已在系统浏览器打开 Google 同意页，请在浏览器中完成授权。", "Opened the Google consent screen in your browser. Complete authorization there.")
        : text("已生成 Google 授权链接，请点击“打开授权页”或复制链接到浏览器。", "Authorization URL created. Open or copy it in your browser."));
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause));
    } finally {
      setBusy(false);
    }
  };

  const handleCancel = async () => {
    if (busy || !connected) return;
    setBusy(true); setError(""); setNotice("");
    try {
      const next = await cancelGoogleOAuth();
      applySnapshot(next, false);
      setNotice(text("已取消等待中的 Google 授权。", "Pending Google authorization cancelled."));
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause));
    } finally {
      setBusy(false);
    }
  };

  const handleLogout = async () => {
    if (busy || !connected) return;
    setBusy(true); setError(""); setNotice("");
    try {
      const next = await logoutGoogleOAuth();
      applySnapshot(next, false);
      setNotice(text("已退出 EnvGuardCC Google 账号并清除本机记录。", "Signed out and cleared local Google account data."));
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause));
    } finally {
      setBusy(false);
    }
  };

  const handleCopyAuthUrl = async () => {
    if (!snapshot?.flow.authUrl) return;
    const ok = await copyText(snapshot.flow.authUrl);
    setNotice(ok
      ? text("已复制 Google 授权链接。", "Copied Google authorization URL.")
      : text("复制失败，请手动打开授权链接。", "Could not copy the URL."));
  };

  const handleImportJson = async (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file) return;
    setError(""); setNotice("");
    try {
      const content = await file.text();
      const parsed = parseGoogleClientJson(content);
      if (!parsed) {
        setError(text("无法识别该 JSON 文件，请导入从 Google Cloud「下载 JSON」获取的桌面客户端文件。", "Invalid Google OAuth JSON file. Use the JSON downloaded from Google Cloud Console."));
        return;
      }
      setClientId(parsed.clientId);
      setClientSecret(parsed.clientSecret);
      setNotice(text("已从 JSON 读取 Client ID 与 Client Secret，点击「保存凭据」即可生效。", "Loaded Client ID and Client Secret from JSON. Select “Save credentials” to apply."));
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause));
    }
  };

  const jumpToConfig = () => {
    setConfigOpen(true);
    window.requestAnimationFrame(() => {
      configRef.current?.scrollIntoView({ behavior: "smooth", block: "nearest" });
    });
  };

  const config = snapshot?.config;
  const account = snapshot?.account ?? null;
  const flow = snapshot?.flow;
  const returnedFieldCount = account
    ? GOOGLE_PROFILE_FIELDS.filter(({ key }) => !formatFieldValue(account.profile[key], zh).empty).length
    : 0;
  const extraUserinfoKeys = account
    ? Object.keys(account.inspection.userinfo).filter((key) => !GOOGLE_PROFILE_FIELDS.some((field) => field.key === key))
    : [];

  return <dialog
    ref={dialog}
    className="repair-dialog google-oauth-dialog"
    aria-labelledby="google-oauth-title"
    aria-describedby="google-oauth-desc"
    onCancel={(event) => { event.preventDefault(); onClose(); }}
    onPointerDown={(event) => { backdropPointerDown.current = isDialogBackdropEvent(event); }}
    onClick={(event) => { if (backdropPointerDown.current && isDialogBackdropEvent(event)) onClose(); backdropPointerDown.current = false; }}
  >
    <header className="repair-dialog__header">
      <div>
        <h2 id="google-oauth-title">{text("Google 账号注册 / 登录与授权自查", "Google Sign-In & OAuth Inspector")}</h2>
        <p id="google-oauth-desc" className="repair-caption">
          {text(
            "使用与 Claude「Continue with Google」相同的 openid / email / profile 同意流程登录 EnvGuardCC，并透明展示 Google 实际返回的每一项信息。",
            "Uses the same openid / email / profile Google consent flow as Claude's “Continue with Google” to sign in locally and show every field returned by Google."
          )}
        </p>
      </div>
      <button type="button" className="repair-button repair-button--quiet" onClick={onClose} aria-label={text("关闭弹窗", "Close dialog")}>×</button>
    </header>

    <div className="repair-dialog__body google-oauth-body">
      {!connected && (
        <p className="workspace-alert" data-tone="error" role="alert">
          {text("本机服务未连接，无法发起 Google 同意授权或读取本机账号状态。", "Local helper is disconnected. Start the local service before signing in with Google.")}
        </p>
      )}
      {error && <p className="workspace-alert" data-tone="error" role="alert">{error}</p>}
      {notice && <p className="google-oauth-notice" role="status">{notice}</p>}

      <section className="google-oauth-card" aria-labelledby="google-oauth-account-heading">
        <div className="workspace-section-heading">
          <h3 id="google-oauth-account-heading">{text("EnvGuardCC 本机账号", "Local EnvGuardCC Account")}</h3>
          <span className="netcore-pill" data-tone={account ? "ok" : "muted"}>
            {account ? text("已通过 Google 登录", "Signed in with Google") : text("未登录", "Not signed in")}
          </span>
        </div>

        {account ? (
          <div className="google-oauth-profile">
            {account.profile.picture ? (
              // eslint-disable-next-line @next/next/no-img-element
              <img className="google-oauth-avatar" src={account.profile.picture} alt="" width={48} height={48} referrerPolicy="no-referrer" />
            ) : (
              <div className="google-oauth-avatar google-oauth-avatar--placeholder" aria-hidden="true">
                {(account.profile.name || account.profile.email || "G").slice(0, 1).toUpperCase()}
              </div>
            )}
            <div className="google-oauth-profile__info">
              <strong>{account.profile.name || account.profile.email || account.profile.sub}</strong>
              <p>{account.profile.email || "—"} {account.profile.email_verified === true && <span className="google-oauth-badge">{text("邮箱已验证", "Verified")}</span>}</p>
              <p className="google-oauth-meta">
                {text("首次注册", "Registered")}: {formatDateTime(account.registeredAt, zh)} · {text("最近登录", "Last login")}: {formatDateTime(account.lastLoginAt, zh)} · {text(`登录 ${account.loginCount} 次`, `${account.loginCount} sign-in(s)`)}
              </p>
            </div>
          </div>
        ) : (
          <p className="google-oauth-meta">
            {text(
              "点击下方按钮将跳转至 Google 官方同意页（请求范围：openid email profile）。同意后仅在本机保存你的 EnvGuardCC 账号资料与本次返回信息，不上传至任何第三方服务器，也不落盘访问令牌。",
              "Selecting the button below opens Google's official consent screen (scopes: openid email profile). Your account profile is stored locally only; access tokens are never written to disk."
            )}
          </p>
        )}

        <div className="google-oauth-actions">
          <button
            type="button"
            className="repair-button repair-button--primary"
            disabled={!connected || busy || !config?.configured || polling}
            onClick={() => void handleStart()}
          >
            {polling
              ? (flowStatus === "exchanging" ? text("正在向 Google 交换信息…", "Fetching profile from Google…") : text("等待 Google 同意授权…", "Waiting for Google consent…"))
              : account
                ? text("重新通过 Google 授权检测", "Re-authorize with Google")
                : text("通过 Google 继续（注册 / 登录）", "Continue with Google (Sign up / Sign in)")}
          </button>

          {!config?.configured && !polling && (
            <button type="button" className="repair-button" onClick={jumpToConfig}>
              {text("先配置 Google 凭据 ↓", "Configure Google client ↓")}
            </button>
          )}

          {polling && flow?.authUrl && (
            <>
              <a className="repair-button" href={flow.authUrl} target="_blank" rel="noopener noreferrer">{text("打开授权页 ↗", "Open consent page ↗")}</a>
              <button type="button" className="repair-button" onClick={() => void handleCopyAuthUrl()}>{text("复制授权链接", "Copy auth URL")}</button>
              <button type="button" className="repair-button repair-button--quiet" disabled={busy} onClick={() => void handleCancel()}>{text("取消授权", "Cancel")}</button>
            </>
          )}

          {account && !polling && (
            <>
              <button type="button" className="repair-button" disabled={!connected || busy} onClick={() => void handleLogout()}>{text("退出登录并清除本机记录", "Sign out & clear local data")}</button>
              <a className="repair-button repair-button--quiet" href={config?.revokeUrl || "https://myaccount.google.com/connections"} target="_blank" rel="noopener noreferrer">{text("前往 Google 撤销授权 ↗", "Revoke in Google ↗")}</a>
            </>
          )}
        </div>
      </section>

      <section className="google-oauth-card" aria-labelledby="google-oauth-fields-heading">
        <div className="workspace-section-heading">
          <h3 id="google-oauth-fields-heading">{text("Google 实际返回的信息清单", "Information Returned by Google")}</h3>
          <span className="google-oauth-meta">
            {account
              ? text(`本次共返回 ${returnedFieldCount} 项标准资料字段`, `${returnedFieldCount} standard profile fields returned`)
              : text("授权完成后将在此逐项展示", "Will appear here after consent")}
          </span>
        </div>

        <dl className="google-oauth-fields">
          {GOOGLE_PROFILE_FIELDS.map((field) => {
            const formatted = account ? formatFieldValue(account.profile[field.key], zh) : { text: text("尚未授权", "Not authorized yet"), empty: true };
            return (
              <div key={field.key} className="google-oauth-field">
                <dt>
                  <strong>{zh ? field.labelZh : field.labelEn}</strong>
                  <span>{zh ? field.descriptionZh : field.descriptionEn}</span>
                </dt>
                <dd data-empty={formatted.empty ? "true" : undefined}>{formatted.text}</dd>
              </div>
            );
          })}
          {extraUserinfoKeys.map((key) => (
            <div key={key} className="google-oauth-field">
              <dt>
                <strong>{key}</strong>
                <span>{text("Google UserInfo 额外返回字段", "Additional field from Google UserInfo")}</span>
              </dt>
              <dd>{JSON.stringify(account?.inspection.userinfo[key])}</dd>
            </div>
          ))}
        </dl>

        <div className="google-oauth-boundary">
          <h4>{text("本次同意授权明确不会获取的内容", "Explicitly NOT requested or accessible")}</h4>
          <ul>
            {GOOGLE_NOT_REQUESTED_ITEMS.map((item) => <li key={item.en}>{zh ? item.zh : item.en}</li>)}
          </ul>
        </div>

        {account && (
          <details className="workspace-details google-oauth-raw">
            <summary>{text("查看原始 OAuth / OIDC 协议数据（Scope、ID Token、UserInfo）", "View raw OAuth / OIDC protocol payload (Scopes, ID Token, UserInfo)")}</summary>
            <div className="google-oauth-raw__grid">
              <div>
                <strong>{text("实际授予的 Scope", "Granted scopes")}</strong>
                <pre>{JSON.stringify(account.inspection.grantedScopes, null, 2)}</pre>
              </div>
              <div>
                <strong>{text("令牌与链路元数据（不含令牌明文）", "Token & transport metadata (tokens omitted)")}</strong>
                <pre>{JSON.stringify({ ...account.inspection.tokenMeta, viaProxy: account.inspection.viaProxy }, null, 2)}</pre>
              </div>
              <div>
                <strong>{text("UserInfo 原始返回 JSON", "Raw UserInfo JSON")}</strong>
                <pre>{JSON.stringify(account.inspection.userinfo, null, 2)}</pre>
              </div>
              <div>
                <strong>{text("解码后的 ID Token Claims (JWT Payload)", "Decoded ID Token Claims (JWT Payload)")}</strong>
                <pre>{JSON.stringify(account.inspection.idTokenClaims, null, 2)}</pre>
              </div>
            </div>
          </details>
        )}
      </section>

      <details ref={configRef} className="google-oauth-card google-oauth-config" open={configOpen} onToggle={(event) => setConfigOpen(event.currentTarget.open)}>
        <summary>
          <span>{text("Google OAuth 客户端配置（开源自托管）", "Google OAuth Client Configuration (Open-source)")}</span>
          <span className="netcore-pill" data-tone={config?.configured ? "ok" : "warn"}>
            {config?.source === "environment"
              ? text("已通过环境变量配置", "Configured via env")
              : config?.configured
                ? text("已配置本机凭据", "Configured locally")
                : text("待配置", "Not configured")}
          </span>
        </summary>
        <p className="google-oauth-meta">
          {text(
            "开源版不内置私有密钥，按下面 2 个直达链接免费创建自己的客户端即可（也可通过环境变量 CHECKCC_GOOGLE_OAUTH_CLIENT_ID / CHECKCC_GOOGLE_OAUTH_CLIENT_SECRET 注入）：",
            "No private keys are bundled. Use the 2 direct links below to create your own free Google Desktop OAuth client (or set CHECKCC_GOOGLE_OAUTH_CLIENT_ID / CHECKCC_GOOGLE_OAUTH_CLIENT_SECRET):"
          )}
        </p>
        <ol className="google-oauth-quicksteps">
          <li>
            <div className="google-oauth-quickstep__head">
              <strong>{text("1. 开启同意页并加测试邮箱", "1. Enable consent & add test Gmail")}</strong>
              <div className="google-oauth-quickstep__links">
                <a className="repair-button" href={GOOGLE_CONSOLE_LINKS.authOverview} target="_blank" rel="noopener noreferrer">{text("直达同意页 ↗", "Consent setup ↗")}</a>
                <a className="repair-button repair-button--quiet" href={GOOGLE_CONSOLE_LINKS.authAudience} target="_blank" rel="noopener noreferrer">{text("直达测试用户 ↗", "Test users ↗")}</a>
                <a className="workspace-text-link" href={GOOGLE_CONSOLE_LINKS.projectCreate} target="_blank" rel="noopener noreferrer">{text("无项目先点此新建 ↗", "New project ↗")}</a>
              </div>
            </div>
            <p className="google-oauth-meta">
              {text("首次进入点「开始」，目标对象选「外部」完成创建；再到「测试用户」里加上你的 Gmail。", "Select Get Started → External to create, then add your Gmail under Test users.")}
            </p>
          </li>
          <li>
            <div className="google-oauth-quickstep__head">
              <strong>{text("2. 创建桌面应用客户端", "2. Create Desktop app client")}</strong>
              <div className="google-oauth-quickstep__links">
                <a className="repair-button" href={GOOGLE_CONSOLE_LINKS.createClient} target="_blank" rel="noopener noreferrer">{text("直达创建客户端 ↗", "Create client ↗")}</a>
              </div>
            </div>
            <p className="google-oauth-meta">
              {text("应用类型选「桌面应用」点创建，直接点弹窗里的「下载 JSON」导入下方，或复制 ID 与密钥粘贴。", "Choose Desktop app → Create, then click Download JSON to import below, or paste the ID & Secret.")}
            </p>
          </li>
        </ol>

        {config?.source === "environment" ? (
          <p className="google-oauth-meta">
            {text(`当前正在使用环境变量中的 Client ID：${config.clientId}`, `Using Client ID from environment: ${config.clientId}`)}
          </p>
        ) : (
          <form className="google-oauth-form" onSubmit={(event) => void handleSaveConfig(event)}>
            <input ref={jsonInputRef} type="file" accept=".json,application/json" hidden onChange={(event) => void handleImportJson(event)} />
            <label>
              <span>Client ID</span>
              <input
                type="text"
                value={clientId}
                onChange={(event) => setClientId(event.target.value)}
                placeholder="1234567890-xxxx.apps.googleusercontent.com"
                disabled={!connected || busy}
                required
              />
            </label>
            <label>
              <span>
                Client Secret {config?.hasClientSecret ? text(`（当前已保存：${config.clientSecretMasked}，留空则保留）`, `(saved: ${config.clientSecretMasked}, leave blank to keep)`) : text("（Google 桌面应用换取令牌时通常必填）", "(typically required by Google Desktop OAuth)")}
              </span>
              <input
                type="password"
                value={clientSecret}
                onChange={(event) => setClientSecret(event.target.value)}
                placeholder="GOCSPX-..."
                disabled={!connected || busy}
                autoComplete="off"
              />
            </label>
            <div className="google-oauth-actions">
              <button type="submit" className="repair-button repair-button--primary" disabled={!connected || busy || !clientId.trim()}>
                {text("保存凭据", "Save credentials")}
              </button>
              <button type="button" className="repair-button" disabled={!connected || busy} onClick={() => jsonInputRef.current?.click()}>
                {text("导入 Google JSON", "Import Google JSON")}
              </button>
              {config?.configured && (
                <button type="button" className="repair-button repair-button--quiet" disabled={!connected || busy} onClick={() => void handleClearConfig()}>
                  {text("清除凭据", "Clear credentials")}
                </button>
              )}
            </div>
          </form>
        )}
      </details>
    </div>
  </dialog>;
}
