import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { createHash } from "node:crypto";
import { createGoogleOAuthService, decodeJwtUnverified } from "./google-oauth.mjs";

function makeFakeJwt(payload, header = { alg: "RS256", typ: "JWT" }) {
  const enc = (obj) => Buffer.from(JSON.stringify(obj)).toString("base64url");
  return `${enc(header)}.${enc(payload)}.fake-signature`;
}

async function createMockGoogleServer() {
  let lastTokenBody = null;
  let nextClaims = null;
  const server = http.createServer(async (req, res) => {
    const send = (status, data) => {
      res.writeHead(status, { "Content-Type": "application/json; charset=utf-8" });
      res.end(JSON.stringify(data));
    };
    if (req.method === "POST" && req.url === "/token") {
      let raw = "";
      for await (const chunk of req) raw += chunk;
      const params = new URLSearchParams(raw);
      lastTokenBody = Object.fromEntries(params.entries());
      const claims = nextClaims || {
        iss: "https://accounts.google.com",
        aud: params.get("client_id"),
        sub: "110123456789012345678",
        email: "alice@example.com",
        email_verified: true,
        name: "Alice Example",
        given_name: "Alice",
        family_name: "Example",
        picture: "https://lh3.googleusercontent.com/a/example",
        locale: "zh-CN",
      };
      return send(200, {
        access_token: "ya29.mock-access-token-should-not-be-saved",
        expires_in: 3599,
        scope: "openid https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/userinfo.profile",
        token_type: "Bearer",
        id_token: makeFakeJwt(claims),
      });
    }
    if (req.method === "GET" && req.url === "/userinfo") {
      if (req.headers.authorization !== "Bearer ya29.mock-access-token-should-not-be-saved") {
        return send(401, { error: "invalid_token" });
      }
      return send(200, {
        sub: "110123456789012345678",
        email: "alice@example.com",
        email_verified: true,
        name: "Alice Example",
        given_name: "Alice",
        family_name: "Example",
        picture: "https://lh3.googleusercontent.com/a/example",
        locale: "zh-CN",
      });
    }
    return send(404, { error: "not_found" });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    getLastTokenBody: () => lastTokenBody,
    setNextClaims: (claims) => { nextClaims = claims; },
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

test("Google OAuth end-to-end consent, PKCE, inspection, re-login count, and logout", async () => {
  const tempDir = await mkdtemp(path.join(os.tmpdir(), "envguard-google-oauth-"));
  const mockGoogle = await createMockGoogleServer();
  const openedUrls = [];
  const service = createGoogleOAuthService({
    stateDir: tempDir,
    env: {},
    endpoints: {
      auth: "https://accounts.google.com/o/oauth2/v2/auth",
      token: `${mockGoogle.baseUrl}/token`,
      userinfo: `${mockGoogle.baseUrl}/userinfo`,
    },
    openBrowser: (url) => { openedUrls.push(url); return true; },
  });

  try {
    // 1. 初始未配置状态
    const initial = await service.snapshot();
    assert.equal(initial.config.configured, false);
    assert.equal(initial.account, null);

    // 2. 保存凭据并验证脱敏
    const configured = await service.saveConfig({
      clientId: "1234567890-testclient.apps.googleusercontent.com",
      clientSecret: "GOCSPX-secret-value-12345",
    });
    assert.equal(configured.config.configured, true);
    assert.equal(configured.config.source, "local");
    assert.equal(configured.config.hasClientSecret, true);
    assert.ok(!configured.config.clientSecretMasked.includes("secret-value"));

    // 3. 发起授权流程并验证 Claude 同款 scope 与 PKCE 参数
    const started = await service.startFlow({ open: true });
    assert.equal(started.flow.status, "pending");
    assert.equal(openedUrls.length, 1);
    const authUrl = new URL(started.flow.authUrl);
    assert.equal(authUrl.searchParams.get("scope"), "openid email profile");
    assert.equal(authUrl.searchParams.get("code_challenge_method"), "S256");
    assert.equal(authUrl.searchParams.get("prompt"), "consent select_account");
    const state = authUrl.searchParams.get("state");
    const nonce = authUrl.searchParams.get("nonce");
    const challenge = authUrl.searchParams.get("code_challenge");
    const redirectUri = authUrl.searchParams.get("redirect_uri");
    assert.ok(state && nonce && challenge && redirectUri);

    mockGoogle.setNextClaims({
      iss: "https://accounts.google.com",
      aud: "1234567890-testclient.apps.googleusercontent.com",
      sub: "110123456789012345678",
      nonce,
      email: "alice@example.com",
      email_verified: true,
      name: "Alice Example",
      given_name: "Alice",
      family_name: "Example",
      picture: "https://lh3.googleusercontent.com/a/example",
      locale: "zh-CN",
    });

    // 4. 模拟 Google 回调并验证令牌交换 + 信息提取 + 不落盘 access_token
    const callbackRes = await fetch(`${redirectUri}?code=mock-auth-code&state=${encodeURIComponent(state)}`);
    assert.equal(callbackRes.status, 200);
    const tokenBody = mockGoogle.getLastTokenBody();
    assert.equal(tokenBody.code, "mock-auth-code");
    assert.equal(tokenBody.client_secret, "GOCSPX-secret-value-12345");
    const expectedChallenge = createHash("sha256").update(tokenBody.code_verifier).digest("base64url");
    assert.equal(expectedChallenge, challenge);

    const afterLogin = await service.snapshot();
    assert.equal(afterLogin.flow.status, "succeeded");
    assert.equal(afterLogin.account.loginCount, 1);
    assert.equal(afterLogin.account.profile.email, "alice@example.com");
    assert.equal(afterLogin.account.profile.email_verified, true);
    assert.equal(afterLogin.account.profile.sub, "110123456789012345678");
    assert.equal(afterLogin.account.inspection.idTokenClaims.nonce, nonce);
    assert.equal(afterLogin.account.inspection.tokenMeta.has_access_token, true);

    const savedRaw = await readFile(path.join(tempDir, "google-account.json"), "utf8");
    assert.ok(!savedRaw.includes("ya29.mock-access-token-should-not-be-saved"), "access_token 不得落盘");

    // 5. 二次授权登录应保留 registeredAt 并递增 loginCount
    const started2 = await service.startFlow({ open: false });
    const authUrl2 = new URL(started2.flow.authUrl);
    mockGoogle.setNextClaims({
      iss: "https://accounts.google.com",
      aud: "1234567890-testclient.apps.googleusercontent.com",
      sub: "110123456789012345678",
      nonce: authUrl2.searchParams.get("nonce"),
      email: "alice@example.com",
      email_verified: true,
      name: "Alice Example",
    });
    const callbackRes2 = await fetch(`${authUrl2.searchParams.get("redirect_uri")}?code=mock-code-2&state=${encodeURIComponent(authUrl2.searchParams.get("state"))}`);
    assert.equal(callbackRes2.status, 200);
    const afterSecond = await service.snapshot();
    assert.equal(afterSecond.account.loginCount, 2);
    assert.equal(afterSecond.account.registeredAt, afterLogin.account.registeredAt);

    // 6. 退出登录清除账号记录
    const afterLogout = await service.logout();
    assert.equal(afterLogout.account, null);
    assert.equal(afterLogout.flow.status, "idle");
  } finally {
    await service.close();
    await mockGoogle.close();
    await rm(tempDir, { recursive: true, force: true });
  }
});

test("Google OAuth rejects mismatched state and handles user cancellation", async () => {
  const tempDir = await mkdtemp(path.join(os.tmpdir(), "envguard-google-oauth-err-"));
  const service = createGoogleOAuthService({
    stateDir: tempDir,
    env: { CHECKCC_GOOGLE_OAUTH_CLIENT_ID: "9876543210-envclient.apps.googleusercontent.com" },
    openBrowser: () => false,
  });

  try {
    const started = await service.startFlow({ open: false });
    const authUrl = new URL(started.flow.authUrl);
    const redirectUri = authUrl.searchParams.get("redirect_uri");
    const badStateRes = await fetch(`${redirectUri}?code=abc&state=wrong-state`);
    assert.equal(badStateRes.status, 400);
    const afterBad = await service.snapshot();
    assert.equal(afterBad.flow.status, "error");
    assert.equal(afterBad.account, null);

    const started2 = await service.startFlow({ open: false });
    const authUrl2 = new URL(started2.flow.authUrl);
    const cancelRes = await fetch(`${authUrl2.searchParams.get("redirect_uri")}?error=access_denied&state=${encodeURIComponent(authUrl2.searchParams.get("state"))}`);
    assert.equal(cancelRes.status, 200);
    const afterCancel = await service.snapshot();
    assert.equal(afterCancel.flow.status, "cancelled");
    assert.equal(afterCancel.account, null);

    assert.deepEqual(decodeJwtUnverified("not-a-jwt"), { header: null, payload: null });
  } finally {
    await service.close();
    await rm(tempDir, { recursive: true, force: true });
  }
});
