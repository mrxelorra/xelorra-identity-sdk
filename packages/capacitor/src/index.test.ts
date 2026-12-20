import test from "node:test";
import assert from "node:assert/strict";
import { XelorraClient } from "../../../src/index.js";
import {
  XelorraCapacitorAuth,
  loginWithCapacitor,
  matchesRedirectUri,
  type CapacitorAppLike,
  type CapacitorBrowserLike,
} from "./index.js";

test("matchesRedirectUri enforces strict protocol + host + pathname matching and blocks unsafe schemes", () => {
  assert.equal(
    matchesRedirectUri("myapp://auth/callback?code=abc&state=123", "myapp://auth/callback"),
    true,
  );
  assert.equal(
    matchesRedirectUri("myapp://auth/callback/?code=abc", "myapp://auth/callback"),
    true,
  );
  assert.equal(
    matchesRedirectUri("myapp://other/callback?code=abc", "myapp://auth/callback"),
    false,
  );
  assert.equal(
    matchesRedirectUri("javascript:alert(1)", "javascript:alert(1)"),
    false,
  );
});

test("loginWithCapacitor opens browser with PKCE S256, receives appUrlOpen deep link, closes browser, and exchanges tokens", async () => {
  let openedUrl = "";
  let browserClosed = false;
  let listenerRemoved = false;
  let appListener: ((event: { url: string }) => void) | null = null;

  const mockApp: CapacitorAppLike = {
    async addListener(_eventName, fn) {
      appListener = fn;
      return {
        remove() {
          listenerRemoved = true;
          appListener = null;
        },
      };
    },
  };

  const mockBrowser: CapacitorBrowserLike = {
    async open({ url }) {
      openedUrl = url;
      const parsed = new URL(url);
      const state = parsed.searchParams.get("state");
      // Emit unrelated deep link first (should be ignored), then matching callback
      queueMicrotask(() => {
        appListener?.({ url: "myapp://other/screen" });
        appListener?.({ url: `myapp://auth/callback?code=xc_cap_code&state=${state}` });
      });
    },
    async close() {
      browserClosed = true;
    },
  };

  const mockFetch: typeof fetch = async (input, init) => {
    const url = String(input);
    if (url.endsWith("/oauth/token")) {
      const body = JSON.parse(String(init?.body)) as Record<string, string>;
      assert.equal(body.code, "xc_cap_code");
      assert.equal(body.redirect_uri, "myapp://auth/callback");
      assert.ok(body.code_verifier.length >= 43);
      return new Response(
        JSON.stringify({
          access_token: "xc_at_cap_token",
          refresh_token: "xlr_rt_cap_token",
          token_type: "Bearer",
          expires_in: 3600,
          scope: "openid profile.read email.read",
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    if (url.endsWith("/oauth/userinfo")) {
      return new Response(
        JSON.stringify({ sub: "xapp_cap_1", xid: "ada.2026", email: "ada@example.com" }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    return new Response(null, { status: 404 });
  };

  const client = new XelorraClient({
    clientId: "capacitor-app",
    redirectUri: "myapp://auth/callback",
    fetchImpl: mockFetch,
  });

  const result = await loginWithCapacitor({
    client,
    browser: mockBrowser,
    app: mockApp,
  });

  const parsedAuth = new URL(openedUrl);
  assert.equal(parsedAuth.origin, "https://one.xelorra.app");
  assert.equal(parsedAuth.pathname, "/oauth/authorize");
  assert.equal(parsedAuth.searchParams.get("code_challenge_method"), "S256");
  assert.equal(browserClosed, true);
  assert.equal(listenerRemoved, true);
  assert.equal(result.tokens.access_token, "xc_at_cap_token");
  assert.equal(result.user.sub, "xapp_cap_1");

  // Also test XelorraCapacitorAuth.signUp() passes prompt=create & screen_hint=signup
  const capAuth = new XelorraCapacitorAuth({ client, browser: mockBrowser, app: mockApp });
  await capAuth.signUp();
  const parsedSignUp = new URL(openedUrl);
  assert.equal(parsedSignUp.searchParams.get("prompt"), "create");
  assert.equal(parsedSignUp.searchParams.get("screen_hint"), "signup");
});

test("loginWithCapacitor rejects CSRF state mismatch", async () => {
  let appListener: ((event: { url: string }) => void) | null = null;
  const mockApp: CapacitorAppLike = {
    async addListener(_eventName, fn) {
      appListener = fn;
      return { remove() {} };
    },
  };
  const mockBrowser: CapacitorBrowserLike = {
    async open() {
      queueMicrotask(() => {
        appListener?.({ url: "myapp://auth/callback?code=xc_cap_code&state=forged_state" });
      });
    },
    async close() {},
  };

  const client = new XelorraClient({
    clientId: "capacitor-app",
    redirectUri: "myapp://auth/callback",
  });

  await assert.rejects(
    () => loginWithCapacitor({ client, browser: mockBrowser, app: mockApp }),
    /state mismatch/i,
  );
});
