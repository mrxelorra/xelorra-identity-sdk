import test from "node:test";
import assert from "node:assert/strict";
import { createSign, generateKeyPairSync } from "node:crypto";
import {
  XELORRA_FEDCM_CONFIG_PATH,
  XELORRA_LOGO_FILLS,
  XELORRA_SIGNATURE_HEADER,
  XELORRA_WEBHOOK_EVENTS,
  XELORRA_XO_PATHS,
  XelorraAuthError,
  XelorraClient,
  XelorraInsufficientTierCreditsError,
  XelorraWebhookSignatureError,
  checkSessionSilently,
  completePartnerTask,
  computeWebhookSignature,
  createXelorraXoSvg,
  disconnectOneTap,
  fetchPublicBillingPricing,
  getOAuthClientMeteringStatus,
  signInWithOneTap,
  verifyPartnerTaskPollRequest,
} from "./index.js";
import * as reactEntry from "./react.js";
import {
  XELORRA_FIREBASE_DEFAULT_SCOPES,
  XELORRA_FIREBASE_PROVIDER_ID,
  createFirebaseXelorraProvider,
  getFirebaseXelorraOidcConfig,
  signInWithXelorraFirebasePopup,
} from "./firebase.js";
import {
  createSupabaseEdgeAuthHandler,
  exchangeXelorraForSupabaseSession,
  verifyXelorraIdToken,
  type SupabaseAdminClientLike,
} from "./supabase.js";

function toBase64Url(input: Buffer | string): string {
  const buf = typeof input === "string" ? Buffer.from(input, "utf8") : input;
  return buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function createSignedEs256IdToken(payload: Record<string, unknown>, kid = "xlr-ec-1") {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const jwk = publicKey.export({ format: "jwk" }) as Record<string, string>;
  const header = { alg: "ES256", typ: "JWT", kid };
  const signingInput = `${toBase64Url(JSON.stringify(header))}.${toBase64Url(JSON.stringify(payload))}`;
  const signer = createSign("SHA256");
  signer.update(signingInput);
  signer.end();
  // IEEE P1363 format (64-byte raw r || s) matches RFC 7515 ES256 & WebCrypto ECDSA
  const sig = signer.sign({ key: privateKey, dsaEncoding: "ieee-p1363" });
  const idToken = `${signingInput}.${toBase64Url(sig)}`;
  return {
    idToken,
    jwks: {
      keys: [
        {
          kty: "EC",
          crv: "P-256",
          use: "sig",
          alg: "ES256",
          kid,
          x: jwk.x,
          y: jwk.y,
        },
      ],
    },
  };
}

test("Official Signature XO SVG matches /api/v1/brand/button geometry, fills, and unique per-instance defs IDs", () => {
  const whiteSvg = createXelorraXoSvg({ variant: "white", size: 24 });
  const obsidianSvg = createXelorraXoSvg({ variant: "obsidian", size: 20 });
  const cobaltSvg = createXelorraXoSvg({ variant: "cobalt", size: 32 });

  for (const svg of [whiteSvg, obsidianSvg, cobaltSvg]) {
    assert.ok(svg.includes('viewBox="0 0 1024 1024"'));
    assert.ok(svg.includes(XELORRA_XO_PATHS.oRing));
    assert.ok(svg.includes(XELORRA_XO_PATHS.xLeft));
    assert.ok(svg.includes(XELORRA_XO_PATHS.xTopRight));
    assert.ok(svg.includes(XELORRA_XO_PATHS.xBottomRight));
    assert.ok(svg.includes(XELORRA_XO_PATHS.brClip));
    assert.ok(svg.includes("<mask "));
    assert.ok(svg.includes('fill-rule="evenodd"'));
    assert.equal(svg.includes("M5 7L12.5 16"), false, "Must never emit legacy placeholder Xo mark");
  }

  assert.ok(whiteSvg.includes(`fill="${XELORRA_LOGO_FILLS.white}"`));
  assert.ok(obsidianSvg.includes(`fill="${XELORRA_LOGO_FILLS.obsidian}"`));
  assert.ok(cobaltSvg.includes(`fill="${XELORRA_LOGO_FILLS.cobalt}"`));

  const ringId1 = whiteSvg.match(/id="([^"]+-ring)"/)?.[1];
  const ringId2 = obsidianSvg.match(/id="([^"]+-ring)"/)?.[1];
  const ringId3 = cobaltSvg.match(/id="([^"]+-ring)"/)?.[1];
  assert.ok(ringId1 && ringId2 && ringId3);
  assert.equal(new Set([ringId1, ringId2, ringId3]).size, 3);

  // React v1.2 exports
  assert.equal(typeof reactEntry.XelorraLogo, "function");
  assert.equal(typeof reactEntry.XelorraBrandMark, "function");
  assert.equal(typeof reactEntry.ContinueWithXelorraButton, "function");
  assert.equal(typeof reactEntry.XelorraContinueButton, "function");
  assert.equal(typeof reactEntry.XelorraAuthButton, "function");
});

test("Section 8: HTTP 402 XelorraInsufficientTierCreditsError, completePartnerTask, verifyPartnerTaskPollRequest, and billing/metering endpoints", async () => {
  const signingSecret = "whsec_partner_task_secret_123";
  let capturedSignature = "";
  let capturedBody = "";

  const mockFetch: typeof fetch = async (input, init) => {
    const url = String(input);
    if (url.endsWith("/api/v1/partners/tasks/task_kyc_1/complete") && init?.method === "POST") {
      const headers = init.headers as Record<string, string>;
      capturedSignature = headers[XELORRA_SIGNATURE_HEADER] ?? "";
      capturedBody = String(init.body ?? "");
      return new Response(
        JSON.stringify({
          verified: true,
          completed: true,
          task_id: "task_kyc_1",
          sub: "xapp_user_42",
          points_awarded: 250,
          external_reference: "order_991",
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }

    if (url.endsWith("/api/v1/partners/tasks/task_402/complete")) {
      return new Response(
        JSON.stringify({
          error: "insufficient_tier_credits",
          code: "insufficient_tier_credits",
          exhausted_tiers: ["basic", "deeper"],
          error_description: "Credit balance exhausted for basic and deeper tiers.",
        }),
        { status: 402, headers: { "content-type": "application/json" } },
      );
    }

    if (url.endsWith("/api/v1/billing/pricing/public")) {
      return new Response(
        JSON.stringify({
          currency: "USD",
          tiers: { basic: { freeAllowance: 100 }, middle: {}, deeper: {} },
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }

    if (url.includes("/api/v1/oauth/clients/acme-app?scope=")) {
      return new Response(
        JSON.stringify({
          client_id: "acme-app",
          meteringStatus: {
            allowed: false,
            exhaustedTiers: ["deeper"],
            userMessage: "Developer deeper KYC credits exhausted.",
          },
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }

    return new Response(null, { status: 404 });
  };

  const completion = await completePartnerTask({
    taskId: "task_kyc_1",
    clientId: "acme-app",
    sub: "xapp_user_42",
    externalReference: "order_991",
    proof: { tx: "abc" },
    signingSecret,
    timestampSeconds: 1764200000,
    fetchImpl: mockFetch,
  });

  assert.equal(completion.verified, true);
  assert.equal(completion.points_awarded, 250);
  const expectedSig = await computeWebhookSignature(capturedBody, signingSecret, 1764200000);
  assert.equal(capturedSignature, expectedSig);

  // HTTP 402 -> XelorraInsufficientTierCreditsError
  await assert.rejects(
    () =>
      completePartnerTask({
        taskId: "task_402",
        sub: "xapp_user_42",
        signingSecret,
        fetchImpl: mockFetch,
      }),
    (err: unknown) =>
      err instanceof XelorraInsufficientTierCreditsError &&
      err.status === 402 &&
      err.code === "insufficient_tier_credits" &&
      err.exhaustedTiers.join(",") === "basic,deeper",
  );

  // Outbound partner task poll verification
  const nowSec = 1764200100;
  const pollPayload = JSON.stringify({
    event: "partner_task.verify",
    task_id: "task_kyc_1",
    client_id: "acme-app",
    app_slug: "acme",
    sub: "xapp_user_42",
    pairwise_sub: "xapp_user_42",
    dry_run: false,
    checked_at: "2026-12-20T00:00:00.000Z",
  });
  const pollSig = await computeWebhookSignature(pollPayload, signingSecret, nowSec);
  const pollReq = await verifyPartnerTaskPollRequest({
    rawBody: pollPayload,
    signatureHeader: pollSig,
    signingSecret,
    nowSeconds: nowSec,
  });
  assert.equal(pollReq.event, "partner_task.verify");
  assert.equal(pollReq.task_id, "task_kyc_1");
  assert.equal(pollReq.sub, "xapp_user_42");

  // Tampered poll body rejected
  await assert.rejects(
    () =>
      verifyPartnerTaskPollRequest({
        rawBody: pollPayload.replace("xapp_user_42", "xapp_evil"),
        signatureHeader: pollSig,
        signingSecret,
        nowSeconds: nowSec,
      }),
    (err: unknown) =>
      err instanceof XelorraWebhookSignatureError && err.code === "invalid_signature",
  );

  // Public billing pricing & pre-flight metering status
  const pricing = await fetchPublicBillingPricing({ fetchImpl: mockFetch });
  assert.equal(pricing.currency, "USD");
  const metering = await getOAuthClientMeteringStatus("acme-app", {
    scopes: ["openid", "kyc.assertion.read"],
    fetchImpl: mockFetch,
  });
  assert.equal(metering.meteringStatus?.allowed, false);
  assert.deepEqual(metering.meteringStatus?.exhaustedTiers, ["deeper"]);

  assert.equal(XELORRA_WEBHOOK_EVENTS.CREDITS_LOW_BALANCE, "credits.low_balance");
  assert.equal(XELORRA_WEBHOOK_EVENTS.CREDITS_EXHAUSTED, "credits.exhausted");
  assert.equal(XELORRA_WEBHOOK_EVENTS.PARTNER_TASK_VERIFIED, "partner_task.verified");
});

test("Section 9 Popup Mode: loginWithPopup enforces origin, callback type, state, and exchanges PKCE code", async () => {
  const listeners = new Set<(event: MessageEvent) => void>();
  let openedUrl = "";
  let popupClosed = false;

  const prevWindow = (globalThis as Record<string, unknown>).window;
  const prevDocument = (globalThis as Record<string, unknown>).document;
  const prevScreen = (globalThis as Record<string, unknown>).screen;

  try {
    (globalThis as Record<string, unknown>).screen = { width: 1440, height: 900 };
    (globalThis as Record<string, unknown>).document = {
      documentElement: { clientWidth: 1440, clientHeight: 900 },
    };
    (globalThis as Record<string, unknown>).window = {
      screenLeft: 0,
      screenTop: 0,
      innerWidth: 1440,
      innerHeight: 900,
      addEventListener(type: string, fn: (event: MessageEvent) => void) {
        if (type === "message") listeners.add(fn);
      },
      removeEventListener(type: string, fn: (event: MessageEvent) => void) {
        if (type === "message") listeners.delete(fn);
      },
      open(url: string) {
        openedUrl = url;
        const parsed = new URL(url);
        const state = parsed.searchParams.get("state");
        const fakePopup = {
          get closed() {
            return popupClosed;
          },
          close() {
            popupClosed = true;
          },
        };
        queueMicrotask(() => {
          // 1. Untrusted origin MUST be ignored
          for (const fn of listeners) {
            fn({
              origin: "https://evil.example.com",
              data: { type: "xelorra:oauth:callback", code: "evil_code", state },
            } as MessageEvent);
          }
          // 2. Trusted origin with matching state MUST succeed
          for (const fn of listeners) {
            fn({
              origin: "https://one.xelorra.app",
              data: { type: "xelorra:oauth:callback", code: "xc_popup_code", state },
            } as MessageEvent);
          }
        });
        return fakePopup;
      },
    };

    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url.endsWith("/oauth/token")) {
        const body = JSON.parse(String(init?.body)) as Record<string, string>;
        assert.equal(body.code, "xc_popup_code");
        assert.ok(body.code_verifier.length >= 43);
        return new Response(
          JSON.stringify({
            access_token: "xc_at_popup",
            refresh_token: "xlr_rt_popup",
            token_type: "Bearer",
            expires_in: 3600,
            scope: "openid profile.read email.read",
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (url.endsWith("/oauth/userinfo")) {
        return new Response(
          JSON.stringify({ sub: "xapp_popup_user", xid: "ada.2026", email: "ada@example.com" }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      return new Response(null, { status: 404 });
    };

    const client = new XelorraClient({
      clientId: "acme-app",
      redirectUri: "https://acme.example.com/auth/callback",
      fetchImpl: mockFetch,
    });

    const result = await client.loginWithPopup();
    const parsedUrl = new URL(openedUrl);
    assert.equal(parsedUrl.origin, "https://one.xelorra.app");
    assert.equal(parsedUrl.pathname, "/oauth/authorize");
    assert.equal(parsedUrl.searchParams.get("response_mode"), "web_message");
    assert.equal(parsedUrl.searchParams.get("display"), "popup");
    assert.equal(parsedUrl.searchParams.get("code_challenge_method"), "S256");
    assert.equal(result.tokens.access_token, "xc_at_popup");
    assert.equal(result.user.sub, "xapp_popup_user");
    assert.equal(listeners.size, 0, "Message listener must be cleaned up");
  } finally {
    (globalThis as Record<string, unknown>).window = prevWindow;
    (globalThis as Record<string, unknown>).document = prevDocument;
    (globalThis as Record<string, unknown>).screen = prevScreen;
  }
});

test("Section 9 Web One Tap (FedCM) and Silent Session Check (prompt=none)", async () => {
  let capturedGetReq: Record<string, unknown> | null = null;
  let capturedDisconnectReq: Record<string, unknown> | null = null;

  const prevNavigator = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  const prevIdentityCredential = (globalThis as Record<string, unknown>).IdentityCredential;
  const prevWindow = (globalThis as Record<string, unknown>).window;
  const prevDocument = (globalThis as Record<string, unknown>).document;

  try {
    Object.defineProperty(globalThis, "navigator", {
      configurable: true,
      value: {
        credentials: {
          async get(req: Record<string, unknown>) {
            capturedGetReq = req;
            return { token: "es256.fedcm.id_token", isAutoSelected: true };
          },
        },
      },
    });
    (globalThis as Record<string, unknown>).IdentityCredential = {
      async disconnect(req: Record<string, unknown>) {
        capturedDisconnectReq = req;
      },
    };

    const oneTapRes = await signInWithOneTap({
      clientId: "acme-app",
      nonce: "nonce_fedcm_1",
      autoSelect: true,
    });
    assert.equal(oneTapRes.token, "es256.fedcm.id_token");
    assert.equal(oneTapRes.idToken, "es256.fedcm.id_token");
    assert.equal(oneTapRes.isAutoSelected, true);

    const providers = (
      (capturedGetReq as { identity: { providers: Array<Record<string, unknown>> } }).identity
        .providers
    );
    assert.equal(
      providers[0]?.configURL,
      `https://one.xelorra.app${XELORRA_FEDCM_CONFIG_PATH}`,
    );
    assert.equal(providers[0]?.clientId, "acme-app");
    assert.equal(providers[0]?.nonce, "nonce_fedcm_1");
    assert.equal((capturedGetReq as { mediation: string }).mediation, "silent");

    await disconnectOneTap({ clientId: "acme-app", accountHint: "ada@example.com" });
    assert.deepEqual(capturedDisconnectReq, {
      configURL: "https://one.xelorra.app/api/v1/fedcm/config.json",
      clientId: "acme-app",
      accountHint: "ada@example.com",
    });

    // Silent session check -> login_required returns clean fallbackRecommended: true
    const listeners = new Set<(e: MessageEvent) => void>();
    let iframeSrc = "";
    const bodyChildren: unknown[] = [];

    (globalThis as Record<string, unknown>).window = {
      addEventListener(type: string, fn: (e: MessageEvent) => void) {
        if (type === "message") listeners.add(fn);
      },
      removeEventListener(type: string, fn: (e: MessageEvent) => void) {
        if (type === "message") listeners.delete(fn);
      },
    };
    (globalThis as Record<string, unknown>).document = {
      body: {
        appendChild(node: { src: string; parentNode: unknown }) {
          node.parentNode = this;
          bodyChildren.push(node);
          iframeSrc = node.src;
          const parsed = new URL(iframeSrc);
          const state = parsed.searchParams.get("state");
          queueMicrotask(() => {
            for (const fn of listeners) {
              fn({
                origin: "https://one.xelorra.app",
                data: {
                  type: "xelorra:oauth:callback",
                  error: "login_required",
                  error_description: "No active member session.",
                  state,
                },
              } as MessageEvent);
            }
          });
        },
        removeChild(node: unknown) {
          const idx = bodyChildren.indexOf(node);
          if (idx >= 0) bodyChildren.splice(idx, 1);
        },
      },
      createElement() {
        return {
          style: {},
          src: "",
          parentNode: null,
          tabIndex: 0,
          setAttribute() {},
        };
      },
    };

    const silentResult = await checkSessionSilently({
      clientId: "acme-app",
      redirectUri: "https://acme.example.com/auth/callback",
    });
    const parsedSilent = new URL(iframeSrc);
    assert.equal(parsedSilent.searchParams.get("prompt"), "none");
    assert.equal(parsedSilent.searchParams.get("response_mode"), "web_message");
    assert.equal(silentResult.authenticated, false);
    assert.equal(silentResult.error, "login_required");
    assert.equal(silentResult.fallbackRecommended, true);
    assert.equal(bodyChildren.length, 0, "Hidden iframe must be removed on cleanup");
    assert.equal(listeners.size, 0);
  } finally {
    if (prevNavigator) {
      Object.defineProperty(globalThis, "navigator", prevNavigator);
    }
    (globalThis as Record<string, unknown>).IdentityCredential = prevIdentityCredential;
    (globalThis as Record<string, unknown>).window = prevWindow;
    (globalThis as Record<string, unknown>).document = prevDocument;
  }
});

test("Firebase Custom OIDC adapter configures oidc.xelorra with openid profile email", async () => {
  const consoleConfig = getFirebaseXelorraOidcConfig({ clientId: "firebase-client-1" });
  assert.equal(consoleConfig.providerId, XELORRA_FIREBASE_PROVIDER_ID);
  assert.equal(consoleConfig.issuer, "https://one.xelorra.app");
  assert.equal(consoleConfig.tokenEndpointAuthMethod, "client_secret_basic");
  assert.deepEqual(consoleConfig.scopes, [...XELORRA_FIREBASE_DEFAULT_SCOPES]);

  class MockOAuthProvider {
    readonly providerId: string;
    readonly addedScopes: string[] = [];
    customParams: Record<string, string> = {};
    constructor(providerId: string) {
      this.providerId = providerId;
    }
    addScope(scope: string) {
      this.addedScopes.push(scope);
    }
    setCustomParameters(params: Record<string, string>) {
      this.customParams = params;
    }
  }

  const provider = createFirebaseXelorraProvider(MockOAuthProvider, {
    prompt: "create",
    screenHint: "signup",
    loginHint: "ada.2026",
  });
  assert.equal(provider.providerId, "oidc.xelorra");
  assert.deepEqual(provider.addedScopes, ["openid", "profile", "email"]);
  assert.deepEqual(provider.customParams, {
    prompt: "create",
    screen_hint: "signup",
    login_hint: "ada.2026",
  });

  const popupResult = await signInWithXelorraFirebasePopup(
    { app: "mock-auth" },
    async (_auth, p) => ({ uid: "fb_uid_1", providerId: p.providerId }),
    MockOAuthProvider,
  );
  assert.equal(popupResult.providerId, "oidc.xelorra");
});

test("Supabase adapter verifies real ES256 JWKS id_token, upserts user, and returns Supabase session", async () => {
  const nowSec = Math.floor(Date.now() / 1000);
  const { idToken, jwks } = createSignedEs256IdToken({
    iss: "https://one.xelorra.app",
    sub: "xapp_supa_99",
    aud: "supa-client-1",
    exp: nowSec + 600,
    iat: nowSec,
    nonce: "nonce_supa_1",
    xid: "ada.2026",
    email: "ada@example.com",
    email_verified: true,
    display_name: "Ada Lovelace",
  });

  // 1. Direct ES256 JWKS verification
  const claims = await verifyXelorraIdToken({
    idToken,
    clientId: "supa-client-1",
    nonce: "nonce_supa_1",
    jwks,
    nowSeconds: nowSec,
  });
  assert.equal(claims.sub, "xapp_supa_99");
  assert.equal(claims.email, "ada@example.com");

  // Tampered payload rejected
  const tamperedParts = idToken.split(".");
  const tamperedPayload = toBase64Url(
    JSON.stringify({
      iss: "https://one.xelorra.app",
      sub: "xapp_admin_evil",
      aud: "supa-client-1",
      exp: nowSec + 600,
    }),
  );
  await assert.rejects(
    () =>
      verifyXelorraIdToken({
        idToken: `${tamperedParts[0]}.${tamperedPayload}.${tamperedParts[2]}`,
        clientId: "supa-client-1",
        jwks,
        nowSeconds: nowSec,
      }),
    (err: unknown) => err instanceof XelorraAuthError && err.code === "invalid_signature",
  );

  // Wrong audience rejected
  await assert.rejects(
    () =>
      verifyXelorraIdToken({
        idToken,
        clientId: "wrong-client",
        jwks,
        nowSeconds: nowSec,
      }),
    (err: unknown) => err instanceof XelorraAuthError && err.code === "invalid_audience",
  );

  // 2. Full exchangeXelorraForSupabaseSession + Edge Function handler
  const users = new Map<string, { id: string; email: string; user_metadata?: Record<string, unknown>; app_metadata?: Record<string, unknown> }>();

  const mockSupabase: SupabaseAdminClientLike = {
    auth: {
      admin: {
        async createUser(attrs) {
          if (users.has(attrs.email)) {
            return {
              data: { user: null },
              error: { message: "User already registered", code: "email_exists", status: 422 },
            };
          }
          const user = {
            id: "supa_uid_1",
            email: attrs.email,
            user_metadata: attrs.user_metadata,
            app_metadata: attrs.app_metadata,
          };
          users.set(attrs.email, user);
          return { data: { user }, error: null };
        },
        async listUsers() {
          return { data: { users: [...users.values()] }, error: null };
        },
        async updateUserById(uid, attrs) {
          const existing = [...users.values()].find((u) => u.id === uid);
          if (existing) {
            existing.user_metadata = attrs.user_metadata;
            existing.app_metadata = attrs.app_metadata;
            return { data: { user: existing }, error: null };
          }
          return { data: { user: null }, error: { message: "not found" } };
        },
        async generateLink({ email }) {
          return {
            data: {
              user: users.get(email) ?? null,
              properties: { hashed_token: "supa_hashed_magic_tok" },
            },
            error: null,
          };
        },
      },
      async verifyOtp({ token_hash }) {
        assert.equal(token_hash, "supa_hashed_magic_tok");
        const user = users.get("ada@example.com")!;
        return {
          data: {
            user,
            session: {
              access_token: "supa_jwt_access",
              refresh_token: "supa_jwt_refresh",
              expires_in: 3600,
              token_type: "bearer",
              user,
            },
          },
          error: null,
        };
      },
    },
  };

  // First login creates Supabase user and returns live session
  const firstResult = await exchangeXelorraForSupabaseSession({
    supabase: mockSupabase,
    clientId: "supa-client-1",
    idToken,
    nonce: "nonce_supa_1",
    jwks,
    nowSeconds: nowSec,
  });
  assert.equal(firstResult.user.id, "supa_uid_1");
  assert.equal(firstResult.session?.access_token, "supa_jwt_access");
  assert.equal(firstResult.xelorraClaims.sub, "xapp_supa_99");

  // Second login updates existing user cleanly and mints session via Edge Function handler
  const mockJwksFetch: typeof fetch = async (input) => {
    if (String(input).endsWith("/.well-known/jwks.json")) {
      return new Response(JSON.stringify(jwks), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    return new Response(null, { status: 404 });
  };

  const edgeHandler = createSupabaseEdgeAuthHandler({
    supabase: mockSupabase,
    clientId: "supa-client-1",
    allowedOrigins: ["https://app.example.com"],
    fetchImpl: mockJwksFetch,
  });

  const edgeRes = await edgeHandler(
    new Request("https://project.supabase.co/functions/v1/xelorra-auth", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: "https://app.example.com",
      },
      body: JSON.stringify({ id_token: idToken, nonce: "nonce_supa_1" }),
    }),
  );
  assert.equal(edgeRes.status, 200);
  assert.equal(edgeRes.headers.get("access-control-allow-origin"), "https://app.example.com");
  const edgeJson = (await edgeRes.json()) as { session: { access_token: string }; xelorra_sub: string };
  assert.equal(edgeJson.session.access_token, "supa_jwt_access");
  assert.equal(edgeJson.xelorra_sub, "xapp_supa_99");
});
