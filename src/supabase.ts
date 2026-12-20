import { XelorraClient, fetchJwks } from "./client.js";
import { DEFAULT_XELORRA_ISSUER } from "./constants.js";
import { XelorraAuthError } from "./errors.js";
import type {
  XelorraJwk,
  XelorraJwksResponse,
  XelorraTokenSet,
  XelorraUserClaims,
} from "./types.js";

/** Verified claims decoded from a Xelorra One ES256 OIDC `id_token`. */
export interface XelorraIdTokenClaims {
  iss: string;
  sub: string;
  aud: string | string[];
  exp: number;
  iat?: number;
  nbf?: number;
  nonce?: string;
  xid?: string | null;
  email?: string;
  email_verified?: boolean;
  phone_number?: string;
  phone_number_verified?: boolean;
  name?: string;
  display_name?: string;
  given_name?: string;
  family_name?: string;
  picture?: string;
  [key: string]: unknown;
}

export interface VerifyXelorraIdTokenOptions {
  /** Compact JWS `id_token` issued by Xelorra One (`/oauth/token` or FedCM `/api/v1/fedcm/id-assertion`). */
  idToken: string;
  /** Expected `aud` (your Xelorra OAuth `client_id`). */
  clientId: string;
  /** Expected `iss` issuer origin. Defaults to `"https://one.xelorra.app"`. */
  issuer?: string;
  /** Alias for `issuer`. */
  baseUrl?: string;
  /** Optional expected OIDC `nonce` claim. */
  nonce?: string;
  /** Clock skew tolerance in seconds for `exp` and `nbf`. Defaults to `60`. */
  clockToleranceSeconds?: number;
  /** Optional explicit Unix timestamp in seconds (primarily for deterministic testing). */
  nowSeconds?: number;
  /** Optional pre-fetched JWKS document (skips network fetch when provided). */
  jwks?: XelorraJwksResponse;
  /** Optional custom `fetch` implementation for fetching `/.well-known/jwks.json`. */
  fetchImpl?: typeof fetch;
}

/** Structural user shape returned by `@supabase/supabase-js` v2 admin/auth calls. */
export interface SupabaseUserLike {
  id: string;
  email?: string;
  user_metadata?: Record<string, unknown>;
  app_metadata?: Record<string, unknown>;
  [key: string]: unknown;
}

/** Structural session shape returned by `@supabase/supabase-js` v2. */
export interface SupabaseSessionLike {
  access_token: string;
  refresh_token: string;
  expires_in?: number;
  expires_at?: number;
  token_type?: string;
  user?: SupabaseUserLike;
  [key: string]: unknown;
}

/**
 * Minimal structural interface compatible with `@supabase/supabase-js` v2 service-role
 * client (`createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY)`), keeping zero hard
 * runtime dependencies in `@xelorra/identity`.
 */
export interface SupabaseAdminClientLike {
  auth: {
    admin: {
      createUser(attributes: {
        email: string;
        email_confirm?: boolean;
        user_metadata?: Record<string, unknown>;
        app_metadata?: Record<string, unknown>;
      }): Promise<{
        data: { user: SupabaseUserLike | null };
        error: { message: string; status?: number; code?: string } | null;
      }>;
      updateUserById?(
        uid: string,
        attributes: {
          email?: string;
          email_confirm?: boolean;
          user_metadata?: Record<string, unknown>;
          app_metadata?: Record<string, unknown>;
        },
      ): Promise<{
        data: { user: SupabaseUserLike | null };
        error: { message: string; status?: number; code?: string } | null;
      }>;
      listUsers?(params?: { page?: number; perPage?: number }): Promise<{
        data: { users: SupabaseUserLike[] };
        error: { message: string; status?: number } | null;
      }>;
      generateLink(params: {
        type: "magiclink";
        email: string;
        options?: Record<string, unknown>;
      }): Promise<{
        data: {
          user?: SupabaseUserLike | null;
          properties?: {
            hashed_token?: string;
            email_otp?: string;
            action_link?: string;
            verification_type?: string;
            [key: string]: unknown;
          };
        };
        error: { message: string; status?: number; code?: string } | null;
      }>;
    };
    verifyOtp?(params: {
      token_hash?: string;
      email?: string;
      token?: string;
      type: "magiclink" | "email";
    }): Promise<{
      data: { user: SupabaseUserLike | null; session: SupabaseSessionLike | null };
      error: { message: string; status?: number; code?: string } | null;
    }>;
  };
}

export interface ExchangeXelorraForSupabaseSessionOptions {
  /** Server-side Supabase client initialized with the `service_role` key. */
  supabase: SupabaseAdminClientLike;
  /** Xelorra OAuth 2.0 `client_id`. */
  clientId: string;
  /** Optional confidential Xelorra `client_secret` (server-side only). */
  clientSecret?: string;
  /** Xelorra One issuer URL. Defaults to `"https://one.xelorra.app"`. */
  issuer?: string;
  /** Alias for `issuer`. */
  baseUrl?: string;
  /**
   * Verified or raw Xelorra ES256 `id_token` (for example from FedCM One Tap or an OIDC callback).
   * Provide either `idToken` OR (`code` + `codeVerifier`).
   */
  idToken?: string;
  /** OAuth authorization code from redirect/popup/mobile callback (paired with `codeVerifier`). */
  code?: string;
  /** PKCE `code_verifier` matching the initial `/oauth/authorize` request. */
  codeVerifier?: string;
  /** Redirect URI used in the initial `/oauth/authorize` request (required when exchanging `code`). */
  redirectUri?: string;
  /** Optional expected OIDC `nonce` when verifying an `id_token`. */
  nonce?: string;
  /**
   * Optional lookup hook to find an existing Supabase user ID by email or Xelorra pairwise `sub`
   * before falling back to `supabase.auth.admin.listUsers`. Recommended for large user tables.
   */
  findExistingUserId?: (lookup: {
    email: string;
    xelorraSub: string;
  }) => string | null | undefined | Promise<string | null | undefined>;
  /** Additional custom metadata merged into `user_metadata`. */
  userMetadata?: Record<string, unknown>;
  /**
   * Optional domain used to synthesize a deterministic non-routable email (`<sub@domain>`) ONLY
   * when the member did not grant `email.read`. When omitted, an `email` claim is required.
   */
  fallbackEmailDomain?: string;
  /** Optional pre-fetched JWKS for deterministic unit testing. */
  jwks?: XelorraJwksResponse;
  /** Optional custom `fetch` implementation. */
  fetchImpl?: typeof fetch;
  /** Optional current Unix timestamp in seconds (for deterministic testing). */
  nowSeconds?: number;
}

export interface XelorraSupabaseSessionResult {
  user: SupabaseUserLike;
  session: SupabaseSessionLike | null;
  xelorraClaims: XelorraIdTokenClaims | XelorraUserClaims;
  xelorraTokens?: XelorraTokenSet;
  hashedToken?: string;
  verificationType: "magiclink";
}

const JWKS_CACHE_TTL_MS = 5 * 60 * 1000;
const jwksCache = new Map<string, { jwks: XelorraJwksResponse; fetchedAt: number }>();

function normalizeIssuer(issuer?: string, baseUrl?: string): string {
  const raw = (issuer || baseUrl || DEFAULT_XELORRA_ISSUER).trim();
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new XelorraAuthError("invalid_config", "issuer / baseUrl must be a valid http(s) URL.");
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new XelorraAuthError("invalid_config", "issuer / baseUrl must use https:// or http://.");
  }
  return raw.replace(/\/+$/, "");
}

function base64UrlToBytes(input: string): Uint8Array {
  const base64 = input.replace(/-/g, "+").replace(/_/g, "/");
  const padLen = (4 - (base64.length % 4)) % 4;
  const padded = base64 + "=".repeat(padLen);

  if (typeof globalThis.atob === "function") {
    const binary = globalThis.atob(padded);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      out[i] = binary.charCodeAt(i);
    }
    return out;
  }

  if (typeof Buffer !== "undefined") {
    return new Uint8Array(Buffer.from(padded, "base64"));
  }

  throw new XelorraAuthError("crypto_unavailable", "No base64url decoder available in this runtime.");
}

function decodeJwtJson<T>(segment: string, label: string): T {
  try {
    const bytes = base64UrlToBytes(segment);
    const text = new TextDecoder().decode(bytes);
    return JSON.parse(text) as T;
  } catch {
    throw new XelorraAuthError("invalid_id_token", `Malformed JWT ${label}.`);
  }
}

function findMatchingEcJwk(jwks: XelorraJwksResponse, kid?: string): XelorraJwk | null {
  const ecKeys = jwks.keys.filter(
    (k) => k.kty === "EC" && k.crv === "P-256" && typeof k.x === "string" && typeof k.y === "string",
  );
  if (kid) {
    return ecKeys.find((k) => k.kid === kid) ?? null;
  }
  return ecKeys.length === 1 ? ecKeys[0]! : (ecKeys[0] ?? null);
}

async function resolveVerificationJwk(
  issuer: string,
  kid: string | undefined,
  explicitJwks?: XelorraJwksResponse,
  fetchImpl?: typeof fetch,
): Promise<XelorraJwk> {
  if (explicitJwks) {
    const match = findMatchingEcJwk(explicitJwks, kid);
    if (!match) {
      throw new XelorraAuthError(
        "jwks_key_not_found",
        `No matching ES256 (P-256) public key found in provided JWKS${kid ? ` for kid "${kid}"` : ""}.`,
      );
    }
    return match;
  }

  const now = Date.now();
  const cached = jwksCache.get(issuer);
  if (cached && now - cached.fetchedAt < JWKS_CACHE_TTL_MS) {
    const match = findMatchingEcJwk(cached.jwks, kid);
    if (match) return match;
  }

  const freshJwks = await fetchJwks({ issuer, fetchImpl });
  jwksCache.set(issuer, { jwks: freshJwks, fetchedAt: now });
  const match = findMatchingEcJwk(freshJwks, kid);
  if (!match) {
    throw new XelorraAuthError(
      "jwks_key_not_found",
      `No matching ES256 (P-256) public key found at ${issuer}/.well-known/jwks.json${kid ? ` for kid "${kid}"` : ""}.`,
    );
  }
  return match;
}

/**
 * Cryptographically verifies a Xelorra One ES256 (ECDSA P-256 + SHA-256) OIDC `id_token`
 * against `https://one.xelorra.app/.well-known/jwks.json` using standard WebCrypto APIs
 * (compatible with Node.js 18+, Deno / Supabase Edge Functions, Cloudflare Workers, and Bun).
 */
export async function verifyXelorraIdToken(
  options: VerifyXelorraIdTokenOptions,
): Promise<XelorraIdTokenClaims> {
  const token = options.idToken?.trim();
  const clientId = options.clientId?.trim();
  if (!token) {
    throw new XelorraAuthError("invalid_id_token", "idToken is required.");
  }
  if (!clientId) {
    throw new XelorraAuthError("invalid_config", "clientId is required to verify id_token audience.");
  }

  const parts = token.split(".");
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
    throw new XelorraAuthError("invalid_id_token", "id_token must be a valid 3-part JWS.");
  }

  const [headerB64, payloadB64, signatureB64] = parts;
  const header = decodeJwtJson<{ alg?: string; kid?: string; typ?: string }>(headerB64, "header");
  if (header.alg !== "ES256") {
    throw new XelorraAuthError(
      "unsupported_alg",
      `Unsupported id_token signing algorithm "${String(header.alg ?? "")}". Expected ES256.`,
    );
  }

  const payload = decodeJwtJson<XelorraIdTokenClaims>(payloadB64, "payload");
  const expectedIssuer = normalizeIssuer(options.issuer, options.baseUrl);
  const nowSeconds = options.nowSeconds ?? Math.floor(Date.now() / 1000);
  const clockTolerance = options.clockToleranceSeconds ?? 60;

  if (!payload.sub || typeof payload.sub !== "string") {
    throw new XelorraAuthError("invalid_id_token", "id_token is missing a valid 'sub' claim.");
  }
  if (typeof payload.iss !== "string" || payload.iss.replace(/\/+$/, "") !== expectedIssuer) {
    throw new XelorraAuthError(
      "invalid_issuer",
      `id_token issuer "${String(payload.iss ?? "")}" does not match "${expectedIssuer}".`,
    );
  }

  const audMatch = Array.isArray(payload.aud)
    ? payload.aud.includes(clientId)
    : payload.aud === clientId;
  if (!audMatch) {
    throw new XelorraAuthError(
      "invalid_audience",
      `id_token audience does not match clientId "${clientId}".`,
    );
  }

  if (typeof payload.exp !== "number" || payload.exp + clockTolerance < nowSeconds) {
    throw new XelorraAuthError("token_expired", "Xelorra id_token has expired.");
  }

  if (typeof payload.nbf === "number" && payload.nbf - clockTolerance > nowSeconds) {
    throw new XelorraAuthError("token_not_active", "Xelorra id_token is not active yet.");
  }

  if (options.nonce && payload.nonce !== options.nonce) {
    throw new XelorraAuthError("invalid_nonce", "Xelorra id_token nonce mismatch.");
  }

  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new XelorraAuthError(
      "crypto_unavailable",
      "WebCrypto SubtleCrypto is required to verify ES256 id_tokens.",
    );
  }

  const jwk = await resolveVerificationJwk(
    expectedIssuer,
    header.kid,
    options.jwks,
    options.fetchImpl,
  );

  const publicKey = await subtle.importKey(
    "jwk",
    {
      kty: "EC",
      crv: "P-256",
      x: jwk.x,
      y: jwk.y,
      ext: true,
    },
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"],
  );

  const signingInput = new TextEncoder().encode(`${headerB64}.${payloadB64}`);
  const signatureBytes = base64UrlToBytes(signatureB64);

  const sigCopy = new Uint8Array(signatureBytes.byteLength);
  sigCopy.set(signatureBytes);
  const inputCopy = new Uint8Array(signingInput.byteLength);
  inputCopy.set(signingInput);

  const valid = await subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    publicKey,
    sigCopy.buffer,
    inputCopy.buffer,
  );

  if (!valid) {
    throw new XelorraAuthError(
      "invalid_signature",
      "Xelorra id_token ES256 signature verification failed.",
    );
  }

  return payload;
}

function isAlreadyRegisteredError(message: string, code?: string): boolean {
  const lower = message.toLowerCase();
  return (
    code === "email_exists" ||
    code === "user_already_exists" ||
    lower.includes("already been registered") ||
    lower.includes("already exists") ||
    lower.includes("duplicate")
  );
}

/**
 * Drop-in server / Supabase Edge Function helper that verifies a Xelorra ES256 `id_token`
 * against `https://one.xelorra.app/.well-known/jwks.json` (or exchanges a PKCE `code` +
 * `codeVerifier`), upserts the user via `supabase.auth.admin`, and mints a Supabase session.
 */
export async function exchangeXelorraForSupabaseSession(
  options: ExchangeXelorraForSupabaseSessionOptions,
): Promise<XelorraSupabaseSessionResult> {
  const issuer = normalizeIssuer(options.issuer, options.baseUrl);
  let xelorraTokens: XelorraTokenSet | undefined;
  let claims: XelorraIdTokenClaims | XelorraUserClaims;

  if (options.idToken) {
    claims = await verifyXelorraIdToken({
      idToken: options.idToken,
      clientId: options.clientId,
      issuer,
      nonce: options.nonce,
      jwks: options.jwks,
      fetchImpl: options.fetchImpl,
      nowSeconds: options.nowSeconds,
    });
  } else if (options.code && options.codeVerifier) {
    const client = new XelorraClient({
      clientId: options.clientId,
      clientSecret: options.clientSecret,
      redirectUri: options.redirectUri,
      issuer,
      fetchImpl: options.fetchImpl,
    });
    xelorraTokens = await client.exchangeCodeForTokens({
      code: options.code,
      codeVerifier: options.codeVerifier,
      redirectUri: options.redirectUri,
    });

    if (xelorraTokens.id_token) {
      const verifiedIdClaims = await verifyXelorraIdToken({
        idToken: xelorraTokens.id_token,
        clientId: options.clientId,
        issuer,
        nonce: options.nonce,
        jwks: options.jwks,
        fetchImpl: options.fetchImpl,
        nowSeconds: options.nowSeconds,
      });
      if (!verifiedIdClaims.email) {
        const userInfo = await client.getUserInfo(xelorraTokens.access_token);
        claims = { ...userInfo, ...verifiedIdClaims, email: verifiedIdClaims.email ?? userInfo.email };
      } else {
        claims = verifiedIdClaims;
      }
    } else {
      claims = await client.getUserInfo(xelorraTokens.access_token);
    }
  } else {
    throw new XelorraAuthError(
      "invalid_request",
      "Provide either `idToken` or (`code` + `codeVerifier`) to exchangeXelorraForSupabaseSession.",
    );
  }

  const email =
    (typeof claims.email === "string" && claims.email.trim()) ||
    (options.fallbackEmailDomain
      ? `${claims.sub.replace(/[^a-zA-Z0-9._-]/g, "_")}@${options.fallbackEmailDomain.replace(/^@/, "")}`
      : "");

  if (!email) {
    throw new XelorraAuthError(
      "missing_email",
      "Xelorra identity claims did not include an email address. Request the `email.read` (or `email`) scope or configure `fallbackEmailDomain`.",
    );
  }

  const mergedUserMetadata: Record<string, unknown> = {
    xelorra_sub: claims.sub,
    ...(claims.xid ? { xelorra_xid: claims.xid } : {}),
    ...(claims.display_name || claims.name
      ? { full_name: claims.display_name || claims.name }
      : {}),
    ...(claims.picture ? { avatar_url: claims.picture } : {}),
    ...(options.userMetadata ?? {}),
  };

  const mergedAppMetadata: Record<string, unknown> = {
    provider: "xelorra",
    providers: ["xelorra"],
    xelorra_sub: claims.sub,
    ...(claims.xid ? { xelorra_xid: claims.xid } : {}),
  };

  const emailConfirm = claims.email_verified !== false;
  let supabaseUser: SupabaseUserLike | null = null;

  const created = await options.supabase.auth.admin.createUser({
    email,
    email_confirm: emailConfirm,
    user_metadata: mergedUserMetadata,
    app_metadata: mergedAppMetadata,
  });

  if (!created.error && created.data.user) {
    supabaseUser = created.data.user;
  } else if (created.error && isAlreadyRegisteredError(created.error.message, created.error.code)) {
    let existingUserId = await options.findExistingUserId?.({
      email,
      xelorraSub: claims.sub,
    });

    if (!existingUserId && typeof options.supabase.auth.admin.listUsers === "function") {
      const listed = await options.supabase.auth.admin.listUsers({ page: 1, perPage: 1000 });
      if (!listed.error) {
        const found = listed.data.users.find(
          (u) =>
            u.email?.toLowerCase() === email.toLowerCase() ||
            u.app_metadata?.xelorra_sub === claims.sub,
        );
        existingUserId = found?.id;
        supabaseUser = found ?? null;
      }
    }

    if (existingUserId && typeof options.supabase.auth.admin.updateUserById === "function") {
      const updated = await options.supabase.auth.admin.updateUserById(existingUserId, {
        email_confirm: emailConfirm,
        user_metadata: mergedUserMetadata,
        app_metadata: mergedAppMetadata,
      });
      if (!updated.error && updated.data.user) {
        supabaseUser = updated.data.user;
      }
    }
  } else if (created.error) {
    throw new XelorraAuthError(
      "supabase_user_upsert_failed",
      created.error.message || "Failed to create Supabase user for Xelorra identity.",
      created.error.status,
    );
  }

  const linkRes = await options.supabase.auth.admin.generateLink({
    type: "magiclink",
    email,
  });

  if (linkRes.error) {
    throw new XelorraAuthError(
      "supabase_session_failed",
      linkRes.error.message || "Failed to generate Supabase sign-in link.",
      linkRes.error.status,
    );
  }

  if (!supabaseUser && linkRes.data.user) {
    supabaseUser = linkRes.data.user;
  }

  const hashedToken = linkRes.data.properties?.hashed_token;
  const emailOtp = linkRes.data.properties?.email_otp;
  let session: SupabaseSessionLike | null = null;

  if (typeof options.supabase.auth.verifyOtp === "function") {
    const otpRes = hashedToken
      ? await options.supabase.auth.verifyOtp({
          token_hash: hashedToken,
          type: "magiclink",
        })
      : emailOtp
        ? await options.supabase.auth.verifyOtp({
            email,
            token: emailOtp,
            type: "email",
          })
        : null;

    if (otpRes?.error) {
      throw new XelorraAuthError(
        "supabase_session_failed",
        otpRes.error.message || "Failed to verify Supabase OTP session.",
        otpRes.error.status,
      );
    }
    if (otpRes?.data.session) {
      session = otpRes.data.session;
    }
    if (otpRes?.data.user) {
      supabaseUser = otpRes.data.user;
    }
  }

  if (!supabaseUser) {
    throw new XelorraAuthError(
      "supabase_user_missing",
      "Supabase did not return a user record for this Xelorra identity.",
    );
  }

  return {
    user: supabaseUser,
    session,
    xelorraClaims: claims,
    xelorraTokens,
    hashedToken,
    verificationType: "magiclink",
  };
}

export interface SupabaseEdgeAuthHandlerOptions {
  /** Factory or singleton Supabase admin client (`service_role`). */
  supabase: SupabaseAdminClientLike | (() => SupabaseAdminClientLike);
  clientId: string;
  clientSecret?: string;
  redirectUri?: string;
  issuer?: string;
  /** Allowed browser origins for CORS (e.g. `["https://app.example.com"]`). */
  allowedOrigins?: string[];
  fallbackEmailDomain?: string;
  fetchImpl?: typeof fetch;
}

/**
 * Drop-in Web Standard / Deno Supabase Edge Function handler accepting JSON:
 * `{ id_token, nonce? }` (FedCM One Tap / OIDC) OR `{ code, code_verifier, redirect_uri? }` (PKCE).
 */
export function createSupabaseEdgeAuthHandler(
  options: SupabaseEdgeAuthHandlerOptions,
): (request: Request) => Promise<Response> {
  return async (request: Request): Promise<Response> => {
    const reqOrigin = request.headers.get("origin");
    const corsHeaders: Record<string, string> = {
      "content-type": "application/json; charset=utf-8",
      "access-control-allow-methods": "POST, OPTIONS",
      "access-control-allow-headers": "content-type, authorization, apikey, x-client-info",
    };

    if (reqOrigin && options.allowedOrigins?.includes(reqOrigin)) {
      corsHeaders["access-control-allow-origin"] = reqOrigin;
      corsHeaders.vary = "Origin";
    }

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    if (request.method !== "POST") {
      return new Response(
        JSON.stringify({ error: "method_not_allowed", error_description: "Use POST." }),
        { status: 405, headers: corsHeaders },
      );
    }

    try {
      const body = (await request.json().catch(() => ({}))) as {
        id_token?: string;
        idToken?: string;
        code?: string;
        code_verifier?: string;
        codeVerifier?: string;
        redirect_uri?: string;
        redirectUri?: string;
        nonce?: string;
      };

      const supabase =
        typeof options.supabase === "function" ? options.supabase() : options.supabase;

      const result = await exchangeXelorraForSupabaseSession({
        supabase,
        clientId: options.clientId,
        clientSecret: options.clientSecret,
        issuer: options.issuer,
        idToken: body.id_token ?? body.idToken,
        code: body.code,
        codeVerifier: body.code_verifier ?? body.codeVerifier,
        redirectUri: body.redirect_uri ?? body.redirectUri ?? options.redirectUri,
        nonce: body.nonce,
        fallbackEmailDomain: options.fallbackEmailDomain,
        fetchImpl: options.fetchImpl,
      });

      return new Response(
        JSON.stringify({
          user: result.user,
          session: result.session,
          hashed_token: result.hashedToken,
          verification_type: result.verificationType,
          xelorra_sub: result.xelorraClaims.sub,
        }),
        { status: 200, headers: corsHeaders },
      );
    } catch (err) {
      const status = err instanceof XelorraAuthError && err.status ? err.status : 400;
      const code = err instanceof XelorraAuthError ? err.code : "supabase_auth_failed";
      const message = err instanceof Error ? err.message : "Failed to exchange Xelorra session.";
      return new Response(JSON.stringify({ error: code, error_description: message }), {
        status,
        headers: corsHeaders,
      });
    }
  };
}
