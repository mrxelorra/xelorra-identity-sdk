import type { XelorraScope, XelorraWebhookEventType } from "./constants.js";

export type XelorraEnvironment = "development" | "staging" | "production";

/**
 * Standard OIDC `prompt` parameter values supported by Xelorra One.
 * Use `"create"` (or `buildSignUpUrl` / `signUp`) to send new users straight
 * to Xelorra ID registration before returning to the OAuth consent screen.
 */
export type XelorraPrompt = "login" | "consent" | "create" | "none";

/**
 * Configuration options for initializing `XelorraClient` or calling
 * standalone functional helpers.
 */
export interface XelorraClientConfig {
  /** Public OAuth 2.0 client identifier registered on Xelorra One. */
  clientId: string;
  /**
   * Default callback URL registered for this client.
   * Optional for backend-only clients that only call `introspectToken` or `revokeToken`.
   */
  redirectUri?: string;
  /**
   * Optional confidential client secret for server-side token exchange,
   * refresh, introspection, or revocation calls. Never expose in browser bundles.
   */
  clientSecret?: string;
  /** Base URL of the Xelorra Identity issuer. Defaults to `"https://one.xelorra.app"`. */
  issuer?: string;
  /** Alias for `issuer`. Takes effect when `issuer` is omitted. */
  baseUrl?: string;
  /** Target deployment environment label. Defaults to `"production"`. */
  environment?: XelorraEnvironment;
  /** Default OAuth scopes requested during authorization. */
  scopes?: (XelorraScope | (string & {}))[];
  /** Optional custom `fetch` implementation for tests or custom HTTP agents. */
  fetchImpl?: typeof fetch;
}

/** Backwards-compatible alias for `XelorraClientConfig`. */
export type XelorraAuthConfig = XelorraClientConfig;

/** Options for public zero-auth helper calls (discovery, JWKS, passport QR verify, XID check). */
export interface XelorraPublicRequestOptions {
  /** Base URL of the Xelorra Identity issuer. Defaults to `"https://one.xelorra.app"`. */
  issuer?: string;
  /** Alias for `issuer`. */
  baseUrl?: string;
  /** Optional custom `fetch` implementation. */
  fetchImpl?: typeof fetch;
}

/** RFC 7636 PKCE S256 verifier, challenge, and CSRF state bundle. */
export interface PkcePair {
  codeVerifier: string;
  codeChallenge: string;
  codeChallengeMethod: "S256";
  state: string;
}

/** OpenID Connect Discovery document from `GET /.well-known/openid-configuration`. */
export interface XelorraDiscoveryDocument {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  userinfo_endpoint: string;
  introspection_endpoint: string;
  revocation_endpoint: string;
  end_session_endpoint: string;
  jwks_uri: string;
  scopes_supported: string[];
  code_challenge_methods_supported: string[];
  [key: string]: unknown;
}

/** Single JSON Web Key from `GET /.well-known/jwks.json`. */
export interface XelorraJwk {
  kty: string;
  kid?: string;
  use?: string;
  alg?: string;
  n?: string;
  e?: string;
  crv?: string;
  x?: string;
  y?: string;
  [key: string]: unknown;
}

/** JSON Web Key Set from `GET /.well-known/jwks.json`. */
export interface XelorraJwksResponse {
  keys: XelorraJwk[];
}

/** Options accepted by `buildAuthorizeUrl`, `buildSignInUrl`, and `loginWithRedirect`. */
export interface AuthorizeUrlOptions {
  /** Override default scopes for this authorization request. */
  scopes?: (XelorraScope | (string & {}))[];
  /** Custom CSRF state string. Generated automatically when omitted. */
  state?: string;
  /** Pre-generated PKCE pair. Generated automatically when omitted. */
  pkce?: PkcePair;
  /** Override the client's default `redirectUri` for this request. */
  redirectUri?: string;
  /** Optional OIDC `nonce` parameter bound to the issued `id_token`. */
  nonce?: string;
  /** Optional OIDC `prompt` directive (`"create"`, `"login"`, `"consent"`, or `"none"`). */
  prompt?: XelorraPrompt;
  /** Optional screen hint (`"signup"` directs unauthenticated users to `/register`). */
  screenHint?: "signup" | "login" | (string & {});
  /** Optional email or memorable XID (`username` or `username.2026`) hint. */
  loginHint?: string;
  /** Additional custom query parameters appended to `/oauth/authorize`. */
  extraParams?: Record<string, string>;
}

/** Options accepted by `exchangeCodeForTokens`. */
export interface ExchangeCodeOptions {
  /** Authorization code returned on the redirect callback. */
  code: string;
  /** PKCE `code_verifier` matching the `code_challenge` sent to `/oauth/authorize`. */
  codeVerifier: string;
  /** Redirect URI used in the initial authorize request. Falls back to `config.redirectUri`. */
  redirectUri?: string;
}

/** Options accepted by `refreshTokens`. */
export interface RefreshTokensOptions {
  /** Active single-use rotating refresh token issued by Xelorra One. */
  refreshToken: string;
  /** Optional narrowed scope list for the refreshed token. */
  scope?: string;
}

/** OAuth 2.0 token response returned by `POST /oauth/token`. */
export interface XelorraTokenSet {
  access_token: string;
  refresh_token?: string;
  id_token?: string;
  token_type: "Bearer";
  expires_in: number;
  scope: string;
  xid?: string | null;
  user?: XelorraUserClaims;
}

/** Minimum-disclosure Reusable KYC verification assertion from `POST /api/v1/verify/assertion`. */
export interface XelorraKycAssertion {
  verification_status: "verified" | "pending" | "unverified";
  verification_type: "government_identity" | "ecosystem_identity";
  verification_reference: string | null;
  verified_at: string | null;
  credential_category?: "nin" | "bvn" | "national_id";
  /** Optional compatibility field when returned by legacy or extended verifiers. */
  verification_level?: string;
  country?: string | null;
  [key: string]: unknown;
}

/** Response returned when verifying a signed assertion string via `POST /api/v1/verify/assertion` (`{ assertion }`). */
export interface XelorraSignedAssertionVerificationResult {
  valid: boolean;
  payload?: Record<string, unknown>;
  error?: string;
  [key: string]: unknown;
}

/** User identity claims returned by `GET /oauth/userinfo`. */
export interface XelorraUserClaims {
  /** Pairwise tenant-isolated subject (`xapp_...`) for third-party apps, or `xid` for first-party apps. */
  sub: string;
  xid?: string | null;
  display_name?: string;
  name?: string;
  given_name?: string;
  family_name?: string;
  picture?: string;
  email?: string;
  /** Boolean flag; may be `false` until email ownership is proven. */
  email_verified?: boolean;
  phone_number?: string;
  /** Boolean flag; may be `false` until phone ownership is proven. */
  phone_number_verified?: boolean;
  address?: Record<string, unknown> | string;
  country?: string;
  /** Optional; may be omitted when the member has not completed NIN/BVN verification. */
  verification_level?: string;
  /** Optional; may be omitted when the member has not completed NIN/BVN verification. */
  verification_status?: string;
  /** Optional; may be omitted when the member has not added NIN/BVN. */
  kyc_status?: string;
  /** Optional; may be omitted when the member has not added NIN. */
  nin_verified?: boolean;
  /** Optional; may be omitted when the member has not added BVN. */
  bvn_verified?: boolean;
  membership_status?: string;
  tier?: string;
  passport?: Record<string, unknown> | null;
  rewards?: Record<string, unknown> | null;
  wallet?: Record<string, unknown> | null;
  /** Optional; may be omitted or `null` when the member has not completed Reusable KYC. */
  kyc_assertion?: XelorraKycAssertion | null;
  [key: string]: unknown;
}

/** Typed token introspection payload returned by `POST /oauth/introspect`. */
export interface XelorraIntrospectionResult {
  active: boolean;
  connected: boolean;
  client_id: string | null;
  sub: string | null;
  xid: string | null;
  scope: string | null;
  exp: number | null;
  iat?: number | null;
  reason: "access_revoked" | "account_suspended" | "missing_token" | (string & {}) | null;
}

/** Response returned by `POST /oauth/revoke`. */
export interface XelorraRevokeResult {
  revoked: boolean;
}

/** Options accepted by `buildLogoutUrl` (`GET /oauth/logout`). */
export interface XelorraLogoutUrlOptions {
  /** Validated post-logout redirect URI. */
  postLogoutRedirectUri?: string;
  /** Optional OIDC `id_token_hint` identifying the ending session. */
  idTokenHint?: string;
  /** Optional opaque state echoed back to `postLogoutRedirectUri`. */
  state?: string;
}

/** Response returned by `POST /oauth/logout`. */
export interface XelorraLogoutResult {
  loggedOut: boolean;
  message?: string;
}

/** Options for `verifyPassportToken`. */
export interface VerifyPassportTokenOptions extends XelorraPublicRequestOptions {
  /**
   * Choose `"public"` (`GET /api/v1/public/verify/:token`, logs scan to member's
   * "Who checked my passport" history) or `"selective"` (`GET /api/v1/verify/:token`).
   * Defaults to `"public"`.
   */
  endpoint?: "public" | "selective";
}

/** Canonical verification status returned by `GET /api/v1/public/verify/:token`. */
export type XelorraPassportVerificationStatus =
  | "valid"
  | "expired"
  | "revoked"
  | "not_found"
  | (string & {});

/** Response returned by `GET /api/v1/public/verify/:token` or `GET /api/v1/verify/:token`. */
export interface XelorraPassportVerificationResult {
  /** Optional boolean validity indicator; may be omitted when `status` is used directly. */
  valid?: boolean;
  /** Verification status (`"valid" | "expired" | "revoked" | "not_found"`). */
  status?: XelorraPassportVerificationStatus;
  reason?: string;
  /** Member XID when `status === "valid"`; `null` or omitted when `status !== "valid"`. */
  xid?: string | null;
  /** Masked XID returned by the public verifier when `status === "valid"`. */
  maskedXid?: string | null;
  /** Member display name when `status === "valid"`; omitted when `status !== "valid"` (e.g. external QR toggled OFF). */
  displayName?: string | null;
  name?: string | null;
  membershipStatus?: string | null;
  verificationLevel?: string | null;
  faceEnrolled?: boolean;
  tier?: string | null;
  verified?: boolean;
  memberSince?: string;
  mode?: string;
  expiresAt?: string;
  checkedAt?: string;
  sharedFields?: string[];
  disclaimer?: string;
  [key: string]: unknown;
}

/** Response returned by `GET /api/v1/xid/check?username=<handle>` for hybrid memorable handles (`[a-z0-9.]`). */
export interface XelorraXidAvailabilityResult {
  available: boolean;
  username?: string;
  normalized?: string;
  suggestions?: string[];
  reason?: string;
  [key: string]: unknown;
}

/** Official "Continue with Xelorra" button variants (SDK Contract Lock Section 7). */
export type XelorraBrandButtonVariant = "obsidian" | "light" | "cobalt";

/** Official "Continue with Xelorra" button sizes (`sm`: 40px, `md`: 46px, `lg`: 52px). */
export type XelorraBrandButtonSize = "sm" | "md" | "lg";

/** Official "Continue with Xelorra" button shapes (`rounded`: 10–14px, `pill`: 9999px). */
export type XelorraBrandButtonShape = "rounded" | "pill";

/** Public brand button specification returned by `GET /api/v1/brand/button`. */
export interface XelorraBrandButtonSpec {
  whiteSvg?: string;
  obsidianSvg?: string;
  cobaltSvg?: string;
  defaultLabel?: string;
  labels?: string[];
  variants?: Record<string, unknown> | string[];
  sizes?: Record<string, unknown> | string[];
  shapes?: Record<string, unknown> | string[];
  assets?: Record<string, string>;
  scriptUrl?: string;
  [key: string]: unknown;
}

/** Payload delivered with `connection.revoked` (and legacy `user.access_revoked`) webhook events. */
export interface XelorraConnectionRevokedEventData {
  xid: string | null;
  sub: string;
  client_id: string;
  revoked_at: string;
  reason: "user_disconnected" | (string & {});
  [key: string]: unknown;
}

/** Backwards-compatible alias for `XelorraConnectionRevokedEventData`. */
export type XelorraAccessRevokedEventData = XelorraConnectionRevokedEventData;

/** Payload delivered with `connection.created` webhook events. */
export interface XelorraConnectionCreatedEventData {
  xid?: string | null;
  sub: string;
  client_id: string;
  scopes?: string[];
  connected_at?: string;
  [key: string]: unknown;
}

/** Payload delivered with `connection.scopes_updated` (and legacy `user.permissions_updated`) webhook events. */
export interface XelorraConnectionScopesUpdatedEventData {
  xid?: string | null;
  sub: string;
  client_id: string;
  scopes?: string[];
  updated_at?: string;
  [key: string]: unknown;
}

/** Backwards-compatible alias for `XelorraConnectionScopesUpdatedEventData`. */
export type XelorraPermissionsUpdatedEventData = XelorraConnectionScopesUpdatedEventData;

/** Payload delivered with `session.revoked` (and legacy `user.account_suspended`) webhook events. */
export interface XelorraSessionRevokedEventData {
  xid?: string | null;
  sub: string;
  client_id?: string;
  session_id?: string;
  revoked_at?: string;
  suspended_at?: string;
  reason?: string;
  [key: string]: unknown;
}

/** Backwards-compatible alias for `XelorraSessionRevokedEventData`. */
export type XelorraAccountSuspendedEventData = XelorraSessionRevokedEventData;

/** Payload delivered with verification & KYC webhook events (`user.verification.updated`, `kyc.status.updated`, `kyc.assertion.issued`). */
export interface XelorraVerificationEventData {
  xid?: string | null;
  sub: string;
  client_id?: string;
  verification_status?: XelorraKycAssertion["verification_status"];
  verification_type?: XelorraKycAssertion["verification_type"];
  verification_reference?: string | null;
  verified_at?: string;
  [key: string]: unknown;
}

/** Payload delivered with Digital Passport QR webhook events (`passport.token.rotated`, `passport.token.revoked`). */
export interface XelorraPassportTokenEventData {
  xid?: string | null;
  sub?: string;
  token_id?: string;
  rotated_at?: string;
  revoked_at?: string;
  reason?: string;
  [key: string]: unknown;
}

/** Generic signed webhook envelope sent by Xelorra One. */
export interface XelorraWebhookEnvelope<
  TType extends string = XelorraWebhookEventType,
  TData extends Record<string, unknown> = Record<string, unknown>,
> {
  id: string;
  type: TType;
  created_at: string;
  client_id: string;
  data: TData;
}

export type XelorraConnectionCreatedWebhookEvent = XelorraWebhookEnvelope<
  "connection.created",
  XelorraConnectionCreatedEventData
>;

export type XelorraConnectionScopesUpdatedWebhookEvent = XelorraWebhookEnvelope<
  "connection.scopes_updated",
  XelorraConnectionScopesUpdatedEventData
>;

export type XelorraConnectionRevokedWebhookEvent = XelorraWebhookEnvelope<
  "connection.revoked",
  XelorraConnectionRevokedEventData
>;

export type XelorraUserProfileUpdatedWebhookEvent = XelorraWebhookEnvelope<
  "user.profile.updated",
  Record<string, unknown>
>;

export type XelorraUserVerificationUpdatedWebhookEvent = XelorraWebhookEnvelope<
  "user.verification.updated",
  XelorraVerificationEventData
>;

export type XelorraKycStatusUpdatedWebhookEvent = XelorraWebhookEnvelope<
  "kyc.status.updated",
  XelorraVerificationEventData
>;

export type XelorraKycAssertionIssuedWebhookEvent = XelorraWebhookEnvelope<
  "kyc.assertion.issued",
  XelorraVerificationEventData
>;

export type XelorraPassportTokenRotatedWebhookEvent = XelorraWebhookEnvelope<
  "passport.token.rotated",
  XelorraPassportTokenEventData
>;

export type XelorraPassportTokenRevokedWebhookEvent = XelorraWebhookEnvelope<
  "passport.token.revoked",
  XelorraPassportTokenEventData
>;

export type XelorraSessionRevokedWebhookEvent = XelorraWebhookEnvelope<
  "session.revoked",
  XelorraSessionRevokedEventData
>;

export type XelorraWebhookTestWebhookEvent = XelorraWebhookEnvelope<
  "webhook.test",
  Record<string, unknown>
>;

/** Backwards-compatible union supporting both canonical `connection.revoked` and legacy `user.access_revoked`. */
export type XelorraAccessRevokedWebhookEvent = XelorraWebhookEnvelope<
  "connection.revoked" | "user.access_revoked",
  XelorraConnectionRevokedEventData
>;

/** Backwards-compatible alias supporting both canonical `connection.scopes_updated` and legacy `user.permissions_updated`. */
export type XelorraPermissionsUpdatedWebhookEvent = XelorraWebhookEnvelope<
  "connection.scopes_updated" | "user.permissions_updated",
  XelorraConnectionScopesUpdatedEventData
>;

/** Backwards-compatible alias for account suspension / session revocation events. */
export type XelorraAccountSuspendedWebhookEvent = XelorraWebhookEnvelope<
  "session.revoked" | "user.account_suspended",
  XelorraSessionRevokedEventData
>;

/** Backwards-compatible alias for identity verification webhook events. */
export type XelorraIdentityVerifiedWebhookEvent = XelorraWebhookEnvelope<
  "user.verification.updated" | "user.identity_verified",
  XelorraVerificationEventData
>;

export type XelorraWebhookEvent =
  | XelorraConnectionCreatedWebhookEvent
  | XelorraConnectionScopesUpdatedWebhookEvent
  | XelorraConnectionRevokedWebhookEvent
  | XelorraUserProfileUpdatedWebhookEvent
  | XelorraUserVerificationUpdatedWebhookEvent
  | XelorraKycStatusUpdatedWebhookEvent
  | XelorraKycAssertionIssuedWebhookEvent
  | XelorraPassportTokenRotatedWebhookEvent
  | XelorraPassportTokenRevokedWebhookEvent
  | XelorraSessionRevokedWebhookEvent
  | XelorraWebhookTestWebhookEvent
  | XelorraAccessRevokedWebhookEvent
  | XelorraPermissionsUpdatedWebhookEvent
  | XelorraAccountSuspendedWebhookEvent
  | XelorraIdentityVerifiedWebhookEvent
  | XelorraWebhookEnvelope<XelorraWebhookEventType, Record<string, unknown>>
  | XelorraWebhookEnvelope<string, Record<string, unknown>>;

/** Options object for `verifyWebhookSignature` and `parseWebhookEvent`. */
export interface VerifyWebhookOptions {
  /** Exact raw request payload string or bytes before JSON parsing. */
  rawBody: string | Uint8Array;
  /** Value of the `X-Xelorra-Signature` header (`t=<unix_seconds>,v1=<hmac_sha256_hex>`). */
  signatureHeader: string | null | undefined;
  /** Signing secret configured for this webhook endpoint in Xelorra Developer Console. */
  signingSecret: string;
  /** Maximum allowed timestamp skew in seconds to prevent replay attacks. Defaults to `300`. */
  toleranceSeconds?: number;
  /** Optional current Unix timestamp in seconds (primarily for deterministic unit testing). */
  nowSeconds?: number;
}
