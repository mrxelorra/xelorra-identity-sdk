import { DEFAULT_XELORRA_ISSUER } from "./constants.js";
import { XelorraAuthError } from "./errors.js";

/** Recommended Firebase Custom OIDC provider ID for Xelorra One. */
export const XELORRA_FIREBASE_PROVIDER_ID = "oidc.xelorra";

/**
 * Standard OIDC scopes natively supported by Xelorra One (`openid`, `profile`, `email`)
 * via OIDC scope aliases and `client_secret_basic` (SDK Contract Lock Section 9).
 */
export const XELORRA_FIREBASE_DEFAULT_SCOPES = ["openid", "profile", "email"] as const;

/** Structural interface compatible with `OAuthProvider` from `firebase/auth` (zero runtime dependency). */
export interface FirebaseOAuthProviderLike {
  readonly providerId: string;
  addScope(scope: string): unknown;
  setCustomParameters(customOAuthParameters: Record<string, string>): unknown;
}

/** Structural constructor type for `OAuthProvider` from `firebase/auth`. */
export type FirebaseOAuthProviderConstructor<
  TProvider extends FirebaseOAuthProviderLike = FirebaseOAuthProviderLike,
> = new (providerId: string) => TProvider;

export interface FirebaseXelorraProviderOptions {
  /** Custom Firebase OIDC provider ID. Defaults to `"oidc.xelorra"`. */
  providerId?: string;
  /**
   * Scopes to request. Defaults to `["openid", "profile", "email"]` (natively supported
   * on `https://one.xelorra.app` via OIDC scope aliases).
   */
  scopes?: string[];
  /** Optional `prompt` parameter (`"login" | "consent" | "create" | "none"`). */
  prompt?: "login" | "consent" | "create" | "none";
  /** Optional `screen_hint` (`"signup"` routes new members directly to `/register`). */
  screenHint?: "signup" | "login" | (string & {});
  /** Optional email or memorable XID login hint. */
  loginHint?: string;
  /** Additional custom OAuth parameters passed to `provider.setCustomParameters(...)`. */
  customParameters?: Record<string, string>;
}

export interface FirebaseXelorraOidcConsoleConfig {
  providerId: string;
  issuer: string;
  clientId: string;
  scopes: string[];
  tokenEndpointAuthMethod: "client_secret_basic";
  discoveryUrl: string;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  userinfoEndpoint: string;
  jwksUri: string;
}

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

/**
 * Returns the exact Firebase Console Custom OIDC provider settings for Xelorra One
 * (`issuer: "https://one.xelorra.app"`, `providerId: "oidc.xelorra"`, `openid profile email`,
 * and `client_secret_basic` confidential client authentication).
 */
export function getFirebaseXelorraOidcConfig(options: {
  clientId: string;
  issuer?: string;
  baseUrl?: string;
  providerId?: string;
  scopes?: string[];
}): FirebaseXelorraOidcConsoleConfig {
  const clientId = options.clientId?.trim();
  if (!clientId) {
    throw new XelorraAuthError("invalid_config", "clientId is required.");
  }
  const issuer = normalizeIssuer(options.issuer, options.baseUrl);
  const providerId = options.providerId?.trim() || XELORRA_FIREBASE_PROVIDER_ID;
  const scopes = options.scopes?.length
    ? [...options.scopes]
    : [...XELORRA_FIREBASE_DEFAULT_SCOPES];

  return {
    providerId,
    issuer,
    clientId,
    scopes,
    tokenEndpointAuthMethod: "client_secret_basic",
    discoveryUrl: `${issuer}/.well-known/openid-configuration`,
    authorizationEndpoint: `${issuer}/oauth/authorize`,
    tokenEndpoint: `${issuer}/oauth/token`,
    userinfoEndpoint: `${issuer}/oauth/userinfo`,
    jwksUri: `${issuer}/.well-known/jwks.json`,
  };
}

/**
 * Configures an existing Firebase `new OAuthProvider("oidc.xelorra")` instance with
 * Xelorra One's OIDC scopes (`openid`, `profile`, `email`) and optional custom parameters
 * (`prompt`, `screen_hint`, `login_hint`).
 */
export function configureFirebaseXelorraProvider<TProvider extends FirebaseOAuthProviderLike>(
  provider: TProvider,
  options?: Omit<FirebaseXelorraProviderOptions, "providerId">,
): TProvider {
  const scopes = options?.scopes?.length
    ? options.scopes
    : [...XELORRA_FIREBASE_DEFAULT_SCOPES];

  for (const scope of scopes) {
    const trimmed = scope.trim();
    if (trimmed) {
      provider.addScope(trimmed);
    }
  }

  const params: Record<string, string> = {
    ...(options?.customParameters ?? {}),
  };
  if (options?.prompt) {
    params.prompt = options.prompt;
  }
  if (options?.screenHint) {
    params.screen_hint = options.screenHint;
  }
  if (options?.loginHint) {
    params.login_hint = options.loginHint;
  }

  if (Object.keys(params).length > 0) {
    provider.setCustomParameters(params);
  }

  return provider;
}

/**
 * Instantiates and configures a Firebase Auth Custom OIDC `OAuthProvider("oidc.xelorra")`
 * pointing to `https://one.xelorra.app` requesting `openid profile email`.
 *
 * @example
 * ```ts
 * import { getAuth, OAuthProvider, signInWithPopup } from "firebase/auth";
 * import { createFirebaseXelorraProvider } from "@xelorra/identity/firebase";
 *
 * const provider = createFirebaseXelorraProvider(OAuthProvider);
 * const credential = await signInWithPopup(getAuth(), provider);
 * ```
 */
export function createFirebaseXelorraProvider<TProvider extends FirebaseOAuthProviderLike>(
  OAuthProviderCtor: FirebaseOAuthProviderConstructor<TProvider>,
  options?: FirebaseXelorraProviderOptions,
): TProvider {
  const providerId = options?.providerId?.trim() || XELORRA_FIREBASE_PROVIDER_ID;
  const provider = new OAuthProviderCtor(providerId);
  return configureFirebaseXelorraProvider(provider, options);
}

/**
 * Convenience wrapper for `signInWithPopup(auth, createFirebaseXelorraProvider(OAuthProvider, options))`.
 */
export async function signInWithXelorraFirebasePopup<
  TAuth,
  TResult,
  TProvider extends FirebaseOAuthProviderLike = FirebaseOAuthProviderLike,
>(
  auth: TAuth,
  signInWithPopupFn: (auth: TAuth, provider: TProvider) => Promise<TResult>,
  OAuthProviderCtor: FirebaseOAuthProviderConstructor<TProvider>,
  options?: FirebaseXelorraProviderOptions,
): Promise<TResult> {
  const provider = createFirebaseXelorraProvider(OAuthProviderCtor, options);
  return signInWithPopupFn(auth, provider);
}

/**
 * Convenience wrapper for `signInWithRedirect(auth, createFirebaseXelorraProvider(OAuthProvider, options))`.
 */
export async function signInWithXelorraFirebaseRedirect<
  TAuth,
  TResult,
  TProvider extends FirebaseOAuthProviderLike = FirebaseOAuthProviderLike,
>(
  auth: TAuth,
  signInWithRedirectFn: (auth: TAuth, provider: TProvider) => Promise<TResult>,
  OAuthProviderCtor: FirebaseOAuthProviderConstructor<TProvider>,
  options?: FirebaseXelorraProviderOptions,
): Promise<TResult> {
  const provider = createFirebaseXelorraProvider(OAuthProviderCtor, options);
  return signInWithRedirectFn(auth, provider);
}
