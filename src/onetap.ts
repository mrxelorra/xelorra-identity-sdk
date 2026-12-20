import {
  DEFAULT_XELORRA_ISSUER,
  XELORRA_FEDCM_CONFIG_PATH,
  XELORRA_OAUTH_CALLBACK_MESSAGE_TYPE,
} from "./constants.js";
import {
  XelorraAuthError,
  XelorraInsufficientTierCreditsError,
} from "./errors.js";
import type { XelorraClient } from "./client.js";
import type {
  XelorraClientConfig,
  XelorraDisconnectOneTapOptions,
  XelorraOneTapOptions,
  XelorraOneTapResult,
  XelorraPopupCallbackMessage,
  XelorraSilentSessionOptions,
  XelorraSilentSessionResult,
} from "./types.js";

interface FedCmIdentityProviderConfig {
  configURL: string;
  clientId: string;
  nonce?: string;
  loginHint?: string;
}

interface FedCmCredentialRequestOptions {
  identity: {
    providers: FedCmIdentityProviderConfig[];
    context?: "signin" | "signup" | "use" | "continue";
  };
  mediation?: "optional" | "required" | "silent";
  signal?: AbortSignal;
}

interface FedCmIdentityCredential {
  token?: string;
  isAutoSelected?: boolean;
  type?: string;
}

interface IdentityCredentialStatic {
  disconnect?: (options: {
    configURL: string;
    clientId: string;
    accountHint: string;
  }) => Promise<void>;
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

/** Returns the canonical W3C FedCM IdP config URL (`https://one.xelorra.app/api/v1/fedcm/config.json`). */
export function getFedCmConfigUrl(options?: { issuer?: string; baseUrl?: string }): string {
  return `${normalizeIssuer(options?.issuer, options?.baseUrl)}${XELORRA_FEDCM_CONFIG_PATH}`;
}

/**
 * Returns `true` when the current browser runtime exposes W3C FedCM (`navigator.credentials.get`
 * and `IdentityCredential`).
 */
export function isFedCmSupported(): boolean {
  if (typeof window === "undefined" || typeof navigator === "undefined") {
    return false;
  }
  const hasCredentials =
    typeof navigator.credentials !== "undefined" &&
    typeof navigator.credentials.get === "function";
  const hasIdentityCredential =
    typeof (globalThis as unknown as { IdentityCredential?: unknown }).IdentityCredential !==
    "undefined";
  return hasCredentials && hasIdentityCredential;
}

/**
 * Initiates W3C FedCM browser-native Web One Tap sign-in against
 * `https://one.xelorra.app/api/v1/fedcm/config.json` (SDK Contract Lock Section 9).
 *
 * Returns an ES256 OIDC `id_token` issued by `POST /api/v1/fedcm/id-assertion`.
 * Throws `XelorraAuthError` with `code: "fedcm_unsupported"` when FedCM is unavailable
 * so partner apps can fall back cleanly to `loginWithPopup()` or `loginWithRedirect()`.
 */
export async function signInWithOneTap(
  options: XelorraOneTapOptions,
): Promise<XelorraOneTapResult> {
  const clientId = options.clientId?.trim();
  if (!clientId) {
    throw new XelorraAuthError("invalid_config", "clientId is required for signInWithOneTap.");
  }

  if (
    typeof navigator === "undefined" ||
    !navigator.credentials ||
    typeof navigator.credentials.get !== "function"
  ) {
    throw new XelorraAuthError(
      "fedcm_unsupported",
      "W3C FedCM (navigator.credentials.get) is not supported in this browser. Fall back to loginWithPopup() or loginWithRedirect().",
    );
  }

  const configURL = getFedCmConfigUrl({ issuer: options.issuer, baseUrl: options.baseUrl });
  const provider: FedCmIdentityProviderConfig = {
    configURL,
    clientId,
  };
  if (options.nonce) {
    provider.nonce = options.nonce;
  }
  if (options.loginHint) {
    provider.loginHint = options.loginHint;
  }

  const request: FedCmCredentialRequestOptions = {
    identity: {
      providers: [provider],
      ...(options.context ? { context: options.context } : {}),
    },
    mediation: options.autoSelect ? "silent" : (options.mediation ?? "optional"),
    ...(options.signal ? { signal: options.signal } : {}),
  };

  let credential: FedCmIdentityCredential | null;
  try {
    credential = (await (
      navigator.credentials.get as unknown as (
        req: FedCmCredentialRequestOptions,
      ) => Promise<FedCmIdentityCredential | null>
    )(request)) as FedCmIdentityCredential | null;
  } catch (err) {
    if (err instanceof XelorraAuthError) {
      throw err;
    }
    const name = err instanceof Error ? err.name : "";
    const message = err instanceof Error ? err.message : "FedCM One Tap sign-in failed.";
    if (name === "AbortError" || name === "NotAllowedError") {
      throw new XelorraAuthError("fedcm_cancelled", message);
    }
    if (name === "NotSupportedError" || name === "TypeError") {
      throw new XelorraAuthError("fedcm_unsupported", message);
    }
    throw new XelorraAuthError("fedcm_failed", message);
  }

  if (!credential || typeof credential.token !== "string" || !credential.token) {
    throw new XelorraAuthError(
      "fedcm_no_credential",
      "No Xelorra One Tap credential was returned. Fall back to popup or redirect sign-in.",
    );
  }

  return {
    token: credential.token,
    idToken: credential.token,
    isAutoSelected: credential.isAutoSelected,
    credential,
  };
}

/**
 * Disconnects a previously approved Xelorra One Tap account via
 * `IdentityCredential.disconnect(...)` (SDK Contract Lock Section 9).
 */
export async function disconnectOneTap(
  options: XelorraDisconnectOneTapOptions,
): Promise<void> {
  const clientId = options.clientId?.trim();
  const accountHint = options.accountHint?.trim();
  if (!clientId) {
    throw new XelorraAuthError("invalid_config", "clientId is required for disconnectOneTap.");
  }
  if (!accountHint) {
    throw new XelorraAuthError("invalid_config", "accountHint is required for disconnectOneTap.");
  }

  const IdentityCredentialCtor = (
    globalThis as unknown as { IdentityCredential?: IdentityCredentialStatic }
  ).IdentityCredential;

  if (!IdentityCredentialCtor || typeof IdentityCredentialCtor.disconnect !== "function") {
    throw new XelorraAuthError(
      "fedcm_unsupported",
      "IdentityCredential.disconnect() is not supported in this browser.",
    );
  }

  const configURL = getFedCmConfigUrl({ issuer: options.issuer, baseUrl: options.baseUrl });
  await IdentityCredentialCtor.disconnect({
    configURL,
    clientId,
    accountHint,
  });
}

/**
 * Checks whether the current browser already has an active, consented Xelorra One session
 * using a hidden iframe targeting `/oauth/authorize` with `prompt=none&response_mode=web_message`
 * (SDK Contract Lock Section 9).
 *
 * Strictly validates `event.origin`, `event.data.type === "xelorra:oauth:callback"`, and CSRF
 * `state`. When silent auth requires interaction (`login_required`, `consent_required`,
 * `interaction_required`), returns `{ authenticated: false, fallbackRecommended: true }` or
 * cleanly executes `fallback: "popup" | "redirect"` if configured.
 */
export async function checkSessionSilentlyWithClient(
  client: XelorraClient,
  options?: XelorraSilentSessionOptions,
): Promise<XelorraSilentSessionResult> {
  if (typeof window === "undefined" || typeof document === "undefined") {
    throw new XelorraAuthError(
      "browser_required",
      "checkSessionSilently can only run in a browser environment.",
    );
  }

  const { url, pkce } = await client.buildAuthorizeUrl({
    scopes: options?.scopes,
    redirectUri: options?.redirectUri,
    nonce: options?.nonce,
    loginHint: options?.loginHint,
    prompt: "none",
    responseMode: "web_message",
  });

  const expectedOrigin = new URL(client.issuer).origin;
  const timeoutMs = options?.timeoutMs ?? 8000;

  const callbackPayload = await new Promise<XelorraPopupCallbackMessage>((resolve, reject) => {
    const iframe = document.createElement("iframe");
    iframe.style.display = "none";
    iframe.style.width = "0";
    iframe.style.height = "0";
    iframe.style.border = "0";
    iframe.setAttribute("aria-hidden", "true");
    iframe.tabIndex = -1;

    let settled = false;

    const cleanup = () => {
      window.removeEventListener("message", onMessage);
      clearTimeout(timer);
      if (iframe.parentNode) {
        iframe.parentNode.removeChild(iframe);
      }
    };

    const finishResolve = (msg: XelorraPopupCallbackMessage) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(msg);
    };

    const finishReject = (err: Error) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err);
    };

    const onMessage = (event: MessageEvent) => {
      if (event.origin !== expectedOrigin) return;
      const data = event.data as Partial<XelorraPopupCallbackMessage> | null;
      if (!data || typeof data !== "object" || data.type !== XELORRA_OAUTH_CALLBACK_MESSAGE_TYPE) {
        return;
      }
      if (data.state !== pkce.state) {
        finishReject(
          new XelorraAuthError("state_mismatch", "OAuth state mismatch in silent auth response."),
        );
        return;
      }
      finishResolve(data as XelorraPopupCallbackMessage);
    };

    const timer = setTimeout(() => {
      finishResolve({
        type: XELORRA_OAUTH_CALLBACK_MESSAGE_TYPE,
        error: "timeout",
        error_description: "Silent session check timed out.",
        state: pkce.state,
      });
    }, timeoutMs);

    window.addEventListener("message", onMessage);
    iframe.src = url;
    (document.body || document.documentElement).appendChild(iframe);
  });

  if (callbackPayload.error) {
    if (callbackPayload.error === "insufficient_tier_credits") {
      throw new XelorraInsufficientTierCreditsError(
        callbackPayload.error_description ||
          "Insufficient Xelorra tier credits to authorize this user.",
        Array.isArray(callbackPayload.exhausted_tiers) ? callbackPayload.exhausted_tiers : [],
      );
    }

    if (options?.fallback === "popup") {
      const popupResult = await client.loginWithPopup({
        scopes: options.scopes,
        redirectUri: options.redirectUri,
        nonce: options.nonce,
        loginHint: options.loginHint,
        ...options.popupOptions,
      });
      return {
        authenticated: true,
        tokens: popupResult.tokens,
        user: popupResult.user,
      };
    }

    if (options?.fallback === "redirect") {
      await client.loginWithRedirect({
        scopes: options.scopes,
        redirectUri: options.redirectUri,
        nonce: options.nonce,
        loginHint: options.loginHint,
      });
      return {
        authenticated: false,
        error: callbackPayload.error,
        errorDescription: callbackPayload.error_description,
        fallbackRecommended: true,
      };
    }

    return {
      authenticated: false,
      error: callbackPayload.error,
      errorDescription: callbackPayload.error_description,
      fallbackRecommended: true,
    };
  }

  if (!callbackPayload.code) {
    return {
      authenticated: false,
      error: "missing_code",
      errorDescription: "Silent session check did not return an authorization code.",
      fallbackRecommended: true,
    };
  }

  const tokens = await client.exchangeCodeForTokens({
    code: callbackPayload.code,
    codeVerifier: pkce.codeVerifier,
    redirectUri: options?.redirectUri,
  });
  const user = await client.getUserInfo(tokens.access_token);
  return {
    authenticated: true,
    tokens,
    user,
  };
}

function isXelorraClient(value: XelorraClient | XelorraClientConfig): value is XelorraClient {
  return "buildAuthorizeUrl" in value && typeof value.buildAuthorizeUrl === "function";
}

/**
 * Functional helper for silent session checks (`prompt=none&response_mode=web_message`).
 * Pass either an existing `XelorraClient` instance or a `XelorraClientConfig`.
 */
export async function checkSessionSilently(
  clientOrConfig: XelorraClient | XelorraClientConfig,
  options?: XelorraSilentSessionOptions,
): Promise<XelorraSilentSessionResult> {
  if (isXelorraClient(clientOrConfig)) {
    return checkSessionSilentlyWithClient(clientOrConfig, options);
  }
  const { XelorraClient: ClientCtor } = await import("./client.js");
  return checkSessionSilentlyWithClient(new ClientCtor(clientOrConfig), options);
}
