/**
 * Official Capacitor wrapper for Xelorra Identity (`@xelorra/capacitor-identity`).
 *
 * Thin, zero-bloat wrapper around `@capacitor/browser` (`Browser.open` / `Browser.close`),
 * `@capacitor/app` (`App.addListener("appUrlOpen", ...)`), and PKCE `S256` token exchange
 * targeting `https://one.xelorra.app`.
 */

export interface CapacitorPluginListenerHandle {
  remove(): Promise<void> | void;
}

/** Structural subset of `@capacitor/browser` `Browser` plugin. */
export interface CapacitorBrowserLike {
  open(options: {
    url: string;
    presentationStyle?: "fullscreen" | "popover";
    windowName?: string;
  }): Promise<void>;
  close?(): Promise<void>;
  addListener?(
    eventName: "browserFinished",
    listenerFunc: () => void,
  ): Promise<CapacitorPluginListenerHandle> | CapacitorPluginListenerHandle;
}

/** Structural subset of `@capacitor/app` `App` plugin. */
export interface CapacitorAppLike {
  addListener(
    eventName: "appUrlOpen",
    listenerFunc: (event: { url: string }) => void,
  ): Promise<CapacitorPluginListenerHandle> | CapacitorPluginListenerHandle;
}

export interface CapacitorPkcePair {
  codeVerifier: string;
  codeChallenge: string;
  codeChallengeMethod: "S256";
  state: string;
}

export interface CapacitorXelorraClientLike {
  readonly issuer: string;
  readonly clientId: string;
  readonly redirectUri?: string;
  buildAuthorizeUrl(options?: {
    scopes?: string[];
    redirectUri?: string;
    prompt?: "login" | "consent" | "create" | "none";
    screenHint?: string;
    loginHint?: string;
    nonce?: string;
    state?: string;
    pkce?: CapacitorPkcePair;
  }): Promise<{ url: string; pkce: CapacitorPkcePair }>;
  exchangeCodeForTokens(options: {
    code: string;
    codeVerifier: string;
    redirectUri?: string;
  }): Promise<{
    access_token: string;
    refresh_token?: string;
    id_token?: string;
    token_type: "Bearer";
    expires_in: number;
    scope: string;
    [key: string]: unknown;
  }>;
  getUserInfo(accessToken?: string): Promise<{
    sub: string;
    xid?: string | null;
    email?: string;
    display_name?: string;
    name?: string;
    [key: string]: unknown;
  }>;
}

export interface CapacitorLoginOptions {
  /** Pre-configured `XelorraClient` from `@xelorra/identity`. */
  client: CapacitorXelorraClientLike;
  /** `@capacitor/browser` `Browser` plugin instance. */
  browser: CapacitorBrowserLike;
  /** `@capacitor/app` `App` plugin instance. */
  app: CapacitorAppLike;
  /** Override custom scheme callback URI (e.g. `myapp://auth/callback`). */
  redirectUri?: string;
  scopes?: string[];
  prompt?: "login" | "consent" | "create" | "none";
  screenHint?: "signup" | "login" | (string & {});
  loginHint?: string;
  nonce?: string;
  /** Maximum time in ms to wait for deep-link callback. Defaults to `300000` (5 min). */
  timeoutMs?: number;
}

export interface CapacitorLoginResult<
  TTokens = Awaited<ReturnType<CapacitorXelorraClientLike["exchangeCodeForTokens"]>>,
  TUser = Awaited<ReturnType<CapacitorXelorraClientLike["getUserInfo"]>>,
> {
  tokens: TTokens;
  user: TUser;
  callbackUrl: string;
}

const BLOCKED_SCHEMES = new Set(["javascript:", "data:", "file:", "blob:"]);

/**
 * Matches an incoming deep-link callback URL against the registered redirect URI by
 * `protocol + host + normalized pathname` (Contract Lock Section 9).
 */
export function matchesRedirectUri(incomingUrl: string, registeredRedirectUri: string): boolean {
  let incoming: URL;
  let expected: URL;
  try {
    incoming = new URL(incomingUrl);
    expected = new URL(registeredRedirectUri);
  } catch {
    return false;
  }

  if (BLOCKED_SCHEMES.has(incoming.protocol.toLowerCase())) {
    return false;
  }

  const normPath = (p: string) => p.replace(/\/+$/, "") || "/";
  return (
    incoming.protocol.toLowerCase() === expected.protocol.toLowerCase() &&
    incoming.host.toLowerCase() === expected.host.toLowerCase() &&
    normPath(incoming.pathname) === normPath(expected.pathname)
  );
}

/**
 * Runs a complete Xelorra Identity OAuth 2.0 + PKCE `S256` flow in Capacitor:
 * 1. Builds `/oauth/authorize` URL with PKCE `S256` + CSRF `state`.
 * 2. Registers an `@capacitor/app` `appUrlOpen` deep-link listener matching `redirectUri`.
 * 3. Opens `https://one.xelorra.app/oauth/authorize` via `@capacitor/browser` (which
 *    automatically hands off to the Xelorra One native app via Android App Links / iOS Universal Links).
 * 4. Validates `state`, closes the browser, exchanges `code` + `codeVerifier` at `/oauth/token`,
 *    and fetches user claims from `/oauth/userinfo`.
 */
export async function loginWithCapacitor(
  options: CapacitorLoginOptions,
): Promise<CapacitorLoginResult> {
  const redirectUri = (options.redirectUri ?? options.client.redirectUri ?? "").trim();
  if (!redirectUri) {
    throw new Error("redirectUri is required (for example 'myapp://auth/callback').");
  }

  const { url, pkce } = await options.client.buildAuthorizeUrl({
    scopes: options.scopes,
    redirectUri,
    prompt: options.prompt,
    screenHint: options.screenHint,
    loginHint: options.loginHint,
    nonce: options.nonce,
  });

  const timeoutMs = options.timeoutMs ?? 300_000;

  const callbackUrl = await new Promise<string>((resolve, reject) => {
    let settled = false;
    let urlHandle: CapacitorPluginListenerHandle | null = null;
    let finishedHandle: CapacitorPluginListenerHandle | null = null;

    const cleanup = () => {
      clearTimeout(timer);
      void Promise.resolve(urlHandle?.remove()).catch(() => {});
      void Promise.resolve(finishedHandle?.remove()).catch(() => {});
    };

    const doneResolve = (deepLinkUrl: string) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(deepLinkUrl);
    };

    const doneReject = (err: Error) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err);
    };

    const timer = setTimeout(() => {
      doneReject(new Error("Timed out waiting for Xelorra Capacitor deep-link callback."));
    }, timeoutMs);

    void Promise.resolve(
      options.app.addListener("appUrlOpen", (event) => {
        if (!event?.url || !matchesRedirectUri(event.url, redirectUri)) {
          return;
        }
        doneResolve(event.url);
      }),
    )
      .then((handle) => {
        urlHandle = handle;
        if (options.browser.addListener) {
          return Promise.resolve(
            options.browser.addListener("browserFinished", () => {
              // Give deep-link delivery a brief beat on iOS/Android before treating as cancelled
              setTimeout(() => {
                if (!settled) {
                  doneReject(new Error("Xelorra authentication browser was dismissed."));
                }
              }, 250);
            }),
          ).then((h) => {
            finishedHandle = h;
          });
        }
        return undefined;
      })
      .then(() => options.browser.open({ url, presentationStyle: "fullscreen" }))
      .catch((err) => {
        doneReject(err instanceof Error ? err : new Error("Failed to open Capacitor browser."));
      });
  });

  if (typeof options.browser.close === "function") {
    await options.browser.close().catch(() => {});
  }

  const parsed = new URL(callbackUrl);
  const oauthError = parsed.searchParams.get("error");
  if (oauthError) {
    throw new Error(
      parsed.searchParams.get("error_description") || `Xelorra authorization failed: ${oauthError}`,
    );
  }

  const returnedState = parsed.searchParams.get("state");
  if (returnedState !== pkce.state) {
    throw new Error("OAuth state mismatch in Capacitor deep-link callback.");
  }

  const code = parsed.searchParams.get("code");
  if (!code) {
    throw new Error("Authorization code is missing from Capacitor deep-link callback.");
  }

  const tokens = await options.client.exchangeCodeForTokens({
    code,
    codeVerifier: pkce.codeVerifier,
    redirectUri,
  });
  const user = await options.client.getUserInfo(tokens.access_token);

  return { tokens, user, callbackUrl };
}

/**
 * Convenience class wrapper for Capacitor apps integrating Xelorra Identity.
 */
export class XelorraCapacitorAuth {
  constructor(
    private readonly config: {
      client: CapacitorXelorraClientLike;
      browser: CapacitorBrowserLike;
      app: CapacitorAppLike;
      redirectUri?: string;
    },
  ) {}

  signIn(
    options?: Omit<CapacitorLoginOptions, "client" | "browser" | "app" | "redirectUri"> & {
      redirectUri?: string;
    },
  ): Promise<CapacitorLoginResult> {
    return loginWithCapacitor({
      client: this.config.client,
      browser: this.config.browser,
      app: this.config.app,
      redirectUri: options?.redirectUri ?? this.config.redirectUri,
      ...options,
    });
  }

  signUp(
    options?: Omit<CapacitorLoginOptions, "client" | "browser" | "app" | "redirectUri" | "prompt"> & {
      redirectUri?: string;
    },
  ): Promise<CapacitorLoginResult> {
    return this.signIn({
      ...options,
      prompt: "create",
      screenHint: options?.screenHint ?? "signup",
    });
  }
}
