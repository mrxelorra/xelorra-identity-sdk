import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  type CSSProperties,
  type ReactNode,
} from "react";
import {
  XELORRA_BUTTON_DEFAULT_LABEL,
  XELORRA_LOGO_FILLS,
  XELORRA_XO_PATHS,
  resolveXelorraButtonStyles,
} from "./brand.js";
import type { XelorraClient } from "./client.js";
import { XelorraAccessRevokedError } from "./errors.js";
import type {
  AuthorizeUrlOptions,
  PopupLoginOptions,
  XelorraBrandButtonShape,
  XelorraBrandButtonSize,
  XelorraBrandButtonVariant,
  XelorraIntrospectionResult,
  XelorraKycAssertion,
  XelorraLogoVariant,
  XelorraLogoutResult,
  XelorraTokenSet,
  XelorraUserClaims,
  XelorraUxMode,
} from "./types.js";

/** React context value exposed by `useXelorraAuth()`. */
export interface XelorraContextValue {
  client: XelorraClient;
  user: XelorraUserClaims | null;
  tokens: XelorraTokenSet | null;
  isAuthenticated: boolean;
  isLoading: boolean;
  error: Error | null;
  loginWithRedirect: (options?: AuthorizeUrlOptions) => Promise<void>;
  loginWithPopup: (
    options?: PopupLoginOptions,
  ) => Promise<{ tokens: XelorraTokenSet; user: XelorraUserClaims }>;
  signIn: (options?: AuthorizeUrlOptions) => Promise<void>;
  signUp: (options?: Omit<AuthorizeUrlOptions, "prompt">) => Promise<void>;
  handleCallback: (url?: string) => Promise<XelorraUserClaims>;
  refreshSession: () => Promise<XelorraTokenSet>;
  introspectSession: () => Promise<XelorraIntrospectionResult>;
  verifyKycAssertion: () => Promise<XelorraKycAssertion>;
  /** Alias for `verifyKycAssertion`. */
  getVerificationAssertion: () => Promise<XelorraKycAssertion>;
  logout: () => Promise<XelorraLogoutResult>;
}

export interface XelorraProviderProps {
  client: XelorraClient;
  /** Optional callback triggered automatically whenever Xelorra One revokes access. */
  onAccessRevoked?: (error: XelorraAccessRevokedError) => void;
  children: ReactNode;
}

const XelorraAuthContext = createContext<XelorraContextValue | null>(null);

/**
 * Provides Xelorra Identity authentication state and actions to React components.
 * Keeps tokens strictly in memory and synchronizes local state if access is revoked.
 */
export function XelorraProvider({
  client,
  onAccessRevoked,
  children,
}: XelorraProviderProps) {
  const [user, setUser] = useState<XelorraUserClaims | null>(() => client.getCachedUser());
  const [tokens, setTokens] = useState<XelorraTokenSet | null>(() => client.getTokens());
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState<Error | null>(null);

  const handlePotentialRevocation = useCallback(
    (err: unknown) => {
      if (err instanceof XelorraAccessRevokedError) {
        setTokens(null);
        setUser(null);
        onAccessRevoked?.(err);
      }
    },
    [onAccessRevoked],
  );

  const loginWithRedirect = useCallback(
    async (options?: AuthorizeUrlOptions) => {
      setError(null);
      setIsLoading(true);
      try {
        await client.loginWithRedirect(options);
      } catch (err) {
        const normalized =
          err instanceof Error ? err : new Error("Failed to start Xelorra login.");
        setError(normalized);
        setIsLoading(false);
        throw normalized;
      }
    },
    [client],
  );

  const loginWithPopup = useCallback(
    async (options?: PopupLoginOptions) => {
      setError(null);
      setIsLoading(true);
      try {
        const result = await client.loginWithPopup(options);
        setTokens(result.tokens);
        setUser(result.user);
        return result;
      } catch (err) {
        handlePotentialRevocation(err);
        const normalized =
          err instanceof Error ? err : new Error("Failed to complete Xelorra popup login.");
        setError(normalized);
        throw normalized;
      } finally {
        setIsLoading(false);
      }
    },
    [client, handlePotentialRevocation],
  );

  const signUp = useCallback(
    async (options?: Omit<AuthorizeUrlOptions, "prompt">) => {
      return loginWithRedirect({ ...options, prompt: "create" });
    },
    [loginWithRedirect],
  );

  const handleCallback = useCallback(
    async (url?: string) => {
      setError(null);
      setIsLoading(true);
      try {
        const result = await client.handleCallback({ url });
        setTokens(result.tokens);
        setUser(result.user);
        return result.user;
      } catch (err) {
        handlePotentialRevocation(err);
        const normalized = err instanceof Error ? err : new Error("Xelorra callback failed.");
        setError(normalized);
        throw normalized;
      } finally {
        setIsLoading(false);
      }
    },
    [client, handlePotentialRevocation],
  );

  const refreshSession = useCallback(async () => {
    setError(null);
    try {
      const nextTokens = await client.refreshTokens();
      setTokens(nextTokens);
      return nextTokens;
    } catch (err) {
      handlePotentialRevocation(err);
      const normalized = err instanceof Error ? err : new Error("Unable to refresh session.");
      setError(normalized);
      throw normalized;
    }
  }, [client, handlePotentialRevocation]);

  const introspectSession = useCallback(async () => {
    const result = await client.introspectToken();
    if (!result.active || !result.connected) {
      setTokens(null);
      setUser(null);
      onAccessRevoked?.(
        new XelorraAccessRevokedError(
          "Session is no longer active on Xelorra One.",
          result.reason || undefined,
        ),
      );
    }
    return result;
  }, [client, onAccessRevoked]);

  const verifyKycAssertion = useCallback(async () => {
    try {
      return await client.verifyKycAssertion();
    } catch (err) {
      handlePotentialRevocation(err);
      throw err;
    }
  }, [client, handlePotentialRevocation]);

  const logout = useCallback(async () => {
    setIsLoading(true);
    try {
      const result = await client.logout();
      setTokens(null);
      setUser(null);
      return result;
    } finally {
      setIsLoading(false);
    }
  }, [client]);

  const value = useMemo<XelorraContextValue>(
    () => ({
      client,
      user,
      tokens,
      isAuthenticated: Boolean(user && tokens?.access_token),
      isLoading,
      error,
      loginWithRedirect,
      loginWithPopup,
      signIn: loginWithRedirect,
      signUp,
      handleCallback,
      refreshSession,
      introspectSession,
      verifyKycAssertion,
      getVerificationAssertion: verifyKycAssertion,
      logout,
    }),
    [
      client,
      user,
      tokens,
      isLoading,
      error,
      loginWithRedirect,
      loginWithPopup,
      signUp,
      handleCallback,
      refreshSession,
      introspectSession,
      verifyKycAssertion,
      logout,
    ],
  );

  return <XelorraAuthContext.Provider value={value}>{children}</XelorraAuthContext.Provider>;
}

/**
 * Accesses the nearest `<XelorraProvider>` authentication state and actions.
 */
export function useXelorraAuth(): XelorraContextValue {
  const ctx = useContext(XelorraAuthContext);
  if (!ctx) {
    throw new Error("useXelorraAuth must be used inside <XelorraProvider>.");
  }
  return ctx;
}

export interface UseXelorraCallbackOptions {
  /** Callback invoked after PKCE code exchange and userinfo load succeed. */
  onSuccess?: (user: XelorraUserClaims) => void;
  /** Callback invoked if the OAuth callback returns an error or exchange fails. */
  onError?: (error: Error) => void;
  /** Optional explicit callback URL (defaults to `window.location.href`). */
  url?: string;
}

/**
 * React hook for completing the OAuth 2.0 + PKCE callback exactly once on mount
 * (safe under React 18/19 StrictMode double-invocation).
 */
export function useXelorraCallback(options?: UseXelorraCallbackOptions): {
  isLoading: boolean;
  user: XelorraUserClaims | null;
  error: Error | null;
} {
  const { handleCallback, user, isLoading, error } = useXelorraAuth();
  const hasRunRef = useRef(false);
  const callbacksRef = useRef(options);
  callbacksRef.current = options;

  useEffect(() => {
    if (hasRunRef.current) return;
    hasRunRef.current = true;

    void handleCallback(callbacksRef.current?.url)
      .then((claims) => {
        callbacksRef.current?.onSuccess?.(claims);
      })
      .catch((err) => {
        const normalized = err instanceof Error ? err : new Error("Xelorra callback failed.");
        callbacksRef.current?.onError?.(normalized);
      });
  }, [handleCallback]);

  return { isLoading, user, error };
}

export interface XelorraLogoProps {
  /** Official logo color variant matching `/api/v1/brand/button` (`"white"`, `"obsidian"`, or `"cobalt"`). */
  variant?: XelorraLogoVariant;
  /** Alias for `variant` preserved for backwards compatibility with `<XelorraBrandMark />`. */
  tone?: XelorraLogoVariant;
  /** Width and height in pixels. Defaults to `20`. */
  size?: number;
  className?: string;
  /** Optional accessible label; when omitted, the SVG is marked `aria-hidden="true"`. */
  "aria-label"?: string;
}

/**
 * Official standalone Xelorra Signature XO vector mark matching
 * `GET https://one.xelorra.app/api/v1/brand/button`, with unique per-instance `<defs>` IDs
 * via React `useId()` so multiple logos or buttons on the same page never collide.
 */
export function XelorraLogo({
  variant,
  tone,
  size = 20,
  className,
  "aria-label": ariaLabel,
}: XelorraLogoProps) {
  const reactId = useId().replace(/[^a-zA-Z0-9_-]/g, "");
  const resolvedVariant: XelorraLogoVariant = variant ?? tone ?? "white";
  const fill = XELORRA_LOGO_FILLS[resolvedVariant] ?? XELORRA_LOGO_FILLS.white;
  const uid = `xelorra-xo-${resolvedVariant}-${reactId}`;

  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 1024 1024"
      width={size}
      height={size}
      fill="none"
      aria-hidden={ariaLabel ? undefined : true}
      aria-label={ariaLabel}
      role={ariaLabel ? "img" : undefined}
      focusable="false"
      className={className}
    >
      <defs>
        <path id={`${uid}-ring`} d={XELORRA_XO_PATHS.oRing} />
        <path id={`${uid}-xl`} d={XELORRA_XO_PATHS.xLeft} />
        <path id={`${uid}-xtr`} d={XELORRA_XO_PATHS.xTopRight} />
        <path id={`${uid}-xbr`} d={XELORRA_XO_PATHS.xBottomRight} />
        <clipPath id={`${uid}-clip`}>
          <path d={XELORRA_XO_PATHS.brClip} />
        </clipPath>
        <mask id={`${uid}-rmask`}>
          <rect width="1024" height="1024" fill="#FFFFFF" />
          <use
            href={`#${uid}-xl`}
            fill="#000000"
            stroke="#000000"
            strokeWidth="26"
            strokeLinejoin="round"
          />
          <use
            href={`#${uid}-xtr`}
            fill="#000000"
            stroke="#000000"
            strokeWidth="26"
            strokeLinejoin="round"
          />
        </mask>
        <mask id={`${uid}-brmask`}>
          <rect width="1024" height="1024" fill="#FFFFFF" />
          <g clipPath={`url(#${uid}-clip)`}>
            <use
              href={`#${uid}-ring`}
              fill="#000000"
              stroke="#000000"
              strokeWidth="26"
              fillRule="evenodd"
            />
          </g>
        </mask>
      </defs>
      <use href={`#${uid}-ring`} fill={fill} fillRule="evenodd" mask={`url(#${uid}-rmask)`} />
      <use href={`#${uid}-xbr`} fill={fill} mask={`url(#${uid}-brmask)`} />
      <use href={`#${uid}-xl`} fill={fill} />
      <use href={`#${uid}-xtr`} fill={fill} />
    </svg>
  );
}

export type XelorraBrandMarkProps = XelorraLogoProps;

/**
 * Backwards-compatible alias for `<XelorraLogo />` rendering the official Xelorra Signature XO mark.
 */
export function XelorraBrandMark(props: XelorraBrandMarkProps) {
  return <XelorraLogo {...props} />;
}

export interface XelorraAuthButtonProps {
  client?: XelorraClient;
  /** Choose `"signin"` (default) or `"signup"` (sets `prompt=create` for new Xelorra IDs). */
  mode?: "signin" | "signup";
  /**
   * Authorization UX mode: `"redirect"` (default full-page redirect) or `"popup"`
   * (`response_mode=web_message&display=popup` with in-place token exchange).
   */
  ux_mode?: XelorraUxMode;
  /** CamelCase alias for `ux_mode`. */
  uxMode?: XelorraUxMode;
  /** Optional popup window dimensions/timeout overrides when `ux_mode="popup"`. */
  popupOptions?: Pick<PopupLoginOptions, "width" | "height" | "timeoutMs" | "windowName">;
  /**
   * Button label. Defaults to `"Continue with Xelorra"` for sign-in (approved alternatives:
   * `"Sign in with Xelorra"`, `"Continue with Xelorra ID"`) and `"Sign up with Xelorra"` for sign-up.
   */
  label?: string;
  /**
   * Official Section 7 variants: `"obsidian"` (`#061121`), `"light"` (`#FFFFFF`), `"cobalt"` (`#1D4ED8`).
   * Legacy `"solid"` and `"outline"` variants remain supported for backwards compatibility.
   */
  variant?: XelorraBrandButtonVariant | "solid" | "outline";
  /** Legacy theme hint (`"dark" | "light"`), preserved for backwards compatibility with `variant="solid" | "outline"`. */
  theme?: "light" | "dark";
  /** Official Section 7 heights: `"sm"` (`40px`), `"md"` (`46px`, default), `"lg"` (`52px`). */
  size?: XelorraBrandButtonSize;
  /** Official Section 7 corner shapes: `"rounded"` (`12px`, default) or `"pill"` (`9999px`). */
  shape?: XelorraBrandButtonShape;
  showLogo?: boolean;
  /** Renders the button at 100% container width when `true`. */
  fullWidth?: boolean;
  scopes?: string[];
  loginHint?: string;
  /** Optional OIDC `nonce` forwarded to `/oauth/authorize`. */
  nonce?: string;
  /** Optional `screen_hint` (`"signup"` / `"login"`) forwarded to `/oauth/authorize`. */
  screenHint?: "signup" | "login" | (string & {});
  className?: string;
  disabled?: boolean;
  /** Invoked when `ux_mode="popup"` completes successfully with tokens and user claims. */
  onSuccess?: (result: { tokens: XelorraTokenSet; user: XelorraUserClaims }) => void;
  onError?: (error: Error) => void;
}

/**
 * Official "Continue with Xelorra" sign-in or sign-up button that embeds the canonical
 * Signature XO vector mark inline and supports both PKCE `S256` redirect mode and
 * `ux_mode="popup"` (`response_mode=web_message&display=popup`).
 */
export function XelorraAuthButton({
  client: explicitClient,
  mode = "signin",
  ux_mode,
  uxMode,
  popupOptions,
  label,
  theme,
  variant,
  size = "md",
  shape = "rounded",
  showLogo = true,
  fullWidth = false,
  scopes,
  loginHint,
  nonce,
  screenHint,
  className,
  disabled = false,
  onSuccess,
  onError,
}: XelorraAuthButtonProps) {
  const ctx = useContext(XelorraAuthContext);
  const [busy, setBusy] = useState(false);

  const resolvedUxMode: XelorraUxMode = ux_mode ?? uxMode ?? "redirect";
  const resolvedLabel =
    label ?? (mode === "signup" ? "Sign up with Xelorra" : XELORRA_BUTTON_DEFAULT_LABEL);

  const resolvedStyle = resolveXelorraButtonStyles({ variant, theme, size, shape });

  const style: CSSProperties = {
    display: fullWidth ? "flex" : "inline-flex",
    width: fullWidth ? "100%" : "auto",
    alignItems: "center",
    justifyContent: "center",
    gap: `${resolvedStyle.gapPx}px`,
    minHeight: `${resolvedStyle.heightPx}px`,
    padding: `0 ${resolvedStyle.paddingX}px`,
    borderRadius: `${resolvedStyle.borderRadiusPx}px`,
    fontSize: `${resolvedStyle.fontSizePx}px`,
    fontWeight: 600,
    letterSpacing: "-0.01em",
    lineHeight: 1,
    cursor: disabled || busy ? "not-allowed" : "pointer",
    opacity: disabled || busy ? 0.65 : 1,
    transition: "opacity 140ms ease, background-color 140ms ease, box-shadow 140ms ease",
    backgroundColor: resolvedStyle.backgroundColor,
    color: resolvedStyle.color,
    border: resolvedStyle.border,
    boxShadow: resolvedStyle.boxShadow,
  };

  const badgeStyle: CSSProperties = {
    display: "inline-flex",
    alignItems: "center",
    justifyContent: "center",
    width: `${resolvedStyle.badgePx}px`,
    height: `${resolvedStyle.badgePx}px`,
    borderRadius: shape === "pill" ? "9999px" : "8px",
    backgroundColor: resolvedStyle.logoBadgeBackground,
    border: `1px solid ${resolvedStyle.logoBadgeBorder}`,
    flexShrink: 0,
  };

  const handleClick = async () => {
    const activeClient = explicitClient ?? ctx?.client;
    if (!activeClient) {
      const err = new Error(
        "XelorraAuthButton requires either a <XelorraProvider> ancestor or a `client` prop.",
      );
      onError?.(err);
      return;
    }

    setBusy(true);
    try {
      if (resolvedUxMode === "popup") {
        const popupReq: PopupLoginOptions = {
          ...popupOptions,
          scopes,
          loginHint,
          nonce,
          ...(mode === "signup"
            ? { prompt: "create" as const, screenHint: screenHint ?? "signup" }
            : { screenHint }),
        };
        const result =
          !explicitClient && ctx
            ? await ctx.loginWithPopup(popupReq)
            : await activeClient.loginWithPopup(popupReq);
        onSuccess?.(result);
        setBusy(false);
        return;
      }

      if (mode === "signup") {
        await activeClient.signUp({ scopes, loginHint, nonce, screenHint: screenHint ?? "signup" });
      } else {
        await activeClient.loginWithRedirect({ scopes, loginHint, nonce, screenHint });
      }
    } catch (err) {
      const normalized =
        err instanceof Error ? err : new Error("Unable to start Xelorra sign-in.");
      onError?.(normalized);
      setBusy(false);
    }
  };

  return (
    <button
      type="button"
      className={className}
      style={className ? undefined : style}
      disabled={disabled || busy}
      data-xelorra-variant={resolvedStyle.variant}
      data-xelorra-size={size}
      data-xelorra-shape={shape}
      data-xelorra-ux-mode={resolvedUxMode}
      onClick={() => void handleClick()}
    >
      {showLogo && (
        <span aria-hidden="true" style={className ? undefined : badgeStyle}>
          <XelorraLogo variant={resolvedStyle.logoTone} size={resolvedStyle.iconSizePx} />
        </span>
      )}
      <span>
        {busy
          ? resolvedUxMode === "popup"
            ? "Connecting to Xelorra..."
            : "Redirecting to Xelorra..."
          : resolvedLabel}
      </span>
    </button>
  );
}

/** Dedicated official "Continue with Xelorra" button component. */
export function XelorraContinueButton(props: Omit<XelorraAuthButtonProps, "mode">) {
  return <XelorraAuthButton {...props} mode="signin" />;
}

/** Official v1.2 alias for `<XelorraContinueButton />` ("Continue with Xelorra"). */
export function ContinueWithXelorraButton(props: Omit<XelorraAuthButtonProps, "mode">) {
  return <XelorraAuthButton {...props} mode="signin" />;
}

/** Dedicated sign-in button component ("Continue with Xelorra"). */
export function XelorraSignInButton(props: Omit<XelorraAuthButtonProps, "mode">) {
  return <XelorraAuthButton {...props} mode="signin" />;
}

/** Dedicated sign-up button component (automatically sets `prompt=create` and `screen_hint=signup`). */
export function XelorraSignUpButton(props: Omit<XelorraAuthButtonProps, "mode">) {
  return <XelorraAuthButton {...props} mode="signup" />;
}
