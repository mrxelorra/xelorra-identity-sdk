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
  resolveXelorraButtonStyles,
} from "./brand.js";
import type { XelorraClient } from "./client.js";
import { XelorraAccessRevokedError } from "./errors.js";
import type {
  AuthorizeUrlOptions,
  XelorraBrandButtonShape,
  XelorraBrandButtonSize,
  XelorraBrandButtonVariant,
  XelorraIntrospectionResult,
  XelorraKycAssertion,
  XelorraLogoutResult,
  XelorraTokenSet,
  XelorraUserClaims,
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

export interface XelorraBrandMarkProps {
  /** Icon tone matching the button surface (`"white"` on obsidian/cobalt, `"obsidian"` on light, or `"cobalt"`). */
  tone?: "white" | "obsidian" | "cobalt";
  /** Width and height in pixels. Defaults to `20`. */
  size?: number;
  className?: string;
}

/**
 * Official inline Xelorra Signature XO vector mark with unique per-instance `<defs>` IDs
 * so multiple buttons on the same page never collide.
 */
export function XelorraBrandMark({
  tone = "white",
  size = 20,
  className,
}: XelorraBrandMarkProps) {
  const reactId = useId().replace(/[^a-zA-Z0-9_-]/g, "");
  const gradId = `xelorra-xo-grad-${reactId}`;
  const clipId = `xelorra-xo-clip-${reactId}`;

  const strokeColor =
    tone === "obsidian" ? "#071426" : tone === "cobalt" ? "#1D4ED8" : "#FFFFFF";
  const accentStop =
    tone === "obsidian" ? "#1D4ED8" : tone === "cobalt" ? "#60A5FA" : "#93C5FD";

  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 32 32"
      fill="none"
      aria-hidden="true"
      className={className}
    >
      <defs>
        <linearGradient id={gradId} x1="4" y1="4" x2="28" y2="28" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor={strokeColor} />
          <stop offset="100%" stopColor={accentStop} />
        </linearGradient>
        <clipPath id={clipId}>
          <rect width="32" height="32" rx="6" />
        </clipPath>
      </defs>
      <g clipPath={`url(#${clipId})`}>
        <path
          d="M5 7L12.5 16L5 25H8.8L14.4 18.2L20 25H23.8L16.3 16L23.8 7H20L14.4 13.8L8.8 7H5Z"
          fill={strokeColor}
        />
        <circle cx="24.2" cy="16" r="4.6" stroke={`url(#${gradId})`} strokeWidth="2.6" />
      </g>
    </svg>
  );
}

export interface XelorraAuthButtonProps {
  client?: XelorraClient;
  /** Choose `"signin"` (default) or `"signup"` (sets `prompt=create` for new Xelorra IDs). */
  mode?: "signin" | "signup";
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
  scopes?: string[];
  loginHint?: string;
  /** Optional OIDC `nonce` forwarded to `/oauth/authorize`. */
  nonce?: string;
  /** Optional `screen_hint` (`"signup"` / `"login"`) forwarded to `/oauth/authorize`. */
  screenHint?: "signup" | "login" | (string & {});
  className?: string;
  disabled?: boolean;
  onError?: (error: Error) => void;
}

/**
 * Official "Continue with Xelorra" sign-in or sign-up button that embeds the Signature XO
 * vector mark inline and starts the PKCE `S256` redirect flow.
 * Set `mode="signup"` to send new users directly to Xelorra ID registration (`prompt=create`).
 */
export function XelorraAuthButton({
  client: explicitClient,
  mode = "signin",
  label,
  theme,
  variant,
  size = "md",
  shape = "rounded",
  showLogo = true,
  scopes,
  loginHint,
  nonce,
  screenHint,
  className,
  disabled = false,
  onError,
}: XelorraAuthButtonProps) {
  const ctx = useContext(XelorraAuthContext);
  const [busy, setBusy] = useState(false);

  const resolvedLabel =
    label ?? (mode === "signup" ? "Sign up with Xelorra" : XELORRA_BUTTON_DEFAULT_LABEL);

  const resolvedStyle = resolveXelorraButtonStyles({ variant, theme, size, shape });
  const iconTone: "white" | "obsidian" =
    resolvedStyle.iconColor === "#071426" ? "obsidian" : "white";

  const style: CSSProperties = {
    display: "inline-flex",
    alignItems: "center",
    justifyContent: "center",
    gap: "10px",
    minHeight: `${resolvedStyle.heightPx}px`,
    padding: `0 ${resolvedStyle.paddingX}px`,
    borderRadius: `${resolvedStyle.borderRadiusPx}px`,
    fontSize: `${resolvedStyle.fontSizePx}px`,
    fontWeight: 600,
    cursor: disabled || busy ? "not-allowed" : "pointer",
    opacity: disabled || busy ? 0.65 : 1,
    transition: "opacity 140ms ease, background-color 140ms ease",
    backgroundColor: resolvedStyle.backgroundColor,
    color: resolvedStyle.color,
    border: resolvedStyle.border,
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
      onClick={() => void handleClick()}
    >
      {showLogo && <XelorraBrandMark tone={iconTone} size={resolvedStyle.iconSizePx} />}
      <span>{busy ? "Redirecting to Xelorra..." : resolvedLabel}</span>
    </button>
  );
}

/** Dedicated official "Continue with Xelorra" button component. */
export function XelorraContinueButton(props: Omit<XelorraAuthButtonProps, "mode">) {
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
