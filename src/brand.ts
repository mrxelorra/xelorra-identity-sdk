import { DEFAULT_XELORRA_ISSUER } from "./constants.js";
import { XelorraAuthError } from "./errors.js";
import type {
  XelorraBrandButtonShape,
  XelorraBrandButtonSize,
  XelorraBrandButtonSpec,
  XelorraBrandButtonVariant,
  XelorraLogoVariant,
  XelorraPublicRequestOptions,
} from "./types.js";

/** Canonical brand-kit assets base path on https://one.xelorra.app. */
export const XELORRA_BRAND_KIT_PATH = "/assets/brand-kit/";
/** Public CORS JSON endpoint returning official button SVGs, variants, and sizes. */
export const XELORRA_BRAND_BUTTON_PATH = "/api/v1/brand/button";
/** Public CORS zero-dependency drop-in button hydration script endpoint. */
export const XELORRA_BUTTON_SCRIPT_PATH = "/sdk/xelorra-button.js";

/**
 * Exact canonical geometric paths for the official Xelorra Signature XO mark
 * matching `GET https://one.xelorra.app/api/v1/brand/button` and `/sdk/xelorra-button.js`
 * (`viewBox="0 0 1024 1024"`).
 */
export const XELORRA_XO_PATHS = {
  oRing:
    "M 512,44 A 468,468 0 1,0 512,980 A 468,468 0 1,0 512,44 Z M 512,164 A 348,348 0 1,1 512,860 A 348,348 0 1,1 512,164 Z",
  xLeft:
    "M 96,118 L 262,118 C 344,118 386,158 436,232 C 506,326 579,408 579,512 C 579,616 506,698 436,792 C 386,866 344,906 262,906 L 96,906 L 348,574 C 384,528 384,496 348,450 Z",
  xTopRight:
    "M 763,118 L 928,118 L 638,496 C 640,422 612,356 565,310 C 606,232 666,118 763,118 Z",
  xBottomRight:
    "M 763,906 L 928,906 L 638,528 C 640,602 612,668 565,714 C 606,792 666,906 763,906 Z",
  brClip: "M 600,560 L 990,560 L 990,990 L 600,990 Z",
} as const;

/** Exact canonical fills for the official Xelorra Signature XO mark variants. */
export const XELORRA_LOGO_FILLS: Record<XelorraLogoVariant, string> = {
  white: "#FFFFFF",
  obsidian: "#071426",
  cobalt: "#1D4ED8",
};

/** Official approved labels for the "Continue with Xelorra" button contract (Section 7). */
export const XELORRA_BUTTON_APPROVED_LABELS = [
  "Continue with Xelorra",
  "Sign in with Xelorra",
  "Continue with Xelorra ID",
] as const;

export const XELORRA_BUTTON_DEFAULT_LABEL = "Continue with Xelorra";

/** Official button variants from SDK Contract Lock Section 7. */
export const XELORRA_BUTTON_VARIANTS = {
  OBSIDIAN: "obsidian",
  LIGHT: "light",
  COBALT: "cobalt",
} as const;

/** Official button dimensions matching `/api/v1/brand/button` (`sm`: 40px, `md`: 46px, `lg`: 52px). */
export const XELORRA_BUTTON_SIZES: Record<
  XelorraBrandButtonSize,
  {
    heightPx: number;
    fontSizePx: number;
    paddingX: number;
    iconSizePx: number;
    badgePx: number;
    gapPx: number;
    roundedRadiusPx: number;
  }
> = {
  sm: {
    heightPx: 40,
    fontSizePx: 13.5,
    paddingX: 14,
    iconSizePx: 16,
    badgePx: 24,
    gapPx: 10,
    roundedRadiusPx: 10,
  },
  md: {
    heightPx: 46,
    fontSizePx: 14.5,
    paddingX: 18,
    iconSizePx: 18,
    badgePx: 28,
    gapPx: 11,
    roundedRadiusPx: 12,
  },
  lg: {
    heightPx: 52,
    fontSizePx: 15.5,
    paddingX: 22,
    iconSizePx: 20,
    badgePx: 30,
    gapPx: 12,
    roundedRadiusPx: 14,
  },
};

/** Official button border radii (`rounded`: 12px default, `pill`: 9999px). */
export const XELORRA_BUTTON_SHAPES: Record<XelorraBrandButtonShape, number> = {
  rounded: 12,
  pill: 9999,
};

export interface XelorraResolvedButtonStyle {
  variant: XelorraBrandButtonVariant | "outline";
  backgroundColor: string;
  hoverBackgroundColor: string;
  color: string;
  border: string;
  iconColor: string;
  logoTone: XelorraLogoVariant;
  logoBadgeBackground: string;
  logoBadgeBorder: string;
  boxShadow: string;
  heightPx: number;
  fontSizePx: number;
  paddingX: number;
  iconSizePx: number;
  badgePx: number;
  gapPx: number;
  borderRadiusPx: number;
}

let svgInstanceCounter = 0;

function nextSvgInstanceId(prefix = "xelorra-xo"): string {
  svgInstanceCounter += 1;
  const cleanPrefix = prefix.replace(/[^a-zA-Z0-9_-]/g, "") || "xelorra-xo";
  return `${cleanPrefix}-${svgInstanceCounter}`;
}

function normalizeIssuerUrl(issuer?: string, baseUrl?: string): string {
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
 * Resolves official Section 7 button palette, badge styling, dimensions, and border radius
 * matching `GET /api/v1/brand/button`, while maintaining backwards compatibility with legacy
 * `variant="solid" | "outline"` + `theme` props.
 */
export function resolveXelorraButtonStyles(options?: {
  variant?: XelorraBrandButtonVariant | "solid" | "outline";
  theme?: "light" | "dark";
  size?: XelorraBrandButtonSize;
  shape?: XelorraBrandButtonShape;
}): XelorraResolvedButtonStyle {
  const sizeSpec = XELORRA_BUTTON_SIZES[options?.size ?? "md"] ?? XELORRA_BUTTON_SIZES.md;
  const borderRadiusPx =
    XELORRA_BUTTON_SHAPES[options?.shape ?? "rounded"] ?? XELORRA_BUTTON_SHAPES.rounded;

  const rawVariant = options?.variant;
  const theme = options?.theme;

  // Backwards-compatible mapping for legacy solid/outline + theme callers
  if (rawVariant === "outline") {
    const isLight = theme === "light";
    return {
      variant: "outline",
      backgroundColor: "transparent",
      hoverBackgroundColor: isLight ? "rgba(7, 20, 38, 0.04)" : "rgba(255, 255, 255, 0.06)",
      color: isLight ? "#071426" : "#F8FAFC",
      border: isLight ? "1px solid rgba(7, 20, 38, 0.24)" : "1px solid rgba(148, 163, 184, 0.35)",
      iconColor: isLight ? "#071426" : "#FFFFFF",
      logoTone: isLight ? "obsidian" : "white",
      logoBadgeBackground: isLight ? "rgba(7, 20, 38, 0.06)" : "rgba(255, 255, 255, 0.08)",
      logoBadgeBorder: isLight ? "rgba(7, 20, 38, 0.14)" : "rgba(255, 255, 255, 0.14)",
      boxShadow: "none",
      heightPx: sizeSpec.heightPx,
      fontSizePx: sizeSpec.fontSizePx,
      paddingX: sizeSpec.paddingX,
      iconSizePx: sizeSpec.iconSizePx,
      badgePx: sizeSpec.badgePx,
      gapPx: sizeSpec.gapPx,
      borderRadiusPx,
    };
  }

  let resolvedVariant: XelorraBrandButtonVariant;
  if (rawVariant === "obsidian" || rawVariant === "light" || rawVariant === "cobalt") {
    resolvedVariant = rawVariant;
  } else if (rawVariant === "solid") {
    resolvedVariant = theme === "light" ? "obsidian" : "cobalt";
  } else if (theme === "light") {
    resolvedVariant = "light";
  } else {
    resolvedVariant = "obsidian";
  }

  if (resolvedVariant === "light") {
    return {
      variant: "light",
      backgroundColor: "#FFFFFF",
      hoverBackgroundColor: "#F8FAFC",
      color: "#061121",
      border: "1px solid #CBD5E1",
      iconColor: "#071426",
      logoTone: "obsidian",
      logoBadgeBackground: "#F1F5F9",
      logoBadgeBorder: "#E2E8F0",
      boxShadow: "0 1px 2px rgba(15, 23, 42, 0.06), 0 2px 6px rgba(15, 23, 42, 0.04)",
      heightPx: sizeSpec.heightPx,
      fontSizePx: sizeSpec.fontSizePx,
      paddingX: sizeSpec.paddingX,
      iconSizePx: sizeSpec.iconSizePx,
      badgePx: sizeSpec.badgePx,
      gapPx: sizeSpec.gapPx,
      borderRadiusPx,
    };
  }

  if (resolvedVariant === "cobalt") {
    return {
      variant: "cobalt",
      backgroundColor: "#1D4ED8",
      hoverBackgroundColor: "#1E40AF",
      color: "#FFFFFF",
      border: "1px solid #1D4ED8",
      iconColor: "#FFFFFF",
      logoTone: "white",
      logoBadgeBackground: "rgba(255, 255, 255, 0.14)",
      logoBadgeBorder: "rgba(255, 255, 255, 0.22)",
      boxShadow: "0 1px 2px rgba(29, 78, 216, 0.24), 0 6px 16px rgba(29, 78, 216, 0.20)",
      heightPx: sizeSpec.heightPx,
      fontSizePx: sizeSpec.fontSizePx,
      paddingX: sizeSpec.paddingX,
      iconSizePx: sizeSpec.iconSizePx,
      badgePx: sizeSpec.badgePx,
      gapPx: sizeSpec.gapPx,
      borderRadiusPx,
    };
  }

  // Official "obsidian" surface (#061121) with crisp white Signature XO mark
  return {
    variant: "obsidian",
    backgroundColor: "#061121",
    hoverBackgroundColor: "#0D1D36",
    color: "#FFFFFF",
    border: "1px solid #1E293B",
    iconColor: "#FFFFFF",
    logoTone: "white",
    logoBadgeBackground: "rgba(255, 255, 255, 0.08)",
    logoBadgeBorder: "rgba(255, 255, 255, 0.14)",
    boxShadow: "0 1px 2px rgba(6, 17, 33, 0.22), 0 4px 12px rgba(6, 17, 33, 0.14)",
    heightPx: sizeSpec.heightPx,
    fontSizePx: sizeSpec.fontSizePx,
    paddingX: sizeSpec.paddingX,
    iconSizePx: sizeSpec.iconSizePx,
    badgePx: sizeSpec.badgePx,
    gapPx: sizeSpec.gapPx,
    borderRadiusPx,
  };
}

/**
 * Generates an inline SVG string of the official Xelorra Signature XO mark matching
 * `GET https://one.xelorra.app/api/v1/brand/button`, using unique per-instance `<defs>` IDs
 * so multiple logos/buttons on the same page never collide.
 */
export function createXelorraXoSvg(options?: {
  variant?: XelorraLogoVariant;
  /** Alias for `variant`. */
  tone?: XelorraLogoVariant;
  size?: number;
  idPrefix?: string;
}): string {
  const variant: XelorraLogoVariant = options?.variant ?? options?.tone ?? "white";
  const fill = XELORRA_LOGO_FILLS[variant] ?? XELORRA_LOGO_FILLS.white;
  const size = Math.max(12, Math.min(512, Math.round(Number(options?.size ?? 20) || 20)));
  const uid = nextSvgInstanceId(options?.idPrefix ?? `xelorra-xo-${variant}`);

  return [
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024" width="${size}" height="${size}" fill="none" aria-hidden="true" focusable="false">`,
    `<defs>`,
    `<path id="${uid}-ring" d="${XELORRA_XO_PATHS.oRing}"/>`,
    `<path id="${uid}-xl" d="${XELORRA_XO_PATHS.xLeft}"/>`,
    `<path id="${uid}-xtr" d="${XELORRA_XO_PATHS.xTopRight}"/>`,
    `<path id="${uid}-xbr" d="${XELORRA_XO_PATHS.xBottomRight}"/>`,
    `<clipPath id="${uid}-clip"><path d="${XELORRA_XO_PATHS.brClip}"/></clipPath>`,
    `<mask id="${uid}-rmask"><rect width="1024" height="1024" fill="#FFFFFF"/><use href="#${uid}-xl" fill="#000000" stroke="#000000" stroke-width="26" stroke-linejoin="round"/><use href="#${uid}-xtr" fill="#000000" stroke="#000000" stroke-width="26" stroke-linejoin="round"/></mask>`,
    `<mask id="${uid}-brmask"><rect width="1024" height="1024" fill="#FFFFFF"/><g clip-path="url(#${uid}-clip)"><use href="#${uid}-ring" fill="#000000" stroke="#000000" stroke-width="26" fill-rule="evenodd"/></g></mask>`,
    `</defs>`,
    `<use href="#${uid}-ring" fill="${fill}" fill-rule="evenodd" mask="url(#${uid}-rmask)"/>`,
    `<use href="#${uid}-xbr" fill="${fill}" mask="url(#${uid}-brmask)"/>`,
    `<use href="#${uid}-xl" fill="${fill}"/>`,
    `<use href="#${uid}-xtr" fill="${fill}"/>`,
    `</svg>`,
  ].join("");
}

/** Returns the canonical URL for the zero-dependency drop-in button hydration script (`/sdk/xelorra-button.js`). */
export function getXelorraButtonScriptUrl(options?: {
  issuer?: string;
  baseUrl?: string;
}): string {
  const issuer = normalizeIssuerUrl(options?.issuer, options?.baseUrl);
  return `${issuer}${XELORRA_BUTTON_SCRIPT_PATH}`;
}

/** Returns the canonical base URL for Xelorra brand-kit assets (`https://one.xelorra.app/assets/brand-kit/`). */
export function getXelorraBrandKitBaseUrl(options?: {
  issuer?: string;
  baseUrl?: string;
}): string {
  const issuer = normalizeIssuerUrl(options?.issuer, options?.baseUrl);
  return `${issuer}${XELORRA_BRAND_KIT_PATH}`;
}

/**
 * Fetches the official "Continue with Xelorra" button specification (inline XO SVGs,
 * canonical CDN URLs, variants, and sizes) from `GET /api/v1/brand/button`.
 */
export async function fetchBrandButton(
  options?: XelorraPublicRequestOptions,
): Promise<XelorraBrandButtonSpec> {
  const issuer = normalizeIssuerUrl(options?.issuer, options?.baseUrl);
  const fetchImpl =
    options?.fetchImpl ??
    (typeof globalThis.fetch === "function" ? globalThis.fetch.bind(globalThis) : undefined);

  if (!fetchImpl) {
    throw new XelorraAuthError(
      "fetch_unavailable",
      "A global fetch implementation (Node.js 18+, browser, Bun, Deno, or fetchImpl) is required.",
    );
  }

  const res = await fetchImpl(`${issuer}${XELORRA_BRAND_BUTTON_PATH}`, {
    method: "GET",
    headers: { accept: "application/json" },
  });

  const body = (await res.json().catch(() => ({}))) as XelorraBrandButtonSpec & {
    error?: string;
    error_description?: string;
    message?: string;
  };

  if (!res.ok) {
    throw new XelorraAuthError(
      body.error || "brand_button_failed",
      body.error_description ||
        body.message ||
        "Failed to fetch Xelorra brand button specification.",
      res.status,
      body,
    );
  }

  return body;
}
