import { DEFAULT_XELORRA_ISSUER } from "./constants.js";
import { XelorraAuthError } from "./errors.js";
import type {
  XelorraBrandButtonShape,
  XelorraBrandButtonSize,
  XelorraBrandButtonSpec,
  XelorraBrandButtonVariant,
  XelorraPublicRequestOptions,
} from "./types.js";

/** Canonical brand-kit assets base path on https://one.xelorra.app. */
export const XELORRA_BRAND_KIT_PATH = "/assets/brand-kit/";
/** Public CORS JSON endpoint returning official button SVGs, variants, and sizes. */
export const XELORRA_BRAND_BUTTON_PATH = "/api/v1/brand/button";
/** Public CORS zero-dependency drop-in button hydration script endpoint. */
export const XELORRA_BUTTON_SCRIPT_PATH = "/sdk/xelorra-button.js";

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

/** Official button heights in pixels (`sm`: 40px, `md`: 46px, `lg`: 52px). */
export const XELORRA_BUTTON_SIZES: Record<
  XelorraBrandButtonSize,
  { heightPx: number; fontSizePx: number; paddingX: number; iconSizePx: number }
> = {
  sm: { heightPx: 40, fontSizePx: 13.5, paddingX: 14, iconSizePx: 18 },
  md: { heightPx: 46, fontSizePx: 14.5, paddingX: 18, iconSizePx: 20 },
  lg: { heightPx: 52, fontSizePx: 15.5, paddingX: 22, iconSizePx: 22 },
};

/** Official button border radii (`rounded`: 12px, `pill`: 9999px). */
export const XELORRA_BUTTON_SHAPES: Record<XelorraBrandButtonShape, number> = {
  rounded: 12,
  pill: 9999,
};

export interface XelorraResolvedButtonStyle {
  variant: XelorraBrandButtonVariant | "outline";
  backgroundColor: string;
  color: string;
  border: string;
  iconColor: string;
  heightPx: number;
  fontSizePx: number;
  paddingX: number;
  iconSizePx: number;
  borderRadiusPx: number;
}

let svgInstanceCounter = 0;

function nextSvgInstanceId(prefix = "xelorra-xo"): string {
  svgInstanceCounter += 1;
  return `${prefix}-${svgInstanceCounter}`;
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
 * Resolves official Section 7 button palette, dimensions, and border radius while
 * maintaining backwards compatibility with legacy `variant="solid" | "outline"` + `theme` props.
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
      color: isLight ? "#071426" : "#F8FAFC",
      border: isLight ? "1px solid rgba(7, 20, 38, 0.24)" : "1px solid rgba(148, 163, 184, 0.35)",
      iconColor: isLight ? "#071426" : "#FFFFFF",
      ...sizeSpec,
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
      color: "#071426",
      border: "1px solid rgba(7, 20, 38, 0.16)",
      iconColor: "#071426",
      ...sizeSpec,
      borderRadiusPx,
    };
  }

  if (resolvedVariant === "cobalt") {
    return {
      variant: "cobalt",
      backgroundColor: "#1D4ED8",
      color: "#FFFFFF",
      border: "1px solid #1D4ED8",
      iconColor: "#FFFFFF",
      ...sizeSpec,
      borderRadiusPx,
    };
  }

  // Official "obsidian" surface (#061121) with crisp white XO mark
  return {
    variant: "obsidian",
    backgroundColor: "#061121",
    color: "#FFFFFF",
    border: "1px solid rgba(255, 255, 255, 0.14)",
    iconColor: "#FFFFFF",
    ...sizeSpec,
    borderRadiusPx,
  };
}

/**
 * Generates an inline SVG string of the official Xelorra Signature XO mark
 * using unique per-instance `<defs>` IDs so multiple buttons on the same page never collide.
 */
export function createXelorraXoSvg(options?: {
  tone?: "white" | "obsidian" | "cobalt";
  size?: number;
  idPrefix?: string;
}): string {
  const tone = options?.tone ?? "white";
  const size = options?.size ?? 20;
  const uid = nextSvgInstanceId(options?.idPrefix ?? "xelorra-xo");
  const gradId = `${uid}-grad`;
  const clipId = `${uid}-clip`;

  const strokeColor =
    tone === "obsidian" ? "#071426" : tone === "cobalt" ? "#1D4ED8" : "#FFFFFF";
  const accentStop =
    tone === "obsidian" ? "#1D4ED8" : tone === "cobalt" ? "#60A5FA" : "#93C5FD";

  return [
    `<svg xmlns="http://www.w3.org/2000/svg" width="${size}" height="${size}" viewBox="0 0 32 32" fill="none" aria-hidden="true">`,
    `<defs>`,
    `<linearGradient id="${gradId}" x1="4" y1="4" x2="28" y2="28" gradientUnits="userSpaceOnUse">`,
    `<stop offset="0%" stop-color="${strokeColor}" />`,
    `<stop offset="100%" stop-color="${accentStop}" />`,
    `</linearGradient>`,
    `<clipPath id="${clipId}"><rect width="32" height="32" rx="6" /></clipPath>`,
    `</defs>`,
    `<g clip-path="url(#${clipId})">`,
    `<path d="M5 7L12.5 16L5 25H8.8L14.4 18.2L20 25H23.8L16.3 16L23.8 7H20L14.4 13.8L8.8 7H5Z" fill="${strokeColor}" />`,
    `<circle cx="24.2" cy="16" r="4.6" stroke="url(#${gradId})" stroke-width="2.6" />`,
    `</g>`,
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
