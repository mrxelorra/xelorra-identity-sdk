/** Default production issuer origin for Xelorra One. */
export const DEFAULT_XELORRA_ISSUER = "https://one.xelorra.app";

/** Default scopes requested when no explicit scope list is provided. */
export const DEFAULT_XELORRA_SCOPES = [
  "profile.read",
  "passport.read",
  "email.read",
] as const;

/** Default replay-attack tolerance window in seconds for signed webhooks and partner task polls. */
export const DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300;

/** Canonical outbound webhook & signed partner request HTTP headers. */
export const XELORRA_SIGNATURE_HEADER = "x-xelorra-signature";
export const XELORRA_EVENT_HEADER = "x-xelorra-event";
export const XELORRA_EVENT_ID_HEADER = "x-xelorra-event-id";
export const XELORRA_CLIENT_SECRET_HEADER = "x-xelorra-client-secret";

/** W3C FedCM & Web Identity endpoints on https://one.xelorra.app (Contract Lock Section 9). */
export const XELORRA_WEB_IDENTITY_PATH = "/.well-known/web-identity";
export const XELORRA_FEDCM_CONFIG_PATH = "/api/v1/fedcm/config.json";
/** PostMessage callback type emitted by popup and silent `web_message` flows. */
export const XELORRA_OAUTH_CALLBACK_MESSAGE_TYPE = "xelorra:oauth:callback";

/**
 * Complete locked 14-scope catalog on Xelorra One (Contract Lock Section 4).
 */
export const XELORRA_SCOPES = {
  // Core OIDC & Basic Identity
  OPENID: "openid",
  PROFILE_READ: "profile.read",
  PASSPORT_READ: "passport.read",

  // Contact Identity
  EMAIL_READ: "email.read",
  PHONE_READ: "phone.read",

  // Verified Identity & Reusable KYC
  VERIFICATION_READ: "verification.read",
  KYC_STATUS_READ: "kyc.status.read",
  KYC_ASSERTION_READ: "kyc.assertion.read",

  // Rewards & Wallet
  REWARDS_READ: "rewards.read",
  REWARDS_WRITE: "rewards.write",
  WALLET_READ: "wallet.read",
  WALLET_STATUS_READ: "wallet.status.read",

  // Notifications & Offline Session
  NOTIFICATIONS_READ: "notifications.read",
  OFFLINE_ACCESS: "offline_access",
} as const;

export type XelorraScope = (typeof XELORRA_SCOPES)[keyof typeof XELORRA_SCOPES];

export const ALL_XELORRA_SCOPES: readonly XelorraScope[] = Object.values(XELORRA_SCOPES);

/** Standard OIDC scope aliases accepted additively by Xelorra One (Contract Lock Section 9). */
export const XELORRA_OIDC_SCOPE_ALIASES = {
  PROFILE: "profile",
  EMAIL: "email",
  PHONE: "phone",
} as const;

/** 3-tier credit metering buckets (Contract Lock Section 8). */
export const XELORRA_CREDIT_TIERS = {
  BASIC: "basic",
  MIDDLE: "middle",
  DEEPER: "deeper",
} as const;

export type XelorraCreditTier = (typeof XELORRA_CREDIT_TIERS)[keyof typeof XELORRA_CREDIT_TIERS];

export interface XelorraScopeMetadata {
  scope: XelorraScope;
  level: 1 | 2 | 3 | 4 | 5;
  category:
    | "Core OIDC"
    | "Basic Identity"
    | "Contact Identity"
    | "Extended Identity"
    | "Verified Identity"
    | "Wallet & Rewards"
    | "Notifications & Session"
    | "Restricted Government Identity";
  requiresApproval: boolean;
  description: string;
}

/** Structured metadata for all 14 locked scopes supported on https://one.xelorra.app. */
export const XELORRA_SCOPE_CATALOG: readonly XelorraScopeMetadata[] = [
  {
    scope: XELORRA_SCOPES.OPENID,
    level: 1,
    category: "Core OIDC",
    requiresApproval: false,
    description: "OpenID Connect subject identifier (pairwise `sub`).",
  },
  {
    scope: XELORRA_SCOPES.PROFILE_READ,
    level: 1,
    category: "Basic Identity",
    requiresApproval: false,
    description: "Display name, avatar, and basic member profile.",
  },
  {
    scope: XELORRA_SCOPES.EMAIL_READ,
    level: 2,
    category: "Contact Identity",
    requiresApproval: false,
    description: "Primary email address and `email_verified` boolean flag.",
  },
  {
    scope: XELORRA_SCOPES.PHONE_READ,
    level: 2,
    category: "Contact Identity",
    requiresApproval: false,
    description: "Phone number and `phone_number_verified` boolean flag.",
  },
  {
    scope: XELORRA_SCOPES.PASSPORT_READ,
    level: 1,
    category: "Basic Identity",
    requiresApproval: false,
    description: "Xelorra Digital Passport status, tier, and membership standing.",
  },
  {
    scope: XELORRA_SCOPES.VERIFICATION_READ,
    level: 4,
    category: "Verified Identity",
    requiresApproval: true,
    description: "Identity verification level and status claims.",
  },
  {
    scope: XELORRA_SCOPES.KYC_STATUS_READ,
    level: 4,
    category: "Verified Identity",
    requiresApproval: true,
    description: "Current Reusable KYC status without exposing raw government PII.",
  },
  {
    scope: XELORRA_SCOPES.KYC_ASSERTION_READ,
    level: 4,
    category: "Verified Identity",
    requiresApproval: true,
    description: "Minimum-disclosure Reusable KYC verification assertion without raw PII.",
  },
  {
    scope: XELORRA_SCOPES.REWARDS_READ,
    level: 2,
    category: "Wallet & Rewards",
    requiresApproval: false,
    description: "Read ecosystem rewards balance and loyalty standing.",
  },
  {
    scope: XELORRA_SCOPES.REWARDS_WRITE,
    level: 3,
    category: "Wallet & Rewards",
    requiresApproval: true,
    description: "Issue or update partner ecosystem rewards entries.",
  },
  {
    scope: XELORRA_SCOPES.WALLET_READ,
    level: 2,
    category: "Wallet & Rewards",
    requiresApproval: false,
    description: "Linked Xelorra wallet metadata.",
  },
  {
    scope: XELORRA_SCOPES.WALLET_STATUS_READ,
    level: 2,
    category: "Wallet & Rewards",
    requiresApproval: false,
    description: "Read wallet activation and standing status.",
  },
  {
    scope: XELORRA_SCOPES.NOTIFICATIONS_READ,
    level: 2,
    category: "Notifications & Session",
    requiresApproval: false,
    description: "Read member notification preferences and unread state.",
  },
  {
    scope: XELORRA_SCOPES.OFFLINE_ACCESS,
    level: 1,
    category: "Notifications & Session",
    requiresApproval: false,
    description: "Issue rotating refresh tokens for long-lived offline sessions.",
  },
] as const;

/** Scopes that authorize access to POST /api/v1/verify/assertion. */
export const KYC_ASSERTION_SCOPES: readonly XelorraScope[] = [
  XELORRA_SCOPES.KYC_ASSERTION_READ,
  XELORRA_SCOPES.KYC_STATUS_READ,
  XELORRA_SCOPES.VERIFICATION_READ,
] as const;

/**
 * All 14 signed webhook event types emitted by Xelorra One:
 * 11 core locked events (Section 5) + 3 additive credit & partner task events (Section 8).
 */
export const XELORRA_WEBHOOK_EVENTS = {
  // Connection lifecycle (Section 5)
  CONNECTION_CREATED: "connection.created",
  CONNECTION_SCOPES_UPDATED: "connection.scopes_updated",
  CONNECTION_REVOKED: "connection.revoked",

  // User profile & verification (Section 5)
  USER_PROFILE_UPDATED: "user.profile.updated",
  USER_VERIFICATION_UPDATED: "user.verification.updated",

  // Reusable KYC (Section 5)
  KYC_STATUS_UPDATED: "kyc.status.updated",
  KYC_ASSERTION_ISSUED: "kyc.assertion.issued",

  // Digital Passport QR tokens (Section 5)
  PASSPORT_TOKEN_ROTATED: "passport.token.rotated",
  PASSPORT_TOKEN_REVOKED: "passport.token.revoked",

  // Session & Diagnostics (Section 5)
  SESSION_REVOKED: "session.revoked",
  WEBHOOK_TEST: "webhook.test",

  // 3-Tier Credits & Partner Task Verification (Section 8 additive)
  CREDITS_LOW_BALANCE: "credits.low_balance",
  CREDITS_EXHAUSTED: "credits.exhausted",
  PARTNER_TASK_VERIFIED: "partner_task.verified",
} as const;

export type XelorraWebhookEventType =
  (typeof XELORRA_WEBHOOK_EVENTS)[keyof typeof XELORRA_WEBHOOK_EVENTS];

export const ALL_XELORRA_WEBHOOK_EVENTS: readonly XelorraWebhookEventType[] =
  Object.values(XELORRA_WEBHOOK_EVENTS);
