/** Default production issuer origin for Xelorra One. */
export const DEFAULT_XELORRA_ISSUER = "https://one.xelorra.app";

/** Default scopes requested when no explicit scope list is provided. */
export const DEFAULT_XELORRA_SCOPES = [
  "profile.read",
  "passport.read",
  "email.read",
] as const;

/** Default replay-attack tolerance window in seconds for signed webhooks. */
export const DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300;

/** Canonical outbound webhook HTTP headers sent by Xelorra One. */
export const XELORRA_SIGNATURE_HEADER = "x-xelorra-signature";
export const XELORRA_EVENT_HEADER = "x-xelorra-event";
export const XELORRA_EVENT_ID_HEADER = "x-xelorra-event-id";

/**
 * Complete locked 14-scope catalog on Xelorra One (v1.0.3).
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

/** Structured metadata for all 14 scopes supported on https://one.xelorra.app (v1.0.3). */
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

/** All 11 locked signed webhook event types emitted by Xelorra One (v1.0.3). */
export const XELORRA_WEBHOOK_EVENTS = {
  // Connection lifecycle
  CONNECTION_CREATED: "connection.created",
  CONNECTION_SCOPES_UPDATED: "connection.scopes_updated",
  CONNECTION_REVOKED: "connection.revoked",

  // User profile & verification
  USER_PROFILE_UPDATED: "user.profile.updated",
  USER_VERIFICATION_UPDATED: "user.verification.updated",

  // Reusable KYC
  KYC_STATUS_UPDATED: "kyc.status.updated",
  KYC_ASSERTION_ISSUED: "kyc.assertion.issued",

  // Digital Passport QR tokens
  PASSPORT_TOKEN_ROTATED: "passport.token.rotated",
  PASSPORT_TOKEN_REVOKED: "passport.token.revoked",

  // Session & Diagnostics
  SESSION_REVOKED: "session.revoked",
  WEBHOOK_TEST: "webhook.test",
} as const;

export type XelorraWebhookEventType =
  (typeof XELORRA_WEBHOOK_EVENTS)[keyof typeof XELORRA_WEBHOOK_EVENTS];

export const ALL_XELORRA_WEBHOOK_EVENTS: readonly XelorraWebhookEventType[] =
  Object.values(XELORRA_WEBHOOK_EVENTS);
