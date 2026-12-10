"""Constants for the Xelorra Identity API on https://one.xelorra.app."""

DEFAULT_ISSUER = "https://one.xelorra.app"
DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300

HEADER_SIGNATURE = "X-Xelorra-Signature"
HEADER_EVENT = "X-Xelorra-Event"
HEADER_EVENT_ID = "X-Xelorra-Event-Id"

DEFAULT_SCOPES: tuple[str, ...] = (
    "profile.read",
    "passport.read",
    "email.read",
)

# Complete locked 14-scope catalog on Xelorra One (v1.0.3)
XELORRA_SCOPES: dict[str, str] = {
    # Core OIDC & Basic Identity
    "OPENID": "openid",
    "PROFILE_READ": "profile.read",
    "PASSPORT_READ": "passport.read",
    # Contact Identity
    "EMAIL_READ": "email.read",
    "PHONE_READ": "phone.read",
    # Verified Identity & Reusable KYC
    "VERIFICATION_READ": "verification.read",
    "KYC_STATUS_READ": "kyc.status.read",
    "KYC_ASSERTION_READ": "kyc.assertion.read",
    # Rewards & Wallet
    "REWARDS_READ": "rewards.read",
    "REWARDS_WRITE": "rewards.write",
    "WALLET_READ": "wallet.read",
    "WALLET_STATUS_READ": "wallet.status.read",
    # Notifications & Offline Session
    "NOTIFICATIONS_READ": "notifications.read",
    "OFFLINE_ACCESS": "offline_access",
}

# All 11 locked signed webhook events emitted by Xelorra One (v1.0.3)
XELORRA_WEBHOOK_EVENTS: dict[str, str] = {
    # Connection lifecycle
    "CONNECTION_CREATED": "connection.created",
    "CONNECTION_SCOPES_UPDATED": "connection.scopes_updated",
    "CONNECTION_REVOKED": "connection.revoked",
    # User profile & verification
    "USER_PROFILE_UPDATED": "user.profile.updated",
    "USER_VERIFICATION_UPDATED": "user.verification.updated",
    # Reusable KYC
    "KYC_STATUS_UPDATED": "kyc.status.updated",
    "KYC_ASSERTION_ISSUED": "kyc.assertion.issued",
    # Digital Passport QR tokens
    "PASSPORT_TOKEN_ROTATED": "passport.token.rotated",
    "PASSPORT_TOKEN_REVOKED": "passport.token.revoked",
    # Session & Diagnostics
    "SESSION_REVOKED": "session.revoked",
    "WEBHOOK_TEST": "webhook.test",
}
