package xelorra

const (
	DefaultIssuer                  = "https://one.xelorra.app"
	DefaultWebhookToleranceSeconds = 300

	HeaderSignature = "X-Xelorra-Signature"
	HeaderEvent     = "X-Xelorra-Event"
	HeaderEventID   = "X-Xelorra-Event-Id"

	// Complete locked 14-scope catalog on Xelorra One (v1.0.3)
	ScopeOpenID            = "openid"
	ScopeProfileRead       = "profile.read"
	ScopeEmailRead         = "email.read"
	ScopePhoneRead         = "phone.read"
	ScopePassportRead      = "passport.read"
	ScopeVerificationRead  = "verification.read"
	ScopeKYCStatusRead     = "kyc.status.read"
	ScopeKYCAssertionRead  = "kyc.assertion.read"
	ScopeRewardsRead       = "rewards.read"
	ScopeRewardsWrite      = "rewards.write"
	ScopeWalletRead        = "wallet.read"
	ScopeWalletStatusRead  = "wallet.status.read"
	ScopeNotificationsRead = "notifications.read"
	ScopeOfflineAccess     = "offline_access"

	// Deprecated: Legacy v1.0.0 scope constants retained for backwards compatibility only.
	ScopeAddressRead  = "address.read"
	ScopePersonalRead = "personal.read"
	ScopeLocationRead = "location.read"
	ScopeAccountRead  = "account.read"
	ScopeGovNINVerify = "gov.nin.verify"
	ScopeGovBVNVerify = "gov.bvn.verify"

	// All 11 locked signed webhook events emitted by Xelorra One (v1.0.3)
	EventConnectionCreated       = "connection.created"
	EventConnectionScopesUpdated = "connection.scopes_updated"
	EventConnectionRevoked       = "connection.revoked"
	EventUserProfileUpdated      = "user.profile.updated"
	EventUserVerificationUpdated = "user.verification.updated"
	EventKYCStatusUpdated        = "kyc.status.updated"
	EventKYCAssertionIssued      = "kyc.assertion.issued"
	EventPassportTokenRotated    = "passport.token.rotated"
	EventPassportTokenRevoked    = "passport.token.revoked"
	EventSessionRevoked          = "session.revoked"
	EventWebhookTest             = "webhook.test"

	// Deprecated: Legacy v1.0.0 webhook event constants retained for backwards compatibility only.
	EventUserRegistered         = "user.registered"
	EventUserUpdated            = "user.updated"
	EventUserDeleted            = "user.deleted"
	EventUserAccountSuspended   = "user.account_suspended"
	EventUserLogin              = "user.login"
	EventUserLogout             = "user.logout"
	EventUserEmailVerified      = "user.email_verified"
	EventUserPhoneVerified      = "user.phone_verified"
	EventUserIdentityVerified   = "user.identity_verified"
	EventUserPermissionsUpdated = "user.permissions_updated"
	EventUserAccessRevoked      = "user.access_revoked"
)

// DefaultScopes returns the default scope list.
func DefaultScopes() []string {
	return []string{ScopeProfileRead, ScopePassportRead, ScopeEmailRead}
}

// AllScopes returns the exact 14 production scopes on https://one.xelorra.app (v1.0.3).
func AllScopes() []string {
	return []string{
		ScopeOpenID,
		ScopeProfileRead,
		ScopeEmailRead,
		ScopePhoneRead,
		ScopePassportRead,
		ScopeVerificationRead,
		ScopeKYCStatusRead,
		ScopeKYCAssertionRead,
		ScopeRewardsRead,
		ScopeRewardsWrite,
		ScopeWalletRead,
		ScopeWalletStatusRead,
		ScopeNotificationsRead,
		ScopeOfflineAccess,
	}
}

// AllWebhookEvents returns the exact 11 production webhook events on https://one.xelorra.app (v1.0.3).
func AllWebhookEvents() []string {
	return []string{
		EventConnectionCreated,
		EventConnectionScopesUpdated,
		EventConnectionRevoked,
		EventUserProfileUpdated,
		EventUserVerificationUpdated,
		EventKYCStatusUpdated,
		EventKYCAssertionIssued,
		EventPassportTokenRotated,
		EventPassportTokenRevoked,
		EventSessionRevoked,
		EventWebhookTest,
	}
}
