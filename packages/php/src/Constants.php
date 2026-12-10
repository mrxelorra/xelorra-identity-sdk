<?php

declare(strict_types=1);

namespace Xelorra\Identity;

final class Constants
{
    public const DEFAULT_ISSUER = 'https://one.xelorra.app';
    public const DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300;

    public const HEADER_SIGNATURE = 'X-Xelorra-Signature';
    public const HEADER_EVENT = 'X-Xelorra-Event';
    public const HEADER_EVENT_ID = 'X-Xelorra-Event-Id';

    /** @var list<string> */
    public const DEFAULT_SCOPES = [
        'profile.read',
        'passport.read',
        'email.read',
    ];

    /** Complete locked 14-scope catalog on Xelorra One (v1.0.3). */
    public const SCOPE_OPENID = 'openid';
    public const SCOPE_PROFILE_READ = 'profile.read';
    public const SCOPE_EMAIL_READ = 'email.read';
    public const SCOPE_PHONE_READ = 'phone.read';
    public const SCOPE_PASSPORT_READ = 'passport.read';
    public const SCOPE_VERIFICATION_READ = 'verification.read';
    public const SCOPE_KYC_STATUS_READ = 'kyc.status.read';
    public const SCOPE_KYC_ASSERTION_READ = 'kyc.assertion.read';
    public const SCOPE_REWARDS_READ = 'rewards.read';
    public const SCOPE_REWARDS_WRITE = 'rewards.write';
    public const SCOPE_WALLET_READ = 'wallet.read';
    public const SCOPE_WALLET_STATUS_READ = 'wallet.status.read';
    public const SCOPE_NOTIFICATIONS_READ = 'notifications.read';
    public const SCOPE_OFFLINE_ACCESS = 'offline_access';

    /** @deprecated Legacy v1.0.0 scope constants retained for backwards compatibility only. */
    public const SCOPE_ADDRESS_READ = 'address.read';
    /** @deprecated Legacy v1.0.0 scope constant retained for backwards compatibility only. */
    public const SCOPE_PERSONAL_READ = 'personal.read';
    /** @deprecated Legacy v1.0.0 scope constant retained for backwards compatibility only. */
    public const SCOPE_LOCATION_READ = 'location.read';
    /** @deprecated Legacy v1.0.0 scope constant retained for backwards compatibility only. */
    public const SCOPE_ACCOUNT_READ = 'account.read';
    /** @deprecated Legacy v1.0.0 scope constant retained for backwards compatibility only. */
    public const SCOPE_GOV_NIN_VERIFY = 'gov.nin.verify';
    /** @deprecated Legacy v1.0.0 scope constant retained for backwards compatibility only. */
    public const SCOPE_GOV_BVN_VERIFY = 'gov.bvn.verify';

    /** @var list<string> Exact 14 production scopes on https://one.xelorra.app (v1.0.3). */
    public const ALL_SCOPES = [
        self::SCOPE_OPENID,
        self::SCOPE_PROFILE_READ,
        self::SCOPE_EMAIL_READ,
        self::SCOPE_PHONE_READ,
        self::SCOPE_PASSPORT_READ,
        self::SCOPE_VERIFICATION_READ,
        self::SCOPE_KYC_STATUS_READ,
        self::SCOPE_KYC_ASSERTION_READ,
        self::SCOPE_REWARDS_READ,
        self::SCOPE_REWARDS_WRITE,
        self::SCOPE_WALLET_READ,
        self::SCOPE_WALLET_STATUS_READ,
        self::SCOPE_NOTIFICATIONS_READ,
        self::SCOPE_OFFLINE_ACCESS,
    ];

    /** All 11 locked signed webhook event types emitted by Xelorra One (v1.0.3). */
    public const EVENT_CONNECTION_CREATED = 'connection.created';
    public const EVENT_CONNECTION_SCOPES_UPDATED = 'connection.scopes_updated';
    public const EVENT_CONNECTION_REVOKED = 'connection.revoked';
    public const EVENT_USER_PROFILE_UPDATED = 'user.profile.updated';
    public const EVENT_USER_VERIFICATION_UPDATED = 'user.verification.updated';
    public const EVENT_KYC_STATUS_UPDATED = 'kyc.status.updated';
    public const EVENT_KYC_ASSERTION_ISSUED = 'kyc.assertion.issued';
    public const EVENT_PASSPORT_TOKEN_ROTATED = 'passport.token.rotated';
    public const EVENT_PASSPORT_TOKEN_REVOKED = 'passport.token.revoked';
    public const EVENT_SESSION_REVOKED = 'session.revoked';
    public const EVENT_WEBHOOK_TEST = 'webhook.test';

    /** @deprecated Legacy v1.0.0 webhook event constants retained for backwards compatibility only. */
    public const EVENT_USER_REGISTERED = 'user.registered';
    /** @deprecated Use EVENT_USER_PROFILE_UPDATED. */
    public const EVENT_USER_UPDATED = 'user.updated';
    /** @deprecated Legacy v1.0.0 webhook event constant. */
    public const EVENT_USER_DELETED = 'user.deleted';
    /** @deprecated Use EVENT_SESSION_REVOKED. */
    public const EVENT_USER_ACCOUNT_SUSPENDED = 'user.account_suspended';
    /** @deprecated Legacy v1.0.0 webhook event constant. */
    public const EVENT_USER_LOGIN = 'user.login';
    /** @deprecated Use EVENT_SESSION_REVOKED. */
    public const EVENT_USER_LOGOUT = 'user.logout';
    /** @deprecated Use EVENT_USER_VERIFICATION_UPDATED. */
    public const EVENT_USER_EMAIL_VERIFIED = 'user.email_verified';
    /** @deprecated Use EVENT_USER_VERIFICATION_UPDATED. */
    public const EVENT_USER_PHONE_VERIFIED = 'user.phone_verified';
    /** @deprecated Use EVENT_USER_VERIFICATION_UPDATED or EVENT_KYC_STATUS_UPDATED. */
    public const EVENT_USER_IDENTITY_VERIFIED = 'user.identity_verified';
    /** @deprecated Use EVENT_CONNECTION_SCOPES_UPDATED. */
    public const EVENT_USER_PERMISSIONS_UPDATED = 'user.permissions_updated';
    /** @deprecated Use EVENT_CONNECTION_REVOKED. */
    public const EVENT_USER_ACCESS_REVOKED = 'user.access_revoked';

    /** @var list<string> Exact 11 production webhook events on https://one.xelorra.app (v1.0.3). */
    public const ALL_WEBHOOK_EVENTS = [
        self::EVENT_CONNECTION_CREATED,
        self::EVENT_CONNECTION_SCOPES_UPDATED,
        self::EVENT_CONNECTION_REVOKED,
        self::EVENT_USER_PROFILE_UPDATED,
        self::EVENT_USER_VERIFICATION_UPDATED,
        self::EVENT_KYC_STATUS_UPDATED,
        self::EVENT_KYC_ASSERTION_ISSUED,
        self::EVENT_PASSPORT_TOKEN_ROTATED,
        self::EVENT_PASSPORT_TOKEN_REVOKED,
        self::EVENT_SESSION_REVOKED,
        self::EVENT_WEBHOOK_TEST,
    ];
}
