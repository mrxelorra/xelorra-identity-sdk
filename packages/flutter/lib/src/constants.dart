/// Canonical constants for the Xelorra Identity API on https://one.xelorra.app.
abstract final class XelorraConstants {
  static const String defaultIssuer = 'https://one.xelorra.app';

  static const List<String> defaultScopes = <String>[
    scopeOpenId,
    scopeProfileRead,
    scopePassportRead,
    scopeEmailRead,
  ];

  // Complete locked 14-scope catalog (Contract Lock Section 4)
  static const String scopeOpenId = 'openid';
  static const String scopeProfileRead = 'profile.read';
  static const String scopeEmailRead = 'email.read';
  static const String scopePhoneRead = 'phone.read';
  static const String scopePassportRead = 'passport.read';
  static const String scopeVerificationRead = 'verification.read';
  static const String scopeKycStatusRead = 'kyc.status.read';
  static const String scopeKycAssertionRead = 'kyc.assertion.read';
  static const String scopeRewardsRead = 'rewards.read';
  static const String scopeRewardsWrite = 'rewards.write';
  static const String scopeWalletRead = 'wallet.read';
  static const String scopeWalletStatusRead = 'wallet.status.read';
  static const String scopeNotificationsRead = 'notifications.read';
  static const String scopeOfflineAccess = 'offline_access';

  static const List<String> allScopes = <String>[
    scopeOpenId,
    scopeProfileRead,
    scopeEmailRead,
    scopePhoneRead,
    scopePassportRead,
    scopeVerificationRead,
    scopeKycStatusRead,
    scopeKycAssertionRead,
    scopeRewardsRead,
    scopeRewardsWrite,
    scopeWalletRead,
    scopeWalletStatusRead,
    scopeNotificationsRead,
    scopeOfflineAccess,
  ];
}
