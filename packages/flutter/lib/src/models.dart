/// OAuth 2.0 token response from `POST /oauth/token`.
class XelorraTokenSet {
  const XelorraTokenSet({
    required this.accessToken,
    required this.tokenType,
    required this.expiresIn,
    required this.scope,
    this.refreshToken,
    this.idToken,
    this.xid,
    this.raw = const <String, dynamic>{},
  });

  final String accessToken;
  final String? refreshToken;
  final String? idToken;
  final String tokenType;
  final int expiresIn;
  final String scope;
  final String? xid;
  final Map<String, dynamic> raw;

  factory XelorraTokenSet.fromJson(Map<String, dynamic> json) {
    return XelorraTokenSet(
      accessToken: (json['access_token'] as String?) ?? '',
      refreshToken: json['refresh_token'] as String?,
      idToken: json['id_token'] as String?,
      tokenType: (json['token_type'] as String?) ?? 'Bearer',
      expiresIn: (json['expires_in'] as num?)?.toInt() ?? 3600,
      scope: (json['scope'] as String?) ?? '',
      xid: json['xid'] as String?,
      raw: json,
    );
  }
}

/// Scoped user claims returned by `GET /oauth/userinfo`.
class XelorraUserClaims {
  const XelorraUserClaims({
    required this.sub,
    this.xid,
    this.displayName,
    this.name,
    this.email,
    this.emailVerified,
    this.phoneNumber,
    this.phoneNumberVerified,
    this.picture,
    this.verificationLevel,
    this.raw = const <String, dynamic>{},
  });

  final String sub;
  final String? xid;
  final String? displayName;
  final String? name;
  final String? email;
  final bool? emailVerified;
  final String? phoneNumber;
  final bool? phoneNumberVerified;
  final String? picture;
  final String? verificationLevel;
  final Map<String, dynamic> raw;

  factory XelorraUserClaims.fromJson(Map<String, dynamic> json) {
    return XelorraUserClaims(
      sub: (json['sub'] as String?) ?? '',
      xid: json['xid'] as String?,
      displayName: json['display_name'] as String?,
      name: json['name'] as String?,
      email: json['email'] as String?,
      emailVerified: json['email_verified'] as bool?,
      phoneNumber: json['phone_number'] as String?,
      phoneNumberVerified: json['phone_number_verified'] as bool?,
      picture: json['picture'] as String?,
      verificationLevel: json['verification_level'] as String?,
      raw: json,
    );
  }
}

/// Combined sign-in / sign-up result returned by `XelorraIdentityClient.authenticate`.
class XelorraAuthResult {
  const XelorraAuthResult({
    required this.tokens,
    required this.user,
  });

  final XelorraTokenSet tokens;
  final XelorraUserClaims user;
}
