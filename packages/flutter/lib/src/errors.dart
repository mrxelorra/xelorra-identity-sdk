/// Base exception thrown by the Xelorra Identity Flutter SDK.
class XelorraException implements Exception {
  const XelorraException({
    required this.code,
    required this.message,
    this.status,
    this.details,
  });

  final String code;
  final String message;
  final int? status;
  final Map<String, dynamic>? details;

  @override
  String toString() => status != null
      ? 'XelorraException($code, HTTP $status): $message'
      : 'XelorraException($code): $message';
}

/// Thrown when Xelorra One responds with HTTP 401 `access_revoked`.
class XelorraAccessRevokedException extends XelorraException {
  const XelorraAccessRevokedException({
    String message = "The user has revoked this application's access on Xelorra One.",
    this.reason,
    super.details,
  }) : super(code: 'access_revoked', message: message, status: 401);

  final String? reason;
}

/// Thrown when Xelorra One responds with HTTP 403 `insufficient_scope`.
class XelorraInsufficientScopeException extends XelorraException {
  const XelorraInsufficientScopeException({
    String message = 'The access token does not include the required scope.',
    this.requiredScopes = const <String>[],
    super.details,
  }) : super(code: 'insufficient_scope', message: message, status: 403);

  final List<String> requiredScopes;
}

/// Thrown when Xelorra One responds with HTTP 402 `insufficient_tier_credits` (Section 8).
class XelorraInsufficientTierCreditsException extends XelorraException {
  const XelorraInsufficientTierCreditsException({
    String message = 'Insufficient Xelorra tier credits to complete this authorization.',
    this.exhaustedTiers = const <String>[],
    super.details,
  }) : super(code: 'insufficient_tier_credits', message: message, status: 402);

  final List<String> exhaustedTiers;
}
