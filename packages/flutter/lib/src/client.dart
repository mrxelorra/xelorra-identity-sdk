import 'dart:convert';

import 'package:flutter_web_auth_2/flutter_web_auth_2.dart';
import 'package:http/http.dart' as http;

import 'constants.dart';
import 'errors.dart';
import 'models.dart';
import 'pkce.dart';

/// Abstraction for launching the system authentication browser (Chrome Custom Tabs /
/// ASWebAuthenticationSession) so unit tests can mock the interactive browser step.
typedef XelorraWebAuthLauncher = Future<String> Function({
  required String url,
  required String callbackUrlScheme,
});

/// Official Flutter client for Xelorra Identity (`https://one.xelorra.app`).
///
/// Uses PKCE `S256` with `flutter_web_auth_2` (Chrome Custom Tabs on Android and
/// `ASWebAuthenticationSession` on iOS). Opening `https://one.xelorra.app/oauth/authorize`
/// automatically hands off to the installed Xelorra One Android app via App Links and
/// returns cleanly to your registered custom URI scheme (e.g. `myapp://auth/callback`).
class XelorraIdentityClient {
  XelorraIdentityClient({
    required this.clientId,
    required this.redirectUri,
    String issuer = XelorraConstants.defaultIssuer,
    List<String>? scopes,
    http.Client? httpClient,
    XelorraWebAuthLauncher? webAuthLauncher,
  })  : issuer = issuer.trim().replaceAll(RegExp(r'/+$'), ''),
        scopes = scopes != null && scopes.isNotEmpty
            ? List<String>.unmodifiable(scopes)
            : XelorraConstants.defaultScopes,
        _httpClient = httpClient ?? http.Client(),
        _webAuthLauncher = webAuthLauncher ?? _defaultWebAuthLauncher {
    if (clientId.trim().isEmpty) {
      throw const XelorraException(
        code: 'invalid_config',
        message: 'clientId is required.',
      );
    }
    final parsedRedirect = Uri.tryParse(redirectUri);
    if (parsedRedirect == null || parsedRedirect.scheme.isEmpty) {
      throw const XelorraException(
        code: 'invalid_config',
        message: 'redirectUri must be a valid URI with a registered custom scheme (e.g. myapp://auth/callback).',
      );
    }
  }

  final String clientId;
  final String redirectUri;
  final String issuer;
  final List<String> scopes;
  final http.Client _httpClient;
  final XelorraWebAuthLauncher _webAuthLauncher;

  static Future<String> _defaultWebAuthLauncher({
    required String url,
    required String callbackUrlScheme,
  }) {
    return FlutterWebAuth2.authenticate(
      url: url,
      callbackUrlScheme: callbackUrlScheme,
    );
  }

  /// Builds an OAuth 2.0 + PKCE `S256` authorization URL targeting `/oauth/authorize`.
  ({Uri uri, XelorraPkcePair pkce}) buildAuthorizeUri({
    List<String>? scopes,
    String? prompt,
    String? screenHint,
    String? loginHint,
    String? nonce,
    XelorraPkcePair? pkce,
  }) {
    final pair = pkce ?? createXelorraPkcePair();
    final activeScopes = (scopes != null && scopes.isNotEmpty) ? scopes : this.scopes;
    final query = <String, String>{
      'response_type': 'code',
      'client_id': clientId,
      'redirect_uri': redirectUri,
      'scope': activeScopes.join(' '),
      'state': pair.state,
      'code_challenge': pair.codeChallenge,
      'code_challenge_method': 'S256',
    };
    if (prompt != null && prompt.isNotEmpty) query['prompt'] = prompt;
    if (screenHint != null && screenHint.isNotEmpty) query['screen_hint'] = screenHint;
    if (loginHint != null && loginHint.isNotEmpty) query['login_hint'] = loginHint;
    if (nonce != null && nonce.isNotEmpty) query['nonce'] = nonce;

    final uri = Uri.parse('$issuer/oauth/authorize').replace(queryParameters: query);
    return (uri: uri, pkce: pair);
  }

  /// Starts interactive sign-in via Chrome Custom Tabs / ASWebAuthenticationSession
  /// (with automatic Android App Links handoff to Xelorra One), validates `state`,
  /// exchanges the authorization `code` + PKCE `code_verifier`, and fetches user info.
  Future<XelorraAuthResult> signIn({
    List<String>? scopes,
    String? prompt,
    String? screenHint,
    String? loginHint,
    String? nonce,
  }) async {
    final built = buildAuthorizeUri(
      scopes: scopes,
      prompt: prompt,
      screenHint: screenHint,
      loginHint: loginHint,
      nonce: nonce,
    );
    final callbackScheme = Uri.parse(redirectUri).scheme;

    final callbackUrl = await _webAuthLauncher(
      url: built.uri.toString(),
      callbackUrlScheme: callbackScheme,
    );

    final parsedCallback = Uri.parse(callbackUrl);
    final oauthError = parsedCallback.queryParameters['error'];
    if (oauthError != null && oauthError.isNotEmpty) {
      throw XelorraException(
        code: oauthError,
        message: parsedCallback.queryParameters['error_description'] ??
            'Authorization was denied on Xelorra One.',
      );
    }

    final returnedState = parsedCallback.queryParameters['state'];
    if (returnedState != built.pkce.state) {
      throw const XelorraException(
        code: 'state_mismatch',
        message: 'OAuth state mismatch on mobile callback.',
      );
    }

    final code = parsedCallback.queryParameters['code'];
    if (code == null || code.isEmpty) {
      throw const XelorraException(
        code: 'missing_code',
        message: 'Authorization code is missing from callback URI.',
      );
    }

    final tokens = await exchangeCodeForTokens(
      code: code,
      codeVerifier: built.pkce.codeVerifier,
    );
    final user = await getUserInfo(tokens.accessToken);
    return XelorraAuthResult(tokens: tokens, user: user);
  }

  /// Launches sign-up directly targeting Xelorra ID registration (`prompt=create&screen_hint=signup`).
  Future<XelorraAuthResult> signUp({
    List<String>? scopes,
    String? loginHint,
    String? nonce,
  }) {
    return signIn(
      scopes: scopes,
      prompt: 'create',
      screenHint: 'signup',
      loginHint: loginHint,
      nonce: nonce,
    );
  }

  /// Exchanges an authorization `code` and PKCE `codeVerifier` at `POST /oauth/token`.
  Future<XelorraTokenSet> exchangeCodeForTokens({
    required String code,
    required String codeVerifier,
  }) async {
    final response = await _httpClient.post(
      Uri.parse('$issuer/oauth/token'),
      headers: const <String, String>{'content-type': 'application/json'},
      body: jsonEncode(<String, String>{
        'grant_type': 'authorization_code',
        'code': code,
        'client_id': clientId,
        'redirect_uri': redirectUri,
        'code_verifier': codeVerifier,
      }),
    );

    final body = _decodeJson(response.body);
    if (response.statusCode < 200 || response.statusCode >= 300 || body['access_token'] == null) {
      throw _buildError(response.statusCode, body, 'token_exchange_failed');
    }

    return XelorraTokenSet.fromJson(body);
  }

  /// Rotates a refresh token at `POST /oauth/token`.
  Future<XelorraTokenSet> refreshTokens(String refreshToken) async {
    final response = await _httpClient.post(
      Uri.parse('$issuer/oauth/token'),
      headers: const <String, String>{'content-type': 'application/json'},
      body: jsonEncode(<String, String>{
        'grant_type': 'refresh_token',
        'refresh_token': refreshToken,
        'client_id': clientId,
      }),
    );

    final body = _decodeJson(response.body);
    if (response.statusCode < 200 || response.statusCode >= 300 || body['access_token'] == null) {
      throw _buildError(response.statusCode, body, 'refresh_failed');
    }

    return XelorraTokenSet.fromJson(body);
  }

  /// Loads scoped identity claims from `GET /oauth/userinfo`.
  Future<XelorraUserClaims> getUserInfo(String accessToken) async {
    final response = await _httpClient.get(
      Uri.parse('$issuer/oauth/userinfo'),
      headers: <String, String>{'authorization': 'Bearer $accessToken'},
    );

    final body = _decodeJson(response.body);
    if (response.statusCode < 200 || response.statusCode >= 300) {
      throw _buildError(response.statusCode, body, 'userinfo_failed');
    }

    return XelorraUserClaims.fromJson(body);
  }

  /// Revokes an access or refresh token via `POST /oauth/revoke`.
  Future<bool> revokeToken(String token) async {
    final response = await _httpClient.post(
      Uri.parse('$issuer/oauth/revoke'),
      headers: const <String, String>{'content-type': 'application/json'},
      body: jsonEncode(<String, String>{
        'token': token,
        'client_id': clientId,
      }),
    );

    final body = _decodeJson(response.body);
    if (response.statusCode < 200 || response.statusCode >= 300) {
      throw _buildError(response.statusCode, body, 'revocation_failed');
    }
    return (body['revoked'] as bool?) ?? true;
  }

  Map<String, dynamic> _decodeJson(String raw) {
    if (raw.trim().isEmpty) return <String, dynamic>{};
    try {
      final decoded = jsonDecode(raw);
      return decoded is Map<String, dynamic> ? decoded : <String, dynamic>{};
    } catch (_) {
      return <String, dynamic>{};
    }
  }

  XelorraException _buildError(
    int status,
    Map<String, dynamic> body,
    String fallbackCode,
  ) {
    final errorCode = (body['error'] as String?) ?? (body['code'] as String?) ?? fallbackCode;
    final message = (body['error_description'] as String?) ??
        (body['message'] as String?) ??
        'Xelorra Identity request failed.';

    if (status == 401 && errorCode == 'access_revoked') {
      return XelorraAccessRevokedException(
        message: message,
        reason: body['reason'] as String?,
        details: body,
      );
    }
    if (status == 403 && errorCode == 'insufficient_scope') {
      final rawScopes = body['required_scopes'];
      return XelorraInsufficientScopeException(
        message: message,
        requiredScopes: rawScopes is List ? rawScopes.map((e) => e.toString()).toList() : const [],
        details: body,
      );
    }
    if (status == 402 && errorCode == 'insufficient_tier_credits') {
      final rawTiers = body['exhausted_tiers'];
      return XelorraInsufficientTierCreditsException(
        message: message,
        exhaustedTiers: rawTiers is List ? rawTiers.map((e) => e.toString()).toList() : const [],
        details: body,
      );
    }

    return XelorraException(
      code: errorCode,
      message: message,
      status: status,
      details: body,
    );
  }
}
