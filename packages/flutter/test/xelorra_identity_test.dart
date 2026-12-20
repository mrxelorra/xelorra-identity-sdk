import 'dart:convert';

import 'package:crypto/crypto.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:xelorra_identity/xelorra_identity.dart';

void main() {
  test('createXelorraPkcePair generates RFC 7636 S256 verifier and unpadded challenge', () {
    final pkce = createXelorraPkcePair();
    expect(pkce.codeChallengeMethod, 'S256');
    expect(pkce.codeVerifier.contains('='), isFalse);
    expect(pkce.codeChallenge.contains('='), isFalse);
    expect(pkce.codeVerifier.length, greaterThanOrEqualTo(43));

    final expected = encodeBase64UrlNoPad(
      sha256.convert(utf8.encode(pkce.codeVerifier)).bytes,
    );
    expect(pkce.codeChallenge, expected);
  });

  test('XelorraIdentityClient completes PKCE sign-in and exchanges tokens', () async {
    final mockHttp = MockClient((request) async {
      if (request.url.path == '/oauth/token') {
        final body = jsonDecode(request.body) as Map<String, dynamic>;
        expect(body['grant_type'], 'authorization_code');
        expect(body['code'], 'xc_flutter_code');
        expect((body['code_verifier'] as String).length, greaterThanOrEqualTo(43));
        return http.Response(
          jsonEncode({
            'access_token': 'xc_at_flutter',
            'refresh_token': 'xlr_rt_flutter',
            'token_type': 'Bearer',
            'expires_in': 3600,
            'scope': 'openid profile.read email.read',
          }),
          200,
        );
      }
      if (request.url.path == '/oauth/userinfo') {
        return http.Response(
          jsonEncode({
            'sub': 'xapp_flutter_123',
            'xid': 'ada.2026',
            'display_name': 'Ada',
            'email': 'ada@example.com',
          }),
          200,
        );
      }
      return http.Response('{}', 404);
    });

    final client = XelorraIdentityClient(
      clientId: 'flutter-app',
      redirectUri: 'myapp://auth/callback',
      httpClient: mockHttp,
      webAuthLauncher: ({required url, required callbackUrlScheme}) async {
        expect(callbackUrlScheme, 'myapp');
        final parsed = Uri.parse(url);
        expect(parsed.origin, 'https://one.xelorra.app');
        expect(parsed.path, '/oauth/authorize');
        expect(parsed.queryParameters['code_challenge_method'], 'S256');
        final state = parsed.queryParameters['state'];
        return 'myapp://auth/callback?code=xc_flutter_code&state=$state';
      },
    );

    final result = await client.signIn();
    expect(result.tokens.accessToken, 'xc_at_flutter');
    expect(result.user.sub, 'xapp_flutter_123');
    expect(result.user.email, 'ada@example.com');
  });

  test('throws XelorraInsufficientTierCreditsException on HTTP 402', () async {
    final mockHttp = MockClient((request) async {
      return http.Response(
        jsonEncode({
          'error': 'insufficient_tier_credits',
          'code': 'insufficient_tier_credits',
          'exhausted_tiers': ['deeper'],
          'error_description': 'Deeper KYC credit balance is 0.',
        }),
        402,
      );
    });

    final client = XelorraIdentityClient(
      clientId: 'flutter-app',
      redirectUri: 'myapp://auth/callback',
      httpClient: mockHttp,
    );

    expect(
      () => client.exchangeCodeForTokens(code: 'c', codeVerifier: 'v' * 43),
      throwsA(
        isA<XelorraInsufficientTierCreditsException>()
            .having((e) => e.status, 'status', 402)
            .having((e) => e.exhaustedTiers, 'exhaustedTiers', ['deeper']),
      ),
    );
  });
}
