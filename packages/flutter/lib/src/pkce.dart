import 'dart:convert';
import 'dart:math';

import 'package:crypto/crypto.dart';

/// RFC 7636 PKCE S256 verifier, unpadded base64url challenge, and CSRF state bundle.
class XelorraPkcePair {
  const XelorraPkcePair({
    required this.codeVerifier,
    required this.codeChallenge,
    required this.state,
    this.codeChallengeMethod = 'S256',
  });

  final String codeVerifier;
  final String codeChallenge;
  final String state;
  final String codeChallengeMethod;
}

/// Encodes bytes using unpadded URL-safe Base64 (RFC 7636).
String encodeBase64UrlNoPad(List<int> bytes) {
  return base64Url.encode(bytes).replaceAll('=', '');
}

/// Generates a cryptographically secure PKCE S256 pair and random OAuth state.
XelorraPkcePair createXelorraPkcePair() {
  final random = Random.secure();
  final verifierBytes = List<int>.generate(32, (_) => random.nextInt(256));
  final stateBytes = List<int>.generate(24, (_) => random.nextInt(256));

  final codeVerifier = encodeBase64UrlNoPad(verifierBytes);
  final digest = sha256.convert(utf8.encode(codeVerifier));
  final codeChallenge = encodeBase64UrlNoPad(digest.bytes);
  final state = encodeBase64UrlNoPad(stateBytes);

  return XelorraPkcePair(
    codeVerifier: codeVerifier,
    codeChallenge: codeChallenge,
    state: state,
  );
}
