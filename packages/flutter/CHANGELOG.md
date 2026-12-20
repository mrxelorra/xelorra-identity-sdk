# Changelog

All notable changes to the `xelorra_identity` Flutter package are documented in this file.

## 1.2.0

- Initial official Flutter release for Xelorra Identity (`https://one.xelorra.app`).
- Implements RFC 7636 PKCE (`S256`) code verifier/challenge and CSRF `state` generation via `createPkcePair()`.
- Supports interactive sign-in (`login()`, `signIn()`) and direct sign-up (`signUp()` with `prompt=create`) via `flutter_web_auth_2` (Android Chrome Custom Tabs with automatic Xelorra One App Links handoff, and iOS `ASWebAuthenticationSession`).
- Supports custom mobile URI scheme callbacks (e.g., `myapp://auth/callback`) with strict `state` validation and token exchange (`POST /oauth/token`).
- Includes `getUserInfo()`, `refreshTokens()`, `introspectToken()`, `revokeToken()`, `verifyKycAssertion()`, and typed errors (`XelorraAuthException`, `XelorraAccessRevokedException`, `XelorraInsufficientScopeException`, `XelorraInsufficientTierCreditsException`).
