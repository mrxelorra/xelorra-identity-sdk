# Changelog

All notable changes to `xelorra-identity-sdk` are documented in this file.

This project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.2.0] - 2026-12-20

### Fixed
- **Official Signature XO Logo Assets (Contract Lock Section 7)**:
  - Replaced the placeholder 32x32 `Xo` vector in `createXelorraXoSvg` (`src/brand.ts`), `<XelorraBrandMark />` (`src/react.tsx`), and the local playground (`dev-server.mjs`) with the exact canonical interwoven Signature XO emblem (`viewBox="0 0 1024 1024"`, O-ring, curved split-X, opposing wedges, and weave cutout masks) served by `https://one.xelorra.app/api/v1/brand/button` and `/sdk/xelorra-button.js`, complete with unique per-instance `<defs>` IDs and official badge container styling.

### Added
- **Standalone `<XelorraLogo />` & `<ContinueWithXelorraButton />` (`@xelorra/identity/react`)**:
  - Exported `<XelorraLogo variant="white" | "obsidian" | "cobalt" size={20} />` matching `/api/v1/brand/button`.
  - Exported `<ContinueWithXelorraButton />` alongside `<XelorraContinueButton />` and `<XelorraAuthButton />`.
- **Popup Mode (`@xelorra/identity` & `@xelorra/identity/react`, Section 9)**:
  - Added `loginWithPopup()`, `signInWithPopup()`, and `signUpWithPopup()` opening `/oauth/authorize` with `response_mode=web_message&display=popup` + PKCE `S256` & `state`, strict `event.origin` and `xelorra:oauth:callback` checks, CSRF state verification, and automatic `/oauth/token` exchange.
  - Added `ux_mode?: "redirect" | "popup"` and `onSuccess` on `<XelorraAuthButton />` / `<ContinueWithXelorraButton />`, plus `loginWithPopup` on `XelorraProvider`.
- **Web One Tap (W3C FedCM) & Silent Session Check (`@xelorra/identity`, Section 9)**:
  - Added `signInWithOneTap({ clientId, nonce?, autoSelect? })`, `disconnectOneTap({ clientId, accountHint })`, `isFedCmSupported()`, and `checkSessionSilently()` (`prompt=none&response_mode=web_message`) with clean popup/redirect fallback.
- **Firebase & Supabase Auth Adapters (`@xelorra/identity/firebase`, `@xelorra/identity/supabase`)**:
  - Added Firebase Custom OIDC helpers (`createFirebaseXelorraProvider`, `getFirebaseXelorraOidcConfig`, `oidc.xelorra`, `openid profile email`).
  - Added Supabase server/Edge Function helpers (`verifyXelorraIdToken` with WebCrypto ES256 JWKS verification, `exchangeXelorraForSupabaseSession`, `createSupabaseEdgeAuthHandler`).
- **Official Native Mobile Packages**:
  - Added `packages/flutter` (`xelorra_identity` for pub.dev using PKCE `S256` + `flutter_web_auth_2` / Chrome Custom Tabs / `ASWebAuthenticationSession` with automatic App Links handoff).
  - Added `packages/capacitor` (`@xelorra/capacitor-identity` wrapping `@capacitor/browser` + `@capacitor/app` `appUrlOpen` listener + PKCE token exchange).
- **3-Tier Credits & Partner Task Verification (Contract Lock Section 8)**:
  - Added `XelorraInsufficientTierCreditsError` (HTTP `402`, `exhaustedTiers`), `completePartnerTask()`, `verifyPartnerTaskPollRequest()`, `fetchPublicBillingPricing()`, `getOAuthClientMeteringStatus()`, and webhook events `credits.low_balance`, `credits.exhausted`, and `partner_task.verified`.

## [1.1.0] - 2026-12-10

### Added
- **Official Brand Button & Assets (Contract Lock Section 7)**:
  - Added `src/brand.ts` helpers (`resolveXelorraButtonStyles`, `createXelorraXoSvg`, `fetchBrandButton`, `getXelorraButtonScriptUrl`, `getXelorraBrandKitBaseUrl`) and `GET /api/v1/brand/button` + `/sdk/xelorra-button.js` helpers across TypeScript, Python, PHP, and Go.
  - Added `<XelorraBrandMark />` (Signature XO inline SVG with unique per-instance `<defs>` IDs) and `<XelorraContinueButton />` in `@xelorra/identity/react`, and upgraded `<XelorraAuthButton />` to support `obsidian`, `light`, and `cobalt` variants, `sm`/`md`/`lg` sizes, and `rounded`/`pill` shapes while preserving legacy `solid`/`outline` compatibility.
  - Added `docs/BRAND_BUTTON.md` covering drop-in script usage, React components, and server-side brand helpers.
- **OAuth 2.0, OIDC & Signed Assertion Extensions (Contract Lock Sections 2 & 3)**:
  - Added optional `nonce` and `screen_hint` support on `/oauth/authorize` and optional `id_token_hint` support on `/oauth/logout` across TypeScript, React, Python, PHP, and Go (`BuildLogoutURLWithOptions` in Go).
  - Added `verifySignedAssertion` / `verify_signed_assertion` / `VerifySignedAssertion` (`POST /api/v1/verify/assertion` with `{ assertion }`) alongside backwards-compatible `verifyKycAssertion`.
  - Added additive response fields (`id_token`, `user`, `display_name`, `passport`, `rewards`, `wallet`, `iat`, `maskedXid`, `membershipStatus`, `verificationLevel`, `faceEnrolled`).

### Fixed & Verified
- Aligned all four SDKs, tests, and documentation strictly to the locked 14 OAuth scopes and 11 signed webhook events (`connection.revoked` canonical, keeping deprecated aliases for backwards compatibility).
- Verified HTTP `200` status handling (`valid | expired | revoked | not_found`) with null/omitted identity fields on `GET /api/v1/public/verify/:token`, `401 invalid_token` handling for suspended accounts on `POST /api/v1/verify/assertion`, boolean `email_verified` / `phone_number_verified` claims, and hybrid `[a-z0-9.]` XID availability checks (`username.2026`).
- Documented cookie-session `Origin` verification on `POST /oauth/logout` and `pending_review` gating for sensitive scopes.

## [1.0.0] - 2026-11-26

### Added
- **TypeScript / JavaScript SDK (`@xelorra/identity`)**:
  - Dual ESM and CommonJS build with zero runtime dependencies for browsers, Node.js 18+, Bun, Deno, and Edge runtimes.
  - Full OAuth 2.0, OIDC, and RFC 7636 PKCE (`S256` unpadded) client supporting `https://one.xelorra.app` (configurable via `issuer` or `baseUrl`), including `prompt=create` sign-up URLs.
  - Complete 14-scope catalog across Levels 1 to 5 and all 11 signed webhook event constants.
  - Token exchange, rotating refresh tokens, pairwise `userinfo`, token introspection, RFC 7009 token revocation, logout, Reusable KYC minimum-disclosure assertion (`POST /api/v1/verify/assertion`), public Digital Passport QR verification, and XID availability check.
  - Timing-safe HMAC-SHA256 webhook verification (`X-Xelorra-Signature: t=<unix_seconds>,v1=<hex>`) with 300-second replay window protection.
  - Two-way disconnect sync guard (`createDisconnectGuard`) and typed error hierarchy (`XelorraError`, `XelorraAuthError`, `XelorraAccessRevokedError`, `XelorraInsufficientScopeError`, `XelorraWebhookSignatureError`).
  - Framework adapters: `@xelorra/identity/react`, `@xelorra/identity/next`, and `@xelorra/identity/express`.
- **PHP SDK (`packages/php`, `xelorra/identity-php`)**:
  - PSR-4 PHP 8.1+ library using native `curl`, `json`, `random_bytes`, `hash`, `hash_hmac`, and `hash_equals`.
  - Complete OAuth/PKCE, Reusable KYC assertion, Passport verification, XID check, and signed webhook verification.
  - Vanilla PHP, Laravel, WordPress, and Symfony integration examples plus PHPUnit test suite.
- **Python SDK (`packages/python`, `xelorra-identity`)**:
  - Standard-library-only Python 3.10+ SDK with typed dataclasses and exceptions.
  - FastAPI, Django, and Flask integration examples plus `unittest` test suite.
- **Go SDK (`packages/go`)**:
  - Standard-library-only Go 1.21+ package with full client, PKCE, webhook verification, and `go test` suite.
- **Documentation & Mobile/REST Guides (`docs/`)**:
  - Complete documentation suite covering quickstart, sign-up and sign-in, two-way sync, 14-scope catalog and KYC assertions, webhooks, Passport QR verification, PHP, Python, Go, React Native/Expo, Flutter, Android Kotlin, iOS Swift, cURL/REST, and troubleshooting.
