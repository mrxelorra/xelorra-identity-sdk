# `xelorra_identity` (Official Flutter SDK)

Official Flutter SDK for **Xelorra Identity** (`https://one.xelorra.app`), using RFC 7636 PKCE (`S256`) and `flutter_web_auth_2` (Chrome Custom Tabs on Android and `ASWebAuthenticationSession` on iOS).

Opening `https://one.xelorra.app/oauth/authorize` automatically hands off to the installed **Xelorra One** Android app via verified Android App Links (`/.well-known/assetlinks.json`) and iOS Universal Links (`/.well-known/apple-app-site-association`), then returns cleanly via your registered custom URI scheme (e.g. `myapp://auth/callback`).

## Installation

```yaml
dependencies:
  xelorra_identity: ^1.2.0
```

## Quick Start

```dart
import 'package:xelorra_identity/xelorra_identity.dart';

final xelorra = XelorraIdentityClient(
  clientId: 'your-client-id',
  redirectUri: 'myapp://auth/callback',
  scopes: const [
    XelorraConstants.scopeOpenId,
    XelorraConstants.scopeProfileRead,
    XelorraConstants.scopeEmailRead,
  ],
);

// Returning users
final result = await xelorra.signIn();
print(result.user.sub);

// New users (prompt=create&screen_hint=signup)
final newUserResult = await xelorra.signUp();
```

## Android & iOS Callback Scheme Setup

- **Android (`AndroidManifest.xml`)**: Register `com.linusu.flutter_web_auth_2.CallbackActivity` with `<data android:scheme="myapp" android:host="auth" android:path="/callback" />`.
- **iOS (`Info.plist`)**: Register `myapp` under `CFBundleURLTypes`.
- **Xelorra Developer Console**: Add `myapp://auth/callback` to your OAuth client's Redirect URIs.
