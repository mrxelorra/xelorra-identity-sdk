# Popup Mode, W3C FedCM Web One Tap & Silent Session Checks (v1.2)

Aligned with **SDK Contract Lock Section 9** on `https://one.xelorra.app`.

## 1. Popup Mode (`response_mode=web_message&display=popup`)

Open sign-in inside a centered popup without leaving the current page:

```ts
import { XelorraClient } from "@xelorra/identity";

const client = new XelorraClient({
  clientId: "your-client-id",
  redirectUri: "https://your-app.com/auth/callback",
});

const { tokens, user } = await client.loginWithPopup();
```

In React (`@xelorra/identity/react`), pass `ux_mode="popup"` on `<ContinueWithXelorraButton />` or `<XelorraAuthButton />`:

```tsx
<ContinueWithXelorraButton
  variant="obsidian"
  ux_mode="popup"
  onSuccess={({ user }) => router.push("/dashboard")}
  onError={(err) => setAuthError(err.message)}
/>
```

Security guarantees built into `loginWithPopup()`:
- Generates fresh RFC 7636 PKCE `S256` challenge/verifier and CSRF `state`.
- Strictly checks `event.origin === "https://one.xelorra.app"` (never `"*"`).
- Strictly checks `event.data?.type === "xelorra:oauth:callback"` and verifies `event.data.state === pkce.state`.
- Exchanges `code` + `code_verifier` at `POST /oauth/token` and cleans up all event listeners/timers on completion, denial, close, or timeout.

## 2. Web One Tap (W3C FedCM)

```ts
import {
  isFedCmSupported,
  signInWithOneTap,
  disconnectOneTap,
  checkSessionSilently,
} from "@xelorra/identity";

if (isFedCmSupported()) {
  const { idToken } = await signInWithOneTap({
    clientId: "your-client-id",
    nonce: crypto.randomUUID(),
    autoSelect: true,
  });
  // Verify ES256 idToken on your backend (or exchange via @xelorra/identity/supabase)
} else {
  const silent = await checkSessionSilently(client, { fallback: "none" });
  if (!silent.authenticated) {
    // Show <ContinueWithXelorraButton ux_mode="popup" />
  }
}

// On sign-out, prevent immediate silent re-selection:
await disconnectOneTap({
  clientId: "your-client-id",
  accountHint: user.email ?? user.sub,
});
```
