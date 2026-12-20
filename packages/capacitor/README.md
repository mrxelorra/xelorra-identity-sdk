# `@xelorra/capacitor-identity`

Official Capacitor wrapper for **Xelorra Identity** (`https://one.xelorra.app`), combining `@capacitor/browser`, `@capacitor/app` (`appUrlOpen` deep-link listener), and RFC 7636 PKCE (`S256`) token exchange via `@xelorra/identity`.

Opening `https://one.xelorra.app/oauth/authorize` automatically hands off to the installed Xelorra One app via Android App Links / iOS Universal Links and returns cleanly to your registered custom URI scheme (e.g. `myapp://auth/callback`).

## Installation

```bash
npm install @xelorra/identity @xelorra/capacitor-identity @capacitor/browser @capacitor/app
```

## Quick Start

```ts
import { App } from "@capacitor/app";
import { Browser } from "@capacitor/browser";
import { XelorraClient } from "@xelorra/identity";
import { XelorraCapacitorAuth } from "@xelorra/capacitor-identity";

const client = new XelorraClient({
  clientId: "your-client-id",
  redirectUri: "myapp://auth/callback",
});

const xelorraMobile = new XelorraCapacitorAuth({
  client,
  browser: Browser,
  app: App,
});

const { tokens, user } = await xelorraMobile.signIn();
```
