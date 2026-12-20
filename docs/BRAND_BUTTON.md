# Official "Continue with Xelorra" Button & Standalone `<XelorraLogo />`

Partner applications integrating via `xelorra-identity-sdk` or REST display the official interwoven **Xelorra Signature XO** mark (`viewBox="0 0 1024 1024"`, exact canonical geometry served by `GET https://one.xelorra.app/api/v1/brand/button`).

## 1. Public Brand & Drop-In Script Endpoints (`https://one.xelorra.app`)

| Method | Path | Auth | Summary |
| --- | --- | --- | --- |
| `GET` | `/api/v1/brand/button` | Public (CORS) | Returns embedded inline Signature XO SVGs (`logos.whiteSvg`, `logos.obsidianSvg`, `logos.cobaltSvg`), canonical CDN URLs under `/assets/brand-kit/`, approved labels, variants, and sizes. |
| `GET` | `/sdk/xelorra-button.js` | Public (CORS) | Zero-dependency browser script that hydrates `<div data-xelorra-button ...>` elements and exposes `window.XelorraButton.render()`. |

## 2. Standalone Logo Component (`@xelorra/identity/react`)

Use `<XelorraLogo />` anywhere you need the official interwoven Signature XO emblem with guaranteed unique per-instance `<defs>` IDs (safe when rendered multiple times on a single page):

```tsx
import { XelorraLogo } from "@xelorra/identity/react";

export function BrandRow() {
  return (
    <>
      <XelorraLogo variant="white" size={20} />
      <XelorraLogo variant="obsidian" size={24} />
      <XelorraLogo variant="cobalt" size={28} />
    </>
  );
}
```

## 3. Official Button Component (Redirect & Popup Mode)

```tsx
import {
  XelorraProvider,
  ContinueWithXelorraButton,
  XelorraAuthButton,
  XelorraSignUpButton,
} from "@xelorra/identity/react";

export function AuthButtons() {
  return (
    <XelorraProvider client={client}>
      {/* Popup Mode (no full-page navigation) */}
      <ContinueWithXelorraButton
        variant="obsidian"
        size="md"
        shape="rounded"
        ux_mode="popup"
        onSuccess={({ user }) => console.log("Signed in:", user.sub)}
      />

      {/* Redirect Mode (default) */}
      <XelorraAuthButton
        variant="light"
        size="md"
        shape="pill"
        label="Sign in with Xelorra"
      />
      <XelorraSignUpButton variant="cobalt" size="lg" shape="rounded" />
    </XelorraProvider>
  );
}
```

## 4. Generating Inline SVG Strings Programmatically

```ts
import { createXelorraXoSvg, fetchBrandButton, getXelorraButtonScriptUrl } from "@xelorra/identity";

const inlineSvg = createXelorraXoSvg({ variant: "white", size: 20 });
const spec = await fetchBrandButton();
const scriptUrl = getXelorraButtonScriptUrl();
```
