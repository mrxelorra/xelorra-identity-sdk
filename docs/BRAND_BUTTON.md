# Official "Continue with Xelorra" Button & Embedded Logo Contract

Partner applications integrating via `xelorra-identity-sdk` or REST should display the official **Xelorra Signature XO** mark inside their sign-in button without relying on fragile external image downloads.

## 1. Public Brand & Drop-In Script Endpoints (`https://one.xelorra.app`)

| Method | Path | Auth | Summary |
| --- | --- | --- | --- |
| `GET` | `/api/v1/brand/button` | Public (CORS) | Returns embedded inline XO SVGs (`whiteSvg`, `obsidianSvg`, `cobaltSvg`), canonical CDN URLs under `/assets/brand-kit/`, approved labels, variants, and sizes. |
| `GET` | `/sdk/xelorra-button.js` | Public (CORS) | Zero-dependency browser script that hydrates `<div data-xelorra-button ...>` elements and exposes `window.XelorraButton.render()`. |

## 2. Official Button Specification

- **Default Label**: `"Continue with Xelorra"` (approved alternatives: `"Sign in with Xelorra"`, `"Continue with Xelorra ID"`).
- **Variants**:
  - `"obsidian"` — `#061121` surface with crisp white Signature XO mark
  - `"light"` — `#FFFFFF` surface with `#071426` obsidian Signature XO mark
  - `"cobalt"` — `#1D4ED8` surface with crisp white Signature XO mark
- **Sizes**: `"sm"` (`40px`), `"md"` (`46px`), `"lg"` (`52px`).
- **Shapes**: `"rounded"` (`10–14px` radius, `12px` default), `"pill"` (`9999px` radius).
- **Logo Integrity**: Always embed the official Signature XO vector inline using **unique per-instance SVG `<defs>` IDs** (so multiple buttons on a single page never collide), or reference canonical assets under `https://one.xelorra.app/assets/brand-kit/`.

## 3. Drop-In HTML / Script Usage (No Build Step Required)

```html
<div
  data-xelorra-button
  data-variant="obsidian"
  data-size="md"
  data-shape="rounded"
  data-label="Continue with Xelorra"
  data-href="/auth/xelorra/login"
></div>
<script src="https://one.xelorra.app/sdk/xelorra-button.js" async></script>
```

Programmatic mounting:

```html
<div id="xelorra-signin-slot"></div>
<script src="https://one.xelorra.app/sdk/xelorra-button.js"></script>
<script>
  window.XelorraButton.render("#xelorra-signin-slot", {
    variant: "cobalt",
    size: "lg",
    shape: "pill",
    label: "Continue with Xelorra",
    onClick: () => window.location.assign("/auth/xelorra/login"),
  });
</script>
```

## 4. React Usage (`@xelorra/identity/react`)

```tsx
import {
  XelorraProvider,
  XelorraContinueButton,
  XelorraSignUpButton,
  XelorraBrandMark,
} from "@xelorra/identity/react";

export function AuthButtons() {
  return (
    <XelorraProvider client={client}>
      <XelorraContinueButton variant="obsidian" size="md" shape="rounded" />
      <XelorraContinueButton variant="light" size="md" shape="pill" label="Sign in with Xelorra" />
      <XelorraSignUpButton variant="cobalt" size="lg" shape="rounded" />
    </XelorraProvider>
  );
}
```

`<XelorraBrandMark />` uses React `useId()` to generate unique per-instance SVG `<defs>` IDs automatically. Legacy `variant="solid" | "outline"` and `theme="dark" | "light"` props remain supported for backwards compatibility.

## 5. Fetching Brand Metadata Across All SDKs

### TypeScript / JavaScript
```ts
import { fetchBrandButton, getXelorraButtonScriptUrl, createXelorraXoSvg } from "@xelorra/identity";

const spec = await fetchBrandButton();
const scriptUrl = getXelorraButtonScriptUrl(); // https://one.xelorra.app/sdk/xelorra-button.js
const inlineSvg = createXelorraXoSvg({ tone: "white", size: 20 });
```

### Python
```python
spec = client.fetch_brand_button()
script_url = client.get_button_script_url()
```

### PHP
```php
$spec = $client->fetchBrandButton();
$scriptUrl = $client->getButtonScriptUrl();
```

### Go
```go
spec, err := client.FetchBrandButton(ctx)
scriptURL := client.ButtonScriptURL()
```
