# Firebase & Supabase Auth Adapters (v1.2)

## 1. Firebase Auth Custom OIDC (`@xelorra/identity/firebase`)

Xelorra One natively supports `client_secret_basic` and standard OIDC scope aliases (`openid profile email`).

### Firebase Console Configuration
1. Open **Firebase Console -> Authentication -> Sign-in method -> Add new provider -> OpenID Connect**.
2. Set **Provider ID** to `oidc.xelorra`.
3. Set **Issuer (URL)** to `https://one.xelorra.app`.
4. Set **Client ID** and **Client Secret** from `console.one.xelorra.app`, and enable **Code flow**.
5. Copy Firebase's callback URL (`https://<your-project>.firebaseapp.com/__/auth/handler`) into your Xelorra OAuth Client Redirect URIs.

### Client Code

```ts
import { getAuth, OAuthProvider, signInWithPopup } from "firebase/auth";
import { createFirebaseXelorraProvider } from "@xelorra/identity/firebase";

const provider = createFirebaseXelorraProvider(OAuthProvider);
const credential = await signInWithPopup(getAuth(), provider);
```

## 2. Supabase Auth Adapter (`@xelorra/identity/supabase`)

Drop-in server or Supabase Edge Function handler that cryptographically verifies Xelorra's ES256 `id_token` against `https://one.xelorra.app/.well-known/jwks.json` (or exchanges a PKCE `code` + `codeVerifier`), upserts the member via `supabase.auth.admin`, and returns a Supabase session.

```ts
import { createClient } from "@supabase/supabase-js";
import { createSupabaseEdgeAuthHandler } from "@xelorra/identity/supabase";

const supabaseAdmin = createClient(
  Deno.env.get("SUPABASE_URL")!,
  Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!,
);

Deno.serve(
  createSupabaseEdgeAuthHandler({
    supabase: supabaseAdmin,
    clientId: Deno.env.get("XELORRA_CLIENT_ID")!,
    clientSecret: Deno.env.get("XELORRA_CLIENT_SECRET"),
    redirectUri: "https://your-app.com/auth/callback",
    allowedOrigins: ["https://your-app.com"],
  }),
);
```
