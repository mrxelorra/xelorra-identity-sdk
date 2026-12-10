# Complete 14-Scope Catalog, Privacy Isolation & Reusable KYC

Xelorra One enforces strict least-privilege data minimization across **5 permission levels** and **14 scopes**. `GET /oauth/userinfo` returns **only** the claims explicitly approved by the member on the consent screen.

## Complete 14-Scope Catalog

| Level | Category | Scope | Admin Review Required | Purpose / Claims Returned |
| --- | --- | --- | --- | --- |
| **1** | OpenID / Basic Identity | `openid` | No | OpenID Connect authentication (`sub` subject identifier). |
| **1** | Basic Identity | `profile.read` | No | Display name, given/family name, avatar, and public memorable XID. |
| **1** | Basic Identity | `passport.read` | No | Digital Passport tier, standing, and membership status. |
| **1** | Basic Identity | `rewards.read` | No | Ecosystem rewards balance and loyalty standing. |
| **2** | Contact Identity | `email.read` | No | Primary email address and `email_verified` boolean (`false` until proven). |
| **2** | Contact Identity | `phone.read` | No | Phone number and `phone_number_verified` boolean (`false` until proven). |
| **2** | Ecosystem | `wallet.read` | No | Linked Xelorra wallet metadata. |
| **2** | Ecosystem | `wallet.status.read` | No | Read-only wallet activation and eligibility status. |
| **2** | Ecosystem | `notifications.read` | No | Read member notification preferences and delivery status. |
| **3** | Ecosystem Write | `rewards.write` | **Yes (Admin Review)** | Award or redeem ecosystem loyalty points on behalf of the member. |
| **3** | Session | `offline_access` | No | Issue rotating `refresh_token` grants for offline session continuity. |
| **4** | Verified Identity | `verification.read` | **Yes (Admin Review)** | Member identity verification level and status (NIN/BVN fields omitted when not added). |
| **4** | Verified Identity | `kyc.status.read` | **Yes (Admin Review)** | High-level KYC verification status without disclosing raw government IDs. |
| **4** | Verified Identity | `kyc.assertion.read` | **Yes (Admin Review)** | Reusable KYC minimum-disclosure assertion via `POST /api/v1/verify/assertion`. |

> **Userinfo Boolean & Optional Field Behavior (`GET /oauth/userinfo`)**: `email_verified` and `phone_number_verified` are always booleans and may be `false` until the member completes verification. KYC/government verification fields (`nin_verified`, `bvn_verified`, `kyc_status`, `kyc_assertion`) are optional and omitted when a member has not added NIN/BVN.
>
> **Sensitive Scope Review Rule**: Adding a sensitive scope (such as `verification.read`, `kyc.status.read`, `kyc.assertion.read`, or `rewards.write`) to an already-approved application returns that application to `pending_review` until re-approved.

## Pairwise Subject (`sub`) Isolation

To prevent cross-app tracking across unrelated partner services:

- **Third-party applications** receive a unique, tenant-isolated pairwise subject identifier prefixed with `xapp_...` (for example `xapp_7c91e4f02b8a`). The same member receives a different `sub` in every third-party application.
- **First-party Xelorra applications** receive the member's `xid`.
- Always use `sub` as your primary external account key in your database.

## NDPA Consent Withdrawal Behavior

Members can modify granted scopes or revoke consent at any time in Xelorra One:

- **Scope narrowing**: Xelorra One emits a `connection.scopes_updated` webhook and immediately stops returning removed claims from `GET /oauth/userinfo`.
- **Full revocation**: Xelorra One invalidates active access and refresh tokens, returns `401 access_revoked` on protected calls, returns `{ active: false, connected: false, reason: "access_revoked" }` from `POST /oauth/introspect`, and emits a `connection.revoked` webhook.

## Reusable KYC Minimum-Disclosure Assertion API

Instead of collecting, storing, and securing sensitive government ID documents yourself, call `POST /api/v1/verify/assertion` with the member's `Bearer` access token.

### Required Scopes

The token must hold **at least one** of:
- `kyc.assertion.read`
- `kyc.status.read`
- `verification.read`

### Response Schema (HTTP 200)

```json
{
  "verification_status": "verified",
  "verification_type": "government_identity",
  "verification_reference": "xvr_8492019482",
  "verified_at": "2026-11-26T09:14:22.000Z",
  "credential_category": "nin"
}
```

- `verification_status`: `"verified" | "pending" | "unverified"`
- `verification_type`: `"government_identity" | "ecosystem_identity"`
- `verification_reference`: Auditable reference ID (`"xvr_..."`) or `null`
- `verified_at`: ISO-8601 timestamp or `null`
- `credential_category` (optional): `"nin" | "bvn" | "national_id"`

**Strict minimum disclosure**: Raw NIN, raw BVN, passport numbers, document photos, and biometric templates are **never** returned by this endpoint.

### SDK Usage Examples

#### TypeScript / JavaScript

```ts
import { XelorraInsufficientScopeError } from "@xelorra/identity";

try {
  const assertion = await xelorra.verifyKycAssertion(accessToken);
  if (assertion.verification_status === "verified") {
    console.log("Verified reference:", assertion.verification_reference);
  }
} catch (err) {
  if (err instanceof XelorraInsufficientScopeError) {
    // Re-prompt user with kyc.assertion.read scope
  }
}
```

#### PHP

```php
$assertion = $client->verifyKycAssertion($accessToken);
if ($assertion['verification_status'] === 'verified') {
    // Allow high-trust action and record $assertion['verification_reference']
}
```

#### Python

```python
assertion = client.verify_kyc_assertion(access_token)
if assertion["verification_status"] == "verified":
    print("Reference:", assertion["verification_reference"])
```

#### Go

```go
assertion, err := client.VerifyKYCAssertion(ctx, accessToken)
if err == nil && assertion.VerificationStatus == "verified" {
    log.Println("Verified:", assertion.VerificationType)
}
```

### Verifying a Signed Assertion Token (`{ assertion }`)

Partner backends that already hold a signed Xelorra assertion string can also verify it directly via `POST /api/v1/verify/assertion` with `{ "assertion": "<signed_token>" }`, returning `{ "valid": true, "payload": { ... } }` (or `{ "valid": false, "error": "..." }`):

```ts
const verified = await xelorra.verifySignedAssertion(signedAssertionString);
if (verified.valid) {
  console.log("Verified assertion payload:", verified.payload);
}
```

### Error Responses

- `401 invalid_token`: Token is malformed, expired, unknown, or the underlying member account has been suspended (`XelorraAuthError` / `XelorraException`).
- `401 access_revoked`: Connection was disconnected by the member (`XelorraAccessRevokedError`).
- `403 insufficient_scope`: Token lacks any of the authorized KYC scopes (`kyc.assertion.read`, `kyc.status.read`, `verification.read`).
