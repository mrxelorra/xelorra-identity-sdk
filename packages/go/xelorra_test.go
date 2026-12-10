package xelorra

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestGeneratePKCE(t *testing.T) {
	pkce, err := GeneratePKCE()
	if err != nil {
		t.Fatalf("GeneratePKCE failed: %v", err)
	}
	if pkce.CodeChallengeMethod != "S256" {
		t.Fatalf("expected S256, got %s", pkce.CodeChallengeMethod)
	}
	if strings.Contains(pkce.CodeVerifier, "=") || strings.Contains(pkce.CodeChallenge, "=") {
		t.Fatal("PKCE values must not include '=' padding")
	}

	sum := sha256.Sum256([]byte(pkce.CodeVerifier))
	expected := base64.RawURLEncoding.EncodeToString(sum[:])
	if pkce.CodeChallenge != expected {
		t.Fatalf("challenge mismatch: got %s want %s", pkce.CodeChallenge, expected)
	}
}

func TestCatalogConstantsMatchLockedContract(t *testing.T) {
	scopes := AllScopes()
	if len(scopes) != 14 {
		t.Fatalf("expected 14 scopes, got %d", len(scopes))
	}
	events := AllWebhookEvents()
	if len(events) != 11 {
		t.Fatalf("expected 11 webhook events, got %d", len(events))
	}
	if ScopeOpenID != "openid" || ScopeOfflineAccess != "offline_access" || ScopeKYCStatusRead != "kyc.status.read" {
		t.Fatal("missing canonical v1.0.3 scopes")
	}
	if EventConnectionRevoked != "connection.revoked" || EventWebhookTest != "webhook.test" {
		t.Fatal("missing canonical v1.0.3 webhook events")
	}
}

func TestBuildSignInAndSignUpURLs(t *testing.T) {
	client, err := NewClient(ClientConfig{
		ClientID:    "acme-go-app",
		RedirectURI: "https://acme.example.com/auth/callback",
		Scopes:      []string{ScopeProfileRead, ScopeEmailRead},
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	signInURL, pkce, err := client.BuildSignInURL(nil)
	if err != nil {
		t.Fatalf("BuildSignInURL failed: %v", err)
	}
	parsedIn, _ := url.Parse(signInURL)
	if parsedIn.Host != "one.xelorra.app" || parsedIn.Path != "/oauth/authorize" {
		t.Fatalf("unexpected authorize URL: %s", signInURL)
	}
	if parsedIn.Query().Get("code_challenge") != pkce.CodeChallenge {
		t.Fatal("code_challenge mismatch")
	}
	if parsedIn.Query().Get("prompt") != "" {
		t.Fatal("sign-in URL should not set prompt")
	}

	signUpURL, _, err := client.BuildSignUpURL(&AuthorizeOptions{
		LoginHint:  "username.2026",
		Nonce:      "nonce_go_1",
		ScreenHint: "signup",
	})
	if err != nil {
		t.Fatalf("BuildSignUpURL failed: %v", err)
	}
	parsedUp, _ := url.Parse(signUpURL)
	if parsedUp.Query().Get("prompt") != "create" {
		t.Fatalf("expected prompt=create, got %s", parsedUp.Query().Get("prompt"))
	}
	if parsedUp.Query().Get("login_hint") != "username.2026" {
		t.Fatal("expected login_hint to be preserved")
	}
	if parsedUp.Query().Get("nonce") != "nonce_go_1" || parsedUp.Query().Get("screen_hint") != "signup" {
		t.Fatal("expected nonce and screen_hint to be preserved")
	}

	logoutURL := client.BuildLogoutURLWithOptions(&LogoutURLOptions{
		PostLogoutRedirectURI: "https://acme.example.com/signed-out",
		IDTokenHint:           "id_tok_go_1",
	})
	parsedLogout, _ := url.Parse(logoutURL)
	if parsedLogout.Path != "/oauth/logout" || parsedLogout.Query().Get("client_id") != "acme-go-app" || parsedLogout.Query().Get("id_token_hint") != "id_tok_go_1" {
		t.Fatalf("unexpected logout URL: %s", logoutURL)
	}
	if client.ButtonScriptURL() != "https://one.xelorra.app/sdk/xelorra-button.js" {
		t.Fatalf("unexpected ButtonScriptURL: %s", client.ButtonScriptURL())
	}
}

func TestClientEndpointsAndErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/oauth/token":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["grant_type"] == "authorization_code" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":  "xc_at_go_1",
					"refresh_token": "xlr_rt_go_1",
					"token_type":    "Bearer",
					"expires_in":    3600,
					"scope":         "openid profile.read kyc.assertion.read",
					"xid":           "username.2026",
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "xc_at_go_2",
				"refresh_token": "xlr_rt_go_2",
				"token_type":    "Bearer",
				"expires_in":    3600,
				"scope":         "openid profile.read kyc.assertion.read",
			})
		case "/oauth/userinfo":
			if r.Header.Get("Authorization") == "Bearer xc_at_revoked" {
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"error":             "access_revoked",
					"error_description": "Disconnected on Xelorra One",
					"reason":            "user_disconnected",
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sub":                   "xapp_go_1",
				"xid":                   "username.2026",
				"name":                  "Verified Member",
				"email":                 "verified@example.com",
				"email_verified":        false,
				"phone_number_verified": false,
			})
		case "/oauth/introspect":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"active":    true,
				"connected": true,
				"client_id": "acme-go-app",
				"sub":       "xapp_go_1",
			})
		case "/oauth/revoke":
			_ = json.NewEncoder(w).Encode(map[string]any{"revoked": true})
		case "/api/v1/verify/assertion":
			if r.Method != http.MethodPost {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			var payload map[string]any
			_ = json.NewDecoder(r.Body).Decode(&payload)
			if _, hasAssertion := payload["assertion"]; hasAssertion {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"valid":   true,
					"payload": map[string]any{"sub": "xapp_go_1", "verification_status": "verified"},
				})
				return
			}
			if r.Header.Get("Authorization") == "Bearer xc_at_suspended" {
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"error":             "invalid_token",
					"error_description": "Member account is suspended.",
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"verification_status":    "verified",
				"verification_type":      "government_identity",
				"verification_reference": "xvr_go_1234",
				"verified_at":            "2026-11-26T00:00:00Z",
				"credential_category":    "nin",
			})
		case "/api/v1/brand/button":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"defaultLabel": "Continue with Xelorra",
				"whiteSvg":     "<svg>white</svg>",
				"obsidianSvg":  "<svg>obsidian</svg>",
				"cobaltSvg":    "<svg>cobalt</svg>",
			})
		case "/api/v1/public/verify/qr_go_1":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":            "valid",
				"valid":             true,
				"xid":               "username.2026",
				"maskedXid":         "use***.2026",
				"displayName":       "Verified Member",
				"membershipStatus":  "active",
				"verificationLevel": "government_verified",
				"faceEnrolled":      true,
				"verified":          true,
			})
		case "/api/v1/public/verify/qr_go_revoked":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status": "revoked",
				"xid":    nil,
			})
		case "/api/v1/xid/check":
			if r.URL.Query().Get("username") == "username.2026" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"available":   true,
					"suggestions": []string{},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"available":   false,
				"suggestions": []string{"username.2026", "username.2027"},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client, err := NewClient(ClientConfig{
		ClientID:    "acme-go-app",
		RedirectURI: "https://acme.example.com/auth/callback",
		Issuer:      srv.URL,
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	ctx := context.Background()
	tokens, err := client.ExchangeCode(ctx, "xc_code", "verifier_123", "")
	if err != nil || tokens.AccessToken != "xc_at_go_1" {
		t.Fatalf("ExchangeCode failed: %v", err)
	}

	user, err := client.GetUserInfo(ctx, tokens.AccessToken)
	if err != nil || user["email"] != "verified@example.com" || user["email_verified"] != false || user["phone_number_verified"] != false {
		t.Fatalf("GetUserInfo unexpected payload: %v %v", user, err)
	}

	connected, err := client.IsUserConnected(ctx, tokens.AccessToken)
	if err != nil || !connected {
		t.Fatalf("IsUserConnected failed: %v", err)
	}

	assertion, err := client.VerifyKYCAssertion(ctx, tokens.AccessToken)
	if err != nil || assertion.VerificationStatus != "verified" {
		t.Fatalf("VerifyKYCAssertion failed: %v", err)
	}

	signed, err := client.VerifySignedAssertion(ctx, "xas_go_valid")
	if err != nil || !signed.Valid {
		t.Fatalf("VerifySignedAssertion failed: %+v err=%v", signed, err)
	}

	brand, err := client.FetchBrandButton(ctx)
	if err != nil || brand.DefaultLabel != "Continue with Xelorra" {
		t.Fatalf("FetchBrandButton failed: %+v err=%v", brand, err)
	}

	if _, err := client.VerifyKYCAssertion(ctx, "xc_at_suspended"); err == nil {
		t.Fatal("expected invalid_token error for suspended account")
	} else {
		var apiErr *Error
		if !errors.As(err, &apiErr) || apiErr.Code != "invalid_token" || apiErr.Status != 401 {
			t.Fatalf("expected 401 invalid_token Error, got %v", err)
		}
	}

	passport, err := client.VerifyPassportToken(ctx, "qr_go_1", false)
	if err != nil || !passport.IsValid() || passport.DisplayName != "Verified Member" || passport.MaskedXID != "use***.2026" || !passport.FaceEnrolled {
		t.Fatalf("VerifyPassportToken failed: %+v err=%v", passport, err)
	}

	revokedPassport, err := client.VerifyPassportToken(ctx, "qr_go_revoked", false)
	if err != nil || revokedPassport.Status != "revoked" || revokedPassport.IsValid() || revokedPassport.XID != "" || revokedPassport.DisplayName != "" {
		t.Fatalf("unexpected revoked passport result: %+v err=%v", revokedPassport, err)
	}

	xidTaken, err := client.CheckXIDAvailability(ctx, "username")
	if err != nil || xidTaken.Available || len(xidTaken.Suggestions) != 2 {
		t.Fatalf("CheckXIDAvailability(username) failed: %+v err=%v", xidTaken, err)
	}
	xidFree, err := client.CheckXIDAvailability(ctx, "username.2026")
	if err != nil || !xidFree.Available {
		t.Fatalf("CheckXIDAvailability(username.2026) failed: %+v err=%v", xidFree, err)
	}

	if _, err := client.GetUserInfo(ctx, "xc_at_revoked"); err == nil {
		t.Fatal("expected AccessRevokedError")
	} else {
		var revokedErr *AccessRevokedError
		if !errors.As(err, &revokedErr) || revokedErr.Reason != "user_disconnected" {
			t.Fatalf("expected AccessRevokedError with user_disconnected, got %v", err)
		}
	}
}

func TestWebhookVerification(t *testing.T) {
	secret := "whsec_go_secret_12345"
	now := int64(1764150000)
	rawBody := []byte(`{"id":"evt_go_1","type":"connection.revoked","created_at":"2026-11-26T12:00:00Z","client_id":"acme-go-app","data":{"sub":"xapp_go_1","xid":"username.2026","client_id":"acme-go-app","revoked_at":"2026-11-26T12:00:00Z","reason":"user_disconnected"}}`)

	header, err := CreateWebhookSignatureHeader(rawBody, secret, now)
	if err != nil {
		t.Fatalf("CreateWebhookSignatureHeader failed: %v", err)
	}

	if err := verifyWebhookSignatureAt(rawBody, header, secret, 300, now+120); err != nil {
		t.Fatalf("expected valid signature, got: %v", err)
	}

	// Tampered body fails
	tampered := []byte(strings.ReplaceAll(string(rawBody), "acme-go-app", "evil-app"))
	if err := verifyWebhookSignatureAt(tampered, header, secret, 300, now); err == nil {
		t.Fatal("expected tampered body to fail verification")
	}

	// Expired timestamp fails
	if err := verifyWebhookSignatureAt(rawBody, header, secret, 300, now+301); err == nil {
		t.Fatal("expected expired timestamp to fail verification")
	}

	// Parse valid event
	evt, err := parseWebhookEventAt(rawBody, header, secret, 300, now)
	if err != nil {
		t.Fatalf("parseWebhookEventAt failed: %v", err)
	}
	if evt.Type != EventConnectionRevoked {
		t.Fatalf("expected %s, got %s", EventConnectionRevoked, evt.Type)
	}
}
