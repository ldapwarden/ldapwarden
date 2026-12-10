//go:build integration

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"

	"github.com/ldapwarden/ldapwarden/internal/auth"
	"github.com/ldapwarden/ldapwarden/internal/auth/oidctest"
	"github.com/ldapwarden/ldapwarden/internal/config"
)

// setupOIDCServer boots the app with single sign-on through a fake provider.
func setupOIDCServer(t *testing.T, adjust func(*config.OIDCConfig)) (*testEnv, *oidctest.Provider) {
	t.Helper()
	provider := oidctest.New(t, "ldapwarden")
	env := setupTestServerWith(t, func(cfg *config.Config) {
		cfg.OIDC = config.OIDCConfig{
			IssuerURL:    provider.Issuer(),
			ClientID:     provider.ClientID,
			ClientSecret: "secret",
			// The test server's address is not known yet; ssoSignIn sends the
			// browser to it whatever host the provider redirects to.
			RedirectURL:   "http://app.invalid" + config.OIDCCallbackPath,
			Scopes:        []string{"openid", "profile", "email"},
			Claim:         "preferred_username",
			LDAPAttribute: "uid",
			ButtonLabel:   "Sign in with Test IdP",
			PasswordLogin: true,
		}
		if adjust != nil {
			adjust(&cfg.OIDC)
		}
	})
	return env, provider
}

// ssoSignIn plays a browser through the whole sign-in: the app, the provider
// and back. It returns the app's final redirect and the browser it used, whose
// cookie jar holds the session when there is one.
func ssoSignIn(t *testing.T, env *testEnv, redirect string) (*url.URL, *http.Client) {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	browser := &http.Client{
		Jar:           jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	get := func(target string) *url.URL {
		t.Helper()
		resp, err := browser.Get(target)
		if err != nil {
			t.Fatalf("GET %s: %v", target, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusFound {
			t.Fatalf("GET %s: status %d, want 302", target, resp.StatusCode)
		}
		next, err := url.Parse(resp.Header.Get("Location"))
		if err != nil {
			t.Fatalf("parse Location: %v", err)
		}
		return next
	}

	toProvider := get(env.Server.URL + "/api/auth/oidc/login?redirect=" + url.QueryEscape(redirect))
	if !strings.HasPrefix(toProvider.String(), env.Config.OIDC.IssuerURL) {
		// The provider could not be reached; this is already the app's answer.
		return toProvider, browser
	}
	back := get(toProvider.String())
	if back.Path != config.OIDCCallbackPath {
		t.Fatalf("provider sent the browser to %s, not the callback", back)
	}
	return get(env.Server.URL + back.Path + "?" + back.RawQuery), browser
}

func ssoError(u *url.URL) string {
	if u.Path != "/login" {
		return ""
	}
	return u.Query().Get("sso_error")
}

func TestIntegration_OIDC_SignsInAsTheDirectoryUser(t *testing.T) {
	env, provider := setupOIDCServer(t, nil)
	provider.SetClaims(map[string]any{"sub": "sso-viewer", "preferred_username": "viewer"})

	landing, browser := ssoSignIn(t, env, "/groups?page=2")
	if landing.String() != "/groups?page=2" {
		t.Fatalf("landed on %s, want the page the sign-in started from", landing)
	}

	resp, err := browser.Get(env.Server.URL + "/api/auth/me")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/me status %d: the session cookie did not work", resp.StatusCode)
	}
	var session auth.Session
	if err := json.NewDecoder(resp.Body).Decode(&session); err != nil {
		t.Fatal(err)
	}
	if session.UserUID != "viewer" || session.AuthMethod != auth.MethodOIDC {
		t.Errorf("session = %s via %q, want viewer via oidc", session.UserUID, session.AuthMethod)
	}
	// The role comes from the directory: viewer is not in the admin group.
	if session.RoleName != "readonly" {
		t.Errorf("role = %s, want readonly", session.RoleName)
	}

	var details map[string]any
	err = env.Pool.QueryRow(context.Background(), `
		SELECT details FROM audit_logs
		WHERE action = 'login' AND actor_uid = 'viewer'
		ORDER BY created_at DESC LIMIT 1`).Scan(&details)
	if err != nil {
		t.Fatalf("read audit row: %v", err)
	}
	if details["method"] != "oidc" || details["subject"] != "sso-viewer" {
		t.Errorf("audit details = %v, want method oidc and the provider's subject", details)
	}
}

func TestIntegration_OIDC_AdminRoleComesFromTheAdminGroup(t *testing.T) {
	env, provider := setupOIDCServer(t, nil)
	provider.SetClaims(map[string]any{"preferred_username": "admin", "groups": []string{"nothing"}})

	_, browser := ssoSignIn(t, env, "/")
	resp, err := browser.Get(env.Server.URL + "/api/auth/me")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var session auth.Session
	_ = json.NewDecoder(resp.Body).Decode(&session)
	if session.RoleName != "admin" {
		t.Errorf("role = %q, want admin", session.RoleName)
	}
}

func TestIntegration_OIDC_RefusesSomeoneTheDirectoryDoesNotHold(t *testing.T) {
	env, provider := setupOIDCServer(t, nil)
	provider.SetClaims(map[string]any{"preferred_username": "nobody-" + uniqueSuffix(t)})

	landing, _ := ssoSignIn(t, env, "/users")
	if got := ssoError(landing); got != auth.ReasonUnknownUser {
		t.Fatalf("landed on %s, want /login?sso_error=%s", landing, auth.ReasonUnknownUser)
	}
	if landing.Query().Get("redirect") != "/users" {
		t.Errorf("landed on %s: the destination should survive the refusal", landing)
	}
}

// TestIntegration_OIDC_RefusesALockedAccount is the reason checkAccountUsable
// exists: no bind happens, so ppolicy never gets to refuse.
func TestIntegration_OIDC_RefusesALockedAccount(t *testing.T) {
	env, provider := setupOIDCServer(t, nil)
	admin := loginAs(t, env, "admin", "admin123")
	user := createTestUser(t, env, admin.Token)

	resp, body := doJSON(t, env, http.MethodPost, userPath(user.DN)+"/lock", nil, admin.Token)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("lock: status %d body %s", resp.StatusCode, body)
	}

	provider.SetClaims(map[string]any{"preferred_username": user.UID})
	landing, _ := ssoSignIn(t, env, "/")
	if got := ssoError(landing); got != auth.ReasonLocked {
		t.Fatalf("landed on %s, want /login?sso_error=%s", landing, auth.ReasonLocked)
	}

	var reason string
	err := env.Pool.QueryRow(context.Background(), `
		SELECT details->>'reason' FROM audit_logs
		WHERE action = 'login.failed' AND actor_uid = $1
		ORDER BY created_at DESC LIMIT 1`, user.UID).Scan(&reason)
	if err != nil || reason != auth.ReasonLocked {
		t.Errorf("audit reason = %q (%v), want %s", reason, err, auth.ReasonLocked)
	}
}

func TestIntegration_OIDC_MatchesByVerifiedEmail(t *testing.T) {
	env, provider := setupOIDCServer(t, func(c *config.OIDCConfig) {
		c.Claim = "email"
		c.LDAPAttribute = "mail"
	})
	admin := loginAs(t, env, "admin", "admin123")
	user := createTestUser(t, env, admin.Token)

	provider.SetClaims(map[string]any{"email": user.Mail, "email_verified": true})
	landing, _ := ssoSignIn(t, env, "/")
	if landing.String() != "/" {
		t.Fatalf("landed on %s, want /", landing)
	}

	provider.SetClaims(map[string]any{"email": user.Mail, "email_verified": false})
	landing, _ = ssoSignIn(t, env, "/")
	if got := ssoError(landing); got != auth.ReasonEmailUnverified {
		t.Fatalf("landed on %s, want /login?sso_error=%s", landing, auth.ReasonEmailUnverified)
	}
}

func TestIntegration_OIDC_ProviderRefusal(t *testing.T) {
	env, provider := setupOIDCServer(t, nil)
	provider.Deny = true

	landing, _ := ssoSignIn(t, env, "/")
	if got := ssoError(landing); got != auth.ReasonDenied {
		t.Fatalf("landed on %s, want /login?sso_error=%s", landing, auth.ReasonDenied)
	}
}

func TestIntegration_OIDC_CallbackWithoutTheStateCookie(t *testing.T) {
	env, _ := setupOIDCServer(t, nil)
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	resp, err := client.Get(env.Server.URL + config.OIDCCallbackPath + "?state=x&code=y")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	landing, _ := url.Parse(resp.Header.Get("Location"))
	if got := ssoError(landing); got != auth.ReasonState {
		t.Errorf("landed on %s, want /login?sso_error=%s", landing, auth.ReasonState)
	}
}

func TestIntegration_OIDC_RedirectStaysOnSite(t *testing.T) {
	env, provider := setupOIDCServer(t, nil)
	provider.SetClaims(map[string]any{"preferred_username": "jdoe"})

	for _, target := range []string{"//evil.example", "https://evil.example", "/\\evil.example"} {
		landing, _ := ssoSignIn(t, env, target)
		if landing.String() != "/" {
			t.Errorf("redirect %q landed on %s, want /", target, landing)
		}
	}
}

func TestIntegration_OIDC_AuthMethods(t *testing.T) {
	env, _ := setupOIDCServer(t, func(c *config.OIDCConfig) { c.PasswordLogin = false })

	resp, body := doJSON(t, env, http.MethodGet, "/api/auth/methods", nil, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("methods: status %d", resp.StatusCode)
	}
	var methods authMethodsResponse
	if err := json.Unmarshal(body, &methods); err != nil {
		t.Fatal(err)
	}
	if methods.Password || methods.OIDC == nil || methods.OIDC.Label != "Sign in with Test IdP" {
		t.Errorf("methods = %s", body)
	}

	resp, body = doJSON(t, env, http.MethodPost, "/api/auth/login",
		map[string]string{"username": "admin", "password": "admin123"}, "")
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("password login with OIDC_PASSWORD_LOGIN=false: status %d body %s, want 403", resp.StatusCode, body)
	}
}

func TestIntegration_OIDC_OffByDefault(t *testing.T) {
	env := setupTestServer(t)
	if env.Config.OIDC.Enabled() {
		t.Skip("OIDC_ISSUER_URL is set in this environment")
	}

	resp, body := doJSON(t, env, http.MethodGet, "/api/auth/methods", nil, "")
	if resp.StatusCode != http.StatusOK || strings.Contains(string(body), "oidc") || !strings.Contains(string(body), `"password":true`) {
		t.Errorf("methods: status %d body %s", resp.StatusCode, body)
	}
	resp, _ = doJSON(t, env, http.MethodGet, "/api/auth/oidc/login", nil, "")
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("oidc login without configuration: status %d, want 404", resp.StatusCode)
	}
}
