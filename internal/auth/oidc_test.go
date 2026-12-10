package auth

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ldapwarden/ldapwarden/internal/auth/oidctest"
	"github.com/ldapwarden/ldapwarden/internal/config"
	"github.com/ldapwarden/ldapwarden/internal/ldap"
)

func testOIDC(t *testing.T, provider *oidctest.Provider, adjust func(*config.OIDCConfig)) *OIDC {
	t.Helper()
	cfg := config.OIDCConfig{
		IssuerURL:     provider.Issuer(),
		ClientID:      provider.ClientID,
		ClientSecret:  "secret",
		RedirectURL:   "http://app.test" + config.OIDCCallbackPath,
		Scopes:        []string{"openid", "profile", "email"},
		Claim:         "preferred_username",
		LDAPAttribute: "uid",
		PasswordLogin: true,
	}
	if adjust != nil {
		adjust(&cfg)
	}
	// No directory: these tests stop before the lookup, or test the pieces
	// around it. The whole flow runs in the API's integration tests.
	return NewAuthService(nil, nil, time.Hour, "admins").EnableOIDC(cfg, "a-session-secret-of-32-bytes-....")
}

// roundTrip plays the browser: Begin, the provider's authorize endpoint, and
// back to the callback, whose query it returns with the state cookie.
func roundTrip(t *testing.T, o *OIDC) (cookie string, callback url.Values) {
	t.Helper()
	authURL, cookie, err := o.Begin(context.Background(), "/users")
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Get(authURL)
	if err != nil {
		t.Fatalf("authorize: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("authorize status = %d, want 302", resp.StatusCode)
	}
	back, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatalf("parse callback: %v", err)
	}
	if !strings.HasPrefix(back.String(), "http://app.test"+config.OIDCCallbackPath) {
		t.Fatalf("callback = %s, want the configured redirect URL", back)
	}
	return cookie, back.Query()
}

func reasonOf(t *testing.T, err error) string {
	t.Helper()
	var le *LoginError
	if !errors.As(err, &le) {
		t.Fatalf("error %v is not a *LoginError", err)
	}
	return le.Reason
}

func TestOIDCBeginAsksForPKCEAndNonce(t *testing.T) {
	provider := oidctest.New(t, "ldapwarden")
	o := testOIDC(t, provider, nil)

	authURL, cookie, err := o.Begin(context.Background(), "/groups")
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	u, _ := url.Parse(authURL)
	q := u.Query()
	for _, param := range []string{"state", "nonce", "code_challenge"} {
		if q.Get(param) == "" {
			t.Errorf("authorization URL has no %s: %s", param, authURL)
		}
	}
	if q.Get("code_challenge_method") != "S256" {
		t.Errorf("code_challenge_method = %q, want S256", q.Get("code_challenge_method"))
	}
	st, err := o.open(cookie, time.Now())
	if err != nil {
		t.Fatalf("open own cookie: %v", err)
	}
	if st.State != q.Get("state") || st.Redirect != "/groups" {
		t.Errorf("cookie state = %+v, URL state = %s", st, q.Get("state"))
	}
	if strings.Contains(authURL, st.Verifier) {
		t.Error("the PKCE verifier leaked into the authorization URL")
	}
}

func TestOIDCStateCookieRefusesTamperingAndAge(t *testing.T) {
	provider := oidctest.New(t, "ldapwarden")
	o := testOIDC(t, provider, nil)
	cookie, err := o.seal(loginState{State: "s", Nonce: "n", Verifier: "v", Redirect: "/", Expires: time.Now().Add(time.Minute).Unix()})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := o.open(cookie, time.Now()); err != nil {
		t.Fatalf("fresh cookie refused: %v", err)
	}
	if _, err := o.open(cookie, time.Now().Add(2*time.Minute)); err == nil {
		t.Error("expired cookie accepted")
	}
	body, mac, _ := strings.Cut(cookie, ".")
	if _, err := o.open(body+"x."+mac, time.Now()); err == nil {
		t.Error("altered cookie accepted")
	}
	if _, err := o.open("", time.Now()); err == nil {
		t.Error("missing cookie accepted")
	}

	// Another deployment's secret signs differently.
	other := NewAuthService(nil, nil, time.Hour, "admins").EnableOIDC(o.cfg, "another-secret-of-32-bytes-.....")
	if _, err := other.open(cookie, time.Now()); err == nil {
		t.Error("cookie signed with another secret accepted")
	}
}

func TestOIDCCompleteRefusesAStateThatIsNotTheCookies(t *testing.T) {
	provider := oidctest.New(t, "ldapwarden")
	o := testOIDC(t, provider, nil)
	cookie, back := roundTrip(t, o)

	_, _, _, err := o.Complete(context.Background(), cookie, "forged", back.Get("code"))
	if got := reasonOf(t, err); got != ReasonState {
		t.Errorf("reason = %s, want %s", got, ReasonState)
	}
	_, _, _, err = o.Complete(context.Background(), "", back.Get("state"), back.Get("code"))
	if got := reasonOf(t, err); got != ReasonState {
		t.Errorf("without cookie: reason = %s, want %s", got, ReasonState)
	}
}

func TestOIDCCompleteRefusesAReplayedNonce(t *testing.T) {
	provider := oidctest.New(t, "ldapwarden")
	provider.Nonce = "a-nonce-from-another-sign-in"
	provider.SetClaims(map[string]any{"preferred_username": "jdoe"})
	o := testOIDC(t, provider, nil)
	cookie, back := roundTrip(t, o)

	_, identity, _, err := o.Complete(context.Background(), cookie, back.Get("state"), back.Get("code"))
	if got := reasonOf(t, err); got != ReasonToken {
		t.Errorf("reason = %s, want %s", got, ReasonToken)
	}
	if identity.Subject != "subject-1" {
		t.Errorf("identity subject = %q: the audit row should still say who it was", identity.Subject)
	}
}

func TestOIDCCompleteRefusesATokenForAnotherClient(t *testing.T) {
	provider := oidctest.New(t, "ldapwarden")
	provider.SetClaims(map[string]any{"preferred_username": "jdoe", "aud": "some-other-app"})
	o := testOIDC(t, provider, nil)
	cookie, back := roundTrip(t, o)

	_, _, _, err := o.Complete(context.Background(), cookie, back.Get("state"), back.Get("code"))
	if got := reasonOf(t, err); got != ReasonToken {
		t.Errorf("reason = %s, want %s", got, ReasonToken)
	}
}

func TestOIDCCompleteRefusesAMissingClaim(t *testing.T) {
	provider := oidctest.New(t, "ldapwarden")
	provider.SetClaims(map[string]any{"name": "John Doe"})
	o := testOIDC(t, provider, nil)
	cookie, back := roundTrip(t, o)

	_, _, _, err := o.Complete(context.Background(), cookie, back.Get("state"), back.Get("code"))
	if got := reasonOf(t, err); got != ReasonClaim {
		t.Errorf("reason = %s, want %s", got, ReasonClaim)
	}
}

// TestOIDCCompleteReadsUserinfoAndChecksEmailVerified covers both at once: the
// email is only in userinfo, and the provider did not verify it.
func TestOIDCCompleteReadsUserinfoAndChecksEmailVerified(t *testing.T) {
	provider := oidctest.New(t, "ldapwarden")
	provider.UserInfo = map[string]any{"email": "jdoe@example.org", "email_verified": false}
	o := testOIDC(t, provider, func(c *config.OIDCConfig) {
		c.Claim = "email"
		c.LDAPAttribute = "mail"
	})
	cookie, back := roundTrip(t, o)

	_, identity, _, err := o.Complete(context.Background(), cookie, back.Get("state"), back.Get("code"))
	if got := reasonOf(t, err); got != ReasonEmailUnverified {
		t.Errorf("reason = %s, want %s", got, ReasonEmailUnverified)
	}
	if identity.Login != "jdoe@example.org" {
		t.Errorf("login = %q, want the email from userinfo", identity.Login)
	}
}

func TestOIDCCompleteRefusesAReusedCode(t *testing.T) {
	provider := oidctest.New(t, "ldapwarden")
	provider.SetClaims(map[string]any{"name": "no login claim"})
	o := testOIDC(t, provider, nil)
	cookie, back := roundTrip(t, o)

	// The first exchange spends the code (and fails later, on the claim).
	_, _, _, _ = o.Complete(context.Background(), cookie, back.Get("state"), back.Get("code"))
	_, _, _, err := o.Complete(context.Background(), cookie, back.Get("state"), back.Get("code"))
	if got := reasonOf(t, err); got != ReasonUnavailable {
		t.Errorf("reason = %s, want %s (the provider refuses the exchange)", got, ReasonUnavailable)
	}
}

func TestOIDCUnreachableProviderIsReportedNotCached(t *testing.T) {
	provider := oidctest.New(t, "ldapwarden")
	o := testOIDC(t, provider, func(c *config.OIDCConfig) { c.IssuerURL = provider.Issuer() + "/nowhere" })

	if _, _, err := o.Begin(context.Background(), "/"); reasonOf(t, err) != ReasonUnavailable {
		t.Fatalf("Begin against a missing discovery document: %v", err)
	}
	// Once it answers, the next attempt goes through.
	o.cfg.IssuerURL = provider.Issuer()
	if _, _, err := o.Begin(context.Background(), "/"); err != nil {
		t.Errorf("Begin after the provider came back: %v", err)
	}
}

func TestResolveLogin(t *testing.T) {
	byUID := &OIDC{cfg: config.OIDCConfig{Claim: "preferred_username", LDAPAttribute: "uid"}}
	byMail := &OIDC{cfg: config.OIDCConfig{Claim: "email", LDAPAttribute: "mail"}}

	tests := []struct {
		name   string
		o      *OIDC
		claims map[string]any
		login  string
		reason string
	}{
		{"uid", byUID, map[string]any{"preferred_username": " jdoe "}, "jdoe", ""},
		{"uid ignores email_verified", byUID, map[string]any{"preferred_username": "jdoe", "email_verified": false}, "jdoe", ""},
		{"absent", byUID, map[string]any{}, "", ReasonClaim},
		{"not a string", byUID, map[string]any{"preferred_username": 42.0}, "", ReasonClaim},
		{"verified email", byMail, map[string]any{"email": "j@example.org", "email_verified": true}, "j@example.org", ""},
		{"verified as a string", byMail, map[string]any{"email": "j@example.org", "email_verified": "true"}, "j@example.org", ""},
		{"unverified email", byMail, map[string]any{"email": "j@example.org", "email_verified": false}, "j@example.org", ReasonEmailUnverified},
		{"verification absent", byMail, map[string]any{"email": "j@example.org"}, "j@example.org", ReasonEmailUnverified},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			login, err := tt.o.resolveLogin(tt.claims)
			if login != tt.login {
				t.Errorf("login = %q, want %q", login, tt.login)
			}
			if tt.reason == "" {
				if err != nil {
					t.Errorf("unexpected error %v", err)
				}
				return
			}
			if got := reasonOf(t, err); got != tt.reason {
				t.Errorf("reason = %s, want %s", got, tt.reason)
			}
		})
	}
}

func TestCheckAccountUsable(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name   string
		user   ldap.User
		reason string
	}{
		{"plain", ldap.User{}, ""},
		{"no lock", ldap.User{Lockout: &ldap.Lockout{State: ldap.LockStateNone}}, ""},
		{"lapsed lock", ldap.User{Lockout: &ldap.Lockout{State: ldap.LockStateLifted}}, ""},
		{"manual lock", ldap.User{Lockout: &ldap.Lockout{State: ldap.LockStateManual}}, ReasonLocked},
		{"active lockout", ldap.User{Lockout: &ldap.Lockout{State: ldap.LockStateActive}}, ReasonLocked},
		// A lock that might hold is reported as one: never sign in on a guess.
		{"unknown lock", ldap.User{Lockout: &ldap.Lockout{State: ldap.LockStateUnknown}}, ReasonLocked},
		{"expired", ldap.User{PwdEndTime: "20261209000000Z"}, ReasonExpired},
		{"expires later", ldap.User{PwdEndTime: "20261211000000Z"}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := checkAccountUsable(&tt.user, now)
			if tt.reason == "" {
				if err != nil {
					t.Errorf("unexpected error %v", err)
				}
				return
			}
			if got := reasonOf(t, err); got != tt.reason {
				t.Errorf("reason = %s, want %s", got, tt.reason)
			}
		})
	}
}
