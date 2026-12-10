package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/ldapwarden/ldapwarden/internal/config"
	"github.com/ldapwarden/ldapwarden/internal/ldap"
)

// OIDC signs people in through an OpenID Connect provider.
//
// The provider establishes who is signing in, and nothing more: the identity is
// matched to one entry of the people base, and that entry — its lock, its
// expiry, its groups — decides the rest, exactly as after a bind. A person the
// directory does not hold is refused; nobody is created on the fly, and no claim
// grants a role.
//
// Skipping the bind skips what the bind enforced. ppolicy refuses a locked or
// expired account at bind time, so a password sign-in never had to check; here
// nothing binds, and an account locked in the directory would sign in through
// the provider unless Complete refused it itself. It does, from the resolved
// lock (unknown counts as locked) and pwdEndTime.
type OIDC struct {
	cfg  config.OIDCConfig
	auth *AuthService
	// stateKey authenticates the state cookie. Derived from SESSION_SECRET, with
	// a label so the same secret never signs two kinds of thing.
	stateKey   []byte
	httpClient *http.Client

	// The provider is discovered on first use rather than at startup: an
	// identity provider that is down when the app starts would otherwise keep
	// password sign-in — and the whole app — from starting too. A failed
	// discovery is not cached, so the next sign-in tries again.
	mu       sync.Mutex
	provider *oidc.Provider
	verifier *oidc.IDTokenVerifier
	oauth    *oauth2.Config
}

// StateTTL bounds the round trip through the provider. Long enough for a
// password and a second factor typed there, short enough that a state cookie
// left in a browser is soon worthless.
const StateTTL = 10 * time.Minute

// EnableOIDC turns single sign-on on. Called once at startup, when
// cfg.Enabled().
func (s *AuthService) EnableOIDC(cfg config.OIDCConfig, sessionSecret string) *OIDC {
	key := sha256.Sum256([]byte("ldapwarden oidc state\x00" + sessionSecret))
	s.oidc = &OIDC{
		cfg:        cfg,
		auth:       s,
		stateKey:   key[:],
		httpClient: &http.Client{Timeout: 10 * time.Second},
	}
	return s.oidc
}

// OIDC returns the single sign-on service, or nil when it is not configured.
func (s *AuthService) OIDC() *OIDC {
	return s.oidc
}

// Config is the configuration the service was enabled with.
func (o *OIDC) Config() config.OIDCConfig {
	return o.cfg
}

// Reasons a sign-in through the provider fails. They reach the login page as a
// code, and the UI owns the sentence.
const (
	ReasonUnavailable     = "unavailable"      // discovery or the token endpoint failed
	ReasonDenied          = "denied"           // the provider answered with an error
	ReasonState           = "state"            // missing, forged or stale state cookie
	ReasonToken           = "token"            // the ID token did not verify
	ReasonClaim           = "claim"            // the configured claim is absent or empty
	ReasonEmailUnverified = "email_unverified" // matching by email, and the provider did not verify it
	ReasonUnknownUser     = "unknown_user"     // no entry in the people base
	ReasonAmbiguousUser   = "ambiguous_user"   // several entries match
	ReasonLocked          = "locked"           // the directory holds a lock on the account
	ReasonExpired         = "expired"          // pwdEndTime has passed
	ReasonInternal        = "internal"         // the session could not be stored
)

// LoginError is a refused sign-in: a reason for the user, an error for the log.
type LoginError struct {
	Reason string
	Err    error
}

func (e *LoginError) Error() string {
	if e.Err == nil {
		return "oidc sign-in refused: " + e.Reason
	}
	return fmt.Sprintf("oidc sign-in refused: %s: %v", e.Reason, e.Err)
}

func (e *LoginError) Unwrap() error { return e.Err }

func refuse(reason string, err error) *LoginError {
	return &LoginError{Reason: reason, Err: err}
}

// Identity is what the provider said about the person, as far as Complete got:
// for the audit log, success or not.
type Identity struct {
	Issuer  string
	Subject string
	// Login is the value of the configured claim.
	Login string
}

// Discover reads the provider's discovery document, once it has succeeded.
func (o *OIDC) Discover(ctx context.Context) error {
	_, _, _, err := o.endpoints(ctx)
	return err
}

func (o *OIDC) endpoints(ctx context.Context) (*oidc.Provider, *oidc.IDTokenVerifier, *oauth2.Config, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.provider != nil {
		return o.provider, o.verifier, o.oauth, nil
	}

	provider, err := oidc.NewProvider(oidc.ClientContext(ctx, o.httpClient), o.cfg.IssuerURL)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("discover %s: %w", o.cfg.IssuerURL, err)
	}
	o.provider = provider
	o.verifier = provider.Verifier(&oidc.Config{ClientID: o.cfg.ClientID})
	o.oauth = &oauth2.Config{
		ClientID:     o.cfg.ClientID,
		ClientSecret: o.cfg.ClientSecret,
		Endpoint:     provider.Endpoint(),
		RedirectURL:  o.cfg.RedirectURL,
		Scopes:       o.cfg.Scopes,
	}
	return o.provider, o.verifier, o.oauth, nil
}

// loginState is what has to survive the round trip through the provider. It
// travels in a cookie the app signs, so nothing is stored server-side for a
// sign-in that is never completed.
type loginState struct {
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	// Redirect is the page to land on afterwards, already checked by the caller.
	Redirect string `json:"r"`
	Expires  int64  `json:"e"`
}

// Begin starts a sign-in. It returns the provider URL to send the browser to,
// and the value of the state cookie to set alongside.
func (o *OIDC) Begin(ctx context.Context, redirect string) (authURL, stateCookie string, err error) {
	_, _, oauth, err := o.endpoints(ctx)
	if err != nil {
		return "", "", refuse(ReasonUnavailable, err)
	}
	st := loginState{
		State:    randomString(),
		Nonce:    randomString(),
		Verifier: oauth2.GenerateVerifier(),
		Redirect: redirect,
		Expires:  time.Now().Add(StateTTL).Unix(),
	}
	cookie, err := o.seal(st)
	if err != nil {
		return "", "", refuse(ReasonInternal, err)
	}
	authURL = oauth.AuthCodeURL(st.State,
		oidc.Nonce(st.Nonce),
		oauth2.S256ChallengeOption(st.Verifier),
	)
	return authURL, cookie, nil
}

// Complete finishes a sign-in from the provider's callback: state is the
// query's state, code its authorization code, stateCookie the cookie Begin set.
//
// It returns where the browser should land, and the identity as far as it was
// established — even on failure, for the audit log.
func (o *OIDC) Complete(ctx context.Context, stateCookie, state, code string) (*LoginResponse, *Identity, string, error) {
	identity := &Identity{Issuer: o.cfg.IssuerURL}

	st, err := o.open(stateCookie, time.Now())
	if err != nil {
		return nil, identity, "", refuse(ReasonState, err)
	}
	if subtle.ConstantTimeCompare([]byte(st.State), []byte(state)) != 1 {
		return nil, identity, "", refuse(ReasonState, errors.New("state does not match the cookie"))
	}
	if code == "" {
		return nil, identity, st.Redirect, refuse(ReasonDenied, errors.New("no authorization code"))
	}

	provider, verifier, oauth, err := o.endpoints(ctx)
	if err != nil {
		return nil, identity, st.Redirect, refuse(ReasonUnavailable, err)
	}
	ctx = oidc.ClientContext(ctx, o.httpClient)

	token, err := oauth.Exchange(ctx, code, oauth2.VerifierOption(st.Verifier))
	if err != nil {
		return nil, identity, st.Redirect, refuse(ReasonUnavailable, fmt.Errorf("exchange code: %w", err))
	}
	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		return nil, identity, st.Redirect, refuse(ReasonToken, errors.New("token response carries no id_token"))
	}
	idToken, err := verifier.Verify(ctx, rawIDToken)
	if err != nil {
		return nil, identity, st.Redirect, refuse(ReasonToken, err)
	}
	identity.Subject = idToken.Subject
	if subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(st.Nonce)) != 1 {
		return nil, identity, st.Redirect, refuse(ReasonToken, errors.New("nonce does not match"))
	}

	claims := map[string]any{}
	if err := idToken.Claims(&claims); err != nil {
		return nil, identity, st.Redirect, refuse(ReasonToken, err)
	}
	// Several providers put profile claims in the userinfo response only, not
	// in the ID token. Fill in what the ID token lacks — never override it.
	if _, ok := claims[o.cfg.Claim]; !ok {
		info, err := provider.UserInfo(ctx, oauth2.StaticTokenSource(token))
		if err == nil && info.Subject == idToken.Subject {
			extra := map[string]any{}
			if err := info.Claims(&extra); err == nil {
				for k, v := range extra {
					if _, set := claims[k]; !set {
						claims[k] = v
					}
				}
			}
		}
	}

	login, err := o.resolveLogin(claims)
	identity.Login = login
	if err != nil {
		return nil, identity, st.Redirect, err
	}

	user, err := o.auth.ldapClient.GetUserByAttribute(o.cfg.LDAPAttribute, login)
	switch {
	case errors.Is(err, ldap.ErrUserNotFound):
		return nil, identity, st.Redirect, refuse(ReasonUnknownUser, err)
	case errors.Is(err, ldap.ErrUserAmbiguous):
		return nil, identity, st.Redirect, refuse(ReasonAmbiguousUser, err)
	case err != nil:
		return nil, identity, st.Redirect, refuse(ReasonUnavailable, fmt.Errorf("look up %s=%s: %w", o.cfg.LDAPAttribute, login, err))
	}
	if err := checkAccountUsable(user, time.Now()); err != nil {
		return nil, identity, st.Redirect, err
	}

	resp, err := o.auth.issueSession(ctx, user, MethodOIDC)
	if err != nil {
		return nil, identity, st.Redirect, refuse(ReasonInternal, err)
	}
	return resp, identity, st.Redirect, nil
}

// resolveLogin reads the configured claim, and refuses an email the provider
// does not vouch for when the match is by email.
func (o *OIDC) resolveLogin(claims map[string]any) (string, error) {
	login, _ := claims[o.cfg.Claim].(string)
	login = strings.TrimSpace(login)
	if login == "" {
		return "", refuse(ReasonClaim, fmt.Errorf("claim %q is absent or empty", o.cfg.Claim))
	}
	if o.cfg.MatchesEmail() && !claimTrue(claims["email_verified"]) {
		return login, refuse(ReasonEmailUnverified, errors.New("email_verified is not true"))
	}
	return login, nil
}

// claimTrue accepts the boolean the spec defines, and the string some
// providers send instead.
func claimTrue(v any) bool {
	switch b := v.(type) {
	case bool:
		return b
	case string:
		return strings.EqualFold(b, "true")
	}
	return false
}

// checkAccountUsable refuses an account the directory would refuse at bind
// time. See the type comment: nothing binds on this path.
func checkAccountUsable(user *ldap.User, now time.Time) error {
	if user.Lockout.Locked() {
		return refuse(ReasonLocked, fmt.Errorf("%s: lock state %s", user.DN, user.Lockout.State))
	}
	if user.Expired(now) {
		return refuse(ReasonExpired, fmt.Errorf("%s: pwdEndTime %s has passed", user.DN, user.PwdEndTime))
	}
	return nil
}

func (o *OIDC) seal(st loginState) (string, error) {
	payload, err := json.Marshal(st)
	if err != nil {
		return "", err
	}
	body := base64.RawURLEncoding.EncodeToString(payload)
	return body + "." + o.mac(body), nil
}

func (o *OIDC) open(value string, now time.Time) (*loginState, error) {
	if value == "" {
		return nil, errors.New("no state cookie")
	}
	body, mac, ok := strings.Cut(value, ".")
	if !ok || !hmac.Equal([]byte(mac), []byte(o.mac(body))) {
		return nil, errors.New("state cookie does not verify")
	}
	payload, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil {
		return nil, fmt.Errorf("state cookie: %w", err)
	}
	var st loginState
	if err := json.Unmarshal(payload, &st); err != nil {
		return nil, fmt.Errorf("state cookie: %w", err)
	}
	if now.Unix() > st.Expires {
		return nil, errors.New("state cookie has expired")
	}
	return &st, nil
}

func (o *OIDC) mac(body string) string {
	h := hmac.New(sha256.New, o.stateKey)
	h.Write([]byte(body))
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

func randomString() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // crypto/rand.Read does not fail on supported platforms.
	return base64.RawURLEncoding.EncodeToString(b)
}
