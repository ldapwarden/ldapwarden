// Package oidctest is an OpenID Connect provider for tests: discovery, an
// authorization endpoint that signs in whoever the test says, a token endpoint
// that checks PKCE, signed ID tokens and userinfo.
//
// It implements what the app relies on and checks what a real provider would
// refuse, so a test passing against it says something about the client.
package oidctest

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

// Provider is a running fake provider. Set Claims (and UserInfo, if the test
// needs claims only userinfo carries) before the browser reaches /authorize.
type Provider struct {
	Server   *httptest.Server
	ClientID string

	mu sync.Mutex
	// Claims are added to the next ID token, on top of iss, aud, sub, exp,
	// iat and nonce. "sub" may be overridden here.
	Claims map[string]any
	// UserInfo is what /userinfo answers, sub included.
	UserInfo map[string]any
	// Deny makes /authorize answer with error=access_denied.
	Deny bool
	// Nonce, when set, replaces the nonce the client sent in the ID token.
	Nonce string

	key    *rsa.PrivateKey
	grants map[string]grant
}

type grant struct {
	claims    map[string]any
	nonce     string
	challenge string
}

const keyID = "test-key"

// New starts a provider for clientID; it stops with the test.
func New(t *testing.T, clientID string) *Provider {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	p := &Provider{ClientID: clientID, key: key, grants: map[string]grant{}}

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", p.discovery)
	mux.HandleFunc("/authorize", p.authorize)
	mux.HandleFunc("/token", p.token)
	mux.HandleFunc("/jwks", p.jwks)
	mux.HandleFunc("/userinfo", p.userinfo)
	p.Server = httptest.NewServer(mux)
	t.Cleanup(p.Server.Close)
	return p
}

// Issuer is the provider's issuer URL, for OIDC_ISSUER_URL.
func (p *Provider) Issuer() string {
	return p.Server.URL
}

// SetClaims replaces the claims of the next sign-in.
func (p *Provider) SetClaims(claims map[string]any) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.Claims = claims
}

func (p *Provider) discovery(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, map[string]any{
		"issuer":                                p.Issuer(),
		"authorization_endpoint":                p.Issuer() + "/authorize",
		"token_endpoint":                        p.Issuer() + "/token",
		"jwks_uri":                              p.Issuer() + "/jwks",
		"userinfo_endpoint":                     p.Issuer() + "/userinfo",
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"code_challenge_methods_supported":      []string{"S256"},
	})
}

// authorize signs the user in at once and sends the browser back with a code.
func (p *Provider) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	back, err := url.Parse(q.Get("redirect_uri"))
	if err != nil || back.Host == "" {
		http.Error(w, "bad redirect_uri", http.StatusBadRequest)
		return
	}
	if q.Get("client_id") != p.ClientID || q.Get("response_type") != "code" {
		http.Error(w, "bad client_id or response_type", http.StatusBadRequest)
		return
	}
	if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
		http.Error(w, "PKCE S256 required", http.StatusBadRequest)
		return
	}

	p.mu.Lock()
	deny := p.Deny
	claims := map[string]any{}
	for k, v := range p.Claims {
		claims[k] = v
	}
	nonce := q.Get("nonce")
	if p.Nonce != "" {
		nonce = p.Nonce
	}
	code := randomHex()
	p.grants[code] = grant{claims: claims, nonce: nonce, challenge: q.Get("code_challenge")}
	p.mu.Unlock()

	v := back.Query()
	v.Set("state", q.Get("state"))
	if deny {
		v.Set("error", "access_denied")
		v.Set("error_description", "the user said no")
	} else {
		v.Set("code", code)
	}
	back.RawQuery = v.Encode()
	//nolint:gosec // G710: a test provider; sending the browser to redirect_uri is its job.
	http.Redirect(w, r, back.String(), http.StatusFound)
}

func (p *Provider) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	p.mu.Lock()
	g, ok := p.grants[r.PostForm.Get("code")]
	delete(p.grants, r.PostForm.Get("code"))
	p.mu.Unlock()
	if !ok {
		tokenError(w, "invalid_grant")
		return
	}
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge {
		tokenError(w, "invalid_grant")
		return
	}

	now := time.Now()
	claims := map[string]any{
		"iss": p.Issuer(),
		"aud": p.ClientID,
		"sub": "subject-1",
		"iat": now.Unix(),
		"exp": now.Add(5 * time.Minute).Unix(),
	}
	if g.nonce != "" {
		claims["nonce"] = g.nonce
	}
	for k, v := range g.claims {
		claims[k] = v
	}
	idToken, err := p.sign(claims)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{
		"access_token": "access-" + randomHex(),
		"token_type":   "Bearer",
		"expires_in":   300,
		"id_token":     idToken,
	})
}

func (p *Provider) jwks(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
		Key: &p.key.PublicKey, KeyID: keyID, Algorithm: string(jose.RS256), Use: "sig",
	}}})
}

func (p *Provider) userinfo(w http.ResponseWriter, _ *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	info := map[string]any{"sub": "subject-1"}
	for k, v := range p.UserInfo {
		info[k] = v
	}
	writeJSON(w, info)
}

func (p *Provider) sign(claims map[string]any) (string, error) {
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.RS256, Key: p.key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", keyID),
	)
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	object, err := signer.Sign(payload)
	if err != nil {
		return "", err
	}
	return object.CompactSerialize()
}

func tokenError(w http.ResponseWriter, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func randomHex() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
