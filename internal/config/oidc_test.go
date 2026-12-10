package config

import (
	"strings"
	"testing"
)

func validOIDC() OIDCConfig {
	return OIDCConfig{
		IssuerURL:     "https://idp.example.org/realms/main",
		ClientID:      "ldapwarden",
		ClientSecret:  "s3cret",
		RedirectURL:   "https://warden.example.org" + OIDCCallbackPath,
		Scopes:        []string{"openid", "profile", "email"},
		Claim:         "preferred_username",
		LDAPAttribute: "uid",
		PasswordLogin: true,
	}
}

func TestValidateOIDC(t *testing.T) {
	tests := []struct {
		name    string
		adjust  func(*OIDCConfig)
		devMode bool
		wantErr string
	}{
		{name: "valid", adjust: func(*OIDCConfig) {}},
		{name: "disabled", adjust: func(c *OIDCConfig) { *c = OIDCConfig{} }},
		{name: "no client id", adjust: func(c *OIDCConfig) { c.ClientID = "" }, wantErr: "OIDC_CLIENT_ID"},
		{name: "public client", adjust: func(c *OIDCConfig) { c.ClientSecret = "" }},
		{name: "http issuer", adjust: func(c *OIDCConfig) { c.IssuerURL = "http://idp.example.org" }, wantErr: "https"},
		{name: "http issuer in dev", adjust: func(c *OIDCConfig) { c.IssuerURL = "http://localhost:8080" }, devMode: true},
		{name: "http redirect", adjust: func(c *OIDCConfig) { c.RedirectURL = "http://warden.example.org" + OIDCCallbackPath }, wantErr: "OIDC_REDIRECT_URL must use https"},
		{name: "redirect elsewhere", adjust: func(c *OIDCConfig) { c.RedirectURL = "https://warden.example.org/callback" }, wantErr: OIDCCallbackPath},
		{name: "relative issuer", adjust: func(c *OIDCConfig) { c.IssuerURL = "idp.example.org" }, wantErr: "absolute"},
		{name: "no openid scope", adjust: func(c *OIDCConfig) { c.Scopes = []string{"profile"} }, wantErr: "openid"},
		{name: "other attribute", adjust: func(c *OIDCConfig) { c.LDAPAttribute = "cn" }, wantErr: "OIDC_LDAP_ATTRIBUTE"},
		{name: "empty claim", adjust: func(c *OIDCConfig) { c.Claim = "" }, wantErr: "OIDC_CLAIM"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := validOIDC()
			tt.adjust(&c)
			err := ValidateOIDC(c, tt.devMode)
			if tt.wantErr == "" {
				if err != nil {
					t.Errorf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("error = %v, want one mentioning %q", err, tt.wantErr)
			}
		})
	}
}

// TestValidateOIDCRefusesSettingsWithoutIssuer: OIDC_PASSWORD_LOGIN=false with
// no provider would read as "SSO only" and mean nothing at all.
func TestValidateOIDCRefusesSettingsWithoutIssuer(t *testing.T) {
	t.Setenv("OIDC_PASSWORD_LOGIN", "false")
	t.Setenv("OIDC_CLIENT_ID", "ldapwarden")
	err := ValidateOIDC(OIDCConfig{}, false)
	if err == nil || !strings.Contains(err.Error(), "OIDC_PASSWORD_LOGIN") || !strings.Contains(err.Error(), "OIDC_CLIENT_ID") {
		t.Errorf("error = %v, want both settings named", err)
	}
}

func TestLoadDefaultsTheRedirectURLToThePublicURL(t *testing.T) {
	t.Setenv("OIDC_ISSUER_URL", "https://idp.example.org/")
	t.Setenv("OIDC_CLIENT_ID", "ldapwarden")
	t.Setenv("LDAPWARDEN_PUBLIC_URL", "https://warden.example.org/")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if want := "https://warden.example.org" + OIDCCallbackPath; cfg.OIDC.RedirectURL != want {
		t.Errorf("redirect URL = %q, want %q", cfg.OIDC.RedirectURL, want)
	}
	if cfg.OIDC.IssuerURL != "https://idp.example.org" {
		t.Errorf("issuer = %q, want the trailing slash dropped", cfg.OIDC.IssuerURL)
	}
	if !cfg.OIDC.PasswordLogin {
		t.Error("password sign-in should stay on by default")
	}
}
