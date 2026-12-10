package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strings"
)

// OIDCCallbackPath is where the identity provider sends the browser back. The
// default OIDC_REDIRECT_URL is LDAPWARDEN_PUBLIC_URL followed by it, and the
// route is mounted at it.
const OIDCCallbackPath = "/api/auth/oidc/callback"

// OIDCLDAPAttributes are the attributes a claim may be matched against. Both are
// single-valued in practice and searched with equality on the people base; any
// other attribute would need its own uniqueness story.
var OIDCLDAPAttributes = []string{"uid", "mail"}

// OIDCConfig is the optional single sign-on through an OpenID Connect provider.
//
// The provider says who signs in; the directory still decides everything else.
// The identity is matched to one entry of the people base, a person the
// directory does not hold is refused rather than created, and the role comes
// from LDAPWARDEN_ADMIN_GROUP as for a password sign-in — never from a claim.
type OIDCConfig struct {
	// IssuerURL turns the feature on. Its discovery document,
	// IssuerURL/.well-known/openid-configuration, supplies the endpoints and keys.
	IssuerURL    string
	ClientID     string
	ClientSecret string
	// RedirectURL is the callback registered with the provider. Defaults to
	// LDAPWARDEN_PUBLIC_URL + OIDCCallbackPath.
	RedirectURL string
	Scopes      []string
	// Claim names the ID token claim holding the login, and LDAPAttribute the
	// attribute it must equal on exactly one entry of the people base.
	Claim         string
	LDAPAttribute string
	// ButtonLabel is the text of the sign-in button.
	ButtonLabel string
	// PasswordLogin keeps the username/password form alongside the provider.
	// false makes the provider the only way in.
	PasswordLogin bool
}

// Enabled reports whether single sign-on is configured.
func (c OIDCConfig) Enabled() bool {
	return c.IssuerURL != ""
}

// MatchesEmail reports whether the identity is matched by email address, in
// which case the provider must also say it verified that address: an
// unverified email is whatever the user typed at the provider.
func (c OIDCConfig) MatchesEmail() bool {
	return c.Claim == "email" || c.LDAPAttribute == "mail"
}

// oidcVars are the settings that only mean something with OIDC_ISSUER_URL.
var oidcVars = []string{
	"OIDC_CLIENT_ID", "OIDC_CLIENT_SECRET", "OIDC_CLIENT_SECRET_FILE", "OIDC_REDIRECT_URL",
	"OIDC_SCOPES", "OIDC_CLAIM", "OIDC_LDAP_ATTRIBUTE", "OIDC_BUTTON_LABEL", "OIDC_PASSWORD_LOGIN",
}

// ValidateOIDC refuses a single sign-on configuration that would not do what it
// says. Like ValidateTLS it applies in dev mode too, except for the https
// requirements, which the bundled stack cannot meet.
func ValidateOIDC(c OIDCConfig, devMode bool) error {
	if !c.Enabled() {
		var set []string
		for _, v := range oidcVars {
			if os.Getenv(v) != "" {
				set = append(set, v)
			}
		}
		if len(set) > 0 {
			return fmt.Errorf("%s set without OIDC_ISSUER_URL: single sign-on is off, so they would be ignored", strings.Join(set, ", "))
		}
		return nil
	}

	var errs []error
	checkURL := func(name, raw string) {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
			errs = append(errs, fmt.Errorf("%s %q is not an absolute http(s) URL", name, raw))
			return
		}
		// The authorization code and the ID token travel through these URLs.
		if !devMode && u.Scheme != "https" {
			errs = append(errs, fmt.Errorf("%s must use https:// outside dev mode", name))
		}
	}
	checkURL("OIDC_ISSUER_URL", c.IssuerURL)
	checkURL("OIDC_REDIRECT_URL", c.RedirectURL)
	if u, err := url.Parse(c.RedirectURL); err == nil && u.Path != OIDCCallbackPath {
		errs = append(errs, fmt.Errorf("OIDC_REDIRECT_URL must end in %s, where the callback is served; got %q", OIDCCallbackPath, c.RedirectURL))
	}

	if c.ClientID == "" {
		errs = append(errs, errors.New("OIDC_CLIENT_ID must be set with OIDC_ISSUER_URL"))
	}
	if !slices.Contains(c.Scopes, "openid") {
		errs = append(errs, errors.New("OIDC_SCOPES must include openid, or the provider returns no ID token"))
	}
	if c.Claim == "" {
		errs = append(errs, errors.New("OIDC_CLAIM cannot be empty"))
	}
	if !slices.Contains(OIDCLDAPAttributes, c.LDAPAttribute) {
		errs = append(errs, fmt.Errorf("OIDC_LDAP_ATTRIBUTE %q is not one of %s", c.LDAPAttribute, strings.Join(OIDCLDAPAttributes, ", ")))
	}
	return errors.Join(errs...)
}
