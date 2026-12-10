package api

import (
	"errors"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ldapwarden/ldapwarden/internal/audit"
	"github.com/ldapwarden/ldapwarden/internal/auth"
)

// oidcStateCookieName carries the state, nonce and PKCE verifier of a sign-in
// in progress through the provider. Scoped to the OIDC routes: no other request
// has a use for it.
const (
	oidcStateCookieName = "ldapwarden_oidc"
	oidcStateCookiePath = "/api/auth/oidc"
)

// authMethodsResponse tells the login page how one may sign in. Public: the page
// needs it before anyone has a session, and it says nothing the login page
// itself would not show.
type authMethodsResponse struct {
	Password bool             `json:"password"`
	OIDC     *oidcMethodBrief `json:"oidc,omitempty"`
}

type oidcMethodBrief struct {
	Label string `json:"label"`
}

func (s *Server) handleAuthMethods(w http.ResponseWriter, _ *http.Request) {
	resp := authMethodsResponse{Password: s.passwordLoginAllowed()}
	if o := s.authService.OIDC(); o != nil {
		resp.OIDC = &oidcMethodBrief{Label: o.Config().ButtonLabel}
	}
	writeJSON(w, http.StatusOK, resp)
}

// passwordLoginAllowed is false only when single sign-on is configured and
// OIDC_PASSWORD_LOGIN turns the form off.
func (s *Server) passwordLoginAllowed() bool {
	return s.authService.OIDC() == nil || s.config.OIDC.PasswordLogin
}

// handleOIDCLogin sends the browser to the provider. A plain navigation, not an
// XHR: the provider's pages have to be shown, so the login page links here.
func (s *Server) handleOIDCLogin(w http.ResponseWriter, r *http.Request) {
	o := s.authService.OIDC()
	if o == nil {
		writeError(w, http.StatusNotFound, "single sign-on is not configured")
		return
	}
	redirect := safeRedirectPath(r.URL.Query().Get("redirect"))

	authURL, cookie, err := o.Begin(r.Context(), redirect)
	if err != nil {
		log.Printf("oidc: begin sign-in: %v", err)
		http.Redirect(w, r, loginErrorURL(auth.ReasonUnavailable, redirect), http.StatusFound)
		return
	}
	s.setOIDCStateCookie(w, cookie, int(auth.StateTTL/time.Second))
	//nolint:gosec // G710: authURL is the configured provider's authorization endpoint, from its discovery document; nothing in the request chooses it.
	http.Redirect(w, r, authURL, http.StatusFound)
}

// handleOIDCCallback is where the provider sends the browser back. Every
// outcome ends in a redirect: to the page the sign-in started from, or to the
// login page with a reason code, whose sentence the UI owns.
func (s *Server) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	o := s.authService.OIDC()
	if o == nil {
		writeError(w, http.StatusNotFound, "single sign-on is not configured")
		return
	}
	// Single use, whatever happens next.
	stateCookie := ""
	if c, err := r.Cookie(oidcStateCookieName); err == nil {
		stateCookie = c.Value
	}
	s.setOIDCStateCookie(w, "", -1)

	q := r.URL.Query()
	if providerErr := q.Get("error"); providerErr != "" {
		// The user cancelled, or the provider refused them. Nothing was
		// established; the state is not even worth checking.
		s.oidcRefused(w, r, &auth.Identity{Issuer: o.Config().IssuerURL}, "/",
			&auth.LoginError{Reason: auth.ReasonDenied, Err: errors.New(providerErr + ": " + q.Get("error_description"))})
		return
	}

	resp, identity, redirect, err := o.Complete(r.Context(), stateCookie, q.Get("state"), q.Get("code"))
	if err != nil {
		s.oidcRefused(w, r, identity, redirect, err)
		return
	}

	_ = s.auditLogger.LogWithActor(r.Context(), resp.Session.UserDN, resp.Session.UserUID, resp.Session.DisplayName,
		audit.ActionLogin, audit.ResourceUser, resp.Session.UserDN, map[string]interface{}{
			"method":  auth.MethodOIDC,
			"issuer":  identity.Issuer,
			"subject": identity.Subject,
		})
	s.setSessionCookie(w, resp.Token)
	//nolint:gosec // G710: safeRedirectPath only lets a path on this site through.
	http.Redirect(w, r, safeRedirectPath(redirect), http.StatusFound)
}

// oidcRefused records a refused sign-in and returns the browser to the login
// page with the reason.
func (s *Server) oidcRefused(w http.ResponseWriter, r *http.Request, identity *auth.Identity, redirect string, err error) {
	reason := auth.ReasonInternal
	var loginErr *auth.LoginError
	if errors.As(err, &loginErr) {
		reason = loginErr.Reason
	}
	log.Printf("oidc: %v", err)

	login := ""
	details := map[string]interface{}{"method": auth.MethodOIDC, "reason": reason}
	if identity != nil {
		login = identity.Login
		details["issuer"] = identity.Issuer
		if identity.Subject != "" {
			details["subject"] = identity.Subject
		}
	}
	_ = s.auditLogger.LogWithActor(r.Context(), "", login, "",
		audit.ActionLoginFailed, audit.ResourceUser, "", details)

	http.Redirect(w, r, loginErrorURL(reason, redirect), http.StatusFound)
}

func (s *Server) setOIDCStateCookie(w http.ResponseWriter, value string, maxAge int) {
	//nolint:gosec // G124: see setSessionCookie — Secure is conditional on dev mode.
	http.SetCookie(w, &http.Cookie{
		Name:     oidcStateCookieName,
		Value:    value,
		Path:     oidcStateCookiePath,
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   !s.config.App.DevMode,
		// Lax, not Strict: the callback is a top-level navigation coming from
		// the provider's site, which Strict would send without the cookie.
		SameSite: http.SameSiteLaxMode,
	})
}

// loginErrorURL is the login page, told why single sign-on failed and where the
// user was headed.
func loginErrorURL(reason, redirect string) string {
	q := url.Values{"sso_error": {reason}}
	if redirect != "" && redirect != "/" {
		q.Set("redirect", redirect)
	}
	return "/login?" + q.Encode()
}

// safeRedirectPath keeps a post-sign-in destination on this site: an absolute
// path, never "//host" or "/\host", which browsers read as another origin. The
// same rule as the login page's safeRedirect.
func safeRedirectPath(target string) string {
	if strings.HasPrefix(target, "/") && !strings.HasPrefix(target, "//") && !strings.HasPrefix(target, "/\\") {
		return target
	}
	return "/"
}
