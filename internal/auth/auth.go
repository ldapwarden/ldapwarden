package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/ldapwarden/ldapwarden/internal/ldap"
)

type contextKey string

const (
	SessionContextKey contextKey = "session"
)

type Session struct {
	ID          string   `json:"id"`
	UserDN      string   `json:"userDn"`
	UserUID     string   `json:"userUid"`
	DisplayName string   `json:"displayName"`
	Mail        string   `json:"mail,omitempty"`
	RoleName    string   `json:"roleName"`
	Permissions []string `json:"permissions"`
	// AuthMethod is how the session was opened: MethodPassword or MethodOIDC.
	// Empty on sessions created before it was recorded, which were all password
	// sign-ins.
	AuthMethod string    `json:"authMethod,omitempty"`
	ExpiresAt  time.Time `json:"expiresAt"`
}

type AuthService struct {
	ldapClient   *ldap.Client
	sessionStore SessionStore
	sessionTTL   time.Duration
	adminGroup   string
	// oidc is nil unless single sign-on is configured (EnableOIDC).
	oidc *OIDC
}

type SessionStore interface {
	Create(ctx context.Context, session *Session, tokenHash string) error
	Get(ctx context.Context, tokenHash string) (*Session, error)
	Delete(ctx context.Context, tokenHash string) error
	DeleteByUserDN(ctx context.Context, userDN string) error
	DeleteByUserDNExcept(ctx context.Context, userDN, keepTokenHash string) error
	// Ping reports reachability, for the readiness probe.
	Ping(ctx context.Context) error
	// List returns the live sessions, for the admin page.
	List(ctx context.Context) ([]ActiveSession, error)
}

// PingSessionStore reports whether sessions can be read and written. The store is
// reached through the interface rather than handed to the API layer, which has no
// other reason to know where sessions are kept.
func (s *AuthService) PingSessionStore(ctx context.Context) error {
	return s.sessionStore.Ping(ctx)
}

func NewAuthService(ldapClient *ldap.Client, store SessionStore, sessionTTL time.Duration, adminGroup string) *AuthService {
	return &AuthService{
		ldapClient:   ldapClient,
		sessionStore: store,
		sessionTTL:   sessionTTL,
		adminGroup:   adminGroup,
	}
}

type LoginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type LoginResponse struct {
	Token   string   `json:"token"`
	Session *Session `json:"session"`
}

// Sign-in methods, recorded on the session and in the audit log.
const (
	MethodPassword = "password"
	MethodOIDC     = "oidc"
)

func (s *AuthService) Login(ctx context.Context, req LoginRequest) (*LoginResponse, error) {
	// The login form accepts either a uid or an email address.
	user, err := s.ldapClient.GetUserByLogin(req.Username)
	if err != nil {
		return nil, fmt.Errorf("invalid credentials")
	}

	if err := s.ldapClient.Bind(user.DN, req.Password); err != nil {
		return nil, fmt.Errorf("invalid credentials")
	}

	return s.issueSession(ctx, user, MethodPassword)
}

// issueSession opens a session for a user whose identity has been established,
// by a bind or by the identity provider. The role is decided here, from the
// directory, whichever way the user signed in.
func (s *AuthService) issueSession(ctx context.Context, user *ldap.User, method string) (*LoginResponse, error) {
	token, err := generateToken()
	if err != nil {
		return nil, fmt.Errorf("generate token: %w", err)
	}

	tokenHash := hashToken(token)

	// Check if user is in admin group
	roleName := "readonly"
	permissions := []string{"users:read", "groups:read", "schema:read"}

	groups, err := s.ldapClient.GetUserGroups(user.UID)
	if err == nil {
		for _, group := range groups {
			// LDAP CN matching is caseIgnoreMatch — "Admins" and "admins"
			// designate the same group, and the configured admin-group name
			// should not silently lose its meaning to a casing mismatch.
			if strings.EqualFold(group.CN, s.adminGroup) {
				roleName = "admin"
				permissions = []string{
					"users:read", "users:write", "users:delete",
					"groups:read", "groups:write", "groups:delete",
					"audit:read", "schema:read", "schema:write",
					"settings:read", "settings:write",
				}
				break
			}
		}
	}

	session := &Session{
		UserDN:      user.DN,
		UserUID:     user.UID,
		DisplayName: user.DisplayName,
		Mail:        user.Mail,
		RoleName:    roleName,
		Permissions: permissions,
		AuthMethod:  method,
		ExpiresAt:   time.Now().Add(s.sessionTTL),
	}

	if err := s.sessionStore.Create(ctx, session, tokenHash); err != nil {
		return nil, fmt.Errorf("create session: %w", err)
	}

	return &LoginResponse{
		Token:   token,
		Session: session,
	}, nil
}

// InvalidateUserSessions drops every session associated with userDN. Called by
// handlers that change a user's authorization-relevant state (account
// delete/lock, password reset, admin-group membership change) so that an
// already-cached session does not retain rights up to SESSION_TTL.
func (s *AuthService) InvalidateUserSessions(ctx context.Context, userDN string) error {
	return s.sessionStore.DeleteByUserDN(ctx, userDN)
}

// InvalidateOtherSessions drops every session of userDN except the one token
// belongs to. Called when users change their own password: whoever else holds a
// session — a stolen cookie, a forgotten workstation — loses it, and the user
// is not signed out of the tab they did it from.
func (s *AuthService) InvalidateOtherSessions(ctx context.Context, userDN, token string) error {
	return s.sessionStore.DeleteByUserDNExcept(ctx, userDN, hashToken(token))
}

// ListSessions returns every live session, newest first.
func (s *AuthService) ListSessions(ctx context.Context) ([]ActiveSession, error) {
	return s.sessionStore.List(ctx)
}

// RevokeSession ends one session by its ID (the token hash ListSessions shows).
func (s *AuthService) RevokeSession(ctx context.Context, id string) error {
	return s.sessionStore.Delete(ctx, id)
}

// SessionID is the ID ListSessions reports for the session a token opens, so a
// handler can tell which listed session is the caller's own.
func SessionID(token string) string {
	return hashToken(token)
}

func (s *AuthService) Logout(ctx context.Context, token string) error {
	tokenHash := hashToken(token)
	return s.sessionStore.Delete(ctx, tokenHash)
}

func (s *AuthService) ValidateToken(ctx context.Context, token string) (*Session, error) {
	tokenHash := hashToken(token)
	session, err := s.sessionStore.Get(ctx, tokenHash)
	if err != nil {
		return nil, fmt.Errorf("invalid token")
	}

	if time.Now().After(session.ExpiresAt) {
		_ = s.sessionStore.Delete(ctx, tokenHash)
		return nil, fmt.Errorf("token expired")
	}

	return session, nil
}

func (s *AuthService) GetSession(ctx context.Context) *Session {
	return GetSessionFromContext(ctx)
}

func GetSessionFromContext(ctx context.Context) *Session {
	session, ok := ctx.Value(SessionContextKey).(*Session)
	if !ok {
		return nil
	}
	return session
}

func ContextWithSession(ctx context.Context, session *Session) context.Context {
	return context.WithValue(ctx, SessionContextKey, session)
}

func generateToken() (string, error) {
	bytes := make([]byte, 32)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}
	return hex.EncodeToString(bytes), nil
}

func hashToken(token string) string {
	hash := sha256.Sum256([]byte(token))
	return hex.EncodeToString(hash[:])
}
