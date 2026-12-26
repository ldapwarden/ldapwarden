package api

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"slices"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/ldapwarden/ldapwarden/internal/audit"
	"github.com/ldapwarden/ldapwarden/internal/auth"
	"github.com/ldapwarden/ldapwarden/internal/buildinfo"
	"github.com/ldapwarden/ldapwarden/internal/ldap"
	"github.com/ldapwarden/ldapwarden/internal/mail"
)

// moduleEnabled reports whether a high-level module is switched on.
func (s *Server) moduleEnabled(name string) bool {
	return slices.Contains(s.config.App.Modules, name)
}

// --- Attention -------------------------------------------------------------

// attentionItem is one thing an administrator should look at. The UI owns the
// sentence and the link for each code (web/src/lib/attention.ts); Params carries
// what the sentence needs.
type attentionItem struct {
	Code     string               `json:"code"`
	Severity ldap.FindingSeverity `json:"severity"`
	Params   map[string]string    `json:"params,omitempty"`
}

// handleGetAttention lists what needs an administrator, cheapest checks only:
// it backs the dot on the navbar's admin icon, so it is polled. The reports
// that scan the whole directory are not run here.
func (s *Server) handleGetAttention(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), readinessTimeout)
	defer cancel()
	writeJSON(w, http.StatusOK, map[string]any{"data": s.attention(ctx, time.Now())})
}

func (s *Server) attention(ctx context.Context, now time.Time) []attentionItem {
	items := []attentionItem{}
	add := func(code string, severity ldap.FindingSeverity, params map[string]string) {
		items = append(items, attentionItem{Code: code, Severity: severity, Params: params})
	}

	if err := s.auditLogger.Ping(ctx); err != nil {
		add("database.unreachable", ldap.SeverityCritical, map[string]string{"error": err.Error()})
	}
	if err := s.ldapClient.Ping(); err != nil {
		add("directory.unreachable", ldap.SeverityCritical, map[string]string{"error": err.Error()})
	}

	switch s.ldapClient.Capabilities().PolicyEnforcement {
	case ldap.EnforcementNotEnforced:
		add("policy.not_enforced", ldap.SeverityCritical, nil)
	case ldap.EnforcementLockIgnored:
		add("policy.lock_ignored", ldap.SeverityCritical, nil)
	case ldap.EnforcementUnknown:
		add("policy.unknown", ldap.SeverityInfo, nil)
	}
	if s.moduleEnabled("policies") && s.config.LDAP.DefaultPolicyDN == "" {
		add("policy.default_dn_unset", ldap.SeverityWarning, nil)
	}

	if cleartextLDAP(s.config.LDAP.URL, s.config.LDAP.TLSMode) {
		add("ldap.cleartext", ldap.SeverityWarning, map[string]string{"url": s.config.LDAP.URL})
	}
	if s.config.LDAP.TLSSkipVerify {
		add("ldap.tls_skip_verify", ldap.SeverityWarning, nil)
	}
	if s.config.App.DevMode {
		add("app.dev_mode", ldap.SeverityWarning, nil)
	}
	if !s.mailer.Configured() {
		add("mail.disabled", ldap.SeverityInfo, nil)
	}

	if health, err := s.scheduler.TaskHealth(ctx, now); err == nil {
		for _, h := range health {
			if h.Overdue {
				add("task.overdue", ldap.SeverityWarning, map[string]string{"task": h.TaskName})
			}
			if h.LastRun != nil && h.LastRun.Status == "failed" {
				add("task.failed", ldap.SeverityWarning, map[string]string{"task": h.TaskName})
			}
		}
	}

	return items
}

// cleartextLDAP reports a connection that sends the bind password — and every
// password the app sets — in clear over the network. ldapi:// and a loopback
// host are local, and not flagged.
func cleartextLDAP(rawURL, tlsMode string) bool {
	if tlsMode == "starttls" || tlsMode == "ssl" {
		return false
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "ldap" {
		return false
	}
	host := u.Hostname()
	if host == "localhost" {
		return false
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return false
	}
	return true
}

// --- Health ----------------------------------------------------------------

type dependencyCheck struct {
	Name      string  `json:"name"`
	OK        bool    `json:"ok"`
	LatencyMs float64 `json:"latencyMs"`
	Error     string  `json:"error,omitempty"`
}

type runtimeStats struct {
	Goroutines     int    `json:"goroutines"`
	HeapAllocBytes uint64 `json:"heapAllocBytes"`
	SysBytes       uint64 `json:"sysBytes"`
	NumCPU         int    `json:"numCpu"`
	NumGC          uint32 `json:"numGc"`
}

type adminHealthResponse struct {
	Version        buildinfo.Info    `json:"version"`
	GoVersion      string            `json:"goVersion"`
	StartedAt      time.Time         `json:"startedAt"`
	UptimeSeconds  int64             `json:"uptimeSeconds"`
	Checks         []dependencyCheck `json:"checks"`
	Runtime        runtimeStats      `json:"runtime"`
	ActiveSessions int               `json:"activeSessions"`
}

// handleGetAdminHealth is /readyz with the detail an administrator wants and an
// anonymous probe must not get: versions, latencies, process figures.
func (s *Server) handleGetAdminHealth(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), readinessTimeout)
	defer cancel()

	timed := func(name string, ping func() error) dependencyCheck {
		start := time.Now()
		err := ping()
		check := dependencyCheck{Name: name, OK: err == nil, LatencyMs: float64(time.Since(start).Microseconds()) / 1000}
		if err != nil {
			check.Error = err.Error()
		}
		return check
	}
	checks := []dependencyCheck{
		timed("database", func() error { return s.auditLogger.Ping(ctx) }),
		timed("directory", s.ldapClient.Ping),
	}

	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)

	sessions := 0
	if list, err := s.authService.ListSessions(ctx); err == nil {
		sessions = len(list)
	}

	writeJSON(w, http.StatusOK, adminHealthResponse{
		Version:       buildinfo.Get(),
		GoVersion:     runtime.Version(),
		StartedAt:     s.startedAt,
		UptimeSeconds: int64(time.Since(s.startedAt).Seconds()),
		Checks:        checks,
		Runtime: runtimeStats{
			Goroutines:     runtime.NumGoroutine(),
			HeapAllocBytes: mem.HeapAlloc,
			SysBytes:       mem.Sys,
			NumCPU:         runtime.NumCPU(),
			NumGC:          mem.NumGC,
		},
		ActiveSessions: sessions,
	})
}

// --- Reports ---------------------------------------------------------------

// handleGetPasswordReport scans every account's stored password. It is audited
// before it runs: the answer is a list of the accounts easiest to break into.
//
// Query: maxAgeDays, the age past which a password counts as stale (default
// ldap.DefaultPasswordMaxAgeDays).
func (s *Server) handleGetPasswordReport(w http.ResponseWriter, r *http.Request) {
	maxAge := ldap.DefaultPasswordMaxAgeDays
	if raw := r.URL.Query().Get("maxAgeDays"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 3650 {
			writeError(w, http.StatusBadRequest, "maxAgeDays must be a number of days between 1 and 3650")
			return
		}
		maxAge = n
	}

	if err := s.auditLogger.Log(r.Context(), audit.ActionPasswordReport, audit.ResourceDirectory,
		s.ldapClient.UserBaseDN(), map[string]interface{}{"maxAgeDays": maxAge}); err != nil {
		writeError(w, http.StatusInternalServerError, "audit unavailable; refusing to run the report")
		return
	}

	report, err := s.ldapClient.PasswordReport(time.Now(), maxAge)
	if err != nil {
		writeServerError(w, r, "password report", err)
		return
	}
	writeJSON(w, http.StatusOK, report)
}

// handleGetDirectoryHygiene cross-checks the references the directory does not
// keep consistent itself, and finds the object classes no page can edit.
func (s *Server) handleGetDirectoryHygiene(w http.ResponseWriter, r *http.Request) {
	report, err := s.ldapClient.DirectoryHygiene(time.Now(), ldap.HygieneOptions{
		Sudo:      s.moduleEnabled("sudo"),
		Netgroups: s.moduleEnabled("netgroups") && s.ldapClient.Capabilities().Netgroups,
		Hosts:     s.moduleEnabled("hosts"),

		UserClasses:  s.config.App.UsersObjects,
		GroupClasses: s.config.App.GroupsObjects,
	})
	if err != nil {
		writeServerError(w, r, "directory hygiene", err)
		return
	}
	writeJSON(w, http.StatusOK, report)
}

// --- Sessions --------------------------------------------------------------

type sessionResponse struct {
	auth.ActiveSession
	// Current marks the caller's own session.
	Current bool `json:"current"`
}

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request) {
	list, err := s.authService.ListSessions(r.Context())
	if err != nil {
		writeServerError(w, r, "list sessions", err)
		return
	}
	own := auth.SessionID(tokenFromRequest(r))
	out := make([]sessionResponse, 0, len(list))
	for _, item := range list {
		out = append(out, sessionResponse{ActiveSession: item, Current: item.ID == own})
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

// handleRevokeSession ends one session. The caller's own is refused: signing
// out is what that is, and doing it from here would leave the page broken
// mid-request.
func (s *Server) handleRevokeSession(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if id == auth.SessionID(tokenFromRequest(r)) {
		writeError(w, http.StatusBadRequest, "this is your own session; sign out instead")
		return
	}

	list, err := s.authService.ListSessions(r.Context())
	if err != nil {
		writeServerError(w, r, "list sessions", err)
		return
	}
	idx := slices.IndexFunc(list, func(a auth.ActiveSession) bool { return a.ID == id })
	if idx < 0 {
		writeError(w, http.StatusNotFound, "no such session; it may have expired or been signed out")
		return
	}
	target := list[idx]

	if !s.auditMutating(w, r, audit.ActionSessionRevoke, audit.ResourceSession, target.UserDN,
		map[string]interface{}{audit.DetailsKeyResourceName: target.UserUID}) {
		return
	}
	if err := s.authService.RevokeSession(r.Context(), id); err != nil {
		writeServerError(w, r, "revoke session", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"revoked": target.UserUID})
}

// --- Mail ------------------------------------------------------------------

// handleSendTestMail sends a test message to the caller's own address, the only
// one it can be sure the caller is allowed to write to.
func (s *Server) handleSendTestMail(w http.ResponseWriter, r *http.Request) {
	session := s.getSession(r)
	if session == nil || session.Mail == "" {
		writeError(w, http.StatusBadRequest, "your account has no mail address to send the test to")
		return
	}
	if err := s.mailer.SendTestEmail(session.Mail, session.UserUID); err != nil {
		if errors.Is(err, mail.ErrMailNotConfigured) {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		// The SMTP error is what the administrator needs to fix the settings, and
		// only administrators reach this endpoint.
		writeError(w, http.StatusBadGateway, "sending failed: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"sentTo": session.Mail})
}
