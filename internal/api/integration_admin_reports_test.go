//go:build integration

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	ldaplib "github.com/go-ldap/ldap/v3"

	"github.com/ldapwarden/ldapwarden/internal/ldap"
)

// The password report reads every account, never returns a hash, and leaves an
// audit row before it answers.
func TestIntegration_PasswordReport(t *testing.T) {
	env := setupTestServer(t)
	token := loginAs(t, env, "admin", "admin123").Token

	resp, body := doJSON(t, env, http.MethodGet, "/api/admin/reports/passwords?maxAgeDays=30", nil, token)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.StatusCode, body)
	}
	var report ldap.PasswordReport
	if err := json.Unmarshal(body, &report); err != nil {
		t.Fatalf("unmarshal: %v (body=%s)", err, body)
	}
	if report.Accounts == 0 || report.WithPassword == 0 {
		t.Fatalf("report saw no accounts or no passwords: %+v", report)
	}
	if report.MaxAgeDays != 30 {
		t.Errorf("maxAgeDays = %d, want 30", report.MaxAgeDays)
	}
	if len(report.Schemes) == 0 {
		t.Error("no schemes tallied")
	}
	// The bundled stack hashes on the way in, so no seeded value is cleartext.
	for _, f := range report.Findings {
		if f.Code == ldap.FindingCleartext {
			t.Errorf("cleartext passwords reported on the bundled stack: %+v", f.Accounts)
		}
	}
	if strings.Contains(string(body), "{SSHA}") {
		t.Error("the report carries a raw userPassword value")
	}

	var rows int
	if err := env.Pool.QueryRow(context.Background(),
		`SELECT COUNT(*) FROM audit_logs WHERE action = 'report.passwords' AND actor_uid = 'admin'`).Scan(&rows); err != nil {
		t.Fatalf("count audit rows: %v", err)
	}
	if rows == 0 {
		t.Error("no report.passwords audit row")
	}

	resp, _ = doJSON(t, env, http.MethodGet, "/api/admin/reports/passwords?maxAgeDays=0", nil, token)
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("maxAgeDays=0: status=%d, want 400", resp.StatusCode)
	}
}

// A memberUid naming nobody is the leftover the hygiene report exists to find.
// A hash locked the /etc/shadow way, "!{SSHA}...", is compared by slapd as a
// cleartext password: the stored string binds, the user's password does not.
// The report tells it from real cleartext, and so does the user's page.
func TestIntegration_PasswordReport_PrefixedHash(t *testing.T) {
	env := setupTestServer(t)
	token := loginAs(t, env, "admin", "admin123").Token
	user := createTestUser(t, env, token)

	// A real {SSHA} of "testpass", the password createTestUser sets.
	stored := "!{SSHA}iOBRFxkIj0WVimhexiIq23dBzUou5bjf"
	mod := ldaplib.NewModifyRequest(user.DN, nil)
	mod.Replace("userPassword", []string{stored})
	if err := env.LDAP.Modify(mod); err != nil {
		t.Fatalf("write prefixed hash: %v", err)
	}

	// What the finding says about the directory, checked against the directory.
	if err := env.LDAP.Bind(user.DN, "testpass"); err == nil {
		t.Error("the user's password still binds behind the '!'")
	}
	if err := env.LDAP.Bind(user.DN, stored); err != nil {
		t.Errorf("the stored string does not bind (%v): the finding's explanation would be wrong", err)
	}

	// A directory with olcPPolicyHashCleartext — the bundled one — takes the
	// value for a cleartext password and stores its hash instead: the "!" never
	// reaches the attribute, and there is nothing for the report to classify.
	// The binds above behave the same either way.
	entry, err := env.LDAP.GetEntry(user.DN, []string{"userPassword"})
	if err != nil {
		t.Fatal(err)
	}
	if got := entry.GetAttributeValue("userPassword"); got != stored {
		t.Skipf("the directory stored %.8s… instead of the value written (olcPPolicyHashCleartext?): no prefixed hash to report", got)
	}

	resp, body := doJSON(t, env, http.MethodGet, "/api/admin/reports/passwords", nil, token)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.StatusCode, body)
	}
	var report ldap.PasswordReport
	if err := json.Unmarshal(body, &report); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range report.Findings {
		for _, a := range f.Accounts {
			if a.UID != user.UID {
				continue
			}
			switch f.Code {
			case ldap.FindingCleartext:
				t.Errorf("%s reported as cleartext", user.UID)
			case ldap.FindingPrefixDisabled:
				found = true
				if a.Detail != "!{SSHA}" || f.Severity != ldap.SeverityCritical {
					t.Errorf("finding = %+v, account = %+v", f, a)
				}
			}
		}
	}
	if !found {
		t.Errorf("%s not reported as prefix_disabled", user.UID)
	}
	if strings.Contains(string(body), stored) {
		t.Error("the report carries the stored value")
	}

	resp, body = doJSON(t, env, http.MethodGet, userPath(user.DN), nil, token)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("get user: status=%d", resp.StatusCode)
	}
	if !strings.Contains(string(body), `"strength":"prefix_disabled"`) || strings.Contains(string(body), stored) {
		t.Errorf("user's password storage = %s", body)
	}
}

func TestIntegration_DirectoryHygiene_FindsDanglingMemberUID(t *testing.T) {
	env := setupTestServer(t)
	token := loginAs(t, env, "admin", "admin123").Token
	group := createTestGroup(t, env, token)
	ghost := "ghost-" + uniqueSuffix(t)
	if err := env.LDAP.AddGroupMember(group.DN, ghost); err != nil {
		t.Fatalf("add memberUid: %v", err)
	}

	resp, body := doJSON(t, env, http.MethodGet, "/api/admin/reports/hygiene", nil, token)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.StatusCode, body)
	}
	var report ldap.HygieneReport
	if err := json.Unmarshal(body, &report); err != nil {
		t.Fatalf("unmarshal: %v (body=%s)", err, body)
	}
	if report.Scanned.Users == 0 || report.Scanned.Groups == 0 {
		t.Fatalf("nothing scanned: %+v", report.Scanned)
	}
	found := false
	for _, f := range report.Findings {
		if f.Code != ldap.HygieneDanglingMemberUID {
			continue
		}
		for _, item := range f.Items {
			if item.DN == group.DN && item.Detail == "memberUid "+ghost {
				found = true
			}
		}
	}
	if !found {
		t.Errorf("dangling memberUid %s in %s not reported: %s", ghost, group.CN, body)
	}
}

// The report follows the configured classes: the same entry is clean while the
// Shadow tab is shown, and reported once it is not.
func TestIntegration_DirectoryHygiene_HiddenObjectClass(t *testing.T) {
	for _, tc := range []struct {
		name, objects string
		want          bool
	}{
		{"shown", "inetOrgPerson,posixAccount,shadowAccount", false},
		{"hidden", "inetOrgPerson,posixAccount", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("LDAPWARDEN_USERS_OBJECTS", tc.objects)
			env := setupTestServer(t)
			token := loginAs(t, env, "admin", "admin123").Token
			resp, body := doJSON(t, env, http.MethodGet, "/api/admin/reports/hygiene", nil, token)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status=%d body=%s", resp.StatusCode, body)
			}
			var report ldap.HygieneReport
			if err := json.Unmarshal(body, &report); err != nil {
				t.Fatalf("unmarshal: %v (body=%s)", err, body)
			}
			found := false
			for _, f := range report.Findings {
				if f.Code != ldap.HygieneHiddenClass {
					continue
				}
				for _, item := range f.Items {
					if item.Name == "jdoe" && item.Detail == "objectClass shadowAccount" {
						found = true
					}
				}
			}
			if found != tc.want {
				t.Errorf("jdoe's shadowAccount reported = %v, want %v: %s", found, tc.want, body)
			}
		})
	}
}

// An administrator sees every live session, can end someone else's, and is
// refused their own.
func TestIntegration_AdminSessions(t *testing.T) {
	env := setupTestServer(t)
	mine := loginAs(t, env, "admin", "admin123").Token
	other := loginAs(t, env, "viewer", "viewer123").Token

	resp, body := doJSON(t, env, http.MethodGet, "/api/admin/sessions", nil, mine)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.StatusCode, body)
	}
	var list struct {
		Data []struct {
			ID      string `json:"id"`
			UserUID string `json:"userUid"`
			Current bool   `json:"current"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	// Newest first: the first viewer session listed is the one opened above,
	// whatever earlier tests left behind.
	var ownID, viewerID string
	for _, s := range list.Data {
		if s.Current {
			ownID = s.ID
		}
		if s.UserUID == "viewer" && viewerID == "" {
			viewerID = s.ID
		}
	}
	if ownID == "" || viewerID == "" {
		t.Fatalf("own=%q viewer=%q in %s", ownID, viewerID, body)
	}

	resp, _ = doJSON(t, env, http.MethodDelete, "/api/admin/sessions/"+ownID, nil, mine)
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("revoking own session: status=%d, want 400", resp.StatusCode)
	}

	resp, body = doJSON(t, env, http.MethodDelete, "/api/admin/sessions/"+viewerID, nil, mine)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("revoke: status=%d body=%s", resp.StatusCode, body)
	}
	resp, _ = doJSON(t, env, http.MethodGet, "/api/auth/me", nil, other)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("revoked session still works: status=%d", resp.StatusCode)
	}

	resp, _ = doJSON(t, env, http.MethodDelete, "/api/admin/sessions/"+viewerID, nil, mine)
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("revoking a gone session: status=%d, want 404", resp.StatusCode)
	}
}

func TestIntegration_AdminHealthAndAttention(t *testing.T) {
	env := setupTestServer(t)
	token := loginAs(t, env, "admin", "admin123").Token

	resp, body := doJSON(t, env, http.MethodGet, "/api/admin/health", nil, token)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("health: status=%d body=%s", resp.StatusCode, body)
	}
	var health adminHealthResponse
	if err := json.Unmarshal(body, &health); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	for _, c := range health.Checks {
		if !c.OK {
			t.Errorf("%s check failed against the compose stack: %s", c.Name, c.Error)
		}
	}
	if health.ActiveSessions == 0 {
		t.Error("no active sessions counted, although this request has one")
	}

	resp, body = doJSON(t, env, http.MethodGet, "/api/admin/attention", nil, token)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("attention: status=%d body=%s", resp.StatusCode, body)
	}
	var attention struct {
		Data []attentionItem `json:"data"`
	}
	if err := json.Unmarshal(body, &attention); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	for _, item := range attention.Data {
		if item.Code == "directory.unreachable" || item.Code == "database.unreachable" {
			t.Errorf("%s reported against a running stack", item.Code)
		}
	}
}

// Every new admin endpoint is closed to a read-only session.
func TestIntegration_AdminReports_RequireSettings(t *testing.T) {
	env := setupTestServer(t)
	token := loginAs(t, env, "viewer", "viewer123").Token

	for _, path := range []string{
		"/api/admin/attention", "/api/admin/health", "/api/admin/reports/passwords",
		"/api/admin/reports/hygiene", "/api/admin/sessions",
	} {
		resp, _ := doJSON(t, env, http.MethodGet, path, nil, token)
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s: status=%d, want 403", path, resp.StatusCode)
		}
	}
	resp, _ := doJSON(t, env, http.MethodPost, "/api/admin/mail/test", nil, token)
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("mail test: status=%d, want 403", resp.StatusCode)
	}
}
