//go:build integration

package api

import (
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/ldapwarden/ldapwarden/internal/config"
	"github.com/ldapwarden/ldapwarden/internal/ldap"
)

func creationOptions(t *testing.T, env *testEnv, token string) *ldap.UserCreationOptions {
	t.Helper()
	resp, body := doJSON(t, env, http.MethodGet, "/api/users/creation-options", nil, token)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("creation options: status %d body %s", resp.StatusCode, body)
	}
	var opts ldap.UserCreationOptions
	if err := json.Unmarshal(body, &opts); err != nil {
		t.Fatal(err)
	}
	return &opts
}

func classOption(opts *ldap.UserCreationOptions, name string) (ldap.UserClassOption, bool) {
	for _, c := range opts.Classes {
		if c.Name == name {
			return c, true
		}
	}
	return ldap.UserClassOption{}, false
}

// createUserWith creates an account from extra fields on top of a valid base,
// deleting it when the test ends. It returns the status and the body.
func createUserWith(t *testing.T, env *testEnv, token string, extra map[string]any) (int, []byte) {
	t.Helper()
	suffix := uniqueSuffix(t)
	body := map[string]any{
		"uid":                "classes-" + suffix,
		"givenName":          "Class",
		"sn":                 "Test-" + suffix,
		"uidNumber":          0,
		"gidNumber":          0,
		"createPrimaryGroup": true,
	}
	for k, v := range extra {
		body[k] = v
	}
	resp, out := doJSON(t, env, http.MethodPost, "/api/users/", body, token)
	if resp.StatusCode == http.StatusCreated {
		var user ldap.User
		_ = json.Unmarshal(out, &user)
		t.Cleanup(func() {
			_, _ = doJSON(t, env, http.MethodDelete, userPath(user.DN), nil, token)
			_, _ = doJSON(t, env, http.MethodDelete, groupPath("cn="+user.UID+","+env.LDAP.GroupBaseDN()), nil, token)
		})
	}
	return resp.StatusCode, out
}

func hasClass(user ldap.User, class string) bool {
	return slices.ContainsFunc(user.ObjectClasses, func(c string) bool { return strings.EqualFold(c, class) })
}

func TestIntegration_UserClasses_OptionsFollowConfigAndSchema(t *testing.T) {
	t.Setenv("LDAPWARDEN_USERS_OBJECTS", "inetOrgPerson,posixAccount,shadowAccount,ldapPublicKey")
	env := setupTestServer(t)
	token := loginAs(t, env, "admin", "admin123").Token
	opts := creationOptions(t, env, token)

	shadow, ok := classOption(opts, "shadowAccount")
	if !ok || !shadow.Available || !shadow.Default {
		t.Errorf("shadowAccount = %+v, want offered and ticked", shadow)
	}
	if _, ok := classOption(opts, "sambaSamAccount"); ok {
		t.Error("sambaSamAccount is offered though it is not configured")
	}
	key, ok := classOption(opts, "ldapPublicKey")
	if !ok {
		t.Fatal("ldapPublicKey is configured but not listed")
	}
	schema, err := env.LDAP.GetSchema()
	if err != nil {
		t.Fatal(err)
	}
	if _, inSchema := schema.GetObjectClass("ldapPublicKey"); inSchema != key.Available {
		t.Errorf("ldapPublicKey available = %v, but in schema = %v", key.Available, inSchema)
	}
	if !key.Available && key.Reason != ldap.ClassReasonNotInSchema {
		t.Errorf("ldapPublicKey reason = %q", key.Reason)
	}
}

func TestIntegration_UserClasses_ReadonlyCannotReadOptions(t *testing.T) {
	env := setupTestServer(t)
	token := loginAs(t, env, "viewer", "viewer123").Token
	resp, _ := doJSON(t, env, http.MethodGet, "/api/users/creation-options", nil, token)
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("status %d, want 403", resp.StatusCode)
	}
}

// shadowAccount can stay managed without new accounts getting it: offered,
// unticked, and absent from an account created without saying.
func TestIntegration_UserClasses_ManagedButNotDefault(t *testing.T) {
	t.Setenv("LDAPWARDEN_USERS_OBJECTS", "inetOrgPerson,posixAccount,shadowAccount")
	t.Setenv("LDAPWARDEN_USERS_DEFAULT_OBJECTS", "inetOrgPerson,posixAccount")
	env := setupTestServer(t)
	token := loginAs(t, env, "admin", "admin123").Token

	shadow, ok := classOption(creationOptions(t, env, token), "shadowAccount")
	if !ok || !shadow.Available || shadow.Default {
		t.Errorf("shadowAccount = %+v, want offered and unticked", shadow)
	}
	for _, tc := range []struct {
		name  string
		extra map[string]any
		want  bool
	}{
		{"unsaid", map[string]any{}, false},
		{"asked for", map[string]any{"objectClasses": []string{"shadowAccount"}}, true},
	} {
		status, body := createUserWith(t, env, token, tc.extra)
		if status != http.StatusCreated {
			t.Fatalf("%s: status %d body %s", tc.name, status, body)
		}
		var user ldap.User
		_ = json.Unmarshal(body, &user)
		if hasClass(user, "shadowAccount") != tc.want {
			t.Errorf("%s: objectClasses = %v, want shadowAccount %v", tc.name, user.ObjectClasses, tc.want)
		}
	}
}

func TestIntegration_UserClasses_UntickedShadow(t *testing.T) {
	t.Setenv("LDAPWARDEN_USERS_OBJECTS", "inetOrgPerson,posixAccount,shadowAccount")
	env := setupTestServer(t)
	token := loginAs(t, env, "admin", "admin123").Token

	status, body := createUserWith(t, env, token, map[string]any{"objectClasses": []string{"inetOrgPerson", "posixAccount"}})
	if status != http.StatusCreated {
		t.Fatalf("status %d body %s", status, body)
	}
	var user ldap.User
	_ = json.Unmarshal(body, &user)
	if hasClass(user, "shadowAccount") {
		t.Errorf("objectClasses = %v: shadowAccount was unticked", user.ObjectClasses)
	}
}

func TestIntegration_UserClasses_RefusesWhatIsNotOffered(t *testing.T) {
	t.Setenv("LDAPWARDEN_USERS_OBJECTS", "inetOrgPerson,posixAccount,shadowAccount")
	env := setupTestServer(t)
	token := loginAs(t, env, "admin", "admin123").Token

	for name, extra := range map[string]map[string]any{
		"unknown class":         {"objectClasses": []string{"inetOrgPerson", "posixAccount", "mailAccount"}},
		"unconfigured class":    {"objectClasses": []string{"inetOrgPerson", "posixAccount", "ldapPublicKey"}, "sshPublicKeys": []string{"ssh-ed25519 AAAA test"}},
		"keys without class":    {"sshPublicKeys": []string{"ssh-ed25519 AAAA test"}},
		"samba without class":   {"samba": map[string]any{"sambaHomeDrive": "H:"}},
		"unconfigured samba":    {"objectClasses": []string{"sambaSamAccount"}},
		"structural class swap": {"objectClasses": []string{"account"}},
	} {
		t.Run(name, func(t *testing.T) {
			status, body := createUserWith(t, env, token, extra)
			if status != http.StatusBadRequest {
				t.Errorf("status %d body %s, want 400", status, body)
			}
		})
	}
}

func TestIntegration_UserClasses_ImportUsesTheSameRules(t *testing.T) {
	t.Setenv("LDAPWARDEN_USERS_OBJECTS", "inetOrgPerson,posixAccount,shadowAccount")
	env := setupTestServer(t)
	token := loginAs(t, env, "admin", "admin123").Token
	suffix := uniqueSuffix(t)

	resp, body := doJSON(t, env, http.MethodPost, "/api/users/import", map[string]any{
		"rows": []map[string]any{{
			"uid": "import-classes-" + suffix, "givenName": "I", "sn": "C",
			"uidNumber": testIDNumber(suffix), "gidNumber": 1000,
			"objectClasses": []string{"inetOrgPerson", "posixAccount", "mailAccount"},
		}},
	}, token)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("import: status %d body %s", resp.StatusCode, body)
	}
	var out importResponse
	_ = json.Unmarshal(body, &out)
	if out.Created != 0 || out.Failed != 1 || !strings.Contains(out.Results[0].Error, "mailAccount") {
		t.Errorf("import = %s, want the row refused for its class", body)
	}
}

// requireSchema skips a test the bundled directory cannot run: it loads neither
// the openssh-lpk nor the Samba schema.
func requireSchema(t *testing.T, env *testEnv, classes ...string) {
	t.Helper()
	schema, err := env.LDAP.GetSchema()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range classes {
		if _, ok := schema.GetObjectClass(c); !ok {
			t.Skipf("the directory's schema has no %s", c)
		}
	}
}

func TestIntegration_UserClasses_SSHKeyOnTheAdd(t *testing.T) {
	t.Setenv("LDAPWARDEN_USERS_OBJECTS", "inetOrgPerson,posixAccount,ldapPublicKey")
	env := setupTestServer(t)
	requireSchema(t, env, "ldapPublicKey")
	token := loginAs(t, env, "admin", "admin123").Token

	key := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHkF0D0aS1bQdGl0Y2hlbg test@example"
	status, body := createUserWith(t, env, token, map[string]any{
		"objectClasses": []string{"inetOrgPerson", "posixAccount", "ldapPublicKey"},
		"sshPublicKeys": []string{key},
	})
	if status != http.StatusCreated {
		t.Fatalf("status %d body %s", status, body)
	}
	var user ldap.User
	_ = json.Unmarshal(body, &user)
	if !hasClass(user, "ldapPublicKey") || !slices.Equal(user.SSHPublicKeys, []string{key}) {
		t.Errorf("classes %v keys %v", user.ObjectClasses, user.SSHPublicKeys)
	}
}

func TestIntegration_UserClasses_SambaAccount(t *testing.T) {
	t.Setenv("LDAPWARDEN_USERS_OBJECTS", "inetOrgPerson,posixAccount,sambaSamAccount")
	env := setupTestServerWith(t, func(cfg *config.Config) {
		cfg.LDAP.SambaDomainSID = "S-1-5-21-1111-2222-3333"
	})
	requireSchema(t, env, "sambaSamAccount")
	token := loginAs(t, env, "admin", "admin123").Token

	status, body := createUserWith(t, env, token, map[string]any{
		"objectClasses": []string{"inetOrgPerson", "posixAccount", "sambaSamAccount"},
		"samba":         map[string]any{"sambaHomeDrive": "H:"},
	})
	if status != http.StatusCreated {
		t.Fatalf("status %d body %s", status, body)
	}
	var created struct {
		ldap.User
		Warnings []string `json:"warnings"`
	}
	_ = json.Unmarshal(body, &created)
	want := (&ldap.SambaDomain{SID: "S-1-5-21-1111-2222-3333", RIDBase: 1000}).AccountSID(created.UIDNumber)
	if created.SambaSID != want || created.SambaHomeDrive != "H:" || created.SambaAcctFlags == "" {
		t.Errorf("samba attributes: sid %q (want %q), drive %q, flags %q",
			created.SambaSID, want, created.SambaHomeDrive, created.SambaAcctFlags)
	}
	if len(created.Warnings) == 0 || !strings.Contains(created.Warnings[0], "smbk5pwd") {
		t.Errorf("warnings = %v, want the NT hash caveat", created.Warnings)
	}
}

// TestIntegration_SambaTab_ChecksTheSID: the detail page's Samba tab takes a SID
// typed by hand, so it gets the checks the creation derives its way past.
func TestIntegration_SambaTab_ChecksTheSID(t *testing.T) {
	env := setupTestServer(t)
	requireSchema(t, env, "sambaSamAccount")
	token := loginAs(t, env, "admin", "admin123").Token
	first := createTestUser(t, env, token)
	second := createTestUser(t, env, token)

	sid := "S-1-5-21-1111-2222-3333-" + strconv.Itoa(2*first.UIDNumber+1000)
	resp, body := doJSON(t, env, http.MethodPut, userPath(first.DN)+"/samba", map[string]any{"sambaSID": sid}, token)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("first SID: status %d body %s", resp.StatusCode, body)
	}
	// Saving the same SID again is not a collision with itself.
	resp, body = doJSON(t, env, http.MethodPut, userPath(first.DN)+"/samba", map[string]any{"sambaSID": sid, "sambaHomeDrive": "H:"}, token)
	if resp.StatusCode != http.StatusOK {
		t.Errorf("resave: status %d body %s", resp.StatusCode, body)
	}

	resp, body = doJSON(t, env, http.MethodPut, userPath(second.DN)+"/samba", map[string]any{"sambaSID": sid}, token)
	if resp.StatusCode != http.StatusConflict || !strings.Contains(string(body), first.UID) {
		t.Errorf("taken SID: status %d body %s, want 409 naming %s", resp.StatusCode, body, first.UID)
	}
	resp, body = doJSON(t, env, http.MethodPut, userPath(second.DN)+"/samba", map[string]any{"sambaSID": "S-1-5-21-0-0-0-"}, token)
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("malformed SID: status %d body %s, want 400", resp.StatusCode, body)
	}
}
