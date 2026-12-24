//go:build integration

package api

import (
	"net/http"
	"net/url"
	"testing"

	ldaplib "github.com/go-ldap/ldap/v3"
)

// TestIntegration_PolicyUpdateOverStoredZeros saves a policy whose numeric
// attributes are present with the value 0, as policies written by hand or by
// other tools usually are. They read back the same as absent ones, and adding a
// value next to the stored 0 is refused: these attributes are single-valued.
func TestIntegration_PolicyUpdateOverStoredZeros(t *testing.T) {
	env := setupTestServer(t)
	token := loginAs(t, env, "admin", "admin123").Token
	policy := createLockoutPolicy(t, env, 0)

	numeric := []string{
		"pwdMinAge", "pwdMaxAge", "pwdInHistory", "pwdCheckQuality", "pwdMinLength",
		"pwdExpireWarning", "pwdGraceAuthNLimit", "pwdLockoutDuration",
		"pwdMaxFailure", "pwdFailureCountInterval",
	}
	zeros := ldaplib.NewModifyRequest(policy.DN, nil)
	for _, attr := range numeric {
		zeros.Replace(attr, []string{"0"})
	}
	if err := env.LDAP.Modify(zeros); err != nil {
		t.Fatalf("store explicit zeros: %v", err)
	}

	path := "/api/password-policies/" + url.PathEscape(policy.DN)
	resp, body := doJSON(t, env, http.MethodPut, path, map[string]any{
		"description": "", "pwdAttribute": "userPassword", "pwdCheckModule": "",
		"pwdMinAge": 0, "pwdMaxAge": 0, "pwdExpireWarning": 0, "pwdGraceAuthNLimit": 0,
		"pwdMinLength": 12, "pwdCheckQuality": 2, "pwdInHistory": 5,
		"pwdLockout": true, "pwdMaxFailure": 10,
		"pwdLockoutDuration": 900, "pwdFailureCountInterval": 900,
	}, token)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("raise values over stored zeros: status=%d body=%s", resp.StatusCode, body)
	}
	got, err := env.LDAP.GetPasswordPolicy(policy.DN)
	if err != nil {
		t.Fatalf("read policy: %v", err)
	}
	if got.PwdMinLength != 12 || got.PwdCheckQuality != 2 || got.PwdInHistory != 5 ||
		got.PwdMaxFailure != 10 || got.PwdLockoutDuration != 900 || got.PwdFailureCountInterval != 900 {
		t.Errorf("values not stored: %+v", got)
	}
	if got.Description != "" {
		t.Errorf("description = %q, want it cleared", got.Description)
	}

	resp, body = doJSON(t, env, http.MethodPut, path, map[string]any{"pwdInHistory": 0}, token)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("back to zero: status=%d body=%s", resp.StatusCode, body)
	}
	got, err = env.LDAP.GetPasswordPolicy(policy.DN)
	if err != nil {
		t.Fatalf("read policy: %v", err)
	}
	if got.PwdInHistory != 0 || got.PwdMinLength != 12 {
		t.Errorf("after clearing the history: %+v", got)
	}
}
