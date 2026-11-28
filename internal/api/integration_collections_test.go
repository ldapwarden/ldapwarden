//go:build integration

package api

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	goldap "github.com/go-ldap/ldap/v3"

	"github.com/ldapwarden/ldapwarden/internal/ldap"
)

// setupCollectionsServer runs the server with the services and hosts modules,
// and makes sure their OUs exist: a volume seeded before they were added to the
// seed does not have them.
func setupCollectionsServer(t *testing.T) (*testEnv, string) {
	t.Helper()
	t.Setenv("LDAPWARDEN_MODULES", "users,groups,sudo,policies,netgroups,services,hosts")
	env := setupTestServer(t)
	for _, ou := range []string{"services", "hosts"} {
		add := goldap.NewAddRequest("ou="+ou+","+env.Config.LDAP.BaseDN, nil)
		add.Attribute("objectClass", []string{"organizationalUnit"})
		add.Attribute("ou", []string{ou})
		if err := env.LDAP.Add(add); err != nil && !goldap.IsErrorWithCode(err, goldap.LDAPResultEntryAlreadyExists) {
			t.Fatalf("create ou=%s: %v", ou, err)
		}
	}
	return env, loginAs(t, env, "admin", "admin123").Token
}

func servicePath(dn string) string { return "/api/services/services/" + url.PathEscape(dn) }
func hostPath(dn string) string    { return "/api/hosts/hosts/" + url.PathEscape(dn) }

func createTestService(t *testing.T, env *testEnv, token, password string) *ldap.Service {
	t.Helper()
	uid := "svc-" + uniqueSuffix(t)
	resp, body := doJSON(t, env, http.MethodPost, "/api/services/services/", map[string]any{
		"uid": uid, "description": "integration test", "password": password,
	}, token)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create service: status=%d body=%s", resp.StatusCode, body)
	}
	var service ldap.Service
	if err := json.Unmarshal(body, &service); err != nil {
		t.Fatalf("unmarshal service: %v", err)
	}
	t.Cleanup(func() { _, _ = doJSON(t, env, http.MethodDelete, servicePath(service.DN), nil, token) })
	return &service
}

func TestIntegration_Services_Lifecycle(t *testing.T) {
	env, token := setupCollectionsServer(t)
	const password = "S3rvice-pass-for-tests!"
	service := createTestService(t, env, token, password)

	// Hashed by the directory, through Password Modify: never stored as sent.
	if !service.HasPassword || len(service.PasswordHashes) == 0 || service.PasswordHashes[0].Strength == ldap.HashCleartext {
		t.Fatalf("password not hashed: %+v", service.PasswordHashes)
	}
	// The bundled stack hashes with Argon2 (ldap/config/password-hash.ldif). A
	// volume built before that still hashes with {SSHA}: rebuild it, or apply the
	// LDIF to it.
	if service.PasswordHashes[0].Scheme != "ARGON2" {
		t.Errorf("new password hashed as {%s}, want {ARGON2}", service.PasswordHashes[0].Scheme)
	}
	if err := env.LDAP.Bind(service.DN, password); err != nil {
		t.Fatalf("bind with the password set at creation: %v", err)
	}

	resp, body := doJSON(t, env, http.MethodGet, "/api/services/services/?search="+service.UID, nil, token)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), service.UID) {
		t.Fatalf("list: status=%d body=%s", resp.StatusCode, body)
	}

	resp, body = doJSON(t, env, http.MethodPut, servicePath(service.DN), map[string]any{
		"description": "changed", "host": []string{"web01", " web01 ", "web02"},
	}, token)
	var updated ldap.Service
	_ = json.Unmarshal(body, &updated)
	if resp.StatusCode != http.StatusOK || updated.Description != "changed" || !slices.Equal(updated.Hosts, []string{"web01", "web02"}) {
		t.Fatalf("update: status=%d body=%s", resp.StatusCode, body)
	}

	// The bundled stack enforces the default policy, so a lock refuses the bind.
	resp, body = doJSON(t, env, http.MethodPost, servicePath(service.DN)+"/lock", nil, token)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("lock: status=%d body=%s", resp.StatusCode, body)
	}
	if err := env.LDAP.Bind(service.DN, password); err == nil {
		t.Error("a locked service account still binds")
	}
	resp, _ = doJSON(t, env, http.MethodPost, servicePath(service.DN)+"/unlock", nil, token)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("unlock: status=%d", resp.StatusCode)
	}
	if err := env.LDAP.Bind(service.DN, password); err != nil {
		t.Errorf("unlocked service account cannot bind: %v", err)
	}
}

// A service account's uid lives in the same namespace as people's, so deleting
// one cleans memberUid like deleting a person does.
func TestIntegration_Services_DeleteCleansMemberUID(t *testing.T) {
	env, token := setupCollectionsServer(t)
	service := createTestService(t, env, token, "Another-s3rvice-pass!")
	group := createTestGroup(t, env, token)
	if err := env.LDAP.AddGroupMember(group.DN, service.UID); err != nil {
		t.Fatalf("add member: %v", err)
	}

	resp, body := doJSON(t, env, http.MethodDelete, servicePath(service.DN), nil, token)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("delete: status=%d body=%s", resp.StatusCode, body)
	}
	after, err := env.LDAP.GetGroup(group.DN)
	if err != nil {
		t.Fatalf("read group: %v", err)
	}
	if slices.Contains(after.MemberUIDs, service.UID) {
		t.Errorf("memberUid %s left behind in %s", service.UID, group.CN)
	}
}

func TestIntegration_Services_UIDIsSharedWithPeople(t *testing.T) {
	env, token := setupCollectionsServer(t)

	resp, body := doJSON(t, env, http.MethodPost, "/api/services/services/", map[string]any{
		"uid": "jdoe", "password": "Whatever-pass-123!",
	}, token)
	if resp.StatusCode != http.StatusConflict {
		t.Errorf("service with a person's uid: status=%d body=%s, want 409", resp.StatusCode, body)
	}

	service := createTestService(t, env, token, "Third-s3rvice-pass!")
	resp, body = doJSON(t, env, http.MethodPost, "/api/users/", map[string]any{
		"uid": service.UID, "givenName": "Dup", "sn": "Dup", "gidNumber": 1000,
	}, token)
	if resp.StatusCode != http.StatusConflict {
		t.Errorf("person with a service's uid: status=%d body=%s, want 409", resp.StatusCode, body)
	}
}

// The services routes reach entries of their own collection only.
func TestIntegration_Services_ScopedToCollection(t *testing.T) {
	env, token := setupCollectionsServer(t)
	resp, _ := doJSON(t, env, http.MethodGet, servicePath("uid=jdoe,ou=People,dc=example,dc=org"), nil, token)
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("person through the services route: status=%d, want 400", resp.StatusCode)
	}
	resp, _ = doJSON(t, env, http.MethodGet, "/api/services/nosuch/", nil, token)
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("unknown collection: status=%d, want 404", resp.StatusCode)
	}
	resp, _ = doJSON(t, env, http.MethodGet, "/api/hosts/services/", nil, token)
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("services collection through the hosts route: status=%d, want 404", resp.StatusCode)
	}
}

func TestIntegration_Hosts(t *testing.T) {
	env, token := setupCollectionsServer(t)
	name := "host-" + uniqueSuffix(t)

	resp, body := doJSON(t, env, http.MethodPost, "/api/hosts/hosts/", map[string]any{
		"cn": name, "ipHostNumber": []string{"not-an-ip"},
	}, token)
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("invalid IP: status=%d body=%s, want 400", resp.StatusCode, body)
	}

	resp, body = doJSON(t, env, http.MethodPost, "/api/hosts/hosts/", map[string]any{
		"cn": name, "aliases": []string{name + ".example.org"}, "ipHostNumber": []string{"192.0.2.99"}, "l": "Lyon",
	}, token)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create host: status=%d body=%s", resp.StatusCode, body)
	}
	var host ldap.Host
	_ = json.Unmarshal(body, &host)
	t.Cleanup(func() { _, _ = doJSON(t, env, http.MethodDelete, hostPath(host.DN), nil, token) })
	if host.CN != name || !slices.Equal(host.Aliases, []string{name + ".example.org"}) {
		t.Errorf("created host = %+v", host)
	}

	// The search runs in Go: ipHostNumber has no substring rule.
	resp, body = doJSON(t, env, http.MethodGet, "/api/hosts/hosts/?search=192.0.2.9", nil, token)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), name) {
		t.Errorf("search by address: status=%d body=%s", resp.StatusCode, body)
	}

	// The seeded web01 is named by the web-servers netgroup, and every seeded
	// sudo role applies on ALL hosts.
	resp, body = doJSON(t, env, http.MethodGet, hostPath("cn=web01,ou=hosts,dc=example,dc=org")+"/usage", nil, token)
	if resp.StatusCode == http.StatusNotFound {
		t.Skip("the directory was seeded before web01 existed")
	}
	var usage ldap.HostUsage
	if err := json.Unmarshal(body, &usage); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("usage: status=%d body=%s", resp.StatusCode, body)
	}
	if !slices.ContainsFunc(usage.Netgroups, func(m ldap.NetgroupMembership) bool { return m.CN == "web-servers" && m.Direct }) {
		t.Errorf("web01 usage misses web-servers: %+v", usage.Netgroups)
	}
	if len(usage.SudoRoles) == 0 {
		t.Error("web01 usage lists no sudo role, though the seeded ones apply on ALL")
	}
	for _, role := range usage.SudoRoles {
		if len(role.Via) == 0 {
			t.Errorf("sudo role %s listed without saying which sudoHost value matched", role.CN)
		}
	}
}

func TestIntegration_ServerInfoListsCollections(t *testing.T) {
	env, token := setupCollectionsServer(t)
	resp, body := doJSON(t, env, http.MethodGet, "/api/server-info", nil, token)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d", resp.StatusCode)
	}
	var info struct {
		Collections []collectionResponse `json:"collections"`
	}
	_ = json.Unmarshal(body, &info)
	var services *collectionResponse
	for i := range info.Collections {
		if info.Collections[i].Key == "services" {
			services = &info.Collections[i]
		}
	}
	if services == nil || services.Base != "ou=services,dc=example,dc=org" {
		t.Fatalf("services collection = %+v in %s", services, body)
	}
}
