package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// clearCollectionEnv blanks every setting the collections file competes with,
// so a developer's own environment cannot make these tests pass or fail.
func clearCollectionEnv(t *testing.T) {
	t.Helper()
	for _, v := range append(legacyCollectionVars, collectionsFileVar) {
		t.Setenv(v, "")
	}
}

func writeCollections(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "collections.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCollectionsDerivedFromModules(t *testing.T) {
	clearCollectionEnv(t)
	t.Setenv("LDAPWARDEN_MODULES", "users,groups,services")
	t.Setenv("LDAP_SERVICES_OU", "ou=robots")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	var keys []string
	for _, c := range cfg.App.Collections {
		keys = append(keys, c.Key)
	}
	if !slices.Equal(keys, []string{"people", "groups", "services"}) {
		t.Fatalf("collections = %v", keys)
	}
	services, _ := cfg.App.Collection("services")
	if services.Base != "ou=robots" || services.Label != "Services" {
		t.Errorf("services collection = %+v", services)
	}
	if !slices.Equal(services.ObjectClasses, []string{"account", "simpleSecurityObject"}) {
		t.Errorf("services object classes = %v", services.ObjectClasses)
	}
	if !slices.Equal(cfg.LDAP.ServiceOUs, []string{"ou=robots"}) {
		t.Errorf("ServiceOUs = %v", cfg.LDAP.ServiceOUs)
	}
}

func TestCollectionsFile(t *testing.T) {
	clearCollectionEnv(t)
	t.Setenv(collectionsFileVar, writeCollections(t, `
collections:
  - key: people
    kind: people
    label: People
    base: ou=staff
    objectClasses: [inetOrgPerson, posixAccount]
  - key: services
    kind: services
    base: ou=services
  - key: robots
    kind: services
    label: Robots
    base: ou=robots
  - key: hosts
    kind: hosts
    base: ou=hosts
`))

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	// Written back into the settings the rest of the app reads.
	if cfg.LDAP.UserOU != "ou=staff" || !slices.Equal(cfg.App.UsersObjects, []string{"inetOrgPerson", "posixAccount"}) {
		t.Errorf("people not applied: UserOU=%q UsersObjects=%v", cfg.LDAP.UserOU, cfg.App.UsersObjects)
	}
	if !slices.Equal(cfg.App.Modules, []string{"users", "services", "hosts"}) {
		t.Errorf("modules = %v", cfg.App.Modules)
	}
	if !slices.Equal(cfg.LDAP.ServiceOUs, []string{"ou=services", "ou=robots"}) {
		t.Errorf("ServiceOUs = %v", cfg.LDAP.ServiceOUs)
	}
	if len(cfg.App.CollectionsOfKind(KindServices)) != 2 {
		t.Errorf("services collections = %v", cfg.App.CollectionsOfKind(KindServices))
	}
}

func TestCollectionsFileRefusesConflictsAndMistakes(t *testing.T) {
	cases := []struct {
		name, body, env, want string
	}{
		{"legacy variable set too", "collections: [{key: people, kind: people, base: ou=People}]", "LDAP_USER_OU", "replaces them"},
		{"two people collections", "collections: [{key: a, kind: people, base: ou=a}, {key: b, kind: people, base: ou=b}]", "", "only once"},
		{"unknown kind", "collections: [{key: printers, kind: printers, base: ou=printers}]", "", "unknown kind"},
		{"duplicate key", "collections: [{key: s, kind: services, base: ou=a}, {key: s, kind: services, base: ou=b}]", "", "used twice"},
		{"bad key", "collections: [{key: Services, kind: services, base: ou=a}]", "", "lower case"},
		{"missing base", "collections: [{key: hosts, kind: hosts}]", "", "base is required"},
		{"empty", "collections: []", "", "no collections"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			clearCollectionEnv(t)
			t.Setenv(collectionsFileVar, writeCollections(t, c.body))
			if c.env != "" {
				t.Setenv(c.env, "ou=x")
			}
			_, err := Load()
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("Load error = %v, want one mentioning %q", err, c.want)
			}
		})
	}
}

// The example shipped in docs/ must load: it is what operators copy.
func TestCollectionsExampleFileLoads(t *testing.T) {
	clearCollectionEnv(t)
	t.Setenv(collectionsFileVar, filepath.Join("..", "..", "docs", "collections.example.yaml"))
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cfg.App.Collections) != 7 {
		t.Errorf("collections = %d, want 7", len(cfg.App.Collections))
	}
}
