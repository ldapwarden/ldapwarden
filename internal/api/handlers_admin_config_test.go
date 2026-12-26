package api

import (
	"testing"

	"github.com/ldapwarden/ldapwarden/internal/config"
)

func TestCollectionConfigValueSource(t *testing.T) {
	cfg := &config.Config{}
	cfg.App.Collections = []config.Collection{{Key: "people", Kind: config.KindPeople, Base: "ou=staff"}}

	for _, tc := range []struct {
		name, file, env string
		kind            config.CollectionKind
		source, envVar  string
	}{
		{"file defines the kind", "/c.yaml", "", config.KindPeople, "file", config.CollectionsFileVar},
		{"file leaves the kind out", "/c.yaml", "", config.KindGroups, "default", "LDAP_TEST_OU"},
		{"module list", "/c.yaml", "", "", "file", config.CollectionsFileVar},
		{"no file, variable set", "", "ou=x", config.KindPeople, "env", "LDAP_TEST_OU"},
		{"no file, nothing set", "", "", config.KindPeople, "default", "LDAP_TEST_OU"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(config.CollectionsFileVar, tc.file)
			t.Setenv("LDAP_TEST_OU", tc.env)
			got := collectionConfigValue(cfg, tc.kind, "LDAP_TEST_OU", "ou=staff")
			if got.Source != tc.source || got.EnvVar != tc.envVar || got.Value != "ou=staff" {
				t.Errorf("got %+v, want source %s from %s", got, tc.source, tc.envVar)
			}
		})
	}
}
