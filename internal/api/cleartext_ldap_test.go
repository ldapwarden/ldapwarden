package api

import "testing"

func TestCleartextLDAP(t *testing.T) {
	cases := []struct {
		url, mode string
		want      bool
	}{
		{"ldap://ldap.example.org", "none", true},
		{"ldap://ldap.example.org:389", "", true},
		{"ldap://ldap.example.org", "starttls", false},
		{"ldaps://ldap.example.org", "ssl", false},
		{"ldap://localhost:389", "none", false},
		{"ldap://127.0.0.1", "none", false},
		{"ldap://[::1]:389", "none", false},
		{"ldapi:///", "none", false},
	}
	for _, c := range cases {
		if got := cleartextLDAP(c.url, c.mode); got != c.want {
			t.Errorf("cleartextLDAP(%q, %q) = %v, want %v", c.url, c.mode, got, c.want)
		}
	}
}
