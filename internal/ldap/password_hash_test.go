package ldap

import "testing"

func TestClassifyPasswordHash(t *testing.T) {
	cases := []struct {
		value     string
		scheme    string
		algorithm string
		strength  HashStrength
	}{
		{"secret", "CLEARTEXT", "Cleartext", HashCleartext},
		// Looks like a hash, compared as cleartext by slapd all the same.
		{"5f4dcc3b5aa765d61d8327deb882cf99", "CLEARTEXT", "Cleartext", HashCleartext},
		{"{CLEARTEXT}secret", "CLEARTEXT", "Cleartext", HashCleartext},
		{"{unterminated", "CLEARTEXT", "Cleartext", HashCleartext},
		{"{MD5}X03MO1qnZdYdgyfeuILPmQ==", "MD5", "MD5", HashWeak},
		{"{SSHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g5ZjZh", "SSHA", "Salted SHA-1", HashWeak},
		{"{ssha}W6ph5Mm5Pz8GgiULbPgzG37mj9g5ZjZh", "SSHA", "Salted SHA-1", HashWeak},
		{"{SSHA512}abc", "SSHA512", "Salted SHA-512", HashWeak},
		{"{CRYPT}$6$rounds=5000$salt$hash", "CRYPT", "SHA-512 crypt", HashStrong},
		{"{CRYPT}$y$j9T$salt$hash", "CRYPT", "yescrypt", HashStrong},
		{"{CRYPT}$2b$12$abcdefghijklmnopqrstuv", "CRYPT", "bcrypt", HashStrong},
		{"{CRYPT}$1$salt$hash", "CRYPT", "MD5 crypt", HashWeak},
		{"{CRYPT}abJnggxhB/yWI", "CRYPT", "DES crypt", HashWeak},
		{"{CRYPT}$9$whatever", "CRYPT", "Unrecognised crypt", HashUnknown},
		{"{PBKDF2-SHA512}10000$salt$hash", "PBKDF2-SHA512", "PBKDF2-SHA512", HashStrong},
		{"{ARGON2}$argon2id$v=19$m=65536,t=2,p=1$salt$hash", "ARGON2", "Argon2", HashStrong},
		{"{SASL}jdoe@EXAMPLE.ORG", "SASL", "Delegated to SASL", HashExternal},
		{"{FANCY}xyz", "FANCY", "FANCY", HashUnknown},
		// Locked the shadow way: the scheme behind the "!" is reported, graded by
		// what slapd does with the value, which is compare it as cleartext.
		{"!{CRYPT}$6$ACG1SsCA4$hash", "CRYPT", "SHA-512 crypt", HashPrefixDisabled},
		{"!{SSHA}Mm/GaUwtW6ph5Mm5Pz8GgiULbPg", "SSHA", "Salted SHA-1", HashPrefixDisabled},
		{"!!{SSHA}Mm/GaUwt", "SSHA", "Salted SHA-1", HashPrefixDisabled},
		{"!{FANCY}xyz", "FANCY", "FANCY", HashPrefixDisabled},
		// A "!" before something that is no scheme is plain cleartext.
		{"!secret", "CLEARTEXT", "Cleartext", HashCleartext},
		{"!{}x", "CLEARTEXT", "Cleartext", HashCleartext},
		{"!{unterminated", "CLEARTEXT", "Cleartext", HashCleartext},
		{"!{CLEARTEXT}secret", "CLEARTEXT", "Cleartext", HashCleartext},
		{"!", "CLEARTEXT", "Cleartext", HashCleartext},
	}
	for _, c := range cases {
		got := ClassifyPasswordHash(c.value)
		if got.Scheme != c.scheme || got.Algorithm != c.algorithm || got.Strength != c.strength {
			t.Errorf("ClassifyPasswordHash(%q) = %+v, want {%s %s %s}", c.value, got, c.scheme, c.algorithm, c.strength)
		}
	}
}

func TestWeakestHashPicksTheWorstValue(t *testing.T) {
	hashes := ClassifyPasswordHashes([]string{"{CRYPT}$6$s$h", "{SSHA}x", "{SASL}u@R"})
	weakest, ok := WeakestHash(hashes)
	if !ok || weakest.Scheme != "SSHA" {
		t.Fatalf("WeakestHash = %+v, %v; want the SSHA value", weakest, ok)
	}
	if _, ok := WeakestHash(nil); ok {
		t.Fatal("WeakestHash(nil) reported a hash")
	}
}
