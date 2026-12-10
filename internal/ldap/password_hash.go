package ldap

import (
	"strings"
)

// HashStrength grades how much a stored password value costs an attacker who
// obtains it — a backup, an LDIF export, a replica, a misconfigured ACL.
//
// It says nothing about the password itself: only the hash is stored, so the
// strength of an existing password cannot be measured, and this does not try.
type HashStrength string

const (
	// HashCleartext: the password is stored as is. Anyone who can read
	// userPassword can read the password.
	HashCleartext HashStrength = "cleartext"
	// HashPrefixDisabled: a hash behind a "!", the /etc/shadow way of locking a
	// password (passwd -l), which some tools carry into the directory. slapd
	// does not know the convention: without a leading "{" it compares the value
	// as cleartext. The user's own password no longer matches — the intent —
	// but the stored string itself does, so whoever reads userPassword can bind
	// with it. Not the user's password exposed; a working credential all the
	// same.
	HashPrefixDisabled HashStrength = "prefix_disabled"
	// HashWeak: a fast digest (MD5, SHA-1, single-round SHA-2, DES crypt).
	// Salted or not, a GPU tries billions of candidates a second against it.
	HashWeak HashStrength = "weak"
	// HashStrong: a deliberately slow, salted key-derivation function (bcrypt,
	// sha-crypt, yescrypt, PBKDF2, Argon2).
	HashStrong HashStrength = "strong"
	// HashExternal: the directory does not hold the secret at all; {SASL} and
	// {K5KEY} hand the check to another service.
	HashExternal HashStrength = "external"
	// HashUnknown: a scheme this app does not recognise. Not a verdict either way.
	HashUnknown HashStrength = "unknown"
)

// hashStrengthRank orders strengths from worst to best, for "the weakest value
// on this entry". External and unknown sit between weak and strong: neither is
// a known problem, neither is known to be fine.
//
// Cleartext ranks below a prefixed hash: both let a reader bind, but cleartext
// also hands over the person's password, which may open more than this account.
var hashStrengthRank = map[HashStrength]int{
	HashCleartext:      0,
	HashPrefixDisabled: 1,
	HashWeak:           2,
	HashUnknown:        3,
	HashExternal:       4,
	HashStrong:         5,
}

// PasswordHash describes one userPassword value without carrying it.
//
// The value itself never leaves the server: the scheme is what an operator
// needs to act on, and a hash is still a secret — a weak one is a password a
// few minutes away.
type PasswordHash struct {
	// Scheme is the RFC 2307 prefix without its braces, upper-cased: "SSHA",
	// "CRYPT", "PBKDF2-SHA512", or "CLEARTEXT" when there is none.
	Scheme string `json:"scheme"`
	// Algorithm names what the scheme actually runs, where the scheme alone does
	// not say: {CRYPT} is DES, MD5, bcrypt, SHA-512 or yescrypt depending on the
	// value's own prefix.
	Algorithm string       `json:"algorithm"`
	Strength  HashStrength `json:"strength"`
}

// schemeInfo is what each RFC 2307 scheme means. {CRYPT} is resolved separately,
// from the crypt(3) prefix of the value.
var schemeInfo = map[string]struct {
	algorithm string
	strength  HashStrength
}{
	"CLEARTEXT": {"Cleartext", HashCleartext},
	"MD5":       {"MD5", HashWeak},
	"SMD5":      {"Salted MD5", HashWeak},
	"SHA":       {"SHA-1", HashWeak},
	"SSHA":      {"Salted SHA-1", HashWeak},
	// contrib/slapd-modules/passwd/sha2: one round of SHA-2, as fast as SHA-1 for
	// an attacker. Better than nothing, not a password hash.
	"SHA256":  {"SHA-256", HashWeak},
	"SSHA256": {"Salted SHA-256", HashWeak},
	"SHA384":  {"SHA-384", HashWeak},
	"SSHA384": {"Salted SHA-384", HashWeak},
	"SHA512":  {"SHA-512", HashWeak},
	"SSHA512": {"Salted SHA-512", HashWeak},
	// contrib/slapd-modules/passwd/pbkdf2 and the argon2 module (built in from 2.5).
	"PBKDF2":        {"PBKDF2-SHA1", HashStrong},
	"PBKDF2-SHA1":   {"PBKDF2-SHA1", HashStrong},
	"PBKDF2-SHA256": {"PBKDF2-SHA256", HashStrong},
	"PBKDF2-SHA512": {"PBKDF2-SHA512", HashStrong},
	"ARGON2":        {"Argon2", HashStrong},
	"BSDMD5":        {"MD5 crypt", HashWeak},
	"NS-MTA-MD5":    {"Netscape MTA MD5", HashWeak},
	"SASL":          {"Delegated to SASL", HashExternal},
	"K5KEY":         {"Delegated to Kerberos", HashExternal},
}

// cryptPrefixes maps the crypt(3) identifiers glibc and libxcrypt know. Longest
// first matters only for $2a$/$2b$/$2y$, which do not overlap; order is kept for
// readability.
var cryptPrefixes = []struct {
	prefix    string
	algorithm string
	strength  HashStrength
}{
	{"$1$", "MD5 crypt", HashWeak},
	{"$2a$", "bcrypt", HashStrong},
	{"$2b$", "bcrypt", HashStrong},
	{"$2x$", "bcrypt", HashStrong},
	{"$2y$", "bcrypt", HashStrong},
	{"$5$", "SHA-256 crypt", HashStrong},
	{"$6$", "SHA-512 crypt", HashStrong},
	{"$7$", "scrypt", HashStrong},
	{"$y$", "yescrypt", HashStrong},
	{"$gy$", "gost-yescrypt", HashStrong},
	{"$argon2", "Argon2", HashStrong},
	// NTHASH in crypt: MD4 of the password, unsalted. As good as cleartext to
	// anyone with a rainbow table.
	{"$3$", "NT hash", HashWeak},
}

// ClassifyPasswordHash reads the scheme of one userPassword value.
//
// A value without a {SCHEME} prefix is cleartext: that is how slapd compares it,
// so that is what it is, whatever it looks like — with one exception told apart,
// "!{SCHEME}...", a hash locked the shadow way (HashPrefixDisabled). It is
// compared as cleartext too, but what it exposes is the stored string, not the
// person's password, and the scheme behind the "!" is reported.
func ClassifyPasswordHash(value string) PasswordHash {
	if inner := strings.TrimLeft(value, "!"); inner != value && strings.HasPrefix(inner, "{") && strings.IndexByte(inner, '}') > 1 {
		h := ClassifyPasswordHash(inner)
		if h.Strength != HashCleartext {
			h.Strength = HashPrefixDisabled
			return h
		}
	}
	if !strings.HasPrefix(value, "{") {
		return PasswordHash{Scheme: "CLEARTEXT", Algorithm: "Cleartext", Strength: HashCleartext}
	}
	end := strings.IndexByte(value, '}')
	if end < 0 {
		return PasswordHash{Scheme: "CLEARTEXT", Algorithm: "Cleartext", Strength: HashCleartext}
	}
	scheme := strings.ToUpper(value[1:end])
	rest := value[end+1:]

	if scheme == "CRYPT" {
		return classifyCrypt(rest)
	}
	if info, ok := schemeInfo[scheme]; ok {
		return PasswordHash{Scheme: scheme, Algorithm: info.algorithm, Strength: info.strength}
	}
	// {ARGON2} values carry their variant ("$argon2id$..."), and some builds
	// register the scheme under the variant name.
	if strings.HasPrefix(scheme, "ARGON2") {
		return PasswordHash{Scheme: scheme, Algorithm: "Argon2", Strength: HashStrong}
	}
	return PasswordHash{Scheme: scheme, Algorithm: scheme, Strength: HashUnknown}
}

func classifyCrypt(rest string) PasswordHash {
	for _, c := range cryptPrefixes {
		if strings.HasPrefix(rest, c.prefix) {
			return PasswordHash{Scheme: "CRYPT", Algorithm: c.algorithm, Strength: c.strength}
		}
	}
	// Traditional DES crypt: 13 characters from [./0-9A-Za-z], two of them the
	// salt. Eight significant characters of password, crackable on a laptop.
	if len(rest) == 13 && !strings.HasPrefix(rest, "$") {
		return PasswordHash{Scheme: "CRYPT", Algorithm: "DES crypt", Strength: HashWeak}
	}
	// BSDi extended DES: "_" then 19 characters.
	if strings.HasPrefix(rest, "_") && len(rest) == 20 {
		return PasswordHash{Scheme: "CRYPT", Algorithm: "Extended DES crypt", Strength: HashWeak}
	}
	return PasswordHash{Scheme: "CRYPT", Algorithm: "Unrecognised crypt", Strength: HashUnknown}
}

// ClassifyPasswordHashes classifies every value of userPassword. The attribute
// is multi-valued, and a bind succeeds against any of them, so an entry is as
// weak as its weakest value — which is why none is dropped.
func ClassifyPasswordHashes(values []string) []PasswordHash {
	if len(values) == 0 {
		return nil
	}
	out := make([]PasswordHash, 0, len(values))
	for _, v := range values {
		out = append(out, ClassifyPasswordHash(v))
	}
	return out
}

// WeakestHash returns the worst strength among hashes, and false when there are
// none.
func WeakestHash(hashes []PasswordHash) (PasswordHash, bool) {
	if len(hashes) == 0 {
		return PasswordHash{}, false
	}
	weakest := hashes[0]
	for _, h := range hashes[1:] {
		if hashStrengthRank[h.Strength] < hashStrengthRank[weakest.Strength] {
			weakest = h
		}
	}
	return weakest, true
}
