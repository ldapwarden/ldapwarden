package ldap

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// schemaWith is a schema holding the base classes and the given extras.
func schemaWith(classes ...string) *Schema {
	s := &Schema{ObjectClasses: map[string]ObjectClass{}}
	for _, c := range append([]string{"inetOrgPerson", "posixAccount"}, classes...) {
		s.ObjectClasses[strings.ToLower(c)] = ObjectClass{Name: c}
	}
	return s
}

var shadowDefault = []string{"inetOrgPerson", "posixAccount", "shadowAccount"}

var testDomain = &SambaDomain{SID: "S-1-5-21-1-2-3", Name: "EXAMPLE", RIDBase: 1000, Source: "directory"}

func TestBuildCreationOptions(t *testing.T) {
	all := []string{"inetOrgPerson", "posixAccount", "shadowAccount", "ldapPublicKey", "sambaSamAccount"}

	t.Run("only configured classes are offered", func(t *testing.T) {
		opts := buildCreationOptions([]string{"inetOrgPerson", "posixAccount", "ShadowAccount"}, shadowDefault, schemaWith("shadowAccount"), nil, nil)
		if len(opts.Classes) != 1 || opts.Classes[0].Name != "shadowAccount" || !opts.Classes[0].Default {
			t.Errorf("classes = %+v, want shadowAccount alone, ticked", opts.Classes)
		}
	})

	t.Run("a class the schema lacks is listed, not offered", func(t *testing.T) {
		opts := buildCreationOptions(all, shadowDefault, schemaWith("shadowAccount"), nil, nil)
		want := map[string]string{"shadowAccount": "", "ldapPublicKey": ClassReasonNotInSchema, "sambaSamAccount": ClassReasonNotInSchema}
		for _, c := range opts.Classes {
			if c.Reason != want[c.Name] || c.Available != (want[c.Name] == "") {
				t.Errorf("%s: available=%v reason=%q, want reason %q", c.Name, c.Available, c.Reason, want[c.Name])
			}
		}
		if opts.SambaDomain != nil {
			t.Error("a domain is reported for a class that is not offered")
		}
	})

	t.Run("samba needs a domain", func(t *testing.T) {
		schema := schemaWith("shadowAccount", "ldapPublicKey", "sambaSamAccount")
		opts := buildCreationOptions(all, shadowDefault, schema, nil, errNoSambaDomain)
		samba, _ := opts.option("sambaSamAccount")
		if samba.Available || samba.Reason != ClassReasonNoSambaDomain {
			t.Errorf("without a domain: %+v", samba)
		}
		opts = buildCreationOptions(all, shadowDefault, schema, nil, errSeveralSambaDomains)
		samba, _ = opts.option("sambaSamAccount")
		if samba.Reason != ClassReasonSeveralSambaDomains {
			t.Errorf("with several domains: %+v", samba)
		}
		opts = buildCreationOptions(all, shadowDefault, schema, testDomain, nil)
		samba, _ = opts.option("sambaSamAccount")
		if !samba.Available || samba.Default || opts.SambaDomain != testDomain {
			t.Errorf("with a domain: %+v, domain %+v", samba, opts.SambaDomain)
		}
	})

	t.Run("a managed class is ticked only when it is a default", func(t *testing.T) {
		opts := buildCreationOptions(all, []string{"inetOrgPerson", "posixAccount", "sambaSamAccount"},
			schemaWith("shadowAccount", "ldapPublicKey", "sambaSamAccount"), testDomain, nil)
		for _, c := range opts.Classes {
			if !c.Available || c.Default != (c.Name == "sambaSamAccount") {
				t.Errorf("%s: available = %v, default = %v", c.Name, c.Available, c.Default)
			}
		}
	})

	t.Run("a default the directory cannot take is not ticked", func(t *testing.T) {
		opts := buildCreationOptions(all, shadowDefault, schemaWith(), nil, nil)
		if shadow, _ := opts.option("shadowAccount"); shadow.Default || shadow.Available {
			t.Errorf("shadowAccount = %+v", shadow)
		}
	})

	t.Run("only the default classes are ticked", func(t *testing.T) {
		opts := buildCreationOptions(all, shadowDefault, schemaWith("shadowAccount", "ldapPublicKey", "sambaSamAccount"), testDomain, nil)
		for _, c := range opts.Classes {
			if c.Default != (c.Name == "shadowAccount") {
				t.Errorf("%s default = %v", c.Name, c.Default)
			}
		}
	})
}

func TestPrepare(t *testing.T) {
	opts := buildCreationOptions(
		[]string{"inetOrgPerson", "posixAccount", "shadowAccount", "ldapPublicKey", "sambaSamAccount"},
		shadowDefault, schemaWith("shadowAccount", "ldapPublicKey", "sambaSamAccount"), testDomain, nil)
	noSchema := buildCreationOptions(
		[]string{"inetOrgPerson", "posixAccount", "shadowAccount", "ldapPublicKey"},
		shadowDefault, schemaWith("shadowAccount"), nil, nil)

	tests := []struct {
		name    string
		opts    *UserCreationOptions
		req     CreateUserRequest
		classes string
		wantErr string
	}{
		{name: "defaults", opts: opts, classes: "inetOrgPerson,posixAccount,shadowAccount"},
		{name: "unticked shadow", opts: opts, req: CreateUserRequest{ObjectClasses: []string{"inetOrgPerson", "posixAccount"}},
			classes: "inetOrgPerson,posixAccount"},
		{name: "base classes are always there", opts: opts, req: CreateUserRequest{ObjectClasses: []string{"shadowaccount"}},
			classes: "inetOrgPerson,posixAccount,shadowAccount"},
		{name: "ssh key", opts: opts, req: CreateUserRequest{ObjectClasses: []string{"ldapPublicKey"}, SSHPublicKeys: []string{" ssh-ed25519 AAAA a@b ", ""}},
			classes: "inetOrgPerson,posixAccount,ldapPublicKey"},
		{name: "ssh class without key", opts: opts, req: CreateUserRequest{ObjectClasses: []string{"ldapPublicKey"}, SSHPublicKeys: []string{"  "}},
			wantErr: "at least one SSH public key"},
		{name: "key without class", opts: opts, req: CreateUserRequest{SSHPublicKeys: []string{"ssh-ed25519 AAAA"}},
			wantErr: "need the ldapPublicKey"},
		{name: "two keys in one value", opts: opts, req: CreateUserRequest{ObjectClasses: []string{"ldapPublicKey"}, SSHPublicKeys: []string{"ssh-ed25519 A\nssh-ed25519 B"}},
			wantErr: "one line"},
		{name: "samba", opts: opts, req: CreateUserRequest{ObjectClasses: []string{"sambaSamAccount"}},
			classes: "inetOrgPerson,posixAccount,sambaSamAccount"},
		{name: "samba fields without class", opts: opts, req: CreateUserRequest{Samba: &NewSambaAccount{HomeDrive: "H:"}},
			wantErr: "need the sambaSamAccount"},
		{name: "unknown class", opts: opts, req: CreateUserRequest{ObjectClasses: []string{"mailAccount"}},
			wantErr: `"mailAccount" cannot be chosen`},
		{name: "class not in schema", opts: noSchema, req: CreateUserRequest{ObjectClasses: []string{"ldapPublicKey"}, SSHPublicKeys: []string{"ssh-ed25519 A"}},
			wantErr: ClassReasonNotInSchema},
		{name: "defaults skip what the schema lacks", opts: noSchema, classes: "inetOrgPerson,posixAccount,shadowAccount"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := tt.req
			err := tt.opts.Prepare(&req)
			if tt.wantErr != "" {
				var badReq *UserRequestError
				if !errors.As(err, &badReq) || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %v, want a UserRequestError mentioning %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got := strings.Join(req.ObjectClasses, ","); got != tt.classes {
				t.Errorf("classes = %s, want %s", got, tt.classes)
			}
			if tt.name == "ssh key" && !slices.Equal(req.SSHPublicKeys, []string{"ssh-ed25519 AAAA a@b"}) {
				t.Errorf("keys = %q, want trimmed and without blanks", req.SSHPublicKeys)
			}
			if tt.name == "samba" && (req.Samba == nil || req.sambaDomain != testDomain) {
				t.Errorf("samba = %+v, domain = %+v", req.Samba, req.sambaDomain)
			}
		})
	}
}

func TestAccountSID(t *testing.T) {
	if got := testDomain.AccountSID(1500); got != "S-1-5-21-1-2-3-4000" {
		t.Errorf("AccountSID(1500) = %s, want Samba's algorithmic 2*uid+1000", got)
	}
	// ChangePosixIDs realigns exactly this derivation when the uid moves.
	if aligned, ok := alignSambaSID(testDomain.AccountSID(1500), 1500, 1600); !ok || aligned != testDomain.AccountSID(1600) {
		t.Errorf("alignSambaSID does not follow AccountSID: %s %v", aligned, ok)
	}
}

func TestSambaSIDPattern(t *testing.T) {
	for sid, want := range map[string]bool{
		"S-1-5-21-1-2-3-4000": true,
		"S-1-5-32-544":        true,
		"S-1-5-21-0-0-0-":     false,
		"s-1-5-21-1-2-3-4000": false,
		"1-5-21-1-2-3":        false,
		"S-1-5-21-1-2-3 4000": false,
	} {
		if got := sambaSIDPattern.MatchString(sid); got != want {
			t.Errorf("%q: match = %v, want %v", sid, got, want)
		}
	}
}
