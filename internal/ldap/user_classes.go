package ldap

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/go-ldap/ldap/v3"
)

// baseUserClasses every account is created with: the structural class and the
// POSIX one, which uidNumber, homeDirectory and the primary group need.
// posixAccount is not optional yet — see the README roadmap.
var baseUserClasses = []string{"inetOrgPerson", "posixAccount"}

// optionalUserClasses are the auxiliary classes a new account may be created
// with, in the order the form shows them. The app knows what each needs:
//
//   - shadowAccount has no required attribute.
//   - ldapPublicKey requires sshPublicKey, so it comes with at least one key.
//   - sambaSamAccount requires sambaSID, derived from the domain SID and the
//     uidNumber, so it needs a domain.
//
// A class outside this list cannot be chosen at creation, configured or not:
// an entry with a class whose required attributes nobody filled in is refused
// by the directory with an error that names neither.
var optionalUserClasses = []string{"shadowAccount", "ldapPublicKey", "sambaSamAccount"}

// Why an optional class is not offered. Codes: the UI owns the sentences.
const (
	ClassReasonNotInSchema         = "not_in_schema"
	ClassReasonNoSambaDomain       = "no_samba_domain"
	ClassReasonSeveralSambaDomains = "several_samba_domains"
)

// defaultSambaAcctFlags is a normal user account, in the fixed-width form Samba
// writes.
const defaultSambaAcctFlags = "[U          ]"

// UserClassOption is one optional class, as the creation form offers it.
type UserClassOption struct {
	Name string `json:"name"`
	// Default is whether a new account gets it unless told otherwise, as
	// configured (config.AppConfig.UsersDefaultObjects).
	Default   bool   `json:"default"`
	Available bool   `json:"available"`
	Reason    string `json:"reason,omitempty"`
}

// SambaDomain is what new Samba account SIDs are derived from.
type SambaDomain struct {
	SID  string `json:"sid"`
	Name string `json:"name,omitempty"`
	// RIDBase is sambaAlgorithmicRidBase: an account's RID is 2*uidNumber+RIDBase,
	// Samba's algorithmic mapping. 1000 unless the domain entry says otherwise.
	RIDBase int `json:"ridBase"`
	// Source is "config" (LDAP_SAMBA_DOMAIN_SID) or "directory".
	Source string `json:"source"`
}

// AccountSID is the SID of the account with this uidNumber.
func (d *SambaDomain) AccountSID(uidNumber int) string {
	return fmt.Sprintf("%s-%d", d.SID, 2*uidNumber+d.RIDBase)
}

// UserCreationOptions is what a new account may be made of in this deployment:
// the optional classes that are configured for people, each with whether the
// directory can take it.
type UserCreationOptions struct {
	Classes     []UserClassOption `json:"classes"`
	SambaDomain *SambaDomain      `json:"sambaDomain,omitempty"`
}

var (
	errNoSambaDomain       = errors.New("no sambaDomain entry in the directory, and LDAP_SAMBA_DOMAIN_SID is not set")
	errSeveralSambaDomains = errors.New("several sambaDomain entries in the directory; set LDAP_SAMBA_DOMAIN_SID to say which one new accounts belong to")
)

// UserCreationOptions reads what the creation form may offer: the classes
// managed for people (LDAPWARDEN_USERS_OBJECTS, or the people collection),
// checked against the directory's schema, and the Samba domain. defaults are
// those of them a new account gets unless told otherwise.
func (c *Client) UserCreationOptions(managed, defaults []string) (*UserCreationOptions, error) {
	schema, err := c.GetSchema()
	if err != nil {
		return nil, fmt.Errorf("read schema: %w", err)
	}
	var domain *SambaDomain
	var domainErr error
	if containsFold(managed, "sambaSamAccount") {
		domain, domainErr = c.SambaDomain()
	}
	return buildCreationOptions(managed, defaults, schema, domain, domainErr), nil
}

func buildCreationOptions(managed, defaults []string, schema *Schema, domain *SambaDomain, domainErr error) *UserCreationOptions {
	opts := &UserCreationOptions{Classes: []UserClassOption{}}
	for _, name := range optionalUserClasses {
		if !containsFold(managed, name) {
			continue
		}
		option := UserClassOption{Name: name, Available: true, Default: containsFold(defaults, name)}
		switch {
		case schema != nil && !schemaHas(schema, name):
			option.Available, option.Reason = false, ClassReasonNotInSchema
		case name == "sambaSamAccount" && domain == nil:
			option.Available, option.Reason = false, ClassReasonNoSambaDomain
			if errors.Is(domainErr, errSeveralSambaDomains) {
				option.Reason = ClassReasonSeveralSambaDomains
			}
		}
		if !option.Available {
			option.Default = false
		}
		opts.Classes = append(opts.Classes, option)
	}
	if domain != nil && slices.ContainsFunc(opts.Classes, func(o UserClassOption) bool {
		return o.Name == "sambaSamAccount" && o.Available
	}) {
		opts.SambaDomain = domain
	}
	return opts
}

func schemaHas(schema *Schema, class string) bool {
	_, ok := schema.GetObjectClass(class)
	return ok
}

func (o *UserCreationOptions) option(name string) (UserClassOption, bool) {
	for _, opt := range o.Classes {
		if strings.EqualFold(opt.Name, name) {
			return opt, true
		}
	}
	return UserClassOption{}, false
}

// UserRequestError is a creation request that cannot be honoured as asked: the
// caller's to fix, answered 400.
type UserRequestError struct{ msg string }

func (e *UserRequestError) Error() string { return e.msg }

func badRequest(format string, args ...any) error {
	return &UserRequestError{msg: fmt.Sprintf(format, args...)}
}

// Prepare settles the classes of a new account and checks that what comes with
// them is there, rewriting req in place.
//
// No objectClasses means "the defaults": the base classes and every available
// optional class marked Default. Otherwise each class must be a base class or an
// available option — the list is complete, so an unlisted option is not added.
// The base classes are always there, whether listed or not.
func (o *UserCreationOptions) Prepare(req *CreateUserRequest) error {
	classes := slices.Clone(baseUserClasses)
	if len(req.ObjectClasses) == 0 {
		for _, opt := range o.Classes {
			if opt.Available && opt.Default {
				classes = append(classes, opt.Name)
			}
		}
	} else {
		for _, requested := range req.ObjectClasses {
			if containsFold(classes, requested) {
				continue
			}
			opt, ok := o.option(requested)
			switch {
			case !ok:
				offered := make([]string, 0, len(o.Classes))
				for _, c := range o.Classes {
					if c.Available {
						offered = append(offered, c.Name)
					}
				}
				return badRequest("objectClass %q cannot be chosen for a new account here (offered: %s)",
					requested, strings.Join(append(slices.Clone(baseUserClasses), offered...), ", "))
			case !opt.Available:
				return badRequest("objectClass %s is not available: %s", opt.Name, opt.Reason)
			}
			classes = append(classes, opt.Name)
		}
	}
	req.ObjectClasses = classes

	keys := make([]string, 0, len(req.SSHPublicKeys))
	for _, key := range req.SSHPublicKeys {
		if key = strings.TrimSpace(key); key != "" {
			if strings.ContainsAny(key, "\r\n") {
				return badRequest("an SSH public key is one line; send several keys as several values")
			}
			keys = append(keys, key)
		}
	}
	req.SSHPublicKeys = keys
	switch hasKeyClass := containsFold(classes, "ldapPublicKey"); {
	case hasKeyClass && len(keys) == 0:
		return badRequest("ldapPublicKey requires at least one SSH public key (sshPublicKey is mandatory in that class)")
	case !hasKeyClass && len(keys) > 0:
		return badRequest("SSH public keys need the ldapPublicKey objectClass")
	}

	switch hasSamba := containsFold(classes, "sambaSamAccount"); {
	case hasSamba:
		if req.Samba == nil {
			req.Samba = &NewSambaAccount{}
		}
		req.sambaDomain = o.SambaDomain
	case req.Samba != nil:
		return badRequest("Samba attributes need the sambaSamAccount objectClass")
	}
	return nil
}

// NewSambaAccount is what the creation form asks for a Samba account. The SID is
// not among it: it is derived from the domain and the uidNumber once that is
// settled.
type NewSambaAccount struct {
	AcctFlags   string `json:"sambaAcctFlags,omitempty"`
	HomePath    string `json:"sambaHomePath,omitempty"`
	HomeDrive   string `json:"sambaHomeDrive,omitempty"`
	LogonScript string `json:"sambaLogonScript,omitempty"`
	ProfilePath string `json:"sambaProfilePath,omitempty"`
}

// SambaDomain finds the domain new Samba accounts are numbered under:
// LDAP_SAMBA_DOMAIN_SID when set, otherwise the one sambaDomain entry under the
// base DN.
func (c *Client) SambaDomain() (*SambaDomain, error) {
	if sid := c.config.SambaDomainSID; sid != "" {
		return &SambaDomain{SID: sid, RIDBase: 1000, Source: "config"}, nil
	}
	entries, err := c.Search(c.config.BaseDN, "(objectClass=sambaDomain)",
		[]string{"sambaSID", "sambaDomainName", "sambaAlgorithmicRidBase"})
	if err != nil {
		return nil, fmt.Errorf("search sambaDomain: %w", err)
	}
	switch len(entries) {
	case 0:
		return nil, errNoSambaDomain
	case 1:
	default:
		return nil, errSeveralSambaDomains
	}
	e := entries[0]
	domain := &SambaDomain{
		SID:     e.GetAttributeValue("sambaSID"),
		Name:    e.GetAttributeValue("sambaDomainName"),
		RIDBase: 1000,
		Source:  "directory",
	}
	if base, err := strconv.Atoi(e.GetAttributeValue("sambaAlgorithmicRidBase")); err == nil && base > 0 {
		domain.RIDBase = base
	}
	if domain.SID == "" {
		return nil, errNoSambaDomain
	}
	return domain, nil
}

// SambaSIDTakenError is a SID another entry already carries. Two entries with
// one SID are one principal to Windows.
type SambaSIDTakenError struct {
	SID    string
	Holder string
}

func (e *SambaSIDTakenError) Error() string {
	return fmt.Sprintf("sambaSID %s already belongs to %s", e.SID, e.Holder)
}

// sambaSIDPattern is an account SID: a domain SID and a RID.
var sambaSIDPattern = regexp.MustCompile(`^S-1-\d+(-\d+)+$`)

// checkSambaSIDFree refuses a SID another entry than exceptDN carries. The
// directory does not keep sambaSID unique; Windows takes two entries with one
// SID for one principal.
func (c *Client) checkSambaSIDFree(sid, exceptDN string) error {
	holders, err := c.Search(c.config.BaseDN, fmt.Sprintf("(sambaSID=%s)", ldap.EscapeFilter(sid)), []string{"uid", "cn"})
	if err != nil {
		return fmt.Errorf("check sambaSID %s: %w", sid, err)
	}
	for _, h := range holders {
		if strings.EqualFold(h.DN, exceptDN) {
			continue
		}
		holder := h.GetAttributeValue("uid")
		if holder == "" {
			holder = h.GetAttributeValue("cn")
		}
		return &SambaSIDTakenError{SID: sid, Holder: holder}
	}
	return nil
}

// addSambaAttributes puts a new account's Samba attributes on its Add, after
// checking that the SID it derives is free.
func (c *Client) addSambaAttributes(addReq *ldap.AddRequest, req CreateUserRequest) error {
	domain := req.sambaDomain
	if domain == nil {
		var err error
		if domain, err = c.SambaDomain(); err != nil {
			return badRequest("sambaSamAccount: %v", err)
		}
	}
	sid := domain.AccountSID(req.UIDNumber)
	if err := c.checkSambaSIDFree(sid, ""); err != nil {
		return err
	}

	s := req.Samba
	if s == nil {
		s = &NewSambaAccount{}
	}
	flags := s.AcctFlags
	if flags == "" {
		flags = defaultSambaAcctFlags
	}
	addReq.Attribute("sambaSID", []string{sid})
	addReq.Attribute("sambaAcctFlags", []string{flags})
	for attr, value := range map[string]string{
		"sambaDomainName":  domain.Name,
		"sambaHomePath":    s.HomePath,
		"sambaHomeDrive":   s.HomeDrive,
		"sambaLogonScript": s.LogonScript,
		"sambaProfilePath": s.ProfilePath,
	} {
		if value != "" {
			addReq.Attribute(attr, []string{value})
		}
	}
	return nil
}
