package ldap

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/go-ldap/ldap/v3"
)

// A service account is an identity for a machine: a backup job, a monitoring
// probe, an application binding to the directory. account + simpleSecurityObject,
// named by uid: a password and nothing personal, nothing POSIX.
//
// Everything that makes an account safe to manage applies unchanged — locking
// is pwdAccountLockedTime, expiry is pwdEndTime, a password policy governs it —
// because ppolicy works on any entry with a userPassword. What does not apply is
// signing in to this app: GetUserByLogin searches the people base only.

// Service is one service account.
type Service struct {
	DN          string `json:"dn"`
	UID         string `json:"uid"`
	Description string `json:"description,omitempty"`
	// Hosts are the machines the service runs on (account's "host"), for the
	// operator's reference. Nothing enforces them.
	Hosts          []string       `json:"host,omitempty"`
	ObjectClasses  []string       `json:"objectClasses"`
	HasPassword    bool           `json:"hasPassword"`
	PasswordHashes []PasswordHash `json:"passwordHashes,omitempty"`

	PwdAccountLockedTime string   `json:"pwdAccountLockedTime,omitempty"`
	PwdEndTime           string   `json:"pwdEndTime,omitempty"`
	PwdChangedTime       string   `json:"pwdChangedTime,omitempty"`
	PwdFailureTime       []string `json:"pwdFailureTime,omitempty"`
	PwdReset             bool     `json:"pwdReset"`
	PwdPolicySubentry    string   `json:"pwdPolicySubentry,omitempty"`
	Lockout              *Lockout `json:"lockout,omitempty"`
}

// ServiceListItem is one row of a services listing.
type ServiceListItem struct {
	DN          string   `json:"dn"`
	UID         string   `json:"uid"`
	Description string   `json:"description,omitempty"`
	PwdEndTime  string   `json:"pwdEndTime,omitempty"`
	Lockout     *Lockout `json:"lockout,omitempty"`
}

// ServicePage is one page of a services listing.
type ServicePage struct {
	Items     []ServiceListItem
	Total     int
	Truncated bool
}

var serviceAttributes = []string{
	"uid", "description", "host", "objectClass", "userPassword",
	lockAttr, expiryAttr, "pwdChangedTime", "pwdFailureTime", "pwdReset", "pwdPolicySubentry",
}

var listServiceAttributes = []string{"uid", "description", lockAttr, expiryAttr, "pwdPolicySubentry"}

// serviceFilter selects the service accounts of a collection: entries of its
// first (structural) class that have a uid.
func serviceFilter(objectClasses []string) string {
	class := "account"
	if len(objectClasses) > 0 {
		class = objectClasses[0]
	}
	return fmt.Sprintf("(&(objectClass=%s)(uid=*))", ldap.EscapeFilter(class))
}

// SearchServicesPage lists the service accounts under base.
func (c *Client) SearchServicesPage(base string, objectClasses []string, opts ListOptions) (*ServicePage, error) {
	filter := andFilter(serviceFilter(objectClasses), substringFilter(opts.Search, "uid", "description"))
	entries, truncated, err := c.SearchLimited(base, filter, listServiceAttributes)
	if err != nil {
		return nil, err
	}
	lockouts := c.newLockoutResolver()
	items := make([]ServiceListItem, 0, len(entries))
	for _, e := range entries {
		items = append(items, ServiceListItem{
			DN:          e.DN,
			UID:         e.GetAttributeValue("uid"),
			Description: e.GetAttributeValue("description"),
			PwdEndTime:  e.GetAttributeValue(expiryAttr),
			Lockout:     lockouts.resolve(e.GetAttributeValue(lockAttr), e.GetAttributeValue("pwdPolicySubentry")),
		})
	}
	switch opts.Sort {
	case "description":
		sortBy(items, opts.Desc, func(a, b ServiceListItem) bool { return foldLess(a.Description, b.Description) })
	default:
		sortBy(items, opts.Desc, func(a, b ServiceListItem) bool { return foldLess(a.UID, b.UID) })
	}
	return &ServicePage{Items: page(items, opts), Total: len(items), Truncated: truncated}, nil
}

// GetService reads one service account.
func (c *Client) GetService(dn string) (*Service, error) {
	entry, err := c.GetEntry(dn, serviceAttributes)
	if err != nil {
		return nil, err
	}
	s := &Service{
		DN:                   entry.DN,
		UID:                  entry.GetAttributeValue("uid"),
		Description:          entry.GetAttributeValue("description"),
		Hosts:                entry.GetAttributeValues("host"),
		ObjectClasses:        entry.GetAttributeValues("objectClass"),
		HasPassword:          entry.GetAttributeValue("userPassword") != "",
		PasswordHashes:       ClassifyPasswordHashes(entry.GetAttributeValues("userPassword")),
		PwdAccountLockedTime: entry.GetAttributeValue(lockAttr),
		PwdEndTime:           entry.GetAttributeValue(expiryAttr),
		PwdChangedTime:       entry.GetAttributeValue("pwdChangedTime"),
		PwdFailureTime:       entry.GetAttributeValues("pwdFailureTime"),
		PwdReset:             parseLDAPBool(entry.GetAttributeValue("pwdReset")),
		PwdPolicySubentry:    entry.GetAttributeValue("pwdPolicySubentry"),
	}
	s.Lockout = c.newLockoutResolver().resolve(s.PwdAccountLockedTime, s.PwdPolicySubentry)
	return s, nil
}

// CreateServiceRequest is a new service account.
type CreateServiceRequest struct {
	UID         string   `json:"uid"`
	Description string   `json:"description,omitempty"`
	Hosts       []string `json:"host,omitempty"`
	// Password is required: simpleSecurityObject makes userPassword mandatory,
	// and a service with no password is one nothing can use.
	Password          string `json:"password"`
	PwdPolicySubentry string `json:"pwdPolicySubentry,omitempty"`
}

// UpdateServiceRequest changes what a form manages. Nil leaves a field alone;
// an empty value clears it.
type UpdateServiceRequest struct {
	Description       *string  `json:"description,omitempty"`
	Hosts             []string `json:"host,omitempty"`
	HostsSet          bool     `json:"-"`
	PwdPolicySubentry *string  `json:"pwdPolicySubentry,omitempty"`
}

// ErrUIDTaken is returned when a uid is already held by an account in the
// people base or any services collection. For NSS, for sudoUser and for
// memberUid, two entries with one uid are one name: whichever is found first
// gets the other's grants.
var ErrUIDTaken = errors.New("uid already in use")

// UIDTakenError says who holds the uid.
type UIDTakenError struct{ UID, DN string }

func (e *UIDTakenError) Error() string {
	return fmt.Sprintf("uid %q is already used by %s", e.UID, e.DN)
}

func (e *UIDTakenError) Unwrap() error { return ErrUIDTaken }

// accountBases are every base that holds accounts named by uid.
func (c *Client) accountBases() []string {
	return append([]string{c.UserBaseDN()}, c.ServiceBaseDNs()...)
}

// checkUIDFree refuses a uid any account already holds, except the entry at
// exceptDN (a rename keeping its own uid's case, say). Like the POSIX number
// checks it is a check-then-write: two simultaneous creations can still collide.
func (c *Client) checkUIDFree(uid, exceptDN string) error {
	filter := fmt.Sprintf("(uid=%s)", ldap.EscapeFilter(uid))
	for _, base := range c.accountBases() {
		entries, err := c.Search(base, filter, []string{noAttributes})
		if err != nil {
			var missing *MissingBaseError
			if errors.As(err, &missing) && base != c.UserBaseDN() {
				// A services OU not created yet holds nobody.
				continue
			}
			return err
		}
		for _, e := range entries {
			if exceptDN == "" || !sameDN(e.DN, exceptDN) {
				return &UIDTakenError{UID: uid, DN: e.DN}
			}
		}
	}
	return nil
}

// CreateService adds a service account under base.
//
// The password goes through the Password Modify extended operation, so the
// directory hashes it with its own scheme — as for people. simpleSecurityObject
// requires a userPassword on the add itself, so the entry is created with a
// random throwaway value that the real password replaces at once; if that second
// step fails, nobody knows the password the entry was left with.
func (c *Client) CreateService(base string, objectClasses []string, req CreateServiceRequest) (*Service, error) {
	if err := c.checkUIDFree(req.UID, ""); err != nil {
		return nil, err
	}
	if len(objectClasses) == 0 {
		objectClasses = []string{"account", "simpleSecurityObject"}
	}

	placeholder := make([]byte, 32)
	if _, err := rand.Read(placeholder); err != nil {
		return nil, fmt.Errorf("generate placeholder password: %w", err)
	}

	dn := fmt.Sprintf("uid=%s,%s", ldap.EscapeDN(req.UID), base)
	add := ldap.NewAddRequest(dn, nil)
	add.Attribute("objectClass", objectClasses)
	add.Attribute("uid", []string{req.UID})
	add.Attribute("userPassword", []string{hex.EncodeToString(placeholder)})
	if req.Description != "" {
		add.Attribute("description", []string{req.Description})
	}
	if hosts := cleanValues(req.Hosts); len(hosts) > 0 {
		add.Attribute("host", hosts)
	}
	if req.PwdPolicySubentry != "" {
		add.Attribute("pwdPolicySubentry", []string{req.PwdPolicySubentry})
	}
	if err := c.Add(add); err != nil {
		return nil, err
	}
	if err := c.PasswordModify(dn, req.Password); err != nil {
		return nil, fmt.Errorf("service created, but setting its password failed (it holds a random one nobody knows): %w", err)
	}
	return c.GetService(dn)
}

// UpdateService changes a service account's description, hosts and policy.
func (c *Client) UpdateService(dn string, req UpdateServiceRequest) (*Service, error) {
	mod := ldap.NewModifyRequest(dn, nil)
	if req.Description != nil {
		mod.Replace("description", clearing(*req.Description))
	}
	if req.HostsSet {
		mod.Replace("host", cleanValues(req.Hosts))
	}
	if req.PwdPolicySubentry != nil {
		mod.Replace("pwdPolicySubentry", clearing(*req.PwdPolicySubentry))
	}
	if len(mod.Changes) > 0 {
		if err := c.Modify(mod); err != nil {
			return nil, err
		}
	}
	return c.GetService(dn)
}

// DeleteService removes a service account, then the references to its uid that
// the directory does not follow — memberUid, sudoUser, netgroup triples — so the
// next account created with that uid does not inherit them. Best effort, like
// DeleteUser: what could not be cleaned is returned as warnings.
func (c *Client) DeleteService(dn string) ([]string, error) {
	s, err := c.GetService(dn)
	if err != nil {
		return nil, err
	}
	if err := c.Delete(dn); err != nil {
		return nil, err
	}
	warnings := []string{}
	if s.UID != "" {
		c.removeUIDReferences(s.UID, &warnings)
	}
	return warnings, nil
}

// cleanValues trims and drops empty and duplicate values, keeping order.
func cleanValues(values []string) []string {
	out := []string{}
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v != "" && !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}
