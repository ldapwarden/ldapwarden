package config

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// CollectionKind is what a collection of entries is, and so which code manages
// it. A tab is configurable — its label, where its entries live, which object
// classes they carry — but what it can do is not: locking an account, renaming
// a group or expanding a netgroup each come with rules a generic form would
// lose (see "Directory Semantics" in CLAUDE.md).
type CollectionKind string

const (
	KindPeople    CollectionKind = "people"
	KindGroups    CollectionKind = "groups"
	KindSudo      CollectionKind = "sudo"
	KindNetgroups CollectionKind = "netgroups"
	KindPolicies  CollectionKind = "policies"
	// KindServices: accounts for machines — account + simpleSecurityObject, a
	// uid and a password, nothing personal and nothing POSIX.
	KindServices CollectionKind = "services"
	// KindHosts: machines — device + ipHost, named by cn.
	KindHosts CollectionKind = "hosts"
)

// kindModules maps each kind to the module name the rest of the app has always
// used, so LDAPWARDEN_MODULES and the collections describe the same thing.
var kindModules = map[CollectionKind]string{
	KindPeople:    "users",
	KindGroups:    "groups",
	KindSudo:      "sudo",
	KindNetgroups: "netgroups",
	KindPolicies:  "policies",
	KindServices:  "services",
	KindHosts:     "hosts",
}

// singletonKinds can appear once: the code behind them assumes one base (one
// user base for sign-in and uid lookups, one sudoers OU, ...). Services and
// hosts were written for several.
var singletonKinds = []CollectionKind{KindPeople, KindGroups, KindSudo, KindNetgroups, KindPolicies}

// defaultObjectClasses are the classes an entry of each kind is created with
// when the configuration does not say.
var defaultObjectClasses = map[CollectionKind][]string{
	KindPeople:    {"inetOrgPerson", "posixAccount", "ldapPublicKey", "shadowAccount"},
	KindGroups:    {"posixGroup"},
	KindSudo:      {"sudoRole"},
	KindNetgroups: {"nisNetgroup"},
	KindPolicies:  {"pwdPolicy"},
	KindServices:  {"account", "simpleSecurityObject"},
	KindHosts:     {"device", "ipHost"},
}

var defaultLabels = map[CollectionKind]string{
	KindPeople:    "Users",
	KindGroups:    "Groups",
	KindSudo:      "Sudo Roles",
	KindNetgroups: "Netgroups",
	KindPolicies:  "Password Policies",
	KindServices:  "Services",
	KindHosts:     "Hosts",
}

// Collection is one tab: a kind of entry, where those entries live and what
// they are made of.
type Collection struct {
	// Key names the collection in URLs and in the API. Lower case, stable: a
	// renamed key breaks every link to it.
	Key  string         `yaml:"key" json:"key"`
	Kind CollectionKind `yaml:"kind" json:"kind"`
	// Label is what the navigation shows.
	Label string `yaml:"label" json:"label"`
	// Base is relative to LDAP_BASE_DN, like the LDAP_*_OU settings: "ou=services".
	Base string `yaml:"base" json:"base"`
	// ObjectClasses are the classes an entry is created with, and for people and
	// groups decide which sections the detail page shows.
	ObjectClasses []string `yaml:"objectClasses" json:"objectClasses"`
	// DefaultObjectClasses are, for people only, the classes ticked on a new
	// account: a subset of ObjectClasses, so a class can stay editable on the
	// accounts that have it without new ones getting it. Left out (nil), it is
	// shadowAccount when that is managed; an empty list means none.
	DefaultObjectClasses []string `yaml:"defaultObjectClasses" json:"defaultObjectClasses,omitempty"`
}

// basePeopleClasses are on every account the app creates, listed or not.
var basePeopleClasses = []string{"inetOrgPerson", "posixAccount"}

// defaultablePeopleClasses can be put on an account nobody chose them for.
// ldapPublicKey cannot: it requires a key, so every creation that did not bring
// one would be refused.
var defaultablePeopleClasses = []string{"shadowAccount", "sambaSamAccount"}

func hasClass(classes []string, class string) bool {
	return slices.ContainsFunc(classes, func(c string) bool { return strings.EqualFold(c, class) })
}

// settleDefaultClasses checks the default classes of every collection and
// completes those of people.
func settleDefaultClasses(collections []Collection) error {
	var errs []error
	for i := range collections {
		c := &collections[i]
		if c.Kind != KindPeople {
			if c.DefaultObjectClasses != nil {
				errs = append(errs, fmt.Errorf("collection %q: default object classes are for kind people only; the others are created with their objectClasses", c.Key))
			}
			continue
		}
		requested := c.DefaultObjectClasses
		if requested == nil && hasClass(c.ObjectClasses, "shadowAccount") {
			requested = []string{"shadowAccount"}
		}
		settled := slices.Clone(basePeopleClasses)
		for _, class := range requested {
			switch {
			case hasClass(settled, class):
			case strings.EqualFold(class, "ldapPublicKey"):
				errs = append(errs, errors.New("ldapPublicKey cannot be a default class of new accounts: it requires an SSH key"))
			case !hasClass(defaultablePeopleClasses, class):
				errs = append(errs, fmt.Errorf("%s cannot be a default class of new accounts (possible: %s)", class, strings.Join(defaultablePeopleClasses, ", ")))
			case !hasClass(c.ObjectClasses, class):
				errs = append(errs, fmt.Errorf("%s is a default class of new accounts but is not among the object classes managed for people", class))
			default:
				settled = append(settled, class)
			}
		}
		c.DefaultObjectClasses = settled
	}
	return errors.Join(errs...)
}

// CollectionsFileVar names the variable that points at the file that defines the collections.
const CollectionsFileVar = "LDAPWARDEN_COLLECTIONS_FILE"

// legacyCollectionVars are the settings the collections file replaces. Setting
// both is refused, as for secrets: whichever won, the other would be a value
// the operator believes is in use and is not.
var legacyCollectionVars = []string{
	"LDAPWARDEN_MODULES", "LDAPWARDEN_USERS_OBJECTS", "LDAPWARDEN_USERS_DEFAULT_OBJECTS", "LDAPWARDEN_GROUPS_OBJECTS",
	"LDAP_USER_OU", "LDAP_GROUP_OU", "LDAP_SUDOERS_OU", "LDAP_PPOLICY_OU", "LDAP_NETGROUP_OU",
	"LDAP_SERVICES_OU", "LDAP_HOSTS_OU",
}

var collectionKeyPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

// loadCollections settles the collections, from the file when there is one and
// from the per-module settings otherwise, and writes the result back into the
// fields the rest of the app reads (Modules, UserOU, ...). One description of
// what is managed, whichever way it was given.
func loadCollections(cfg *Config) error {
	path := os.Getenv(CollectionsFileVar)
	if path == "" {
		// Derived from Modules, so Modules stays as the operator wrote it.
		cfg.App.Collections = deriveCollections(cfg)
		if err := settleDefaultClasses(cfg.App.Collections); err != nil {
			return fmt.Errorf("LDAPWARDEN_USERS_DEFAULT_OBJECTS: %w", err)
		}
		applyCollections(cfg, false)
		return nil
	}

	var conflicting []string
	for _, v := range legacyCollectionVars {
		if os.Getenv(v) != "" {
			conflicting = append(conflicting, v)
		}
	}
	if len(conflicting) > 0 {
		return fmt.Errorf("%s is set, and so is %v: the file replaces them, keep one", CollectionsFileVar, conflicting)
	}

	data, err := os.ReadFile(path) //nolint:gosec // The path is the operator's own configuration.
	if err != nil {
		return fmt.Errorf("%s: %w", CollectionsFileVar, err)
	}
	var file struct {
		Collections []Collection `yaml:"collections"`
	}
	if err := yaml.Unmarshal(data, &file); err != nil {
		return fmt.Errorf("%s: %s: %w", CollectionsFileVar, path, err)
	}
	if err := validateCollections(file.Collections); err != nil {
		return fmt.Errorf("%s: %s: %w", CollectionsFileVar, path, err)
	}
	cfg.App.Collections = withDefaults(file.Collections)
	if err := settleDefaultClasses(cfg.App.Collections); err != nil {
		return fmt.Errorf("%s: %s: %w", CollectionsFileVar, path, err)
	}
	applyCollections(cfg, true)
	return nil
}

// deriveCollections describes the per-module settings as collections, in the
// order the navigation has always shown them.
func deriveCollections(cfg *Config) []Collection {
	bases := map[CollectionKind]string{
		KindPeople:    cfg.LDAP.UserOU,
		KindGroups:    cfg.LDAP.GroupOU,
		KindSudo:      cfg.LDAP.SudoersOU,
		KindNetgroups: cfg.LDAP.NetgroupOU,
		KindPolicies:  cfg.LDAP.PpolicyOU,
		KindServices:  getEnv("LDAP_SERVICES_OU", "ou=services"),
		KindHosts:     getEnv("LDAP_HOSTS_OU", "ou=hosts"),
	}
	classes := map[CollectionKind][]string{
		KindPeople: cfg.App.UsersObjects,
		KindGroups: cfg.App.GroupsObjects,
	}
	order := []CollectionKind{KindPeople, KindGroups, KindSudo, KindNetgroups, KindPolicies, KindServices, KindHosts}

	var out []Collection
	for _, kind := range order {
		if !slices.Contains(cfg.App.Modules, kindModules[kind]) {
			continue
		}
		collection := Collection{
			Key:           string(kind),
			Kind:          kind,
			Base:          bases[kind],
			ObjectClasses: classes[kind],
		}
		if kind == KindPeople {
			collection.DefaultObjectClasses = cfg.App.UsersDefaultObjects
		}
		out = append(out, collection)
	}
	return withDefaults(out)
}

func withDefaults(collections []Collection) []Collection {
	out := make([]Collection, len(collections))
	for i, c := range collections {
		if c.Label == "" {
			c.Label = defaultLabels[c.Kind]
		}
		if len(c.ObjectClasses) == 0 {
			c.ObjectClasses = defaultObjectClasses[c.Kind]
		}
		out[i] = c
	}
	return out
}

func validateCollections(collections []Collection) error {
	if len(collections) == 0 {
		return errors.New("no collections defined")
	}
	var errs []error
	keys := map[string]bool{}
	kinds := map[CollectionKind]int{}
	for i, c := range collections {
		where := fmt.Sprintf("collection %d (%q)", i+1, c.Key)
		if !collectionKeyPattern.MatchString(c.Key) {
			errs = append(errs, fmt.Errorf("%s: key must be lower case letters, digits and dashes, starting with a letter", where))
		}
		if keys[c.Key] {
			errs = append(errs, fmt.Errorf("%s: key is used twice", where))
		}
		keys[c.Key] = true
		if _, ok := kindModules[c.Kind]; !ok {
			errs = append(errs, fmt.Errorf("%s: unknown kind %q", where, c.Kind))
		}
		kinds[c.Kind]++
		if c.Base == "" {
			errs = append(errs, fmt.Errorf("%s: base is required", where))
		}
	}
	for _, kind := range singletonKinds {
		if kinds[kind] > 1 {
			errs = append(errs, fmt.Errorf("kind %q can appear only once", kind))
		}
	}
	return errors.Join(errs...)
}

// applyCollections writes the collections into the settings the existing code
// reads, so a collection is the single source and nothing has to look at both.
// writeModules is false when the collections were derived from Modules.
func applyCollections(cfg *Config, writeModules bool) {
	modules := []string{}
	cfg.LDAP.ServiceOUs = nil
	cfg.LDAP.HostOUs = nil
	for _, c := range cfg.App.Collections {
		module := kindModules[c.Kind]
		if !slices.Contains(modules, module) {
			modules = append(modules, module)
		}
		switch c.Kind {
		case KindPeople:
			cfg.LDAP.UserOU = c.Base
			cfg.App.UsersObjects = c.ObjectClasses
			cfg.App.UsersDefaultObjects = c.DefaultObjectClasses
		case KindGroups:
			cfg.LDAP.GroupOU = c.Base
			cfg.App.GroupsObjects = c.ObjectClasses
		case KindSudo:
			cfg.LDAP.SudoersOU = c.Base
		case KindNetgroups:
			cfg.LDAP.NetgroupOU = c.Base
		case KindPolicies:
			cfg.LDAP.PpolicyOU = c.Base
		case KindServices:
			cfg.LDAP.ServiceOUs = append(cfg.LDAP.ServiceOUs, c.Base)
		case KindHosts:
			cfg.LDAP.HostOUs = append(cfg.LDAP.HostOUs, c.Base)
		}
	}
	if writeModules {
		cfg.App.Modules = modules
	}
}

// Collection returns the collection with this key.
func (a *AppConfig) Collection(key string) (Collection, bool) {
	for _, c := range a.Collections {
		if c.Key == key {
			return c, true
		}
	}
	return Collection{}, false
}

// CollectionsOfKind returns the collections of one kind, in configured order.
func (a *AppConfig) CollectionsOfKind(kind CollectionKind) []Collection {
	var out []Collection
	for _, c := range a.Collections {
		if c.Kind == kind {
			out = append(out, c)
		}
	}
	return out
}
