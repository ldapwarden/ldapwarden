package ldap

import (
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// The directory hygiene report finds the references the directory itself does
// not keep consistent: everything that names an account, a group or a netgroup
// by string or by number, and the numbers nothing keeps unique. Each is a
// failure mode the app works around on every write (see the "Directory
// Semantics" notes in CLAUDE.md); this finds the ones that got in anyway —
// written by another tool, by ldapmodify, or before the app checked.
//
// It also names the entries carrying object classes no page here can edit.

// Hygiene finding codes. The UI owns the sentences.
const (
	HygieneDuplicateUIDNumber   = "duplicate_uid_number"
	HygieneDuplicateGIDNumber   = "duplicate_gid_number"
	HygieneDanglingMemberUID    = "dangling_member_uid"
	HygieneDanglingSudoUser     = "dangling_sudo_user"
	HygieneDanglingSudoGroup    = "dangling_sudo_group"
	HygieneDanglingSudoNetgroup = "dangling_sudo_netgroup"
	HygieneNetgroupWrongSide    = "netgroup_wrong_side"
	HygieneDanglingNestedNG     = "dangling_netgroup_member"
	HygieneMissingPrimaryGroup  = "missing_primary_group"
	HygieneDuplicateUID         = "duplicate_uid"
	HygieneDanglingSudoHost     = "dangling_sudo_host"
	HygieneDanglingTripleHost   = "dangling_triple_host"
	// HygieneHiddenClass: a class the app has a tab for, which this deployment's
	// configuration does not show.
	HygieneHiddenClass = "hidden_object_class"
	// HygieneUnsupportedClass: a class the app has no form for at all.
	HygieneUnsupportedClass = "unsupported_object_class"
)

// The classes whose attributes the user and group pages can edit, each behind a
// tab the configuration turns on. They mirror the tabs of
// web/src/routes/users/$dn.tsx and web/src/routes/groups/$dn.tsx.
var (
	editableUserClasses  = []string{"inetOrgPerson", "posixAccount", "ldapPublicKey", "shadowAccount", "sambaSamAccount"}
	editableGroupClasses = []string{"posixGroup", "sambaGroupMapping"}
)

// impliedClasses hold nothing of their own to edit: the superiors of
// inetOrgPerson, which some tools write out, and the classes whose only
// attributes are the uid and the password, always reachable.
var impliedClasses = []string{"top", "person", "organizationalPerson", "uidObject", "simpleSecurityObject"}

// uneditableClasses splits the classes of an entry that no page shows into
// those the configuration hides and those the app does not know.
func uneditableClasses(classes, editable, enabled []string) (hidden, unsupported []string) {
	for _, class := range classes {
		switch {
		case containsFold(impliedClasses, class):
		case !containsFold(editable, class):
			unsupported = append(unsupported, class)
		case !containsFold(enabled, class):
			hidden = append(hidden, class)
		}
	}
	sort.Strings(hidden)
	sort.Strings(unsupported)
	return hidden, unsupported
}

// HygieneOptions says which collections exist in this deployment.
type HygieneOptions struct {
	Sudo      bool
	Netgroups bool
	// Hosts is set when the deployment manages hosts: only then is a host name
	// that matches no entry worth reporting.
	Hosts bool
	// UserClasses and GroupClasses are the configured object classes, which
	// decide the tabs the user and group pages show.
	UserClasses  []string
	GroupClasses []string
}

// HygieneItem is one occurrence of a finding: the entry to open and the value
// at fault.
type HygieneItem struct {
	DN     string `json:"dn"`
	Name   string `json:"name"`
	Kind   string `json:"kind"` // "user", "service", "group", "sudorole", "netgroup" or "host": which page opens DN
	Detail string `json:"detail"`
}

// HygieneFinding groups the occurrences of one problem.
type HygieneFinding struct {
	Code      string          `json:"code"`
	Severity  FindingSeverity `json:"severity"`
	Count     int             `json:"count"`
	Items     []HygieneItem   `json:"items"`
	Truncated bool            `json:"truncated"`
}

// HygieneScanned counts what was read, so an empty report can be told apart
// from an empty directory.
type HygieneScanned struct {
	Users     int `json:"users"`
	Services  int `json:"services"`
	Groups    int `json:"groups"`
	SudoRoles int `json:"sudoRoles"`
	Netgroups int `json:"netgroups"`
	Hosts     int `json:"hosts"`
}

// HygieneReport is the result of one scan.
type HygieneReport struct {
	GeneratedAt time.Time        `json:"generatedAt"`
	Scanned     HygieneScanned   `json:"scanned"`
	Findings    []HygieneFinding `json:"findings"`
	// Skipped names the collections that could not be read and why. The checks
	// that need them are left out rather than reported clean.
	Skipped []string `json:"skipped"`
}

type hygieneUser struct {
	DN, UID              string
	UIDNumber, GIDNumber int
	IsPosix              bool
	// Service marks a service account: it holds a uid like a person, and that
	// is all the checks need to know.
	Service bool
	// Classes is left empty for a service account: its page does not depend on
	// the configured classes.
	Classes []string
}

type hygieneGroup struct {
	DN, CN     string
	GIDNumber  int
	HasGID     bool
	MemberUIDs []string
	Classes    []string
}

type hygieneSudoRole struct {
	DN, CN      string
	Users, Host []string
}

type hygieneNetgroup struct {
	DN, CN  string
	Members []string
	Kind    NetgroupKind
	// TripleHosts are the host slots of its triples that name a host (not empty,
	// not "-").
	TripleHosts []string
}

type hygieneInput struct {
	users     []hygieneUser
	groups    []hygieneGroup
	sudoRoles []hygieneSudoRole
	netgroups []hygieneNetgroup
	// hostNames are every cn of every host entry, lower-cased.
	hostNames map[string]bool
	hostCount int
	opts      HygieneOptions
}

// DirectoryHygiene scans users, groups, and — when the deployment has them —
// sudo roles and netgroups, and cross-checks every reference between them.
func (c *Client) DirectoryHygiene(now time.Time, opts HygieneOptions) (*HygieneReport, error) {
	in := hygieneInput{opts: opts}
	var skipped []string

	err := c.scan(c.UserBaseDN(), "(|(objectClass=inetOrgPerson)(objectClass=posixAccount))",
		[]string{"uid", "uidNumber", "gidNumber", "objectClass"}, func(e *ldap.Entry) {
			uidNumber, uerr := strconv.Atoi(e.GetAttributeValue("uidNumber"))
			gidNumber, _ := strconv.Atoi(e.GetAttributeValue("gidNumber"))
			in.users = append(in.users, hygieneUser{
				DN: e.DN, UID: e.GetAttributeValue("uid"),
				UIDNumber: uidNumber, GIDNumber: gidNumber, IsPosix: uerr == nil,
				Classes: e.GetAttributeValues("objectClass"),
			})
		})
	if err != nil {
		return nil, fmt.Errorf("read users: %w", err)
	}

	for _, base := range c.ServiceBaseDNs() {
		err := c.scan(base, "(uid=*)", []string{"uid"}, func(e *ldap.Entry) {
			in.users = append(in.users, hygieneUser{DN: e.DN, UID: e.GetAttributeValue("uid"), Service: true})
		})
		if err != nil {
			skipped = append(skipped, fmt.Sprintf("services (%s): %v", base, err))
		}
	}

	err = c.scan(c.GroupBaseDN(), "(objectClass=posixGroup)", []string{"cn", "gidNumber", "memberUid", "objectClass"},
		func(e *ldap.Entry) {
			gid, gerr := strconv.Atoi(e.GetAttributeValue("gidNumber"))
			in.groups = append(in.groups, hygieneGroup{
				DN: e.DN, CN: e.GetAttributeValue("cn"), GIDNumber: gid, HasGID: gerr == nil,
				MemberUIDs: e.GetAttributeValues("memberUid"),
				Classes:    e.GetAttributeValues("objectClass"),
			})
		})
	if err != nil {
		return nil, fmt.Errorf("read groups: %w", err)
	}

	// Optional collections: a deployment whose sudoers or netgroup OU is missing
	// still gets the user and group checks, with a note instead of a 500.
	optional := func(name string, run func() error) bool {
		if err := run(); err != nil {
			var missing *MissingBaseError
			if errors.As(err, &missing) {
				skipped = append(skipped, fmt.Sprintf("%s: %s", name, missing.Error()))
				return false
			}
			skipped = append(skipped, fmt.Sprintf("%s: %v", name, err))
			return false
		}
		return true
	}

	if opts.Netgroups {
		ok := optional("netgroups", func() error {
			return c.scan(c.NetgroupBaseDN(), "(objectClass=nisNetgroup)", defaultNetgroupAttributes,
				func(e *ldap.Entry) {
					ng := entryToNetgroup(e)
					item := hygieneNetgroup{DN: ng.DN, CN: ng.CN, Members: ng.Members, Kind: ng.Kind()}
					for _, t := range ng.Triples {
						if t.Host != "" && t.Host != NetgroupWildcard {
							item.TripleHosts = append(item.TripleHosts, t.Host)
						}
					}
					in.netgroups = append(in.netgroups, item)
				})
		})
		// Without the netgroup list, every "+name" would read as dangling.
		in.opts.Netgroups = ok
	}
	if opts.Sudo {
		ok := optional("sudo roles", func() error {
			return c.scan(c.SudoBaseDN(), "(objectClass=sudoRole)", []string{"cn", "sudoUser", "sudoHost"},
				func(e *ldap.Entry) {
					in.sudoRoles = append(in.sudoRoles, hygieneSudoRole{
						DN: e.DN, CN: e.GetAttributeValue("cn"),
						Users: e.GetAttributeValues("sudoUser"), Host: e.GetAttributeValues("sudoHost"),
					})
				})
		})
		in.opts.Sudo = ok
	}

	if opts.Hosts {
		in.hostNames = map[string]bool{}
		read := 0
		for _, base := range c.HostBaseDNs() {
			err := c.scan(base, "(cn=*)", []string{"cn"}, func(e *ldap.Entry) {
				in.hostCount++
				for _, cn := range e.GetAttributeValues("cn") {
					in.hostNames[strings.ToLower(cn)] = true
				}
			})
			if err != nil {
				skipped = append(skipped, fmt.Sprintf("hosts (%s): %v", base, err))
				continue
			}
			read++
		}
		// Without a host list, every host name would read as unknown.
		in.opts.Hosts = read > 0
	}

	report := buildHygieneReport(in, now)
	report.Skipped = append(report.Skipped, skipped...)
	return report, nil
}

func buildHygieneReport(in hygieneInput, now time.Time) *HygieneReport {
	report := &HygieneReport{
		GeneratedAt: now,
		Scanned: HygieneScanned{
			Groups: len(in.groups), SudoRoles: len(in.sudoRoles),
			Netgroups: len(in.netgroups), Hosts: in.hostCount,
		},
		Findings: []HygieneFinding{},
		Skipped:  []string{},
	}

	findings := map[string]*HygieneFinding{}
	add := func(code string, severity FindingSeverity, item HygieneItem) {
		f, ok := findings[code]
		if !ok {
			f = &HygieneFinding{Code: code, Severity: severity, Items: []HygieneItem{}}
			findings[code] = f
		}
		f.Count++
		if len(f.Items) < reportAccountLimit {
			f.Items = append(f.Items, item)
		} else {
			f.Truncated = true
		}
	}

	// Names are compared case-insensitively: uid and cn match with caseIgnore,
	// and so do NSS lookups on most systems. A false "dangling" for a reference
	// that differs only by case would send someone to delete a working grant.
	usersByUID := map[string]bool{}
	byUID := map[string][]hygieneUser{}
	for _, u := range in.users {
		if u.Service {
			report.Scanned.Services++
		} else {
			report.Scanned.Users++
		}
		if u.UID != "" {
			usersByUID[strings.ToLower(u.UID)] = true
			byUID[strings.ToLower(u.UID)] = append(byUID[strings.ToLower(u.UID)], u)
		}
	}

	// One uid on two entries — a person and a service, say. The app refuses to
	// create one now; these predate that, or came from elsewhere. To NSS, sudo
	// and memberUid they are one name, and whichever is found first wins.
	uids := make([]string, 0, len(byUID))
	for uid := range byUID {
		uids = append(uids, uid)
	}
	sort.Strings(uids)
	for _, uid := range uids {
		holders := byUID[uid]
		if len(holders) < 2 {
			continue
		}
		for _, u := range holders {
			add(HygieneDuplicateUID, SeverityCritical, HygieneItem{
				DN: u.DN, Name: u.UID, Kind: accountKind(u),
				Detail: "uid also held by " + otherNames(holders, u.DN, func(h hygieneUser) (string, string) { return h.DN, h.DN }),
			})
		}
	}
	groupsByCN := map[string]bool{}
	groupsByGID := map[int]bool{}
	for _, g := range in.groups {
		groupsByCN[strings.ToLower(g.CN)] = true
		if g.HasGID {
			groupsByGID[g.GIDNumber] = true
		}
	}
	netgroupsByCN := map[string]hygieneNetgroup{}
	for _, n := range in.netgroups {
		netgroupsByCN[strings.ToLower(n.CN)] = n
	}

	// Duplicate numbers: to the kernel, two accounts with one uidNumber are one
	// user — same files, same processes.
	byUIDNumber := map[int][]hygieneUser{}
	for _, u := range in.users {
		if u.IsPosix {
			byUIDNumber[u.UIDNumber] = append(byUIDNumber[u.UIDNumber], u)
		}
	}
	for _, number := range sortedInts(byUIDNumber) {
		holders := byUIDNumber[number]
		if len(holders) < 2 {
			continue
		}
		for _, u := range holders {
			add(HygieneDuplicateUIDNumber, SeverityCritical, HygieneItem{
				DN: u.DN, Name: u.UID, Kind: "user",
				Detail: fmt.Sprintf("uidNumber %d, also held by %s", number, otherNames(holders, u.DN, func(h hygieneUser) (string, string) { return h.DN, h.UID })),
			})
		}
	}
	byGIDNumber := map[int][]hygieneGroup{}
	for _, g := range in.groups {
		if g.HasGID {
			byGIDNumber[g.GIDNumber] = append(byGIDNumber[g.GIDNumber], g)
		}
	}
	for _, number := range sortedInts(byGIDNumber) {
		holders := byGIDNumber[number]
		if len(holders) < 2 {
			continue
		}
		for _, g := range holders {
			add(HygieneDuplicateGIDNumber, SeverityWarning, HygieneItem{
				DN: g.DN, Name: g.CN, Kind: "group",
				Detail: fmt.Sprintf("gidNumber %d, also held by %s", number, otherNames(holders, g.DN, func(h hygieneGroup) (string, string) { return h.DN, h.CN })),
			})
		}
	}

	// memberUid holds a username, not a DN: whoever is next created with that
	// name is a member.
	for _, g := range sortedBy(in.groups, func(g hygieneGroup) string { return g.CN }) {
		for _, uid := range g.MemberUIDs {
			if !usersByUID[strings.ToLower(uid)] {
				add(HygieneDanglingMemberUID, SeverityWarning, HygieneItem{
					DN: g.DN, Name: g.CN, Kind: "group", Detail: "memberUid " + uid,
				})
			}
		}
	}

	for _, u := range sortedBy(in.users, func(u hygieneUser) string { return u.UID }) {
		if u.IsPosix && u.GIDNumber != 0 && !groupsByGID[u.GIDNumber] {
			add(HygieneMissingPrimaryGroup, SeverityInfo, HygieneItem{
				DN: u.DN, Name: u.UID, Kind: "user", Detail: fmt.Sprintf("gidNumber %d", u.GIDNumber),
			})
		}
	}

	if in.opts.Netgroups {
		for _, n := range sortedBy(in.netgroups, func(n hygieneNetgroup) string { return n.CN }) {
			for _, member := range n.Members {
				if _, ok := netgroupsByCN[strings.ToLower(member)]; !ok {
					add(HygieneDanglingNestedNG, SeverityWarning, HygieneItem{
						DN: n.DN, Name: n.CN, Kind: "netgroup", Detail: "memberNisNetgroup " + member,
					})
				}
			}
		}
	}

	if in.opts.Sudo {
		checkNetgroup := func(role hygieneSudoRole, attr, name string, wrongKind NetgroupKind) {
			if !in.opts.Netgroups {
				return
			}
			ng, ok := netgroupsByCN[strings.ToLower(name)]
			if !ok {
				add(HygieneDanglingSudoNetgroup, SeverityWarning, HygieneItem{
					DN: role.DN, Name: role.CN, Kind: "sudorole", Detail: fmt.Sprintf("%s +%s", attr, name),
				})
				return
			}
			if ng.Kind == wrongKind {
				add(HygieneNetgroupWrongSide, SeverityWarning, HygieneItem{
					DN: role.DN, Name: role.CN, Kind: "sudorole",
					Detail: fmt.Sprintf("%s +%s is a netgroup of %s", attr, name, wrongKind),
				})
			}
		}

		for _, role := range sortedBy(in.sudoRoles, func(r hygieneSudoRole) string { return r.CN }) {
			for _, raw := range role.Users {
				value := strings.TrimPrefix(strings.TrimSpace(raw), "!")
				switch {
				case value == "" || value == "ALL":
				case strings.HasPrefix(value, "#"), strings.HasPrefix(value, "%#"), strings.HasPrefix(value, "%:"):
					// A uid or gid number, or a non-Unix group: nothing in the directory
					// to check them against.
				case strings.HasPrefix(value, "%"):
					if !groupsByCN[strings.ToLower(value[1:])] {
						add(HygieneDanglingSudoGroup, SeverityWarning, HygieneItem{
							DN: role.DN, Name: role.CN, Kind: "sudorole", Detail: "sudoUser " + raw,
						})
					}
				case strings.HasPrefix(value, "+"):
					checkNetgroup(role, "sudoUser", value[1:], NetgroupKindHosts)
				default:
					if !usersByUID[strings.ToLower(value)] {
						add(HygieneDanglingSudoUser, SeverityWarning, HygieneItem{
							DN: role.DN, Name: role.CN, Kind: "sudorole", Detail: "sudoUser " + raw,
						})
					}
				}
			}
			for _, raw := range role.Host {
				value := strings.TrimPrefix(strings.TrimSpace(raw), "!")
				if strings.HasPrefix(value, "+") {
					checkNetgroup(role, "sudoHost", value[1:], NetgroupKindUsers)
				}
			}
		}
	}

	if in.opts.Hosts {
		unknownHost := func(name string) bool {
			return !in.hostNames[strings.ToLower(name)] && !looksLikeAddressOrPattern(name)
		}
		if in.opts.Sudo {
			for _, role := range sortedBy(in.sudoRoles, func(r hygieneSudoRole) string { return r.CN }) {
				for _, raw := range role.Host {
					value := strings.TrimPrefix(strings.TrimSpace(raw), "!")
					if value == "" || value == "ALL" || strings.HasPrefix(value, "+") {
						continue
					}
					if unknownHost(value) {
						add(HygieneDanglingSudoHost, SeverityInfo, HygieneItem{
							DN: role.DN, Name: role.CN, Kind: "sudorole", Detail: "sudoHost " + raw,
						})
					}
				}
			}
		}
		if in.opts.Netgroups {
			for _, n := range sortedBy(in.netgroups, func(n hygieneNetgroup) string { return n.CN }) {
				for _, host := range n.TripleHosts {
					if unknownHost(host) {
						add(HygieneDanglingTripleHost, SeverityInfo, HygieneItem{
							DN: n.DN, Name: n.CN, Kind: "netgroup", Detail: "triple host " + host,
						})
					}
				}
			}
		}
	}

	// Classes no page shows: their attributes are there, may be acted on by
	// something else, and cannot be seen or changed from here.
	addClasses := func(dn, name, kind string, classes, editable, enabled []string) {
		hidden, unsupported := uneditableClasses(classes, editable, enabled)
		if len(hidden) > 0 {
			add(HygieneHiddenClass, SeverityInfo, HygieneItem{
				DN: dn, Name: name, Kind: kind, Detail: "objectClass " + strings.Join(hidden, ", "),
			})
		}
		if len(unsupported) > 0 {
			add(HygieneUnsupportedClass, SeverityInfo, HygieneItem{
				DN: dn, Name: name, Kind: kind, Detail: "objectClass " + strings.Join(unsupported, ", "),
			})
		}
	}
	for _, u := range sortedBy(in.users, func(u hygieneUser) string { return u.UID }) {
		addClasses(u.DN, u.UID, accountKind(u), u.Classes, editableUserClasses, in.opts.UserClasses)
	}
	for _, g := range sortedBy(in.groups, func(g hygieneGroup) string { return g.CN }) {
		addClasses(g.DN, g.CN, "group", g.Classes, editableGroupClasses, in.opts.GroupClasses)
	}

	order := []string{
		HygieneDuplicateUID, HygieneDuplicateUIDNumber, HygieneDanglingSudoUser, HygieneDanglingMemberUID,
		HygieneDanglingSudoGroup, HygieneDanglingSudoNetgroup, HygieneNetgroupWrongSide,
		HygieneDanglingNestedNG, HygieneDuplicateGIDNumber, HygieneMissingPrimaryGroup,
		HygieneDanglingSudoHost, HygieneDanglingTripleHost,
		HygieneHiddenClass, HygieneUnsupportedClass,
	}
	for _, code := range order {
		if f, ok := findings[code]; ok {
			report.Findings = append(report.Findings, *f)
		}
	}
	return report
}

func accountKind(u hygieneUser) string {
	if u.Service {
		return "service"
	}
	return "user"
}

// looksLikeAddressOrPattern reports a sudoHost or triple value that is not a
// host name at all: an IP address, a network (192.0.2.0/24), or a shell
// wildcard sudo expands itself. Those are never in the host list, and are not
// dangling for it.
func looksLikeAddressOrPattern(value string) bool {
	if strings.ContainsAny(value, "*?[/") {
		return true
	}
	return net.ParseIP(value) != nil
}

func sortedInts[V any](m map[int]V) []int {
	keys := make([]int, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Ints(keys)
	return keys
}

func sortedBy[T any](items []T, key func(T) string) []T {
	out := append([]T(nil), items...)
	sort.SliceStable(out, func(i, j int) bool { return key(out[i]) < key(out[j]) })
	return out
}

func otherNames[T any](holders []T, self string, id func(T) (string, string)) string {
	var names []string
	for _, h := range holders {
		dn, name := id(h)
		if dn != self {
			names = append(names, name)
		}
	}
	return strings.Join(names, ", ")
}
