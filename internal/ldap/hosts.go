package ldap

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"sort"
	"strings"

	"github.com/go-ldap/ldap/v3"
)

// A host is a machine: device + ipHost, named by cn. Its first cn is the RDN;
// further cn values are aliases, which is how nis.schema spells them.
//
// Hosts matter here because they are already named everywhere else, by bare
// string and with nothing tying the name to an entry: sudoHost, and the host
// slot of a netgroup triple. A host entry is what those names can be checked
// against, and what a host's page can gather back together.
//
// ipHostNumber has an equality rule and no substring rule, so — like
// nisNetgroupTriple — a substring filter over it is not evaluated and answers
// with nothing. Search is done in Go on the entries read.

// Host is one host entry.
type Host struct {
	DN            string   `json:"dn"`
	CN            string   `json:"cn"`
	Aliases       []string `json:"aliases,omitempty"`
	IPAddresses   []string `json:"ipHostNumber,omitempty"`
	Description   string   `json:"description,omitempty"`
	Location      string   `json:"l,omitempty"`
	ObjectClasses []string `json:"objectClasses"`
}

// Names are every name sudo or a netgroup could use for this host.
func (h Host) Names() []string {
	return append([]string{h.CN}, h.Aliases...)
}

// HostPage is one page of a hosts listing.
type HostPage struct {
	Items     []Host
	Total     int
	Truncated bool
}

var hostAttributes = []string{"cn", "ipHostNumber", "description", "l", "objectClass"}

func hostFilter(objectClasses []string) string {
	class := "device"
	if len(objectClasses) > 0 {
		class = objectClasses[0]
	}
	return fmt.Sprintf("(objectClass=%s)", ldap.EscapeFilter(class))
}

func entryToHost(e *ldap.Entry) Host {
	h := Host{
		DN:            e.DN,
		IPAddresses:   e.GetAttributeValues("ipHostNumber"),
		Description:   e.GetAttributeValue("description"),
		Location:      e.GetAttributeValue("l"),
		ObjectClasses: e.GetAttributeValues("objectClass"),
	}
	// The RDN value is the name; the other cn values are aliases. The RDN is
	// read from the DN rather than taken as the first value: the directory does
	// not promise value order.
	rdn := rdnValueOf(e.DN)
	for _, cn := range e.GetAttributeValues("cn") {
		if h.CN == "" && strings.EqualFold(cn, rdn) {
			h.CN = cn
			continue
		}
		h.Aliases = append(h.Aliases, cn)
	}
	if h.CN == "" {
		h.CN = rdn
	}
	return h
}

// rdnValueOf returns the value of a DN's first RDN, or "" when it does not parse.
func rdnValueOf(dn string) string {
	parsed, err := ldap.ParseDN(dn)
	if err != nil || len(parsed.RDNs) == 0 || len(parsed.RDNs[0].Attributes) == 0 {
		return ""
	}
	return parsed.RDNs[0].Attributes[0].Value
}

// SearchHostsPage lists the hosts under base, filtered in Go (see above).
func (c *Client) SearchHostsPage(base string, objectClasses []string, opts ListOptions) (*HostPage, error) {
	entries, truncated, err := c.SearchLimited(base, hostFilter(objectClasses), hostAttributes)
	if err != nil {
		return nil, err
	}
	term := strings.ToLower(strings.TrimSpace(opts.Search))
	items := make([]Host, 0, len(entries))
	for _, e := range entries {
		h := entryToHost(e)
		if term != "" && !hostMatches(h, term) {
			continue
		}
		items = append(items, h)
	}
	switch opts.Sort {
	case "description":
		sortBy(items, opts.Desc, func(a, b Host) bool { return foldLess(a.Description, b.Description) })
	case "l":
		sortBy(items, opts.Desc, func(a, b Host) bool { return foldLess(a.Location, b.Location) })
	default:
		sortBy(items, opts.Desc, func(a, b Host) bool { return foldLess(a.CN, b.CN) })
	}
	return &HostPage{Items: page(items, opts), Total: len(items), Truncated: truncated}, nil
}

func hostMatches(h Host, term string) bool {
	for _, v := range append(append(h.Names(), h.IPAddresses...), h.Description, h.Location) {
		if strings.Contains(strings.ToLower(v), term) {
			return true
		}
	}
	return false
}

// GetHost reads one host.
func (c *Client) GetHost(dn string) (*Host, error) {
	entry, err := c.GetEntry(dn, hostAttributes)
	if err != nil {
		return nil, err
	}
	h := entryToHost(entry)
	return &h, nil
}

// HostRequest is what the host form posts.
type HostRequest struct {
	CN          string   `json:"cn"`
	Aliases     []string `json:"aliases"`
	IPAddresses []string `json:"ipHostNumber"`
	Description string   `json:"description"`
	Location    string   `json:"l"`
}

// ErrInvalidHost is a host request the directory would refuse, or should.
var ErrInvalidHost = errors.New("invalid host")

// validateHost checks what the schema cannot: that addresses are addresses, and
// that ipHost entries have one (it is MUST there, and the error slapd returns
// for its absence says nothing about which attribute).
func validateHost(req HostRequest, objectClasses []string) error {
	var problems []string
	for _, ip := range req.IPAddresses {
		if net.ParseIP(strings.TrimSpace(ip)) == nil {
			problems = append(problems, fmt.Sprintf("%q is not an IP address", ip))
		}
	}
	if containsFold(objectClasses, "ipHost") && len(cleanValues(req.IPAddresses)) == 0 {
		problems = append(problems, "at least one IP address is required (ipHost)")
	}
	if len(problems) > 0 {
		return fmt.Errorf("%w: %s", ErrInvalidHost, strings.Join(problems, "; "))
	}
	return nil
}

func containsFold(list []string, value string) bool {
	return slices.ContainsFunc(list, func(v string) bool { return strings.EqualFold(v, value) })
}

// CreateHost adds a host under base.
func (c *Client) CreateHost(base string, objectClasses []string, req HostRequest) (*Host, error) {
	if len(objectClasses) == 0 {
		objectClasses = []string{"device", "ipHost"}
	}
	if err := validateHost(req, objectClasses); err != nil {
		return nil, err
	}
	dn := fmt.Sprintf("cn=%s,%s", ldap.EscapeDN(req.CN), base)
	add := ldap.NewAddRequest(dn, nil)
	add.Attribute("objectClass", objectClasses)
	add.Attribute("cn", hostNames(req.CN, req.Aliases))
	if ips := cleanValues(req.IPAddresses); len(ips) > 0 {
		add.Attribute("ipHostNumber", ips)
	}
	if req.Description != "" {
		add.Attribute("description", []string{req.Description})
	}
	if req.Location != "" {
		add.Attribute("l", []string{req.Location})
	}
	if err := c.Add(add); err != nil {
		return nil, err
	}
	return c.GetHost(dn)
}

// UpdateHost replaces a host's aliases, addresses, description and location.
// The name itself is the RDN and is not changed here: sudoHost and netgroup
// triples name it by string, and nothing would follow a rename.
func (c *Client) UpdateHost(dn string, req HostRequest) (*Host, error) {
	current, err := c.GetHost(dn)
	if err != nil {
		return nil, err
	}
	if err := validateHost(req, current.ObjectClasses); err != nil {
		return nil, err
	}
	mod := ldap.NewModifyRequest(dn, nil)
	mod.Replace("cn", hostNames(current.CN, req.Aliases))
	mod.Replace("ipHostNumber", cleanValues(req.IPAddresses))
	mod.Replace("description", clearing(req.Description))
	mod.Replace("l", clearing(req.Location))
	if err := c.Modify(mod); err != nil {
		return nil, err
	}
	return c.GetHost(dn)
}

func hostNames(cn string, aliases []string) []string {
	names := []string{cn}
	for _, a := range cleanValues(aliases) {
		if !containsFold(names, a) {
			names = append(names, a)
		}
	}
	return names
}

// HostSudoGrant is a sudo role that applies on a host, and why.
type HostSudoGrant struct {
	DN string `json:"dn"`
	CN string `json:"cn"`
	// Via holds the sudoHost values that matched: one of the host's names, ALL,
	// or a +netgroup reaching it.
	Via []string `json:"via"`
}

// HostUsage is where a host is named.
type HostUsage struct {
	Netgroups []NetgroupMembership `json:"netgroups"`
	SudoRoles []HostSudoGrant      `json:"sudoRoles"`
}

// HostUsage gathers the netgroups that contain the host, directly or through
// nesting, and the sudo roles that apply on it. withNetgroups and withSudo say
// which collections this deployment has.
func (c *Client) HostUsage(host Host, withNetgroups, withSudo bool) (*HostUsage, error) {
	usage := &HostUsage{Netgroups: []NetgroupMembership{}, SudoRoles: []HostSudoGrant{}}
	names := host.Names()

	if withNetgroups {
		memberships, err := c.newNetgroupResolver().membershipsForHost(names)
		if err != nil {
			return nil, err
		}
		usage.Netgroups = memberships
	}

	if withSudo {
		// The values sudo would match here, as written ("ALL", the names, the
		// netgroups), and the same lower-cased for comparing what comes back:
		// host names compare case-insensitively.
		values := []string{"ALL"}
		values = append(values, names...)
		for _, m := range usage.Netgroups {
			values = append(values, "+"+m.CN)
		}
		matching := map[string]bool{}
		parts := []string{}
		for _, v := range values {
			if v == "" || matching[strings.ToLower(v)] {
				continue
			}
			matching[strings.ToLower(v)] = true
			parts = append(parts, fmt.Sprintf("(sudoHost=%s)", ldap.EscapeFilter(v)))
		}
		filter := fmt.Sprintf("(&(objectClass=sudoRole)(|%s))", strings.Join(parts, ""))
		entries, err := c.Search(c.SudoBaseDN(), filter, []string{"cn", "sudoHost"})
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			grant := HostSudoGrant{DN: e.DN, CN: e.GetAttributeValue("cn"), Via: []string{}}
			for _, v := range e.GetAttributeValues("sudoHost") {
				if matching[strings.ToLower(v)] {
					grant.Via = append(grant.Via, v)
				}
			}
			usage.SudoRoles = append(usage.SudoRoles, grant)
		}
		sort.Slice(usage.SudoRoles, func(i, j int) bool { return foldLess(usage.SudoRoles[i].CN, usage.SudoRoles[j].CN) })
	}
	return usage, nil
}

// DeleteHost removes a host and reports the references to its names it leaves
// behind. They are reported, not removed: unlike a uid, a host name in sudoHost
// may designate a machine that exists outside the directory, and only the
// operator knows which.
func (c *Client) DeleteHost(dn string, withNetgroups, withSudo bool) ([]string, error) {
	host, err := c.GetHost(dn)
	if err != nil {
		return nil, err
	}
	usage, usageErr := c.HostUsage(*host, withNetgroups, withSudo)
	if err := c.Delete(dn); err != nil {
		return nil, err
	}
	warnings := []string{}
	if usageErr != nil {
		return append(warnings, fmt.Sprintf("could not check what still names %q: %v", host.CN, usageErr)), nil
	}
	for _, m := range usage.Netgroups {
		if m.Direct {
			warnings = append(warnings, fmt.Sprintf("netgroup %q still names %q in its triples", m.CN, host.CN))
		}
	}
	for _, role := range usage.SudoRoles {
		for _, v := range role.Via {
			if v != "ALL" && !strings.HasPrefix(v, "+") {
				warnings = append(warnings, fmt.Sprintf("sudo role %q still names %q in sudoHost", role.CN, v))
			}
		}
	}
	return warnings, nil
}
