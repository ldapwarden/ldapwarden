package ldap

import (
	"errors"
	"sort"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// DefaultPasswordMaxAgeDays is the age past which the report calls a password
// stale when the caller does not say otherwise. A year: long enough not to flag
// an organisation that follows NIST 800-63B (no forced rotation), short enough
// that a password nobody has touched since a departure stands out.
const DefaultPasswordMaxAgeDays = 365

// reportAccountLimit caps the accounts listed per finding. The report is a
// worklist, and counts stay exact past the cap.
const reportAccountLimit = 200

// FindingSeverity orders the report's findings, and the admin overview's.
type FindingSeverity string

const (
	SeverityCritical FindingSeverity = "critical"
	SeverityWarning  FindingSeverity = "warning"
	SeverityInfo     FindingSeverity = "info"
)

// ReportAccount is one account a finding lists.
type ReportAccount struct {
	DN  string `json:"dn"`
	UID string `json:"uid"`
	// Kind is "user" or "service": which page opens DN.
	Kind        string `json:"kind"`
	DisplayName string `json:"displayName,omitempty"`
	// Detail is what makes this account part of the finding: the scheme, the
	// date of the last change.
	Detail string `json:"detail,omitempty"`
}

// ReportFinding is one kind of problem and the accounts that have it.
type ReportFinding struct {
	Code     string          `json:"code"`
	Severity FindingSeverity `json:"severity"`
	Count    int             `json:"count"`
	Accounts []ReportAccount `json:"accounts"`
	// Truncated is set when Count exceeds the accounts listed.
	Truncated bool `json:"truncated"`
}

// SchemeCount is how many userPassword values use one scheme and algorithm.
type SchemeCount struct {
	Scheme    string       `json:"scheme"`
	Algorithm string       `json:"algorithm"`
	Strength  HashStrength `json:"strength"`
	Count     int          `json:"count"`
}

// PasswordReport is the state of the stored passwords across every account.
//
// What it cannot say is as important as what it does: the strength of a
// password is not knowable from its hash, so nothing here grades passwords —
// only how they are stored and how old they are.
type PasswordReport struct {
	GeneratedAt time.Time `json:"generatedAt"`
	// Accounts is how many entries were examined.
	Accounts int `json:"accounts"`
	// WithPassword is how many of them have a readable userPassword. Zero with
	// Accounts > 0 usually means the bind identity cannot read the attribute,
	// not that nobody has a password.
	WithPassword int             `json:"withPassword"`
	MaxAgeDays   int             `json:"maxAgeDays"`
	Schemes      []SchemeCount   `json:"schemes"`
	Findings     []ReportFinding `json:"findings"`
}

// Report finding codes. The UI owns the sentences; these are the contract.
const (
	FindingCleartext = "cleartext"
	// FindingPrefixDisabled: a "!"-prefixed hash, which slapd compares as
	// cleartext; see HashPrefixDisabled.
	FindingPrefixDisabled = "prefix_disabled"
	FindingWeakHash       = "weak_hash"
	FindingNTHash         = "nt_hash"
	FindingUnknownHash    = "unknown_hash"
	FindingStale          = "stale"
	FindingNoChangeDate   = "no_change_date"
	FindingMustChange     = "must_change"
	FindingGraceLogins    = "grace_logins"
	FindingNoPassword     = "no_password"
)

// passwordReportAttributes is everything the report reads, and no more: the
// values of userPassword are classified and dropped here.
var passwordReportAttributes = []string{
	"uid", "displayName", "cn", "userPassword", "sambaNTPassword", "sambaLMPassword",
	"pwdChangedTime", "pwdReset", "pwdGraceUseTime",
}

// passwordFacts is what the report needs from one account, so the tally can be
// tested without a directory.
type passwordFacts struct {
	DN          string
	UID         string
	Service     bool
	DisplayName string
	Hashes      []PasswordHash
	HasNTHash   bool
	ChangedAt   *time.Time
	MustChange  bool
	GraceLogins int
}

func entryToPasswordFacts(entry *ldap.Entry) passwordFacts {
	facts := passwordFacts{
		DN:          entry.DN,
		UID:         entry.GetAttributeValue("uid"),
		DisplayName: entry.GetAttributeValue("displayName"),
		Hashes:      ClassifyPasswordHashes(entry.GetAttributeValues("userPassword")),
		HasNTHash:   entry.GetAttributeValue("sambaNTPassword") != "" || entry.GetAttributeValue("sambaLMPassword") != "",
		MustChange:  parseLDAPBool(entry.GetAttributeValue("pwdReset")),
		GraceLogins: len(entry.GetAttributeValues("pwdGraceUseTime")),
	}
	if facts.DisplayName == "" {
		facts.DisplayName = entry.GetAttributeValue("cn")
	}
	if t, ok := parseGeneralizedTime(entry.GetAttributeValue("pwdChangedTime")); ok {
		facts.ChangedAt = &t
	}
	return facts
}

// PasswordReport examines every account: the people base, and every services
// collection, whose passwords are as much a way in.
func (c *Client) PasswordReport(now time.Time, maxAgeDays int) (*PasswordReport, error) {
	var accounts []passwordFacts
	err := c.scan(c.UserBaseDN(), userFilter, passwordReportAttributes, func(entry *ldap.Entry) {
		accounts = append(accounts, entryToPasswordFacts(entry))
	})
	if err != nil {
		return nil, err
	}
	for _, base := range c.ServiceBaseDNs() {
		err := c.scan(base, "(uid=*)", passwordReportAttributes, func(entry *ldap.Entry) {
			facts := entryToPasswordFacts(entry)
			facts.Service = true
			accounts = append(accounts, facts)
		})
		var missing *MissingBaseError
		if err != nil && !errors.As(err, &missing) {
			return nil, err
		}
	}
	return buildPasswordReport(accounts, now, maxAgeDays), nil
}

func buildPasswordReport(accounts []passwordFacts, now time.Time, maxAgeDays int) *PasswordReport {
	if maxAgeDays <= 0 {
		maxAgeDays = DefaultPasswordMaxAgeDays
	}
	report := &PasswordReport{
		GeneratedAt: now,
		Accounts:    len(accounts),
		MaxAgeDays:  maxAgeDays,
		Schemes:     []SchemeCount{},
		Findings:    []ReportFinding{},
	}

	findings := map[string]*ReportFinding{}
	add := func(code string, severity FindingSeverity, account passwordFacts, detail string) {
		f, ok := findings[code]
		if !ok {
			f = &ReportFinding{Code: code, Severity: severity, Accounts: []ReportAccount{}}
			findings[code] = f
		}
		f.Count++
		if len(f.Accounts) < reportAccountLimit {
			kind := "user"
			if account.Service {
				kind = "service"
			}
			f.Accounts = append(f.Accounts, ReportAccount{
				DN: account.DN, UID: account.UID, Kind: kind, DisplayName: account.DisplayName, Detail: detail,
			})
		} else {
			f.Truncated = true
		}
	}

	// Strength is part of the key: an SSHA value and a "!"-prefixed SSHA value
	// are the same scheme with different consequences.
	type schemeKey struct {
		scheme, algorithm string
		strength          HashStrength
	}
	schemes := map[schemeKey]*SchemeCount{}
	staleBefore := now.AddDate(0, 0, -maxAgeDays)

	// Sorted by uid so the lists read the same from one run to the next, whatever
	// order the directory returned.
	sort.Slice(accounts, func(i, j int) bool { return accounts[i].UID < accounts[j].UID })

	for _, a := range accounts {
		for _, h := range a.Hashes {
			key := schemeKey{h.Scheme, h.Algorithm, h.Strength}
			if schemes[key] == nil {
				schemes[key] = &SchemeCount{Scheme: h.Scheme, Algorithm: h.Algorithm, Strength: h.Strength}
			}
			schemes[key].Count++
		}

		if a.HasNTHash {
			add(FindingNTHash, SeverityWarning, a, "sambaNTPassword")
		}

		weakest, hasPassword := WeakestHash(a.Hashes)
		if !hasPassword {
			// No userPassword: the account cannot bind with one. Listed because an
			// account nobody can sign in to is often one nobody remembers.
			add(FindingNoPassword, SeverityInfo, a, "")
			continue
		}
		report.WithPassword++

		switch weakest.Strength {
		case HashCleartext:
			add(FindingCleartext, SeverityCritical, a, "")
		case HashPrefixDisabled:
			add(FindingPrefixDisabled, SeverityCritical, a, "!{"+weakest.Scheme+"}")
		case HashWeak:
			add(FindingWeakHash, SeverityWarning, a, weakest.Algorithm)
		case HashUnknown:
			add(FindingUnknownHash, SeverityInfo, a, "{"+weakest.Scheme+"}")
		}

		switch {
		case a.ChangedAt == nil:
			// pwdChangedTime is written by the ppolicy overlay on each change, so it
			// is missing for a password set before the overlay was loaded, or
			// imported with slapadd.
			add(FindingNoChangeDate, SeverityInfo, a, "")
		case a.ChangedAt.Before(staleBefore):
			add(FindingStale, SeverityWarning, a, a.ChangedAt.UTC().Format(time.RFC3339))
		}

		if a.MustChange {
			add(FindingMustChange, SeverityInfo, a, "")
		}
		if a.GraceLogins > 0 {
			add(FindingGraceLogins, SeverityWarning, a, "")
		}
	}

	for _, s := range schemes {
		report.Schemes = append(report.Schemes, *s)
	}
	sort.Slice(report.Schemes, func(i, j int) bool {
		a, b := report.Schemes[i], report.Schemes[j]
		if hashStrengthRank[a.Strength] != hashStrengthRank[b.Strength] {
			return hashStrengthRank[a.Strength] < hashStrengthRank[b.Strength]
		}
		return a.Count > b.Count
	})

	order := []string{
		FindingCleartext, FindingPrefixDisabled, FindingWeakHash, FindingNTHash, FindingGraceLogins, FindingStale,
		FindingUnknownHash, FindingMustChange, FindingNoChangeDate, FindingNoPassword,
	}
	for _, code := range order {
		if f, ok := findings[code]; ok {
			report.Findings = append(report.Findings, *f)
		}
	}
	return report
}
