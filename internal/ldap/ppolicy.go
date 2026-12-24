package ldap

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/go-ldap/ldap/v3"
)

// PasswordPolicy represents an LDAP password policy (pwdPolicy objectClass)
type PasswordPolicy struct {
	DN                      string `json:"dn"`
	CN                      string `json:"cn"`
	Description             string `json:"description,omitempty"`
	PwdAttribute            string `json:"pwdAttribute,omitempty"`
	PwdMinAge               int    `json:"pwdMinAge,omitempty"`
	PwdMaxAge               int    `json:"pwdMaxAge,omitempty"`
	PwdInHistory            int    `json:"pwdInHistory,omitempty"`
	PwdCheckQuality         int    `json:"pwdCheckQuality,omitempty"`
	PwdMinLength            int    `json:"pwdMinLength,omitempty"`
	PwdExpireWarning        int    `json:"pwdExpireWarning,omitempty"`
	PwdGraceAuthNLimit      int    `json:"pwdGraceAuthNLimit,omitempty"`
	PwdLockout              bool   `json:"pwdLockout"`
	PwdLockoutDuration      int    `json:"pwdLockoutDuration,omitempty"`
	PwdMaxFailure           int    `json:"pwdMaxFailure,omitempty"`
	PwdFailureCountInterval int    `json:"pwdFailureCountInterval,omitempty"`
	PwdMustChange           bool   `json:"pwdMustChange"`
	PwdAllowUserChange      bool   `json:"pwdAllowUserChange"`
	PwdSafeModify           bool   `json:"pwdSafeModify"`
	PwdCheckModule          string `json:"pwdCheckModule,omitempty"`
}

// CreatePasswordPolicyRequest is used for creating new password policies
type CreatePasswordPolicyRequest struct {
	CN                      string `json:"cn"`
	Description             string `json:"description,omitempty"`
	PwdAttribute            string `json:"pwdAttribute"`
	PwdMinAge               int    `json:"pwdMinAge,omitempty"`
	PwdMaxAge               int    `json:"pwdMaxAge,omitempty"`
	PwdInHistory            int    `json:"pwdInHistory,omitempty"`
	PwdCheckQuality         int    `json:"pwdCheckQuality,omitempty"`
	PwdMinLength            int    `json:"pwdMinLength,omitempty"`
	PwdExpireWarning        int    `json:"pwdExpireWarning,omitempty"`
	PwdGraceAuthNLimit      int    `json:"pwdGraceAuthNLimit,omitempty"`
	PwdLockout              bool   `json:"pwdLockout"`
	PwdLockoutDuration      int    `json:"pwdLockoutDuration,omitempty"`
	PwdMaxFailure           int    `json:"pwdMaxFailure,omitempty"`
	PwdFailureCountInterval int    `json:"pwdFailureCountInterval,omitempty"`
	PwdMustChange           bool   `json:"pwdMustChange"`
	PwdAllowUserChange      bool   `json:"pwdAllowUserChange"`
	PwdSafeModify           bool   `json:"pwdSafeModify"`
	PwdCheckModule          string `json:"pwdCheckModule,omitempty"`
}

// UpdatePasswordPolicyRequest is used for updating password policies
type UpdatePasswordPolicyRequest struct {
	Description             *string `json:"description,omitempty"`
	PwdAttribute            *string `json:"pwdAttribute,omitempty"`
	PwdMinAge               *int    `json:"pwdMinAge,omitempty"`
	PwdMaxAge               *int    `json:"pwdMaxAge,omitempty"`
	PwdInHistory            *int    `json:"pwdInHistory,omitempty"`
	PwdCheckQuality         *int    `json:"pwdCheckQuality,omitempty"`
	PwdMinLength            *int    `json:"pwdMinLength,omitempty"`
	PwdExpireWarning        *int    `json:"pwdExpireWarning,omitempty"`
	PwdGraceAuthNLimit      *int    `json:"pwdGraceAuthNLimit,omitempty"`
	PwdLockout              *bool   `json:"pwdLockout,omitempty"`
	PwdLockoutDuration      *int    `json:"pwdLockoutDuration,omitempty"`
	PwdMaxFailure           *int    `json:"pwdMaxFailure,omitempty"`
	PwdFailureCountInterval *int    `json:"pwdFailureCountInterval,omitempty"`
	PwdMustChange           *bool   `json:"pwdMustChange,omitempty"`
	PwdAllowUserChange      *bool   `json:"pwdAllowUserChange,omitempty"`
	PwdSafeModify           *bool   `json:"pwdSafeModify,omitempty"`
	PwdCheckModule          *string `json:"pwdCheckModule,omitempty"`
}

var defaultPolicyAttributes = []string{
	"dn", "cn", "description",
	"pwdAttribute", "pwdMinAge", "pwdMaxAge", "pwdInHistory",
	"pwdCheckQuality", "pwdMinLength", "pwdExpireWarning",
	"pwdGraceAuthNLimit", "pwdLockout", "pwdLockoutDuration",
	"pwdMaxFailure", "pwdFailureCountInterval", "pwdMustChange",
	"pwdAllowUserChange", "pwdSafeModify", "pwdCheckModule",
}

func (c *Client) PpolicyBaseDN() string {
	return fmt.Sprintf("%s,%s", c.config.PpolicyOU, c.config.BaseDN)
}

// ListPasswordPolicies returns all password policies
func (c *Client) ListPasswordPolicies() ([]PasswordPolicy, error) {
	entries, err := c.Search(c.PpolicyBaseDN(), "(objectClass=pwdPolicy)", defaultPolicyAttributes)
	if err != nil {
		return nil, err
	}

	policies := make([]PasswordPolicy, 0, len(entries))
	for _, entry := range entries {
		policies = append(policies, entryToPasswordPolicy(entry))
	}

	return policies, nil
}

// PasswordPolicyPage is one page of a policy listing.
type PasswordPolicyPage struct {
	Items     []PasswordPolicy
	Total     int
	Truncated bool
}

// SearchPasswordPoliciesPage lists policies matching an optional substring
// search (cn, description), sorted and sliced to one page. Like sudo roles the
// whole object is kept — policies are small, and the value here is a correct
// total rather than a smaller payload.
func (c *Client) SearchPasswordPoliciesPage(opts ListOptions) (*PasswordPolicyPage, error) {
	filter := andFilter("(objectClass=pwdPolicy)", substringFilter(opts.Search, "cn", "description"))
	entries, truncated, err := c.SearchLimited(c.PpolicyBaseDN(), filter, defaultPolicyAttributes)
	if err != nil {
		return nil, err
	}

	policies := make([]PasswordPolicy, 0, len(entries))
	for _, entry := range entries {
		policies = append(policies, entryToPasswordPolicy(entry))
	}

	switch opts.Sort {
	case "pwdMaxAge":
		sortBy(policies, opts.Desc, func(a, b PasswordPolicy) bool { return a.PwdMaxAge < b.PwdMaxAge })
	case "pwdMinLength":
		sortBy(policies, opts.Desc, func(a, b PasswordPolicy) bool { return a.PwdMinLength < b.PwdMinLength })
	default:
		sortBy(policies, opts.Desc, func(a, b PasswordPolicy) bool { return foldLess(a.CN, b.CN) })
	}

	return &PasswordPolicyPage{
		Items:     page(policies, opts),
		Total:     len(policies),
		Truncated: truncated,
	}, nil
}

// GetPasswordPolicy returns a password policy by DN
func (c *Client) GetPasswordPolicy(dn string) (*PasswordPolicy, error) {
	entry, err := c.GetEntry(dn, defaultPolicyAttributes)
	if err != nil {
		return nil, err
	}

	policy := entryToPasswordPolicy(entry)
	return &policy, nil
}

// CreatePasswordPolicy creates a new password policy
func (c *Client) CreatePasswordPolicy(req CreatePasswordPolicyRequest) (*PasswordPolicy, error) {
	dn := fmt.Sprintf("cn=%s,%s", ldap.EscapeDN(req.CN), c.PpolicyBaseDN())

	addReq := ldap.NewAddRequest(dn, nil)
	addReq.Attribute("objectClass", []string{"pwdPolicy", "person", "top"})
	addReq.Attribute("cn", []string{req.CN})
	addReq.Attribute("sn", []string{req.CN}) // sn is required for person

	if req.Description != "" {
		addReq.Attribute("description", []string{req.Description})
	}
	if req.PwdAttribute != "" {
		addReq.Attribute("pwdAttribute", []string{req.PwdAttribute})
	} else {
		// Use OID for userPassword (2.5.4.35) as required by ppolicy schema
		addReq.Attribute("pwdAttribute", []string{"2.5.4.35"})
	}
	if req.PwdMinAge > 0 {
		addReq.Attribute("pwdMinAge", []string{strconv.Itoa(req.PwdMinAge)})
	}
	if req.PwdMaxAge > 0 {
		addReq.Attribute("pwdMaxAge", []string{strconv.Itoa(req.PwdMaxAge)})
	}
	if req.PwdInHistory > 0 {
		addReq.Attribute("pwdInHistory", []string{strconv.Itoa(req.PwdInHistory)})
	}
	if req.PwdCheckQuality > 0 {
		addReq.Attribute("pwdCheckQuality", []string{strconv.Itoa(req.PwdCheckQuality)})
	}
	if req.PwdMinLength > 0 {
		addReq.Attribute("pwdMinLength", []string{strconv.Itoa(req.PwdMinLength)})
	}
	if req.PwdExpireWarning > 0 {
		addReq.Attribute("pwdExpireWarning", []string{strconv.Itoa(req.PwdExpireWarning)})
	}
	if req.PwdGraceAuthNLimit > 0 {
		addReq.Attribute("pwdGraceAuthNLimit", []string{strconv.Itoa(req.PwdGraceAuthNLimit)})
	}
	if req.PwdLockout {
		addReq.Attribute("pwdLockout", []string{"TRUE"})
	}
	if req.PwdLockoutDuration > 0 {
		addReq.Attribute("pwdLockoutDuration", []string{strconv.Itoa(req.PwdLockoutDuration)})
	}
	if req.PwdMaxFailure > 0 {
		addReq.Attribute("pwdMaxFailure", []string{strconv.Itoa(req.PwdMaxFailure)})
	}
	if req.PwdFailureCountInterval > 0 {
		addReq.Attribute("pwdFailureCountInterval", []string{strconv.Itoa(req.PwdFailureCountInterval)})
	}
	if req.PwdMustChange {
		addReq.Attribute("pwdMustChange", []string{"TRUE"})
	}
	if req.PwdAllowUserChange {
		addReq.Attribute("pwdAllowUserChange", []string{"TRUE"})
	} else {
		addReq.Attribute("pwdAllowUserChange", []string{"FALSE"})
	}
	if req.PwdSafeModify {
		addReq.Attribute("pwdSafeModify", []string{"TRUE"})
	}
	if req.PwdCheckModule != "" {
		addReq.Attribute("pwdCheckModule", []string{req.PwdCheckModule})
	}

	if err := c.Add(addReq); err != nil {
		return nil, fmt.Errorf("create password policy: %w", err)
	}

	return c.GetPasswordPolicy(dn)
}

// UpdatePasswordPolicy updates an existing password policy
func (c *Client) UpdatePasswordPolicy(dn string, req UpdatePasswordPolicyRequest) (*PasswordPolicy, error) {
	current, err := c.GetPasswordPolicy(dn)
	if err != nil {
		return nil, err
	}

	modReq := ldap.NewModifyRequest(dn, nil)

	// Always a replace, never an add: a policy often stores an explicit 0, which
	// reads the same as an absent attribute here, and adding a second value to a
	// single-valued attribute is refused. Unchanged values are not sent, so an
	// attribute this server's schema lacks (pwdCheckModule) stays out of the way.
	updateStringValue := func(attr string, newVal *string, currentVal string) {
		if newVal != nil && *newVal != currentVal {
			modReq.Replace(attr, clearing(*newVal))
		}
	}

	updateIntValue := func(attr string, newVal *int, currentVal int) {
		if newVal == nil || *newVal == currentVal {
			return
		}
		val := ""
		if *newVal > 0 {
			val = strconv.Itoa(*newVal)
		}
		modReq.Replace(attr, clearing(val))
	}

	// Sent even when it looks unchanged: an absent boolean reads as false, which
	// is not the default of every one of them (pwdAllowUserChange).
	updateBoolValue := func(attr string, newVal *bool) {
		if newVal != nil {
			val := "FALSE"
			if *newVal {
				val = "TRUE"
			}
			modReq.Replace(attr, []string{val})
		}
	}

	updateStringValue("description", req.Description, current.Description)
	updateStringValue("pwdAttribute", req.PwdAttribute, current.PwdAttribute)
	updateIntValue("pwdMinAge", req.PwdMinAge, current.PwdMinAge)
	updateIntValue("pwdMaxAge", req.PwdMaxAge, current.PwdMaxAge)
	updateIntValue("pwdInHistory", req.PwdInHistory, current.PwdInHistory)
	updateIntValue("pwdCheckQuality", req.PwdCheckQuality, current.PwdCheckQuality)
	updateIntValue("pwdMinLength", req.PwdMinLength, current.PwdMinLength)
	updateIntValue("pwdExpireWarning", req.PwdExpireWarning, current.PwdExpireWarning)
	updateIntValue("pwdGraceAuthNLimit", req.PwdGraceAuthNLimit, current.PwdGraceAuthNLimit)
	updateBoolValue("pwdLockout", req.PwdLockout)
	updateIntValue("pwdLockoutDuration", req.PwdLockoutDuration, current.PwdLockoutDuration)
	updateIntValue("pwdMaxFailure", req.PwdMaxFailure, current.PwdMaxFailure)
	updateIntValue("pwdFailureCountInterval", req.PwdFailureCountInterval, current.PwdFailureCountInterval)
	updateBoolValue("pwdMustChange", req.PwdMustChange)
	updateBoolValue("pwdAllowUserChange", req.PwdAllowUserChange)
	updateBoolValue("pwdSafeModify", req.PwdSafeModify)
	updateStringValue("pwdCheckModule", req.PwdCheckModule, current.PwdCheckModule)

	if len(modReq.Changes) > 0 {
		if err := c.Modify(modReq); err != nil {
			return nil, fmt.Errorf("update password policy: %w", err)
		}
	}

	return c.GetPasswordPolicy(dn)
}

// DeletePasswordPolicy deletes a password policy
func (c *Client) DeletePasswordPolicy(dn string) error {
	return c.Delete(dn)
}

// PasswordPolicyDeleteLeftovers lists what deleting a policy leaves pointing at
// nothing, for the caller to report. Called before the delete.
//
// pwdPolicySubentry is a DN the directory does not follow: an account naming a
// deleted policy stops getting it, silently, and this app can then no longer
// read the lockout duration it needs to tell an active lockout from a lifted
// one. LDAP_DEFAULT_POLICY_DN is the same reference held in configuration.
func (c *Client) PasswordPolicyDeleteLeftovers(dn string) []string {
	// Non-nil so it serialises as an empty JSON array, not null.
	warnings := []string{}

	entries, err := c.Search(c.UserBaseDN(),
		fmt.Sprintf("(pwdPolicySubentry=%s)", ldap.EscapeFilter(dn)), []string{"uid"})
	if err != nil {
		warnings = append(warnings, "could not check which accounts name this policy: "+err.Error())
	} else if len(entries) > 0 {
		uids := make([]string, 0, len(entries))
		for _, entry := range entries {
			uids = append(uids, entry.GetAttributeValue("uid"))
		}
		sort.Strings(uids)
		warnings = append(warnings, fmt.Sprintf(
			"%d account(s) still name this policy in pwdPolicySubentry (%s); they no longer get it, "+
				"and their lockouts can no longer be resolved here",
			len(uids), strings.Join(uids, ", ")))
	}

	if c.config.DefaultPolicyDN != "" && strings.EqualFold(c.config.DefaultPolicyDN, dn) {
		warnings = append(warnings,
			"LDAP_DEFAULT_POLICY_DN names this policy; point it at the policy olcPPolicyDefault now "+
				"uses, or lockouts on accounts without their own policy resolve as unknown")
	}
	return warnings
}

func entryToPasswordPolicy(entry *ldap.Entry) PasswordPolicy {
	pwdMinAge, _ := strconv.Atoi(entry.GetAttributeValue("pwdMinAge"))
	pwdMaxAge, _ := strconv.Atoi(entry.GetAttributeValue("pwdMaxAge"))
	pwdInHistory, _ := strconv.Atoi(entry.GetAttributeValue("pwdInHistory"))
	pwdCheckQuality, _ := strconv.Atoi(entry.GetAttributeValue("pwdCheckQuality"))
	pwdMinLength, _ := strconv.Atoi(entry.GetAttributeValue("pwdMinLength"))
	pwdExpireWarning, _ := strconv.Atoi(entry.GetAttributeValue("pwdExpireWarning"))
	pwdGraceAuthNLimit, _ := strconv.Atoi(entry.GetAttributeValue("pwdGraceAuthNLimit"))
	pwdLockoutDuration, _ := strconv.Atoi(entry.GetAttributeValue("pwdLockoutDuration"))
	pwdMaxFailure, _ := strconv.Atoi(entry.GetAttributeValue("pwdMaxFailure"))
	pwdFailureCountInterval, _ := strconv.Atoi(entry.GetAttributeValue("pwdFailureCountInterval"))

	return PasswordPolicy{
		DN:                      entry.DN,
		CN:                      entry.GetAttributeValue("cn"),
		Description:             entry.GetAttributeValue("description"),
		PwdAttribute:            entry.GetAttributeValue("pwdAttribute"),
		PwdMinAge:               pwdMinAge,
		PwdMaxAge:               pwdMaxAge,
		PwdInHistory:            pwdInHistory,
		PwdCheckQuality:         pwdCheckQuality,
		PwdMinLength:            pwdMinLength,
		PwdExpireWarning:        pwdExpireWarning,
		PwdGraceAuthNLimit:      pwdGraceAuthNLimit,
		PwdLockout:              parseLDAPBool(entry.GetAttributeValue("pwdLockout")),
		PwdLockoutDuration:      pwdLockoutDuration,
		PwdMaxFailure:           pwdMaxFailure,
		PwdFailureCountInterval: pwdFailureCountInterval,
		PwdMustChange:           parseLDAPBool(entry.GetAttributeValue("pwdMustChange")),
		PwdAllowUserChange:      parseLDAPBool(entry.GetAttributeValue("pwdAllowUserChange")),
		PwdSafeModify:           parseLDAPBool(entry.GetAttributeValue("pwdSafeModify")),
		PwdCheckModule:          entry.GetAttributeValue("pwdCheckModule"),
	}
}

func parseLDAPBool(val string) bool {
	return val == "TRUE" || val == "true" || val == "1"
}

// EffectivePasswordPolicy returns the policy that governs dn: the entry's own
// pwdPolicySubentry, or LDAP_DEFAULT_POLICY_DN standing in for the unreadable
// olcPPolicyDefault. It returns nil whenever the answer is not knowable — no
// subentry and no configured default, an unreadable policy, a missing entry —
// because every caller uses it to *explain* a directory decision, and a wrong
// explanation is worse than none.
func (c *Client) EffectivePasswordPolicy(dn string) *PasswordPolicy {
	entry, err := c.GetEntry(dn, []string{"pwdPolicySubentry"})
	if err != nil {
		return nil
	}

	policyDN := entry.GetAttributeValue("pwdPolicySubentry")
	if policyDN == "" {
		policyDN = c.config.DefaultPolicyDN
	}
	if policyDN == "" {
		return nil
	}

	policy, err := c.GetPasswordPolicy(policyDN)
	if err != nil {
		return nil
	}
	return policy
}
