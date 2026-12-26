package api

import (
	"errors"
	"net/http"
	"os"
	"strings"

	"github.com/ldapwarden/ldapwarden/internal/audit"
	"github.com/ldapwarden/ldapwarden/internal/config"
	"github.com/ldapwarden/ldapwarden/internal/ldap"
)

type ConfigResponse struct {
	Server   ServerConfigResponse   `json:"server"`
	Database DatabaseConfigResponse `json:"database"`
	LDAP     LDAPConfigResponse     `json:"ldap"`
	Session  SessionConfigResponse  `json:"session"`
	App      AppConfigResponse      `json:"app"`
	Mail     MailConfigResponse     `json:"mail"`
	OIDC     OIDCConfigResponse     `json:"oidc"`
	// Capabilities is probed from the directory rather than configured, so it
	// carries plain booleans instead of ConfigValues (there is no env var to
	// show, and no default to compare against).
	Capabilities CapabilitiesResponse `json:"capabilities"`
}

// CapabilitiesResponse tells the UI what the connected directory can do, so it
// can hide what would silently do nothing.
type CapabilitiesResponse struct {
	// ScheduledExpirySupported requires pwdEndTime, i.e. OpenLDAP 2.5 or later
	// with the ppolicy overlay loaded. Without it the UI offers lock/unlock only.
	//
	// Named "supported" rather than "enabled" on purpose: it answers whether the
	// attribute can be written, not whether writing it will have any effect. That
	// second question is PolicyEnforcement.
	ScheduledExpirySupported bool `json:"scheduledExpirySupported"`

	// PolicyEnforcement is "enforced", "lock-ignored", "not-enforced" or "unknown". Unknown is
	// the normal answer — it means the bind identity cannot read cn=config, not
	// that anything is wrong. See POST /api/admin/policy-selftest for a
	// definitive answer.
	PolicyEnforcement string `json:"policyEnforcement"`

	// NetgroupsSupported requires nis.schema, which declares nisNetgroup. Without
	// it the netgroup module is hidden rather than offered and failing on save.
	//
	// "Supported", again in the narrow sense: it says the directory will accept a
	// netgroup entry, not that sudo will honour a "+netgroup" grant. That is
	// decided on each client by NSS, ldap.conf or SSSD and is not visible from
	// here at all.
	NetgroupsSupported bool `json:"netgroupsSupported"`
}

type ServerConfigResponse struct {
	Host ConfigValue `json:"host"`
	Port ConfigValue `json:"port"`
}

type DatabaseConfigResponse struct {
	URL ConfigValue `json:"url"`
}

type LDAPConfigResponse struct {
	URL        ConfigValue `json:"url"`
	BaseDN     ConfigValue `json:"baseDn"`
	BindDN     ConfigValue `json:"bindDn"`
	UserOU     ConfigValue `json:"userOu"`
	GroupOU    ConfigValue `json:"groupOu"`
	SudoersOU  ConfigValue `json:"sudoersOu"`
	PpolicyOU  ConfigValue `json:"ppolicyOu"`
	NetgroupOU ConfigValue `json:"netgroupOu"`
	// ServiceOUs and HostOUs are lists: a collections file can define several.
	// Empty when the deployment manages none.
	ServiceOUs ConfigValue `json:"serviceOus"`
	HostOUs    ConfigValue `json:"hostOus"`
	// DefaultPolicyDN is what olcPPolicyDefault is set to, told to the app rather
	// than read from cn=config, which the bind identity normally cannot see.
	DefaultPolicyDN ConfigValue `json:"defaultPolicyDn"`
	SambaDomainSID  ConfigValue `json:"sambaDomainSid"`
	MinUID          ConfigValue `json:"minUid"`
	MinGID          ConfigValue `json:"minGid"`
	TLSMode         ConfigValue `json:"tlsMode"`
	TLSSkipVerify   ConfigValue `json:"tlsSkipVerify"`
	TLSCAFile       ConfigValue `json:"tlsCaFile"`
	TLSCertFile     ConfigValue `json:"tlsCertFile"`
	TLSKeyFile      ConfigValue `json:"tlsKeyFile"`
}

type SessionConfigResponse struct {
	TTL ConfigValue `json:"ttl"`
}

type AppConfigResponse struct {
	AdminGroup          ConfigValue `json:"adminGroup"`
	Organization        ConfigValue `json:"organization"`
	PublicURL           ConfigValue `json:"publicUrl"`
	Modules             ConfigValue `json:"modules"`
	UsersObjects        ConfigValue `json:"usersObjects"`
	UsersDefaultObjects ConfigValue `json:"usersDefaultObjects"`
	GroupsObjects       ConfigValue `json:"groupsObjects"`
	AuditNotifyEmails   ConfigValue `json:"auditNotifyEmails"`
	TrustedProxies      ConfigValue `json:"trustedProxies"`
}

type MailConfigResponse struct {
	Host     ConfigValue `json:"host"`
	Port     ConfigValue `json:"port"`
	User     ConfigValue `json:"user"`
	Password ConfigValue `json:"password"`
	From     ConfigValue `json:"from"`
	SSL      ConfigValue `json:"ssl"`
}

type OIDCConfigResponse struct {
	Enabled       bool        `json:"enabled"`
	IssuerURL     ConfigValue `json:"issuerUrl"`
	ClientID      ConfigValue `json:"clientId"`
	ClientSecret  ConfigValue `json:"clientSecret"`
	RedirectURL   ConfigValue `json:"redirectUrl"`
	Scopes        ConfigValue `json:"scopes"`
	Claim         ConfigValue `json:"claim"`
	LDAPAttribute ConfigValue `json:"ldapAttribute"`
	PasswordLogin ConfigValue `json:"passwordLogin"`
}

type ConfigValue struct {
	Value  interface{} `json:"value"`
	Source string      `json:"source"` // "env", "file" (a secret read from <VAR>_FILE, or the collections file) or "default"
	EnvVar string      `json:"envVar,omitempty"`
}

func (s *Server) handleGetConfig(w http.ResponseWriter, r *http.Request) {
	cfg := s.config

	response := ConfigResponse{
		Server: ServerConfigResponse{
			Host: getConfigValue("SERVER_HOST", cfg.Server.Host, "0.0.0.0"),
			Port: getConfigValue("SERVER_PORT", cfg.Server.Port, 8000),
		},
		Database: DatabaseConfigResponse{
			URL: getConfigValueMasked("DATABASE_URL", cfg.Database.URL, "postgres://ldapwarden:ldapwarden@localhost:5432/ldapwarden?sslmode=disable"),
		},
		LDAP: LDAPConfigResponse{
			URL:             getConfigValue("LDAP_URL", cfg.LDAP.URL, "ldap://localhost:389"),
			BaseDN:          getConfigValue("LDAP_BASE_DN", cfg.LDAP.BaseDN, "dc=example,dc=org"),
			BindDN:          getConfigValue("LDAP_BIND_DN", cfg.LDAP.BindDN, "cn=admin,dc=example,dc=org"),
			UserOU:          collectionConfigValue(cfg, config.KindPeople, "LDAP_USER_OU", cfg.LDAP.UserOU),
			GroupOU:         collectionConfigValue(cfg, config.KindGroups, "LDAP_GROUP_OU", cfg.LDAP.GroupOU),
			SudoersOU:       collectionConfigValue(cfg, config.KindSudo, "LDAP_SUDOERS_OU", cfg.LDAP.SudoersOU),
			PpolicyOU:       collectionConfigValue(cfg, config.KindPolicies, "LDAP_PPOLICY_OU", cfg.LDAP.PpolicyOU),
			NetgroupOU:      collectionConfigValue(cfg, config.KindNetgroups, "LDAP_NETGROUP_OU", cfg.LDAP.NetgroupOU),
			ServiceOUs:      collectionConfigValue(cfg, config.KindServices, "LDAP_SERVICES_OU", append([]string{}, cfg.LDAP.ServiceOUs...)),
			HostOUs:         collectionConfigValue(cfg, config.KindHosts, "LDAP_HOSTS_OU", append([]string{}, cfg.LDAP.HostOUs...)),
			DefaultPolicyDN: getConfigValue("LDAP_DEFAULT_POLICY_DN", cfg.LDAP.DefaultPolicyDN, ""),
			SambaDomainSID:  getConfigValue("LDAP_SAMBA_DOMAIN_SID", cfg.LDAP.SambaDomainSID, ""),
			MinUID:          getConfigValue("LDAP_MIN_UID", cfg.LDAP.MinUID, 1000),
			MinGID:          getConfigValue("LDAP_MIN_GID", cfg.LDAP.MinGID, 1000),
			TLSMode:         getConfigValue("LDAP_TLS_MODE", cfg.LDAP.TLSMode, "none"),
			TLSSkipVerify:   getConfigValue("LDAP_TLS_SKIP_VERIFY", cfg.LDAP.TLSSkipVerify, false),
			TLSCAFile:       getConfigValue("LDAP_TLS_CA_FILE", cfg.LDAP.TLSCAFile, ""),
			TLSCertFile:     getConfigValue("LDAP_TLS_CERT_FILE", cfg.LDAP.TLSCertFile, ""),
			TLSKeyFile:      getConfigValue("LDAP_TLS_KEY_FILE", cfg.LDAP.TLSKeyFile, ""),
		},
		Session: SessionConfigResponse{
			TTL: getConfigValue("SESSION_TTL", cfg.Session.TTL.String(), "24h0m0s"),
		},
		App: AppConfigResponse{
			AdminGroup:          getConfigValue("LDAPWARDEN_ADMIN_GROUP", cfg.App.AdminGroup, "admins"),
			Organization:        getConfigValue("LDAPWARDEN_ORGANIZATION", cfg.App.Organization, "Example Organization"),
			PublicURL:           getConfigValue("LDAPWARDEN_PUBLIC_URL", cfg.App.PublicURL, "http://localhost:8000"),
			Modules:             collectionConfigValue(cfg, "", "LDAPWARDEN_MODULES", cfg.App.Modules),
			UsersObjects:        collectionConfigValue(cfg, config.KindPeople, "LDAPWARDEN_USERS_OBJECTS", cfg.App.UsersObjects),
			UsersDefaultObjects: collectionConfigValue(cfg, config.KindPeople, "LDAPWARDEN_USERS_DEFAULT_OBJECTS", cfg.App.UsersDefaultObjects),
			GroupsObjects:       collectionConfigValue(cfg, config.KindGroups, "LDAPWARDEN_GROUPS_OBJECTS", cfg.App.GroupsObjects),
			AuditNotifyEmails:   getConfigValue("LDAPWARDEN_AUDIT_NOTIFY_EMAILS", cfg.App.AuditNotifyEmails, []string(nil)),
			TrustedProxies:      getConfigValue("LDAPWARDEN_TRUSTED_PROXIES", cfg.App.TrustedProxies, []string(nil)),
		},
		Capabilities: CapabilitiesResponse{
			ScheduledExpirySupported: s.ldapClient.Capabilities().ScheduledExpiry,
			PolicyEnforcement:        string(s.ldapClient.Capabilities().PolicyEnforcement),
			NetgroupsSupported:       s.ldapClient.Capabilities().Netgroups,
		},
		Mail: MailConfigResponse{
			Host:     getConfigValue("MAIL_HOST", cfg.Mail.Host, "localhost"),
			Port:     getConfigValue("MAIL_PORT", cfg.Mail.Port, 1025),
			User:     getConfigValue("MAIL_USER", cfg.Mail.User, ""),
			Password: getConfigValueMaskedPassword("MAIL_PASSWORD", cfg.Mail.Password),
			From:     getConfigValue("MAIL_FROM", cfg.Mail.From, "noreply@example.org"),
			SSL:      getConfigValue("MAIL_SSL", cfg.Mail.SSL, "none"),
		},
		OIDC: OIDCConfigResponse{
			Enabled:       cfg.OIDC.Enabled(),
			IssuerURL:     getConfigValue("OIDC_ISSUER_URL", cfg.OIDC.IssuerURL, ""),
			ClientID:      getConfigValue("OIDC_CLIENT_ID", cfg.OIDC.ClientID, ""),
			ClientSecret:  getConfigValueMaskedPassword("OIDC_CLIENT_SECRET", cfg.OIDC.ClientSecret),
			RedirectURL:   getConfigValue("OIDC_REDIRECT_URL", cfg.OIDC.RedirectURL, ""),
			Scopes:        getConfigValue("OIDC_SCOPES", cfg.OIDC.Scopes, nil),
			Claim:         getConfigValue("OIDC_CLAIM", cfg.OIDC.Claim, "preferred_username"),
			LDAPAttribute: getConfigValue("OIDC_LDAP_ATTRIBUTE", cfg.OIDC.LDAPAttribute, "uid"),
			PasswordLogin: getConfigValue("OIDC_PASSWORD_LOGIN", cfg.OIDC.PasswordLogin, true),
		},
	}

	writeJSON(w, http.StatusOK, response)
}

func getConfigValue(envVar string, currentValue interface{}, defaultValue interface{}) ConfigValue {
	envValue := os.Getenv(envVar)
	source := "default"
	if envValue != "" {
		source = "env"
	}

	return ConfigValue{
		Value:  currentValue,
		Source: source,
		EnvVar: envVar,
	}
}

// collectionConfigValue is getConfigValue for a setting the collections file
// replaces: with that file in use, it is what supplied the value. A kind the file
// does not define keeps its built-in value, so that one is still a default. An
// empty kind stands for the module list, which the file always decides.
func collectionConfigValue(cfg *config.Config, kind config.CollectionKind, envVar string, currentValue interface{}) ConfigValue {
	if os.Getenv(config.CollectionsFileVar) != "" && (kind == "" || len(cfg.App.CollectionsOfKind(kind)) > 0) {
		return ConfigValue{Value: currentValue, Source: "file", EnvVar: config.CollectionsFileVar}
	}
	return getConfigValue(envVar, currentValue, nil)
}

// secretSource says where a secret came from, and names the variable that set
// it: the _FILE one when the value was read from a file, so the admin page points
// at the setting that actually supplied it.
func secretSource(envVar string) (source, setBy string) {
	if os.Getenv(envVar+config.SecretFileSuffix) != "" {
		return "file", envVar + config.SecretFileSuffix
	}
	if os.Getenv(envVar) != "" {
		return "env", envVar
	}
	return "default", envVar
}

func getConfigValueMasked(envVar string, currentValue string, defaultValue string) ConfigValue {
	source, envVar := secretSource(envVar)

	// Mask sensitive parts of connection strings
	maskedValue := maskConnectionString(currentValue)

	return ConfigValue{
		Value:  maskedValue,
		Source: source,
		EnvVar: envVar,
	}
}

func maskConnectionString(connStr string) string {
	// Mask password in connection strings like postgres://user:password@host:port/db
	if strings.Contains(connStr, "://") {
		parts := strings.SplitN(connStr, "://", 2)
		if len(parts) == 2 {
			rest := parts[1]
			// Find @ to separate credentials from host
			if atIdx := strings.Index(rest, "@"); atIdx != -1 {
				credentials := rest[:atIdx]
				hostPart := rest[atIdx:]
				// Mask password if present
				if colonIdx := strings.Index(credentials, ":"); colonIdx != -1 {
					user := credentials[:colonIdx]
					return parts[0] + "://" + user + ":****" + hostPart
				}
			}
		}
	}
	return connStr
}

func getConfigValueMaskedPassword(envVar string, currentValue string) ConfigValue {
	source, envVar := secretSource(envVar)

	maskedValue := ""
	if currentValue != "" {
		maskedValue = "****"
	}

	return ConfigValue{
		Value:  maskedValue,
		Source: source,
		EnvVar: envVar,
	}
}

// handlePolicySelfTest verifies, by experiment, that the directory enforces a
// password policy — the one question no read can answer.
//
// It creates a throwaway entry, locks it, tries to authenticate as it and removes
// it. That writes to the directory, which is why it is an explicit action behind
// settings:write and is recorded in the audit log rather than run on startup.
func (s *Server) handlePolicySelfTest(w http.ResponseWriter, r *http.Request) {
	if !s.auditMutating(w, r, audit.ActionPolicySelfTest, audit.ResourceDirectory,
		s.ldapClient.UserBaseDN(), map[string]interface{}{
			"probeUid": ldap.PolicySelfTestUID,
		}) {
		return
	}

	result, err := s.ldapClient.TestPolicyEnforcement()
	if err != nil {
		if errors.Is(err, ldap.ErrSelfTestEntryExists) {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		writeServerError(w, r, "policy self-test", err)
		return
	}

	// Remember it: a proven verdict beats the "unknown" the passive probe returns,
	// and the UI reads enforcement from the capability set.
	s.ldapClient.RecordEnforcementVerdict(result.Result)

	writeJSON(w, http.StatusOK, result)
}
