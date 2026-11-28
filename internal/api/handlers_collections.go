package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/ldapwarden/ldapwarden/internal/audit"
	"github.com/ldapwarden/ldapwarden/internal/config"
	"github.com/ldapwarden/ldapwarden/internal/ldap"
)

// collectionResponse is a collection as the UI needs it: Base is the full DN,
// so a DN can be matched to the collection it belongs to.
type collectionResponse struct {
	Key           string                `json:"key"`
	Kind          config.CollectionKind `json:"kind"`
	Label         string                `json:"label"`
	Base          string                `json:"base"`
	ObjectClasses []string              `json:"objectClasses"`
}

func (s *Server) collectionsResponse() []collectionResponse {
	out := make([]collectionResponse, 0, len(s.config.App.Collections))
	for _, c := range s.config.App.Collections {
		out = append(out, collectionResponse{
			Key: c.Key, Kind: c.Kind, Label: c.Label,
			Base: c.Base + "," + s.config.LDAP.BaseDN, ObjectClasses: c.ObjectClasses,
		})
	}
	return out
}

// collectionFor resolves the {collection} URL parameter to a configured
// collection of the given kind and its base DN. It writes the 404 itself.
func (s *Server) collectionFor(w http.ResponseWriter, r *http.Request, kind config.CollectionKind) (config.Collection, string, bool) {
	c, ok := s.config.App.Collection(chi.URLParam(r, "collection"))
	if !ok || c.Kind != kind {
		writeError(w, http.StatusNotFound, "no such collection")
		return config.Collection{}, "", false
	}
	return c, c.Base + "," + s.config.LDAP.BaseDN, true
}

// entryIn resolves {dn} within the collection: an endpoint of the services
// collection must not reach a person, nor one services collection another's
// entries.
func (s *Server) entryIn(w http.ResponseWriter, r *http.Request, kind config.CollectionKind) (config.Collection, string, bool) {
	c, base, ok := s.collectionFor(w, r, kind)
	if !ok {
		return c, "", false
	}
	dn, err := resolveDN(r, base)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid dn")
		return c, "", false
	}
	return c, dn, true
}

// --- Services --------------------------------------------------------------

func (s *Server) handleListServices(w http.ResponseWriter, r *http.Request) {
	c, base, ok := s.collectionFor(w, r, config.KindServices)
	if !ok {
		return
	}
	opts := parseListOptions(r)
	result, err := s.ldapClient.SearchServicesPage(base, c.ObjectClasses, opts)
	if err != nil {
		writeServerError(w, r, "list services", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"data": result.Items, "total": result.Total, "limit": opts.Limit, "offset": opts.Offset, "truncated": result.Truncated,
	})
}

func (s *Server) handleGetService(w http.ResponseWriter, r *http.Request) {
	_, dn, ok := s.entryIn(w, r, config.KindServices)
	if !ok {
		return
	}
	service, err := s.ldapClient.GetService(dn)
	if err != nil {
		writeLookupError(w, r, "get service", err)
		return
	}
	writeJSON(w, http.StatusOK, service)
}

func (s *Server) handleCreateService(w http.ResponseWriter, r *http.Request) {
	c, base, ok := s.collectionFor(w, r, config.KindServices)
	if !ok {
		return
	}
	var req ldap.CreateServiceRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := validateRDNValue("uid", req.UID); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Password == "" {
		writeError(w, http.StatusBadRequest, "password is required: a service account without one cannot be used")
		return
	}

	plannedDN := "uid=" + req.UID + "," + base
	if !s.auditMutating(w, r, audit.ActionServiceCreate, audit.ResourceService, plannedDN, map[string]interface{}{
		audit.DetailsKeyResourceName: req.UID, "collection": c.Key, "description": req.Description,
	}) {
		return
	}

	service, err := s.ldapClient.CreateService(base, c.ObjectClasses, req)
	if err != nil {
		s.writePasswordError(w, r, "create service", plannedDN, err)
		return
	}
	writeJSON(w, http.StatusCreated, service)
}

func (s *Server) handleUpdateService(w http.ResponseWriter, r *http.Request) {
	_, dn, ok := s.entryIn(w, r, config.KindServices)
	if !ok {
		return
	}
	var raw map[string]json.RawMessage
	if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	var req ldap.UpdateServiceRequest
	decodeField := func(name string, into any) bool {
		v, present := raw[name]
		if !present {
			return false
		}
		if err := json.Unmarshal(v, into); err != nil {
			writeError(w, http.StatusBadRequest, "invalid "+name)
			return false
		}
		return true
	}
	var description, policy string
	if decodeField("description", &description) {
		req.Description = &description
	}
	if decodeField("pwdPolicySubentry", &policy) {
		req.PwdPolicySubentry = &policy
	}
	if decodeField("host", &req.Hosts) {
		req.HostsSet = true
	}

	before, err := s.ldapClient.GetService(dn)
	if err != nil {
		writeLookupError(w, r, "get service", err)
		return
	}
	if !s.auditMutating(w, r, audit.ActionServiceUpdate, audit.ResourceService, dn, map[string]interface{}{
		audit.DetailsKeyResourceName: before.UID, audit.DetailsKeyChanges: serviceChanges(before, req),
	}) {
		return
	}
	service, err := s.ldapClient.UpdateService(dn, req)
	if err != nil {
		writeServerError(w, r, "update service", err)
		return
	}
	writeJSON(w, http.StatusOK, service)
}

func serviceChanges(before *ldap.Service, req ldap.UpdateServiceRequest) []audit.FieldChange {
	var changes []audit.FieldChange
	if req.Description != nil && *req.Description != before.Description {
		changes = append(changes, audit.FieldChange{Field: "Description", Old: before.Description, New: *req.Description})
	}
	if req.HostsSet && strings.Join(req.Hosts, ",") != strings.Join(before.Hosts, ",") {
		changes = append(changes, audit.FieldChange{Field: "Hosts", Old: strings.Join(before.Hosts, ", "), New: strings.Join(req.Hosts, ", ")})
	}
	if req.PwdPolicySubentry != nil && *req.PwdPolicySubentry != before.PwdPolicySubentry {
		changes = append(changes, audit.FieldChange{Field: "Password policy", Old: before.PwdPolicySubentry, New: *req.PwdPolicySubentry})
	}
	return changes
}

func (s *Server) handleDeleteService(w http.ResponseWriter, r *http.Request) {
	_, dn, ok := s.entryIn(w, r, config.KindServices)
	if !ok {
		return
	}
	before, err := s.ldapClient.GetService(dn)
	if err != nil {
		writeLookupError(w, r, "get service", err)
		return
	}
	if !s.auditMutating(w, r, audit.ActionServiceDelete, audit.ResourceService, dn, map[string]interface{}{
		audit.DetailsKeyResourceName: before.UID,
	}) {
		return
	}
	warnings, err := s.ldapClient.DeleteService(dn)
	if err != nil {
		writeServerError(w, r, "delete service", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"warnings": warnings})
}

// serviceAction runs one of the account operations people have — lock, unlock,
// password, expiry — on a service account, audited the same way.
func (s *Server) serviceAction(w http.ResponseWriter, r *http.Request, action audit.Action, details map[string]interface{}, run func(dn string) error) {
	_, dn, ok := s.entryIn(w, r, config.KindServices)
	if !ok {
		return
	}
	if details == nil {
		details = map[string]interface{}{}
	}
	details[audit.DetailsKeyResourceName] = dnFirstRDNValue(dn)
	if !s.auditMutating(w, r, action, audit.ResourceService, dn, details) {
		return
	}
	if err := run(dn); err != nil {
		if errors.Is(err, ldap.ErrScheduledExpiryUnsupported) {
			writeError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		s.writePasswordError(w, r, string(action), dn, err)
		return
	}
	service, err := s.ldapClient.GetService(dn)
	if err != nil {
		writeServerError(w, r, "read service", err)
		return
	}
	writeJSON(w, http.StatusOK, service)
}

func (s *Server) handleLockService(w http.ResponseWriter, r *http.Request) {
	s.serviceAction(w, r, audit.ActionServiceLock, nil, s.ldapClient.LockUser)
}

func (s *Server) handleUnlockService(w http.ResponseWriter, r *http.Request) {
	s.serviceAction(w, r, audit.ActionServiceUnlock, nil, s.ldapClient.UnlockUser)
}

func (s *Server) handleServicePassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Password == "" {
		writeError(w, http.StatusBadRequest, "password is required")
		return
	}
	s.serviceAction(w, r, audit.ActionServicePassword, nil, func(dn string) error {
		return s.ldapClient.ChangePassword(dn, req.Password)
	})
}

func (s *Server) handleServiceExpiration(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ExpirationDate string `json:"expirationDate"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	s.serviceAction(w, r, audit.ActionServiceUpdate, map[string]interface{}{"expirationDate": req.ExpirationDate}, func(dn string) error {
		return s.ldapClient.SetUserExpiration(dn, req.ExpirationDate)
	})
}

// serviceUsage is where a service account's uid is used: the same three places
// a person's is.
type serviceUsage struct {
	Groups    []ldap.Group              `json:"groups"`
	SudoRoles []ldap.SudoRoleGrant      `json:"sudoRoles"`
	Netgroups []ldap.NetgroupMembership `json:"netgroups"`
}

func (s *Server) handleServiceUsage(w http.ResponseWriter, r *http.Request) {
	_, dn, ok := s.entryIn(w, r, config.KindServices)
	if !ok {
		return
	}
	service, err := s.ldapClient.GetService(dn)
	if err != nil {
		writeLookupError(w, r, "get service", err)
		return
	}
	usage := serviceUsage{Groups: []ldap.Group{}, SudoRoles: []ldap.SudoRoleGrant{}, Netgroups: []ldap.NetgroupMembership{}}
	if s.moduleEnabled("groups") {
		if usage.Groups, err = s.ldapClient.GetUserGroups(service.UID); err != nil {
			writeServerError(w, r, "service groups", err)
			return
		}
	}
	if s.moduleEnabled("sudo") {
		if usage.SudoRoles, err = s.ldapClient.GetUserSudoRoleGrants(service.UID); err != nil {
			writeServerError(w, r, "service sudo roles", err)
			return
		}
	}
	if s.moduleEnabled("netgroups") && s.ldapClient.Capabilities().Netgroups {
		if usage.Netgroups, err = s.ldapClient.NetgroupMembershipsForUser(service.UID); err != nil {
			writeServerError(w, r, "service netgroups", err)
			return
		}
	}
	writeJSON(w, http.StatusOK, usage)
}

// --- Hosts -----------------------------------------------------------------

func (s *Server) hostModules() (netgroups, sudo bool) {
	return s.moduleEnabled("netgroups") && s.ldapClient.Capabilities().Netgroups, s.moduleEnabled("sudo")
}

func (s *Server) handleListHosts(w http.ResponseWriter, r *http.Request) {
	c, base, ok := s.collectionFor(w, r, config.KindHosts)
	if !ok {
		return
	}
	opts := parseListOptions(r)
	result, err := s.ldapClient.SearchHostsPage(base, c.ObjectClasses, opts)
	if err != nil {
		writeServerError(w, r, "list hosts", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"data": result.Items, "total": result.Total, "limit": opts.Limit, "offset": opts.Offset, "truncated": result.Truncated,
	})
}

func (s *Server) handleGetHost(w http.ResponseWriter, r *http.Request) {
	_, dn, ok := s.entryIn(w, r, config.KindHosts)
	if !ok {
		return
	}
	host, err := s.ldapClient.GetHost(dn)
	if err != nil {
		writeLookupError(w, r, "get host", err)
		return
	}
	writeJSON(w, http.StatusOK, host)
}

func (s *Server) handleCreateHost(w http.ResponseWriter, r *http.Request) {
	c, base, ok := s.collectionFor(w, r, config.KindHosts)
	if !ok {
		return
	}
	var req ldap.HostRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	req.CN = strings.TrimSpace(req.CN)
	if err := validateRDNValue("host name", req.CN); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	plannedDN := "cn=" + req.CN + "," + base
	if !s.auditMutating(w, r, audit.ActionHostCreate, audit.ResourceHost, plannedDN, map[string]interface{}{
		audit.DetailsKeyResourceName: req.CN, "collection": c.Key,
		"ipHostNumber": strings.Join(req.IPAddresses, ", "),
	}) {
		return
	}
	host, err := s.ldapClient.CreateHost(base, c.ObjectClasses, req)
	if err != nil {
		writeHostError(w, r, "create host", err)
		return
	}
	writeJSON(w, http.StatusCreated, host)
}

func (s *Server) handleUpdateHost(w http.ResponseWriter, r *http.Request) {
	_, dn, ok := s.entryIn(w, r, config.KindHosts)
	if !ok {
		return
	}
	var req ldap.HostRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	before, err := s.ldapClient.GetHost(dn)
	if err != nil {
		writeLookupError(w, r, "get host", err)
		return
	}
	if !s.auditMutating(w, r, audit.ActionHostUpdate, audit.ResourceHost, dn, map[string]interface{}{
		audit.DetailsKeyResourceName: before.CN, audit.DetailsKeyChanges: hostChanges(before, req),
	}) {
		return
	}
	host, err := s.ldapClient.UpdateHost(dn, req)
	if err != nil {
		writeHostError(w, r, "update host", err)
		return
	}
	writeJSON(w, http.StatusOK, host)
}

func hostChanges(before *ldap.Host, req ldap.HostRequest) []audit.FieldChange {
	var changes []audit.FieldChange
	diff := func(field, old, new string) {
		if old != new {
			changes = append(changes, audit.FieldChange{Field: field, Old: old, New: new})
		}
	}
	diff("Aliases", strings.Join(before.Aliases, ", "), strings.Join(req.Aliases, ", "))
	diff("IP addresses", strings.Join(before.IPAddresses, ", "), strings.Join(req.IPAddresses, ", "))
	diff("Description", before.Description, req.Description)
	diff("Location", before.Location, req.Location)
	return changes
}

func (s *Server) handleDeleteHost(w http.ResponseWriter, r *http.Request) {
	_, dn, ok := s.entryIn(w, r, config.KindHosts)
	if !ok {
		return
	}
	before, err := s.ldapClient.GetHost(dn)
	if err != nil {
		writeLookupError(w, r, "get host", err)
		return
	}
	if !s.auditMutating(w, r, audit.ActionHostDelete, audit.ResourceHost, dn, map[string]interface{}{
		audit.DetailsKeyResourceName: before.CN,
	}) {
		return
	}
	netgroups, sudo := s.hostModules()
	warnings, err := s.ldapClient.DeleteHost(dn, netgroups, sudo)
	if err != nil {
		writeServerError(w, r, "delete host", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"warnings": warnings})
}

func (s *Server) handleHostUsage(w http.ResponseWriter, r *http.Request) {
	_, dn, ok := s.entryIn(w, r, config.KindHosts)
	if !ok {
		return
	}
	host, err := s.ldapClient.GetHost(dn)
	if err != nil {
		writeLookupError(w, r, "get host", err)
		return
	}
	netgroups, sudo := s.hostModules()
	usage, err := s.ldapClient.HostUsage(*host, netgroups, sudo)
	if err != nil {
		writeServerError(w, r, "host usage", err)
		return
	}
	writeJSON(w, http.StatusOK, usage)
}

func writeHostError(w http.ResponseWriter, r *http.Request, action string, err error) {
	if errors.Is(err, ldap.ErrInvalidHost) {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeServerError(w, r, action, err)
}

// writeLookupError answers 404 for an entry that is not there, and otherwise
// falls back to writeServerError.
func writeLookupError(w http.ResponseWriter, r *http.Request, action string, err error) {
	if ldap.IsNotFound(err) {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	writeServerError(w, r, action, err)
}
