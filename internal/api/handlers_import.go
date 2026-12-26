package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/ldapwarden/ldapwarden/internal/audit"
	"github.com/ldapwarden/ldapwarden/internal/auth"
	"github.com/ldapwarden/ldapwarden/internal/ldap"
)

// maxImportRows bounds a single bulk-import request. Rows carry no photos, so
// 1000 stays well within the route's body-size cap while keeping the operation
// (and its per-row audit writes) reasonable.
const maxImportRows = 1000

type importUsersRequest struct {
	Rows []ldap.CreateUserRequest `json:"rows"`
}

type importGroupsRequest struct {
	Rows []ldap.CreateGroupRequest `json:"rows"`
}

// importNetgroupRow carries triples in their stored spelling, "(host,user,domain)",
// rather than as parsed slots.
//
// A CSV cell is text, and the text here is the form operators already have: it
// is what the directory holds, what the netgroup page displays, and what any
// existing export or ldapsearch produces. Asking a spreadsheet to carry three
// columns per triple — for a repeating field — would invent a shape nothing else
// speaks. The canonical parser reads them server-side, so an import is held to
// exactly the same rules as an edit, including the ones about "-" and the empty
// slot that a lenient reader would quietly get wrong.
type importNetgroupRow struct {
	CN          string   `json:"cn"`
	Description string   `json:"description,omitempty"`
	Triples     []string `json:"triples,omitempty"`
	Members     []string `json:"members,omitempty"`
}

type importNetgroupsRequest struct {
	Rows []importNetgroupRow `json:"rows"`
}

// importRowResult is the outcome of one imported row. Key is the uid/cn so the
// client can line results up with its parsed input.
type importRowResult struct {
	Index  int    `json:"index"`
	Key    string `json:"key"`
	Status string `json:"status"` // "created" | "error"
	Error  string `json:"error,omitempty"`
}

type importResponse struct {
	Created int               `json:"created"`
	Failed  int               `json:"failed"`
	Results []importRowResult `json:"results"`
}

func (s *Server) handleImportUsers(w http.ResponseWriter, r *http.Request) {
	var req importUsersRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if len(req.Rows) == 0 {
		writeError(w, http.StatusBadRequest, "no rows to import")
		return
	}
	if len(req.Rows) > maxImportRows {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("too many rows (max %d)", maxImportRows))
		return
	}

	// The same classes as the creation form, read once for the whole file.
	options, err := s.ldapClient.UserCreationOptions(s.config.App.UsersObjects, s.config.App.UsersDefaultObjects)
	if err != nil {
		writeServerError(w, r, "read user creation options", err)
		return
	}

	// Per-row audit rows are written, but their notification emails are
	// suppressed; one summary email is sent at the end instead.
	ctx := audit.ContextSuppressingNotify(r.Context())
	resp := importResponse{Results: make([]importRowResult, 0, len(req.Rows))}

	for i, row := range req.Rows {
		res := importRowResult{Index: i, Key: row.UID, Status: "created"}
		if err := validateImportUser(row, s.ldapClient.MinUID(), s.ldapClient.MinGID()); err != nil {
			resp.Failed++
			resp.Results = append(resp.Results, importFailed(res, err.Error()))
			continue
		}
		if err := options.Prepare(&row); err != nil {
			resp.Failed++
			resp.Results = append(resp.Results, importFailed(res, err.Error()))
			continue
		}
		plannedDN := "uid=" + row.UID + "," + s.ldapClient.UserBaseDN()
		details := map[string]interface{}{
			audit.DetailsKeyResourceName: createUserDisplayName(row),
			audit.DetailsKeyChanges:      userCreateFields(row),
		}
		if err := s.auditLogger.Log(ctx, audit.ActionUserCreate, audit.ResourceUser, plannedDN, details); err != nil {
			resp.Failed++
			resp.Results = append(resp.Results, importFailed(res, "audit unavailable; row skipped"))
			continue
		}
		if _, err := s.ldapClient.CreateUser(row); err != nil {
			resp.Failed++
			resp.Results = append(resp.Results, importFailed(res, importErrorMessage(err)))
			continue
		}
		resp.Created++
		resp.Results = append(resp.Results, res)
	}

	s.notifyBulkImport(r, "users", resp.Created, resp.Failed)
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleImportGroups(w http.ResponseWriter, r *http.Request) {
	var req importGroupsRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if len(req.Rows) == 0 {
		writeError(w, http.StatusBadRequest, "no rows to import")
		return
	}
	if len(req.Rows) > maxImportRows {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("too many rows (max %d)", maxImportRows))
		return
	}

	ctx := audit.ContextSuppressingNotify(r.Context())
	resp := importResponse{Results: make([]importRowResult, 0, len(req.Rows))}

	for i, row := range req.Rows {
		res := importRowResult{Index: i, Key: row.CN, Status: "created"}
		if err := validateImportGroup(row, s.ldapClient.MinGID()); err != nil {
			resp.Failed++
			resp.Results = append(resp.Results, importFailed(res, err.Error()))
			continue
		}
		plannedDN := "cn=" + row.CN + "," + s.ldapClient.GroupBaseDN()
		details := map[string]interface{}{
			audit.DetailsKeyResourceName: labelWithID(row.Description, row.CN),
			audit.DetailsKeyChanges:      groupCreateFields(row),
		}
		if err := s.auditLogger.Log(ctx, audit.ActionGroupCreate, audit.ResourceGroup, plannedDN, details); err != nil {
			resp.Failed++
			resp.Results = append(resp.Results, importFailed(res, "audit unavailable; row skipped"))
			continue
		}
		if _, err := s.ldapClient.CreateGroup(row); err != nil {
			resp.Failed++
			resp.Results = append(resp.Results, importFailed(res, importErrorMessage(err)))
			continue
		}
		resp.Created++
		resp.Results = append(resp.Results, res)
	}

	s.notifyBulkImport(r, "groups", resp.Created, resp.Failed)
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleImportNetgroups(w http.ResponseWriter, r *http.Request) {
	if !s.netgroupsAvailable(w) {
		return
	}
	var req importNetgroupsRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if len(req.Rows) == 0 {
		writeError(w, http.StatusBadRequest, "no rows to import")
		return
	}
	if len(req.Rows) > maxImportRows {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("too many rows (max %d)", maxImportRows))
		return
	}

	ctx := audit.ContextSuppressingNotify(r.Context())
	resp := importResponse{Results: make([]importRowResult, 0, len(req.Rows))}

	for i, row := range req.Rows {
		res := importRowResult{Index: i, Key: row.CN, Status: "created"}
		create, err := netgroupCreateFromImport(row)
		if err != nil {
			resp.Failed++
			resp.Results = append(resp.Results, importFailed(res, err.Error()))
			continue
		}
		plannedDN := "cn=" + create.CN + "," + s.ldapClient.NetgroupBaseDN()
		details := map[string]interface{}{
			audit.DetailsKeyResourceName: labelWithID(create.Description, create.CN),
			audit.DetailsKeyChanges:      netgroupCreateFields(create),
		}
		if err := s.auditLogger.Log(ctx, audit.ActionNetgroupCreate, audit.ResourceNetgroup, plannedDN, details); err != nil {
			resp.Failed++
			resp.Results = append(resp.Results, importFailed(res, "audit unavailable; row skipped"))
			continue
		}
		if _, err := s.ldapClient.CreateNetgroup(create); err != nil {
			resp.Failed++
			resp.Results = append(resp.Results, importFailed(res, importErrorMessage(err)))
			continue
		}
		resp.Created++
		resp.Results = append(resp.Results, res)
	}

	// Nested names are not resolved here. A file may perfectly well name a
	// netgroup that a later row creates, and refusing the forward reference
	// would make the import depend on row order for no gain — the directory does
	// not resolve memberNisNetgroup either, so a name pointing at nothing is a
	// state it holds happily and the netgroup page already reports.
	s.notifyBulkImport(r, "netgroups", resp.Created, resp.Failed)
	writeJSON(w, http.StatusOK, resp)
}

// netgroupCreateFromImport validates one row and parses its triples, applying
// the same rules a single create goes through.
func netgroupCreateFromImport(row importNetgroupRow) (ldap.CreateNetgroupRequest, error) {
	create := ldap.CreateNetgroupRequest{
		CN:          row.CN,
		Description: row.Description,
	}
	if err := validateRDNValue("cn", row.CN); err != nil {
		return create, err
	}
	for _, raw := range row.Triples {
		triple, err := ldap.ParseNetgroupTriple(raw)
		if err != nil {
			return create, err
		}
		create.Triples = append(create.Triples, triple)
	}
	if err := validateTriples(create.Triples); err != nil {
		return create, err
	}
	for _, member := range row.Members {
		if err := validateRDNValue("nested netgroup cn", member); err != nil {
			return create, err
		}
	}
	create.Members = row.Members
	return create, nil
}

func importFailed(res importRowResult, msg string) importRowResult {
	res.Status = "error"
	res.Error = msg
	return res
}

// validateImportUser mirrors the checks in handleCreateUser so an imported row
// is rejected by the same rules a single create would apply.
func validateImportUser(req ldap.CreateUserRequest, minUID, minGID int) error {
	if req.SN == "" || req.GivenName == "" {
		return fmt.Errorf("sn and givenName are required")
	}
	if err := validateRDNValue("uid", req.UID); err != nil {
		return err
	}
	for _, groupCN := range req.Groups {
		if err := validateRDNValue("group cn", groupCN); err != nil {
			return err
		}
	}
	if err := validatePOSIXID("uidNumber", req.UIDNumber, minUID); err != nil {
		return err
	}
	if err := validatePOSIXID("gidNumber", req.GIDNumber, minGID); err != nil {
		return err
	}
	return nil
}

func validateImportGroup(req ldap.CreateGroupRequest, minGID int) error {
	if err := validateRDNValue("cn", req.CN); err != nil {
		return err
	}
	if err := validatePOSIXID("gidNumber", req.GIDNumber, minGID); err != nil {
		return err
	}
	return nil
}

// Rows are created one at a time, so a number claimed by an earlier row of the
// same file is already in the directory by the time a later row is checked —
// CreateUser and CreateGroup see it like any other. No separate bookkeeping is
// needed for duplicates within one file, and adding some would be a second copy
// of the same rule to keep in step.

// importErrorMessage maps a per-row create failure to a client-safe message,
// reusing the directory-error mapping so useful hints ("entry already exists")
// survive without leaking raw LDAP diagnostics.
func importErrorMessage(err error) string {
	// The number-already-taken case first: it is the one a CSV hits most, and
	// "failed to create entry" would send the operator looking at the wrong row.
	var taken *ldap.ErrPosixIDTaken
	if errors.As(err, &taken) {
		return taken.Error()
	}
	if msg, _, ok := ldapErrorResponse(err); ok {
		return msg
	}
	return "failed to create entry"
}

// notifyBulkImport sends the single post-import summary email, off the request
// path so SMTP latency never blocks the response. No-op when no recipients are
// configured.
func (s *Server) notifyBulkImport(r *http.Request, kind string, created, failed int) {
	recipients := s.config.App.AuditNotifyEmails
	if len(recipients) == 0 || s.mailer == nil {
		return
	}
	actor := ""
	if session := auth.GetSessionFromContext(r.Context()); session != nil {
		actor = labelWithID(session.DisplayName, session.UserUID)
	}
	info := audit.RequestInfoFromContext(r.Context())
	recipientsCopy := append([]string(nil), recipients...)
	timestamp := time.Now()

	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				log.Printf("bulk import notification: panic recovered: %v", rec)
			}
		}()
		if err := s.mailer.SendBulkImportSummary(recipientsCopy, actor, kind, created, failed, timestamp, info.IPAddress, info.UserAgent); err != nil {
			log.Printf("bulk import notification: %v", err)
		}
	}()
}
