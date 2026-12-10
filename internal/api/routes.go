package api

import (
	"net"
	"net/http"
	"os"
	"path"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/cors"
	"github.com/ldapwarden/ldapwarden/internal/audit"
	"github.com/ldapwarden/ldapwarden/internal/auth"
	"github.com/ldapwarden/ldapwarden/internal/config"
	"github.com/ldapwarden/ldapwarden/internal/ldap"
	"github.com/ldapwarden/ldapwarden/internal/mail"
	"github.com/ldapwarden/ldapwarden/internal/passwordreset"
	"github.com/ldapwarden/ldapwarden/internal/rbac"
	"github.com/ldapwarden/ldapwarden/internal/scheduler"
)

type Server struct {
	router         chi.Router
	ldapClient     *ldap.Client
	authService    *auth.AuthService
	auditLogger    *audit.Logger
	rbac           *rbac.RBAC
	config         *config.Config
	mailer         *mail.Mailer
	passwordReset  *passwordreset.Service
	scheduler      *scheduler.Scheduler
	trustedProxies []*net.IPNet
	// startedAt is when this process began serving, for the admin health page.
	startedAt time.Time
}

func NewServer(
	ldapClient *ldap.Client,
	authService *auth.AuthService,
	auditLogger *audit.Logger,
	rbacService *rbac.RBAC,
	cfg *config.Config,
	mailer *mail.Mailer,
	passwordResetService *passwordreset.Service,
	sched *scheduler.Scheduler,
	trustedProxies []*net.IPNet,
) *Server {
	s := &Server{
		ldapClient:     ldapClient,
		authService:    authService,
		auditLogger:    auditLogger,
		rbac:           rbacService,
		config:         cfg,
		mailer:         mailer,
		passwordReset:  passwordResetService,
		scheduler:      sched,
		trustedProxies: trustedProxies,
		startedAt:      time.Now(),
	}

	s.router = s.setupRoutes()
	return s
}

func (s *Server) setupRoutes() chi.Router {
	r := chi.NewRouter()

	r.Use(middleware.Logger)
	r.Use(middleware.Recoverer)
	r.Use(middleware.RequestID)
	r.Use(trustedProxyRealIPMiddleware(s.trustedProxies))
	r.Use(secureHeadersMiddleware)
	r.Use(auditRequestInfoMiddleware)

	r.Use(cors.Handler(cors.Options{
		AllowedOrigins:   s.config.App.CORSOrigins,
		AllowedMethods:   []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"},
		AllowedHeaders:   []string{"Accept", "Authorization", "Content-Type"},
		AllowCredentials: true,
		MaxAge:           300,
	}))
	r.Use(csrfOriginCheck(s.config.App.CORSOrigins))

	// Kubernetes naming, and the split that goes with it: /healthz says the
	// process is alive, /readyz says it can serve traffic. Mounted outside /api so
	// neither needs a session.
	r.Get("/healthz", s.handleLiveness)
	r.Get("/readyz", s.handleReadiness)

	r.Route("/api", func(r chi.Router) {
		r.Route("/auth", func(r chi.Router) {
			r.Use(maxBodyBytes(defaultMaxBodyBytes))
			r.With(loginRateLimit()).Post("/login", s.handleLogin)
			// Public: the login page asks before anyone has a session.
			r.Get("/methods", s.handleAuthMethods)
			// Single sign-on. Both are browser navigations, not API calls.
			r.With(loginRateLimit()).Get("/oidc/login", s.handleOIDCLogin)
			r.With(loginRateLimit()).Get("/oidc/callback", s.handleOIDCCallback)

			r.Group(func(r chi.Router) {
				r.Use(s.authMiddleware)
				r.Post("/logout", s.handleLogout)
				r.Get("/me", s.handleGetMe)
				r.Get("/me/avatar", s.handleGetMyAvatar)
				// Rate-limited like login: it checks a password with a bind.
				r.With(loginRateLimit()).Post("/change-password", s.handleChangeMyPassword)
			})
		})

		r.Group(func(r chi.Router) {
			r.Use(s.authMiddleware)

			// No permission: every session needs to know which modules are on
			// and what the directory supports, or the UI hides features the
			// user is allowed to use. See handleGetServerInfo.
			r.Get("/server-info", s.handleGetServerInfo)

			r.Route("/users", func(r chi.Router) {
				// jpegPhoto in UpdateUserRequest can carry a base64-encoded
				// avatar; cap higher than the rest of the API.
				r.Use(maxBodyBytes(photoMaxBodyBytes))
				r.With(s.requirePermission(rbac.PermUsersRead)).Get("/", s.handleListUsers)
				r.With(s.requirePermission(rbac.PermUsersWrite)).Post("/import", s.handleImportUsers)
				r.With(s.requirePermission(rbac.PermUsersWrite)).Get("/creation-options", s.handleUserCreationOptions)
				r.With(s.requirePermission(rbac.PermUsersRead)).Get("/{dn}", s.handleGetUser)
				r.With(s.requirePermission(rbac.PermUsersWrite)).Post("/", s.handleCreateUser)
				r.With(s.requirePermission(rbac.PermUsersWrite)).Put("/{dn}", s.handleUpdateUser)
				r.With(s.requirePermission(rbac.PermUsersDelete)).Delete("/{dn}", s.handleDeleteUser)
				r.With(s.requirePermission(rbac.PermUsersRead)).Get("/{dn}/groups", s.handleGetUserGroups)
				r.With(s.requirePermission(rbac.PermUsersRead)).Get("/{dn}/photo", s.handleGetUserPhoto)
				r.With(s.requirePermission(rbac.PermUsersWrite)).Post("/{dn}/change-uid", s.handleChangeUserUID)
				r.With(s.requirePermission(rbac.PermUsersWrite)).Post("/{dn}/change-posix-ids", s.handleChangePosixIDs)
				r.With(s.requirePermission(rbac.PermUsersWrite)).Post("/{dn}/lock", s.handleLockUser)
				r.With(s.requirePermission(rbac.PermUsersWrite)).Post("/{dn}/unlock", s.handleUnlockUser)
				r.With(s.requirePermission(rbac.PermUsersWrite)).Put("/{dn}/expiration", s.handleSetUserExpiration)
				r.With(s.requirePermission(rbac.PermUsersWrite)).Post("/{dn}/password", s.handleChangePassword)
				r.With(s.requirePermission(rbac.PermUsersWrite)).Delete("/{dn}/password", s.handleRemovePassword)
				r.With(s.requirePermission(rbac.PermUsersWrite)).Put("/{dn}/ssh-keys", s.handleSetSSHKeys)
				r.With(s.requirePermission(rbac.PermUsersWrite)).Post("/{dn}/ssh-keys", s.handleAddSSHKey)
				r.With(s.requirePermission(rbac.PermUsersWrite)).Delete("/{dn}/ssh-keys", s.handleRemoveSSHKey)
				r.With(s.requirePermission(rbac.PermUsersRead)).Get("/{dn}/sudo-roles", s.handleGetUserSudoRoles)
				r.With(s.requirePermission(rbac.PermUsersRead)).Get("/{dn}/netgroups", s.handleGetUserNetgroups)
				r.With(s.requirePermission(rbac.PermUsersWrite)).Post("/{dn}/send-password-reset", s.handleSendPasswordReset)
				r.With(s.requirePermission(rbac.PermUsersWrite)).Put("/{dn}/samba", s.handleUpdateUserSamba)
				r.With(s.requirePermission(rbac.PermUsersWrite)).Put("/{dn}/shadow", s.handleUpdateUserShadow)
			})

			// Governed by the users:* permissions rather than a permission of
			// their own: granting sudo is granting a user privileges, so the
			// right to do it follows the right to manage that user. Only the
			// %group grants take groups:write, since they change what a group
			// confers. Deliberate, not an oversight — an operator who could edit
			// sudo rules without seeing the accounts they apply to could grant
			// root to an account invisible to them.
			r.Route("/sudo-roles", func(r chi.Router) {
				r.Use(maxBodyBytes(defaultMaxBodyBytes))
				r.With(s.requirePermission(rbac.PermUsersRead)).Get("/", s.handleListSudoRoles)
				r.With(s.requirePermission(rbac.PermUsersRead)).Get("/{dn}", s.handleGetSudoRole)
				r.With(s.requirePermission(rbac.PermUsersWrite)).Post("/", s.handleCreateSudoRole)
				r.With(s.requirePermission(rbac.PermUsersWrite)).Put("/{dn}", s.handleUpdateSudoRole)
				r.With(s.requirePermission(rbac.PermUsersDelete)).Delete("/{dn}", s.handleDeleteSudoRole)
				r.With(s.requirePermission(rbac.PermUsersWrite)).Post("/{dn}/users", s.handleAddUserToSudoRole)
				r.With(s.requirePermission(rbac.PermUsersWrite)).Delete("/{dn}/users", s.handleRemoveUserFromSudoRole)
				r.With(s.requirePermission(rbac.PermGroupsWrite)).Post("/{dn}/groups", s.handleAddGroupToSudoRole)
				r.With(s.requirePermission(rbac.PermGroupsWrite)).Delete("/{dn}/groups", s.handleRemoveGroupFromSudoRole)
			})

			r.Route("/password-policies", func(r chi.Router) {
				r.Use(maxBodyBytes(defaultMaxBodyBytes))
				r.With(s.requirePermission(rbac.PermSettingsRead)).Get("/", s.handleListPasswordPolicies)
				r.With(s.requirePermission(rbac.PermSettingsRead)).Get("/{dn}", s.handleGetPasswordPolicy)
				r.With(s.requirePermission(rbac.PermSettingsWrite)).Post("/", s.handleCreatePasswordPolicy)
				r.With(s.requirePermission(rbac.PermSettingsWrite)).Put("/{dn}", s.handleUpdatePasswordPolicy)
				r.With(s.requirePermission(rbac.PermSettingsWrite)).Delete("/{dn}", s.handleDeletePasswordPolicy)
			})

			r.Route("/groups", func(r chi.Router) {
				r.Use(maxBodyBytes(defaultMaxBodyBytes))
				r.With(s.requirePermission(rbac.PermGroupsRead)).Get("/", s.handleListGroups)
				r.With(s.requirePermission(rbac.PermGroupsWrite)).Post("/import", s.handleImportGroups)
				r.With(s.requirePermission(rbac.PermGroupsRead)).Get("/{dn}", s.handleGetGroup)
				r.With(s.requirePermission(rbac.PermGroupsWrite)).Post("/", s.handleCreateGroup)
				r.With(s.requirePermission(rbac.PermGroupsWrite)).Put("/{dn}", s.handleUpdateGroup)
				r.With(s.requirePermission(rbac.PermGroupsDelete)).Delete("/{dn}", s.handleDeleteGroup)
				r.With(s.requirePermission(rbac.PermGroupsRead)).Get("/{dn}/members", s.handleGetGroupMembers)
				r.With(s.requirePermission(rbac.PermGroupsWrite)).Post("/{dn}/members", s.handleAddGroupMember)
				r.With(s.requirePermission(rbac.PermGroupsWrite)).Delete("/{dn}/members", s.handleRemoveGroupMember)
				r.With(s.requirePermission(rbac.PermGroupsRead)).Get("/{dn}/sudo-roles", s.handleGetGroupSudoRoles)
				r.With(s.requirePermission(rbac.PermGroupsWrite)).Post("/{dn}/change-cn", s.handleChangeGroupCN)
				r.With(s.requirePermission(rbac.PermGroupsWrite)).Put("/{dn}/samba", s.handleUpdateGroupSamba)
			})

			r.Route("/schema", func(r chi.Router) {
				r.Use(maxBodyBytes(defaultMaxBodyBytes))
				r.With(s.requirePermission(rbac.PermSchemaRead)).Get("/", s.handleGetSchema)
				r.With(s.requirePermission(rbac.PermSchemaWrite)).Post("/refresh", s.handleRefreshSchema)
			})

			r.Route("/audit-logs", func(r chi.Router) {
				r.Use(maxBodyBytes(defaultMaxBodyBytes))
				r.With(s.requirePermission(rbac.PermAuditRead)).Get("/", s.handleListAuditLogs)
				r.With(s.requirePermission(rbac.PermAuditRead)).Get("/actors", s.handleListAuditActors)
				r.With(s.requirePermission(rbac.PermAuditRead)).Get("/export", s.handleExportAuditLogs)
			})

			// The directory's own log of writes (accesslog overlay), including the
			// ones that did not come through this app. Same audience as the audit
			// log.
			r.With(s.requirePermission(rbac.PermAuditRead)).Get("/directory-changes", s.handleListDirectoryChanges)

			// Netgroups take the groups:* permissions: a netgroup is a collection,
			// and managing one is the same kind of act as managing a group. Naming
			// one from a sudo role stays under users:*, like the rest of sudo —
			// see the /sudo-roles block above for why.
			r.Route("/netgroups", func(r chi.Router) {
				r.Use(maxBodyBytes(defaultMaxBodyBytes))
				r.With(s.requirePermission(rbac.PermGroupsRead)).Get("/", s.handleListNetgroups)
				r.With(s.requirePermission(rbac.PermGroupsRead)).Get("/{dn}", s.handleGetNetgroup)
				r.With(s.requirePermission(rbac.PermGroupsRead)).Get("/{dn}/expand", s.handleExpandNetgroup)
				r.With(s.requirePermission(rbac.PermGroupsRead)).Get("/{dn}/sudo-roles", s.handleGetNetgroupSudoRoles)
				r.With(s.requirePermission(rbac.PermGroupsWrite)).Post("/", s.handleCreateNetgroup)
				r.With(s.requirePermission(rbac.PermGroupsWrite)).Post("/import", s.handleImportNetgroups)
				r.With(s.requirePermission(rbac.PermGroupsWrite)).Put("/{dn}", s.handleUpdateNetgroup)
				r.With(s.requirePermission(rbac.PermGroupsDelete)).Delete("/{dn}", s.handleDeleteNetgroup)
			})

			// Service accounts and hosts, one route per configured collection
			// ({collection} is its key). Services are accounts and take users:*;
			// hosts are infrastructure named from netgroups and sudo, and take
			// groups:* like netgroups. Every {dn} is checked to lie inside its
			// collection, so these routes cannot reach a person.
			r.Route("/services/{collection}", func(r chi.Router) {
				r.Use(maxBodyBytes(defaultMaxBodyBytes))
				r.With(s.requirePermission(rbac.PermUsersRead)).Get("/", s.handleListServices)
				r.With(s.requirePermission(rbac.PermUsersWrite)).Post("/", s.handleCreateService)
				r.With(s.requirePermission(rbac.PermUsersRead)).Get("/{dn}", s.handleGetService)
				r.With(s.requirePermission(rbac.PermUsersWrite)).Put("/{dn}", s.handleUpdateService)
				r.With(s.requirePermission(rbac.PermUsersDelete)).Delete("/{dn}", s.handleDeleteService)
				r.With(s.requirePermission(rbac.PermUsersRead)).Get("/{dn}/usage", s.handleServiceUsage)
				r.With(s.requirePermission(rbac.PermUsersWrite)).Post("/{dn}/lock", s.handleLockService)
				r.With(s.requirePermission(rbac.PermUsersWrite)).Post("/{dn}/unlock", s.handleUnlockService)
				r.With(s.requirePermission(rbac.PermUsersWrite)).Post("/{dn}/password", s.handleServicePassword)
				r.With(s.requirePermission(rbac.PermUsersWrite)).Put("/{dn}/expiration", s.handleServiceExpiration)
			})
			r.Route("/hosts/{collection}", func(r chi.Router) {
				r.Use(maxBodyBytes(defaultMaxBodyBytes))
				r.With(s.requirePermission(rbac.PermGroupsRead)).Get("/", s.handleListHosts)
				r.With(s.requirePermission(rbac.PermGroupsWrite)).Post("/", s.handleCreateHost)
				r.With(s.requirePermission(rbac.PermGroupsRead)).Get("/{dn}", s.handleGetHost)
				r.With(s.requirePermission(rbac.PermGroupsWrite)).Put("/{dn}", s.handleUpdateHost)
				r.With(s.requirePermission(rbac.PermGroupsDelete)).Delete("/{dn}", s.handleDeleteHost)
				r.With(s.requirePermission(rbac.PermGroupsRead)).Get("/{dn}/usage", s.handleHostUsage)
			})

			r.Route("/overview", func(r chi.Router) {
				r.Use(maxBodyBytes(defaultMaxBodyBytes))
				r.With(s.requirePermission(rbac.PermUsersRead)).Get("/", s.handleGetOverview)
			})

			r.Route("/next-ids", func(r chi.Router) {
				r.Use(maxBodyBytes(defaultMaxBodyBytes))
				r.With(s.requirePermission(rbac.PermUsersWrite)).Get("/", s.handleGetNextIDs)
			})

			r.Route("/admin", func(r chi.Router) {
				r.Use(maxBodyBytes(defaultMaxBodyBytes))
				r.With(s.requirePermission(rbac.PermSettingsRead)).Get("/config", s.handleGetConfig)
				// Writes a throwaway entry to the directory, hence settings:write.
				r.With(s.requirePermission(rbac.PermSettingsWrite)).Post("/policy-selftest", s.handlePolicySelfTest)
				// A full dump, password hashes included. settings:write rather than a
				// permission of its own: permissions are fixed in a session at login,
				// so a new one would 403 every admin until they signed in again.
				r.With(s.requirePermission(rbac.PermSettingsWrite)).Get("/export", s.handleExportLDIF)

				// The admin overview and its reports. The password report is audited
				// before it runs; see handleGetPasswordReport.
				r.With(s.requirePermission(rbac.PermSettingsRead)).Get("/attention", s.handleGetAttention)
				r.With(s.requirePermission(rbac.PermSettingsRead)).Get("/health", s.handleGetAdminHealth)
				r.With(s.requirePermission(rbac.PermSettingsRead)).Get("/reports/passwords", s.handleGetPasswordReport)
				r.With(s.requirePermission(rbac.PermSettingsRead)).Get("/reports/hygiene", s.handleGetDirectoryHygiene)
				r.With(s.requirePermission(rbac.PermSettingsRead)).Get("/sessions", s.handleListSessions)
				r.With(s.requirePermission(rbac.PermSettingsWrite)).Delete("/sessions/{id}", s.handleRevokeSession)
				r.With(s.requirePermission(rbac.PermSettingsWrite)).Post("/mail/test", s.handleSendTestMail)

				// Scheduled tasks management
				r.Route("/scheduled-tasks", func(r chi.Router) {
					r.With(s.requirePermission(rbac.PermSettingsRead)).Get("/config", s.handleGetScheduledTasksConfig)
					r.With(s.requirePermission(rbac.PermSettingsRead)).Get("/runs", s.handleGetTaskRuns)
					r.With(s.requirePermission(rbac.PermSettingsRead)).Get("/health", s.handleGetTaskHealth)
					r.With(s.requirePermission(rbac.PermSettingsWrite)).Post("/users-expiration/trigger", s.handleTriggerAccountExpirationTask)
					r.With(s.requirePermission(rbac.PermSettingsWrite)).Post("/passwords-expiration/trigger", s.handleTriggerPasswordExpirationTask)
					r.With(s.requirePermission(rbac.PermSettingsWrite)).Post("/lockout-scan/trigger", s.handleTriggerLockoutScanTask)
				})
			})
		})

		// Public password reset endpoints (no auth required)
		r.Route("/password-reset", func(r chi.Router) {
			r.Use(maxBodyBytes(defaultMaxBodyBytes))
			r.With(passwordResetGetRateLimit()).Get("/{token}", s.handleGetPasswordResetInfo)
			r.With(passwordResetPostRateLimit()).Post("/{token}", s.handleConfirmPasswordReset)
		})
	})

	// Serve static files from web/dist if it exists
	if spa, err := spaHandler("web/dist"); err == nil {
		r.Get("/*", spa)
	}

	return r
}

// spaHandler serves static files and falls back to index.html for SPA routing.
//
// Every lookup goes through an os.Root, which refuses any name that resolves
// outside staticPath — `..` segments and symlinks alike — so no request can
// read beyond the bundle. The root stays open for the life of the server.
func spaHandler(staticPath string) (http.HandlerFunc, error) {
	root, err := os.OpenRoot(staticPath)
	if err != nil {
		return nil, err
	}
	fsys := root.FS()
	fileServer := http.FileServerFS(fsys)

	return func(w http.ResponseWriter, r *http.Request) {
		urlPath := r.URL.Path
		name := strings.TrimPrefix(path.Clean("/"+urlPath), "/")

		// Check if the file exists
		if name != "" {
			if info, err := root.Stat(name); err == nil && !info.IsDir() {
				// File exists, serve it
				fileServer.ServeHTTP(w, r)
				return
			}
		}

		// Check if path has a file extension (likely a missing asset)
		if strings.Contains(path.Base(urlPath), ".") {
			http.NotFound(w, r)
			return
		}

		// Serve index.html for SPA routing
		http.ServeFileFS(w, r, fsys, "index.html")
	}, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.router.ServeHTTP(w, r)
}
