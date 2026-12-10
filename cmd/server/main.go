package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/golang-migrate/migrate/v4"
	_ "github.com/golang-migrate/migrate/v4/database/postgres"
	"github.com/golang-migrate/migrate/v4/source/iofs"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ldapwarden/ldapwarden/internal/api"
	"github.com/ldapwarden/ldapwarden/internal/audit"
	"github.com/ldapwarden/ldapwarden/internal/auth"
	"github.com/ldapwarden/ldapwarden/internal/config"
	"github.com/ldapwarden/ldapwarden/internal/ldap"
	"github.com/ldapwarden/ldapwarden/internal/mail"
	"github.com/ldapwarden/ldapwarden/internal/migrations"
	"github.com/ldapwarden/ldapwarden/internal/passwordreset"
	"github.com/ldapwarden/ldapwarden/internal/rbac"
	"github.com/ldapwarden/ldapwarden/internal/scheduler"
)

func main() {
	// One-shot maintenance commands live behind a subcommand so the default
	// invocation stays "start the server".
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "migrate-account-expiry":
			if err := runExpiryMigration(os.Args[2:]); err != nil {
				log.Fatal(err)
			}
			return
		case "check-config":
			exitCheckConfig(os.Args[2:])
			return
		}
	}

	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cfg, err := loadConfig()
	if err != nil {
		return err
	}

	if err := config.ValidateSecrets(cfg); err != nil {
		return fmt.Errorf("secret validation: %w\n\nset LDAPWARDEN_DEV_MODE=1 only for the bundled docker-compose stack or local tests", err)
	}

	log.Printf("Connecting to PostgreSQL at %s", cfg.Database.URL)
	pool, err := pgxpool.New(ctx, cfg.Database.URL)
	if err != nil {
		return fmt.Errorf("connect to database: %w", err)
	}
	defer pool.Close()

	if err := pool.Ping(ctx); err != nil {
		return fmt.Errorf("ping database: %w", err)
	}
	log.Println("Connected to PostgreSQL")

	// Run database migrations
	if err := runMigrations(cfg.Database.URL); err != nil {
		return fmt.Errorf("run migrations: %w", err)
	}

	// Sessions used to live in Redis. A deployment upgraded without editing its
	// environment still sets REDIS_URL; say it is ignored rather than leave the
	// operator wondering whether the Redis they still run matters.
	if os.Getenv("REDIS_URL") != "" {
		log.Println("REDIS_URL is set but no longer used: sessions are stored in PostgreSQL. Redis can be removed.")
	}

	log.Printf("Connecting to LDAP at %s", cfg.LDAP.URL)
	ldapClient := ldap.NewClient(cfg.LDAP)
	defer ldapClient.Close()
	log.Println("LDAP client initialized")

	// Say which configured base entries the directory does not hold, once, here.
	// Startup is when an operator can still fix it; otherwise the first sign is a
	// failed request from a user, and the deployments most likely to hit this are
	// the ones pointed at an existing directory that never had an ou=sudoers or
	// an ou=netgroups. Not fatal: a deployment that only manages users has no
	// reason to be stopped over a collection it does not use.
	for _, base := range ldapClient.MissingBaseDNs() {
		log.Printf("Warning: no %s base entry at %q (%s); requests for %s will be refused until it exists",
			base.Collection, base.DN, base.Setting, base.Collection)
	}

	trustedProxies, err := api.ParseTrustedProxies(cfg.App.TrustedProxies)
	if err != nil {
		return fmt.Errorf("LDAPWARDEN_TRUSTED_PROXIES: %w", err)
	}

	sessionStore := auth.NewPostgresSessionStore(pool)
	authService := auth.NewAuthService(ldapClient, sessionStore, cfg.Session.TTL, cfg.App.AdminGroup)
	if cfg.OIDC.Enabled() {
		authService.EnableOIDC(cfg.OIDC, cfg.Session.Secret)
		log.Printf("Single sign-on through %s", cfg.OIDC.IssuerURL)
		if !cfg.OIDC.PasswordLogin {
			log.Printf("Password sign-in is disabled (OIDC_PASSWORD_LOGIN=false)")
		}
	}
	rbacService := rbac.NewRBAC(cfg.App.AdminGroup)
	mailer := mail.NewMailer(&cfg.Mail, cfg.App.Organization, cfg.App.PublicURL)
	auditLogger := audit.NewLogger(pool, mailer, cfg.App.AuditNotifyEmails)
	passwordResetService := passwordreset.NewService(pool)

	// Initialize scheduler for background tasks
	sched := scheduler.New(cfg, ldapClient, mailer, pool, auditLogger, passwordResetService, sessionStore)
	if err := sched.Start(ctx); err != nil {
		log.Printf("Warning: failed to start scheduler: %v", err)
	}

	server := api.NewServer(ldapClient, authService, auditLogger, rbacService, cfg, mailer, passwordResetService, sched, trustedProxies)

	httpServer := &http.Server{
		Addr:         fmt.Sprintf("%s:%d", cfg.Server.Host, cfg.Server.Port),
		Handler:      server,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: writeTimeout(cfg.LDAP.Timeout),
		IdleTimeout:  60 * time.Second,
	}

	go func() {
		log.Printf("Server starting on %s", httpServer.Addr)
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("Server error: %v", err)
		}
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	log.Println("Shutting down server...")

	// Stop scheduler first
	sched.Stop()

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer shutdownCancel()

	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("server shutdown: %w", err)
	}

	log.Println("Server stopped")
	return nil
}

func runMigrations(databaseURL string) error {
	d, err := iofs.New(migrations.FS, migrations.Dir)
	if err != nil {
		return fmt.Errorf("create migration source: %w", err)
	}

	m, err := migrate.NewWithSourceInstance("iofs", d, databaseURL)
	if err != nil {
		return fmt.Errorf("create migrate instance: %w", err)
	}

	if err := m.Up(); err != nil && err != migrate.ErrNoChange {
		return fmt.Errorf("run migrations: %w", err)
	}

	version, dirty, _ := m.Version()
	if dirty {
		log.Printf("Warning: database migration is in dirty state at version %d", version)
	} else {
		log.Printf("Database migrations up to date (version %d)", version)
	}

	return nil
}

// writeTimeout is how long a handler has to write its response. It has to
// outlast an LDAP operation that times out: at a flat 15s against the 20s LDAP
// default, a handler waiting on a directory that had stopped answering could no
// longer write the error it ended with, and the browser got a dropped connection
// instead of a message.
func writeTimeout(ldapTimeout time.Duration) time.Duration {
	if ldapTimeout <= 0 {
		// What the LDAP client falls back to when given none.
		ldapTimeout = 20 * time.Second
	}
	return max(15*time.Second, ldapTimeout+5*time.Second)
}
