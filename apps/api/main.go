package main

import (
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"golang.org/x/crypto/bcrypt"

	"github.com/infrapilot/infrapilot/internal/agentpki"
	infrapilot_artifact "github.com/infrapilot/infrapilot/internal/artifact"
	infrapilot_auth "github.com/infrapilot/infrapilot/internal/auth"
	"github.com/infrapilot/infrapilot/internal/deploymentsecret"
	"github.com/infrapilot/infrapilot/internal/platform/database"
	infrapilot_redis "github.com/infrapilot/infrapilot/internal/platform/redis"
)

type API struct {
	db                   *pgxpool.Pool
	redis                *redis.Client
	secret               string
	pki                  *agentpki.Authority
	lokiURL              string
	lokiClient           *http.Client
	mailer               passwordResetMailer
	passwordResetBaseURL string
	cookieSecure         bool
	deploymentSecrets    *deploymentsecret.Box
	artifactStore        infrapilot_artifact.Store
	githubApp            *githubApp
	domainTXTLookup      func(context.Context, string) ([]string, error)
}

type claimsContextKey struct{}

var validServiceUnit = regexp.MustCompile(`^[a-zA-Z0-9_.@:-]+\.service$`)

const effectiveServerStatusSQL = `CASE
	WHEN s.status='online' AND (s.last_seen_at IS NULL OR s.last_seen_at <= NOW() - INTERVAL '45 seconds')
	THEN 'offline'
	ELSE s.status
END`

func main() {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		if err := checkAPIHealth(); err != nil {
			log.Printf("API health check failed: %v", err)
			os.Exit(1)
		}
		return
	}
	ctx := context.Background()
	dbURL := env("DATABASE_URL", "postgres://infrapilot:infrapilot@localhost:5432/infrapilot?sslmode=disable")
	db, err := database.Connect(ctx, dbURL)
	if err != nil {
		log.Fatalf("database connection failed: %v", err)
	}
	defer db.Close()
	pki, err := agentpki.LoadOrCreate(env("AGENT_CA_DIR", "./data/agent-ca"))
	if err != nil {
		log.Fatalf("load agent CA: %v", err)
	}
	mailer, err := newSMTPMailerFromEnv()
	if err != nil {
		log.Fatalf("configure password reset mailer: %v", err)
	}
	cookieSecure, err := strconv.ParseBool(env("COOKIE_SECURE", "false"))
	if err != nil {
		log.Fatalf("parse COOKIE_SECURE: %v", err)
	}
	var deploymentSecrets *deploymentsecret.Box
	if encryptionKey := strings.TrimSpace(os.Getenv("DEPLOYMENT_ENCRYPTION_KEY")); encryptionKey != "" {
		deploymentSecrets, err = deploymentsecret.NewFromBase64(encryptionKey)
		if err != nil {
			log.Fatalf("configure deployment encryption: %v", err)
		}
	}
	artifactStore, err := infrapilot_artifact.NewS3StoreFromEnv()
	if err != nil {
		log.Fatalf("configure artifact object storage: %v", err)
	}
	githubApp, err := newGitHubAppFromEnv()
	if err != nil {
		log.Fatalf("configure GitHub App integration: %v", err)
	}

	api := &API{
		db:                   db,
		redis:                infrapilot_redis.New(env("REDIS_URL", "redis://localhost:6379")),
		secret:               env("JWT_SECRET", "development-secret-change-me"),
		pki:                  pki,
		lokiURL:              strings.TrimRight(env("LOKI_URL", "http://loki:3100"), "/"),
		lokiClient:           &http.Client{Timeout: 10 * time.Second},
		mailer:               mailer,
		passwordResetBaseURL: env("PUBLIC_APP_URL", "http://localhost"),
		cookieSecure:         cookieSecure,
		deploymentSecrets:    deploymentSecrets,
		artifactStore:        artifactStore,
		githubApp:            githubApp,
	}
	defer api.redis.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/health", api.health)
	mux.HandleFunc("/openapi.yaml", api.openAPI)
	mux.Handle("/api/v1/github/installations", api.requireAuth(http.HandlerFunc(api.githubInstallations)))
	mux.Handle("/api/v1/github/installations/", api.requireAuth(http.HandlerFunc(api.githubInstallationRoute)))
	mux.HandleFunc("/api/v1/github/setup", api.githubSetup)
	mux.HandleFunc("/api/v1/webhooks/github", api.githubWebhook)
	mux.HandleFunc("/api/v1/auth/register", api.register)
	mux.HandleFunc("/api/v1/auth/login", api.login)
	mux.HandleFunc("/api/v1/auth/refresh", api.refresh)
	mux.HandleFunc("/api/v1/auth/logout", api.logout)
	mux.HandleFunc("/api/v1/auth/password-reset/request", api.requestPasswordReset)
	mux.HandleFunc("/api/v1/auth/password-reset/confirm", api.confirmPasswordReset)
	mux.Handle("/api/v1/auth/sessions", api.requireAuth(http.HandlerFunc(api.sessions)))
	mux.Handle("/api/v1/auth/sessions/", api.requireAuth(http.HandlerFunc(api.sessionRoute)))
	mux.Handle("/api/v1/users/me", api.requireAuth(http.HandlerFunc(api.me)))
	mux.Handle("/api/v1/organizations", api.requireAuth(http.HandlerFunc(api.organizations)))
	mux.Handle("/api/v1/organizations/", api.requireAuth(http.HandlerFunc(api.organizationRoute)))
	mux.Handle("/api/v1/servers", api.requireAuth(http.HandlerFunc(api.servers)))
	mux.Handle("/api/v1/servers/registration-tokens", api.requireAuth(http.HandlerFunc(api.createAgentRegistrationToken)))
	mux.Handle("/api/v1/servers/", api.requireAuth(http.HandlerFunc(api.serverRoute)))
	mux.Handle("/api/v1/jobs", api.requireAuth(http.HandlerFunc(api.jobs)))
	mux.Handle("/api/v1/applications", api.requireAuth(http.HandlerFunc(api.applications)))
	mux.Handle("/api/v1/applications/", api.requireAuth(http.HandlerFunc(api.applicationRoute)))
	mux.Handle("/api/v1/deployments/", api.requireAuth(http.HandlerFunc(api.deploymentRoute)))
	mux.Handle("/api/v1/workflows", api.requireAuth(http.HandlerFunc(api.workflows)))
	mux.Handle("/api/v1/workflows/", api.requireAuth(http.HandlerFunc(api.workflowRoute)))
	mux.Handle("/api/v1/workflow-runs/", api.requireAuth(http.HandlerFunc(api.workflowRunRoute)))
	mux.Handle("/api/v1/monitors", api.requireAuth(http.HandlerFunc(api.monitors)))
	mux.Handle("/api/v1/monitors/", api.requireAuth(http.HandlerFunc(api.monitorRoute)))
	mux.Handle("/api/v1/logs", api.requireAuth(http.HandlerFunc(api.searchLogs)))
	mux.Handle("/api/v1/incidents", api.requireAuth(http.HandlerFunc(api.incidents)))
	mux.Handle("/api/v1/incidents/", api.requireAuth(http.HandlerFunc(api.incidentRoute)))
	mux.Handle("/api/v1/maintenance-windows", api.requireAuth(http.HandlerFunc(api.maintenanceWindows)))
	mux.Handle("/api/v1/maintenance-windows/", api.requireAuth(http.HandlerFunc(api.maintenanceWindowRoute)))
	mux.Handle("/api/v1/notification-channels", api.requireAuth(http.HandlerFunc(api.notificationChannels)))
	mux.Handle("/api/v1/notification-channels/", api.requireAuth(http.HandlerFunc(api.notificationChannelRoute)))
	mux.Handle("/api/v1/status-pages", api.requireAuth(http.HandlerFunc(api.statusPages)))
	mux.Handle("/api/v1/status-pages/", api.requireAuth(http.HandlerFunc(api.statusPageRoute)))
	mux.HandleFunc("/api/v1/status/", api.publicStatusPage)

	names := strings.Split(env("AGENT_SERVER_NAMES", "localhost,api"), ",")
	serverCertificate, err := pki.ServerCertificate(names)
	if err != nil {
		log.Fatalf("create agent API TLS certificate: %v", err)
	}
	agentMux := api.agentHandler()
	tlsServer := &http.Server{
		Addr:              env("AGENT_TLS_ADDR", ":8443"),
		Handler:           agentMux,
		ReadHeaderTimeout: 5 * time.Second,
		TLSConfig: &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{serverCertificate},
			ClientCAs:    pki.ClientCAs(),
			ClientAuth:   tls.VerifyClientCertIfGiven,
		},
	}
	go func() {
		log.Printf("InfraPilot Agent mTLS API listening on %s", tlsServer.Addr)
		if err := tlsServer.ListenAndServeTLS("", ""); err != nil {
			log.Fatalf("Agent mTLS API failed: %v", err)
		}
	}()

	handler := cors(mux)
	addr := env("HTTP_ADDR", ":8080")
	log.Printf("InfraPilot API listening on %s", addr)
	server := &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       2 * time.Minute,
	}
	if err := server.ListenAndServe(); err != nil {
		log.Fatal(err)
	}
}

func checkAPIHealth() error {
	client := &http.Client{Timeout: 2 * time.Second}
	response, err := client.Get("http://127.0.0.1:8080/api/v1/health")
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return errors.New("health endpoint returned " + response.Status)
	}
	return nil
}

func env(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Idempotency-Key")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	if err := decoder.Decode(dst); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON", "code": "INVALID_JSON"})
		return false
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "request body must contain one JSON value", "code": "INVALID_JSON"})
		return false
	}
	return true
}

func (a *API) health(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	dbErr := a.db.Ping(ctx)
	status := "healthy"
	code := http.StatusOK
	if dbErr != nil {
		status = "degraded"
		code = http.StatusServiceUnavailable
	}
	writeJSON(w, code, map[string]any{"status": status, "service": "infrapilot-api", "database": dbErr == nil})
}

func (a *API) openAPI(w http.ResponseWriter, r *http.Request) {
	content, err := os.ReadFile("docs/openapi/openapi.yaml")
	if err != nil {
		content, err = os.ReadFile("/docs/openapi/openapi.yaml")
	}
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "OpenAPI document not found"})
		return
	}
	w.Header().Set("Content-Type", "application/yaml")
	w.Write(content)
}

func (a *API) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader := r.Header.Get("Authorization")
		if !strings.HasPrefix(authHeader, "Bearer ") {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "missing bearer token", "code": "UNAUTHORIZED"})
			return
		}
		claims, err := infrapilot_auth.Verify(strings.TrimPrefix(authHeader, "Bearer "), a.secret)
		if err != nil {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid or expired token", "code": "UNAUTHORIZED"})
			return
		}
		sessionID, err := uuid.Parse(claims.SessionID)
		if err != nil {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid or expired token", "code": "UNAUTHORIZED"})
			return
		}
		command, err := a.db.Exec(r.Context(), `UPDATE auth_sessions SET last_seen_at=NOW()
			WHERE id=$1 AND user_id=$2 AND organization_id=$3
				AND revoked_at IS NULL AND expires_at>NOW()`,
			sessionID, claims.UserID, claims.OrgID)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not validate session"})
			return
		}
		if command.RowsAffected() != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "session has been revoked or expired", "code": "UNAUTHORIZED"})
			return
		}
		ctx := context.WithValue(r.Context(), claimsContextKey{}, claims)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func claimsFrom(r *http.Request) *infrapilot_auth.Claims {
	claims, _ := r.Context().Value(claimsContextKey{}).(*infrapilot_auth.Claims)
	return claims
}

func (a *API) register(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var input struct {
		Organization string `json:"organization"`
		Email        string `json:"email"`
		Password     string `json:"password"`
		Name         string `json:"name"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	input.Email = strings.TrimSpace(strings.ToLower(input.Email))
	if input.Organization == "" || input.Email == "" || len(input.Password) < 8 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "organization, email and password (8+ chars) are required", "code": "VALIDATION_ERROR"})
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(input.Password), bcrypt.DefaultCost)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not hash password"})
		return
	}

	tx, err := a.db.Begin(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "database unavailable"})
		return
	}
	defer tx.Rollback(r.Context())

	orgID := uuid.New()
	slug := strings.ToLower(strings.ReplaceAll(input.Organization, " ", "-"))
	if _, err = tx.Exec(r.Context(), `INSERT INTO organizations(id,name,slug) VALUES($1,$2,$3)`, orgID, input.Organization, slug); err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "organization slug already exists", "code": "CONFLICT"})
		return
	}
	userID := uuid.New()
	if _, err = tx.Exec(r.Context(), `INSERT INTO users(id,email,full_name,password_hash) VALUES($1,$2,$3,$4)`, userID, input.Email, input.Name, string(hash)); err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "email already exists", "code": "CONFLICT"})
		return
	}
	roleID := uuid.New()
	if _, err = tx.Exec(r.Context(), `INSERT INTO roles(id,organization_id,name,is_system) VALUES($1,$2,'Owner',true)`, roleID, orgID); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not create role"})
		return
	}
	if _, err = tx.Exec(r.Context(), `INSERT INTO role_permissions(role_id,permission_id)
		SELECT $1,id FROM permissions`, roleID); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not grant permissions"})
		return
	}
	if _, err = tx.Exec(r.Context(), `INSERT INTO organization_members(organization_id,user_id,role_id) VALUES($1,$2,$3)`, orgID, userID, roleID); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not add organization member"})
		return
	}
	if err = tx.Commit(r.Context()); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not complete registration"})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": userID, "email": input.Email, "organization_id": orgID})
}

func (a *API) me(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	c := claimsFrom(r)
	var email, name string
	err := a.db.QueryRow(r.Context(), `SELECT email,COALESCE(full_name,'') FROM users WHERE id=$1`, c.UserID).Scan(&email, &name)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "user not found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": c.UserID, "email": email, "name": name, "role": c.Role, "organization_id": c.OrgID, "permissions": c.Permissions})
}

func (a *API) organizations(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	c := claimsFrom(r)
	rows, err := a.db.Query(r.Context(), `SELECT o.id,o.name,o.slug,o.created_at FROM organizations o
		JOIN organization_members om ON om.organization_id=o.id WHERE om.user_id=$1`, c.UserID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "database query failed"})
		return
	}
	defer rows.Close()
	var result []map[string]any
	for rows.Next() {
		var id, name, slug string
		var created time.Time
		if rows.Scan(&id, &name, &slug, &created) == nil {
			result = append(result, map[string]any{"id": id, "name": name, "slug": slug, "created_at": created})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": result})
}

func (a *API) organizationRoute(w http.ResponseWriter, r *http.Request) {
	c := claimsFrom(r)
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) < 5 || parts[2] != "organizations" || parts[3] != c.OrgID || parts[4] != "members" {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "organization not found"})
		return
	}
	if !a.requirePermission(r, "team.read") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden", "code": "FORBIDDEN"})
		return
	}
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	rows, err := a.db.Query(r.Context(), `SELECT u.id,u.email,COALESCE(u.full_name,''),r.name,om.status
		FROM organization_members om JOIN users u ON u.id=om.user_id JOIN roles r ON r.id=om.role_id
		WHERE om.organization_id=$1`, c.OrgID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "database query failed"})
		return
	}
	defer rows.Close()
	var members []map[string]any
	for rows.Next() {
		var id, email, name, role, status string
		if rows.Scan(&id, &email, &name, &role, &status) == nil {
			members = append(members, map[string]any{"id": id, "email": email, "name": name, "role": role, "status": status})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": members})
}

func (a *API) requirePermission(r *http.Request, permission string) bool {
	c := claimsFrom(r)
	if c == nil {
		return false
	}
	for _, code := range c.Permissions {
		if code == permission {
			return true
		}
	}
	return false
}

func (a *API) servers(w http.ResponseWriter, r *http.Request) {
	c := claimsFrom(r)
	switch r.Method {
	case http.MethodGet:
		if !a.requirePermission(r, "server.read") {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden", "code": "FORBIDDEN"})
			return
		}
		rows, err := a.db.Query(r.Context(), `SELECT s.id,s.name,COALESCE(s.hostname,''),COALESCE(s.os_name,''),`+effectiveServerStatusSQL+`,
			COALESCE(s.last_seen_at,s.created_at),s.created_at FROM servers s WHERE s.organization_id=$1 ORDER BY s.created_at DESC`, c.OrgID)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "database query failed"})
			return
		}
		defer rows.Close()
		var servers []map[string]any
		for rows.Next() {
			var id, name, hostname, osName, status string
			var lastSeen, created time.Time
			if rows.Scan(&id, &name, &hostname, &osName, &status, &lastSeen, &created) == nil {
				servers = append(servers, map[string]any{"id": id, "name": name, "hostname": hostname, "os": osName, "status": status, "last_seen_at": lastSeen, "created_at": created})
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": servers})
	case http.MethodPost:
		if !a.requirePermission(r, "server.update") {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden", "code": "FORBIDDEN"})
			return
		}
		var input struct {
			Name      string `json:"name"`
			Hostname  string `json:"hostname"`
			IPAddress string `json:"ip_address"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		if strings.TrimSpace(input.Name) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "name is required", "code": "VALIDATION_ERROR"})
			return
		}
		serverID := uuid.New()
		_, err := a.db.Exec(r.Context(), `INSERT INTO servers(id,organization_id,name,hostname,ip_address,status)
			VALUES($1,$2,$3,$4,NULLIF($5,'')::inet,'pending')`, serverID, c.OrgID, input.Name, input.Hostname, input.IPAddress)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not create server"})
			return
		}
		if _, err := a.createJob(r.Context(), c.OrgID, &serverID, "server.inventory", map[string]any{"server_id": serverID}); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not queue server inventory"})
			return
		}
		a.audit(r.Context(), c.OrgID, c.UserID, "server.create", "server", serverID.String(), "SUCCESS", r.RemoteAddr, nil)
		writeJSON(w, http.StatusCreated, map[string]any{"id": serverID, "name": input.Name, "status": "pending"})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
	}
}

func (a *API) serverRoute(w http.ResponseWriter, r *http.Request) {
	c := claimsFrom(r)
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) < 4 {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "server not found"})
		return
	}
	serverID := parts[3]
	if r.Method == http.MethodGet && len(parts) == 4 {
		if !a.requirePermission(r, "server.read") {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
			return
		}
		var name, status string
		var hostname, osName, osVersion, architecture sql.NullString
		var agentVersion sql.NullString
		var lastSeen sql.NullTime
		err := a.db.QueryRow(r.Context(), `SELECT s.name,`+effectiveServerStatusSQL+`,s.hostname,s.os_name,s.os_version,s.architecture,
			s.agent_version,s.last_seen_at FROM servers s WHERE s.id=$1 AND s.organization_id=$2`,
			serverID, c.OrgID).Scan(&name, &status, &hostname, &osName, &osVersion, &architecture, &agentVersion, &lastSeen)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusNotFound, map[string]any{"error": "server not found"})
			} else {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "database query failed"})
			}
			return
		}
		text := func(value sql.NullString) string { return value.String }
		var lastSeenAt any
		if lastSeen.Valid {
			lastSeenAt = lastSeen.Time
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"id": serverID, "name": name, "status": status, "hostname": text(hostname),
			"agent_version": text(agentVersion), "last_seen_at": lastSeenAt,
			"os": map[string]any{"name": text(osName), "version": text(osVersion), "architecture": text(architecture)},
		})
		return
	}
	if r.Method == http.MethodPut && len(parts) == 4 {
		if !a.requirePermission(r, "server.update") {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden", "code": "FORBIDDEN"})
			return
		}
		var input struct {
			Name string `json:"name"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		input.Name = strings.TrimSpace(input.Name)
		if input.Name == "" || len(input.Name) > 150 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "name must contain 1 to 150 characters", "code": "VALIDATION_ERROR"})
			return
		}
		parsedServerID, err := uuid.Parse(serverID)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid server id"})
			return
		}
		var updatedName string
		err = a.db.QueryRow(r.Context(), `UPDATE servers SET name=$3,updated_at=NOW()
			WHERE id=$1 AND organization_id=$2 RETURNING name`, parsedServerID, c.OrgID, input.Name).Scan(&updatedName)
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "server not found"})
			return
		}
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not update server settings"})
			return
		}
		a.audit(r.Context(), c.OrgID, c.UserID, "server.update", "server", parsedServerID.String(), "SUCCESS", r.RemoteAddr, map[string]any{"name": updatedName})
		writeJSON(w, http.StatusOK, map[string]any{"id": parsedServerID, "name": updatedName})
		return
	}
	if len(parts) < 5 {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "route not found"})
		return
	}
	parsedServerID, err := uuid.Parse(serverID)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid server id"})
		return
	}
	var serverExists bool
	if err := a.db.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM servers WHERE id=$1 AND organization_id=$2)`, parsedServerID, c.OrgID).Scan(&serverExists); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "database query failed"})
		return
	}
	if !serverExists {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "server not found"})
		return
	}
	if parts[4] == "credentials" {
		a.serverCredentialRoute(w, r, parsedServerID, parts[5:])
		return
	}
	if r.Method == http.MethodGet && len(parts) == 5 && parts[4] == "metrics" {
		a.serverMetrics(w, r, parsedServerID)
		return
	}
	if r.Method == http.MethodGet && len(parts) == 6 && parts[4] == "services" && parts[5] == "inventory" {
		a.serverServiceInventory(w, r, parsedServerID)
		return
	}
	if r.Method == http.MethodGet && len(parts) == 6 && parts[4] == "containers" && parts[5] == "inventory" {
		a.serverContainerInventory(w, r, parsedServerID)
		return
	}
	if r.Method == http.MethodGet && len(parts) == 6 && parts[4] == "processes" && parts[5] == "inventory" {
		a.serverProcessInventory(w, r, parsedServerID)
		return
	}
	if r.Method == http.MethodGet && len(parts) == 6 && parts[4] == "ports" && parts[5] == "inventory" {
		a.serverPortInventory(w, r, parsedServerID)
		return
	}
	if r.Method == http.MethodGet && len(parts) == 6 && parts[4] == "firewall" && parts[5] == "inventory" {
		a.serverFirewallInventory(w, r, parsedServerID)
		return
	}
	if r.Method == http.MethodGet && len(parts) == 5 && parts[4] == "services" {
		if !a.requirePermission(r, "server.read") {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
			return
		}
		jobID, err := a.createJob(r.Context(), c.OrgID, &parsedServerID, "system.service.list", map[string]any{})
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not queue service inventory"})
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]any{"job_id": jobID, "status": "queued"})
		return
	}
	if r.Method == http.MethodGet && len(parts) == 7 && parts[4] == "services" && parts[6] == "status" {
		if !a.requirePermission(r, "server.read") {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
			return
		}
		if r.Method == http.MethodGet && len(parts) == 7 && parts[4] == "services" && parts[6] == "logs" {
			if !a.requirePermission(r, "server.read") {
				writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
				return
			}
			serviceName := parts[5]
			if !validServiceUnit.MatchString(serviceName) {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid systemd service unit", "code": "VALIDATION_ERROR"})
				return
			}
			var serviceExists bool
			if err := a.db.QueryRow(r.Context(), `SELECT EXISTS(
				SELECT 1 FROM server_services WHERE server_id=$1 AND service_name=$2)`,
				parsedServerID, serviceName).Scan(&serviceExists); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not verify service inventory"})
				return
			}
			if !serviceExists {
				writeJSON(w, http.StatusNotFound, map[string]any{"error": "service not found in server inventory"})
				return
			}
			jobID, err := a.createJob(r.Context(), c.OrgID, &parsedServerID, "system.service.logs", map[string]any{"service": serviceName})
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not queue service logs"})
				return
			}
			writeJSON(w, http.StatusAccepted, map[string]any{"job_id": jobID, "status": "queued"})
			return
		}
		jobID, err := a.createJob(r.Context(), c.OrgID, &parsedServerID, "system.service.status", map[string]any{"service": parts[5]})
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not queue service status"})
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]any{"job_id": jobID, "status": "queued"})
		return
	}
	if r.Method == http.MethodGet && len(parts) == 5 && parts[4] == "containers" {
		if !a.requirePermission(r, "server.read") {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
			return
		}
		jobID, err := a.createJob(r.Context(), c.OrgID, &parsedServerID, "docker.container.list", map[string]any{})
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not queue container inventory"})
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]any{"job_id": jobID, "status": "queued"})
		return
	}
	if r.Method == http.MethodGet && len(parts) == 5 && parts[4] == "processes" {
		if !a.requirePermission(r, "server.read") {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
			return
		}
		jobID, err := a.createJob(r.Context(), c.OrgID, &parsedServerID, "system.process.list", map[string]any{})
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not queue process inventory"})
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]any{"job_id": jobID, "status": "queued"})
		return
	}
	if r.Method == http.MethodGet && len(parts) == 5 && parts[4] == "ports" {
		if !a.requirePermission(r, "server.read") {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
			return
		}
		jobID, err := a.createJob(r.Context(), c.OrgID, &parsedServerID, "system.port.list", map[string]any{})
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not queue listening port inventory"})
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]any{"job_id": jobID, "status": "queued"})
		return
	}
	if r.Method == http.MethodGet && len(parts) == 5 && parts[4] == "firewall" {
		if !a.requirePermission(r, "server.read") {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden", "code": "FORBIDDEN"})
			return
		}
		jobID, err := a.createJob(r.Context(), c.OrgID, &parsedServerID, "system.firewall.list", map[string]any{})
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not queue firewall inventory"})
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]any{"job_id": jobID, "status": "queued"})
		return
	}
	if r.Method == http.MethodGet && len(parts) == 7 && parts[4] == "containers" && parts[6] == "logs" {
		if !a.requirePermission(r, "server.read") {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
			return
		}
		containerID := parts[5]
		jobID, err := a.createJob(r.Context(), c.OrgID, &parsedServerID, "docker.container.logs", map[string]any{"container_id": containerID})
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not queue container logs"})
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]any{"job_id": jobID, "status": "queued"})
		return
	}
	if r.Method == http.MethodGet && len(parts) == 5 && parts[4] == "images" {
		if !a.requirePermission(r, "server.read") {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
			return
		}
		jobID, err := a.createJob(r.Context(), c.OrgID, &parsedServerID, "docker.image.list", map[string]any{})
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not queue image inventory"})
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]any{"job_id": jobID, "status": "queued"})
		return
	}
	if r.Method == http.MethodPost && len(parts) == 6 && parts[4] == "services" {
		action := parts[5]
		permission := "server.service." + action
		if action != "start" && action != "stop" && action != "restart" && action != "enable" && action != "disable" {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "unsupported service action"})
			return
		}
		if !a.requirePermission(r, permission) {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
			return
		}
		serviceName := r.URL.Query().Get("name")
		if serviceName == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "name query parameter is required"})
			return
		}
		jobID, err := a.createJob(r.Context(), c.OrgID, &parsedServerID, "system.service."+action, map[string]any{"service": serviceName})
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not queue service action"})
			return
		}
		a.audit(r.Context(), c.OrgID, c.UserID, permission, "server", serverID, "QUEUED", r.RemoteAddr, map[string]any{"service": serviceName})
		writeJSON(w, http.StatusAccepted, map[string]any{"job_id": jobID, "status": "queued"})
		return
	}
	if r.Method == http.MethodPost && len(parts) == 6 && parts[4] == "containers" {
		action := parts[5]
		if action != "start" && action != "stop" && action != "restart" {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "unsupported container action"})
			return
		}
		if !a.requirePermission(r, "server.update") {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
			return
		}
		containerID := r.URL.Query().Get("container_id")
		if containerID == "" || len(containerID) > 128 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "container_id query parameter is required"})
			return
		}
		jobID, err := a.createJob(r.Context(), c.OrgID, &parsedServerID, "docker.container."+action, map[string]any{"container_id": containerID})
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not queue container action"})
			return
		}
		a.audit(r.Context(), c.OrgID, c.UserID, "docker.container."+action, "server", serverID, "QUEUED", r.RemoteAddr, map[string]any{"container_id": containerID})
		writeJSON(w, http.StatusAccepted, map[string]any{"job_id": jobID, "status": "queued"})
		return
	}
	writeJSON(w, http.StatusNotFound, map[string]any{"error": "route not found"})
}

func (a *API) jobs(w http.ResponseWriter, r *http.Request) {
	c := claimsFrom(r)
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	if !a.requirePermission(r, "job.read") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden", "code": "FORBIDDEN"})
		return
	}
	var serverID any
	if rawServerID := r.URL.Query().Get("server_id"); rawServerID != "" {
		parsedServerID, err := uuid.Parse(rawServerID)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid server_id"})
			return
		}
		serverID = parsedServerID
	}
	rows, err := a.db.Query(r.Context(), `SELECT id,type,status,COALESCE(error_message,''),COALESCE(result,'{}'::jsonb),created_at,updated_at
		FROM jobs WHERE organization_id=$1 AND ($2::uuid IS NULL OR server_id=$2)
		ORDER BY created_at DESC LIMIT 100`, c.OrgID, serverID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "database query failed"})
		return
	}
	defer rows.Close()
	var jobs []map[string]any
	for rows.Next() {
		var id, jobType, status, errText string
		var result []byte
		var created, updated time.Time
		if rows.Scan(&id, &jobType, &status, &errText, &result, &created, &updated) == nil {
			jobs = append(jobs, map[string]any{"id": id, "type": jobType, "status": status, "error": errText, "result": json.RawMessage(result), "created_at": created, "updated_at": updated})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": jobs})
}

func (a *API) createJob(ctx context.Context, orgID string, serverID *uuid.UUID, jobType string, payload map[string]any) (uuid.UUID, error) {
	jobID := uuid.New()
	executionTarget := "worker"
	if isAgentJob(jobType) {
		executionTarget = "agent"
	}
	retrySafe := retrySafeAgentJob(jobType) || jobType == "deployment.dispatch"
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return uuid.Nil, err
	}
	tx, err := a.db.Begin(ctx)
	if err != nil {
		return uuid.Nil, err
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `INSERT INTO jobs
		(id,organization_id,server_id,type,payload,status,retry_safe,execution_target)
		VALUES($1,$2,$3,$4,$5,'pending',$6,$7)`,
		jobID, orgID, serverID, jobType, payloadJSON, retrySafe, executionTarget); err != nil {
		return uuid.Nil, err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO outbox(aggregate_type,aggregate_id,event_type,payload)
		VALUES('job',$1,'job.created',$2)`, jobID, payloadJSON); err != nil {
		return uuid.Nil, err
	}
	if err = tx.Commit(ctx); err != nil {
		return uuid.Nil, err
	}
	if executionTarget == "agent" {
		return jobID, nil
	}
	if err := a.redis.LPush(ctx, "infrapilot:worker:jobs", jobID.String()).Err(); err != nil {
		log.Printf("job %s is persisted; Redis enqueue deferred to outbox: %v", jobID, err)
		return jobID, nil
	}
	if _, err := a.db.Exec(ctx, `UPDATE outbox SET delivered_at=NOW(),attempts=attempts+1
		WHERE aggregate_id=$1 AND delivered_at IS NULL`, jobID); err != nil {
		log.Printf("job %s queued; outbox delivery acknowledgement failed: %v", jobID, err)
	}
	return jobID, nil
}

func (a *API) audit(ctx context.Context, orgID, userID, action, resourceType, resourceID, result, ip string, metadata map[string]any) {
	if metadata == nil {
		metadata = map[string]any{}
	}
	metadataJSON, _ := json.Marshal(metadata)
	host, _, err := net.SplitHostPort(ip)
	if err == nil {
		ip = host
	}
	if _, err := a.db.Exec(ctx, `INSERT INTO audit_logs(organization_id,user_id,action,resource_type,resource_id,result,ip_address,metadata)
		VALUES(NULLIF($1,'')::uuid,NULLIF($2,'')::uuid,$3,$4,$5,$6,NULLIF($7,'')::inet,$8)`,
		orgID, userID, action, resourceType, resourceID, result, ip, metadataJSON); err != nil {
		log.Printf("audit insert failed for action %s: %v", action, err)
	}
}
