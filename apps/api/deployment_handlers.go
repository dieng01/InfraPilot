package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/distribution/reference"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func (a *API) applications(w http.ResponseWriter, r *http.Request) {
	claims := claimsFrom(r)
	switch r.Method {
	case http.MethodGet:
		if !a.requirePermission(r, "deployment.read") {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden", "code": "FORBIDDEN"})
			return
		}
		rows, err := a.db.Query(r.Context(), `SELECT id,name,app_type,created_at
			FROM applications WHERE organization_id=$1 ORDER BY created_at DESC`, claims.OrgID)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not list applications"})
			return
		}
		defer rows.Close()
		data := make([]map[string]any, 0)
		for rows.Next() {
			var id, name, appType string
			var createdAt time.Time
			if err := rows.Scan(&id, &name, &appType, &createdAt); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not read applications"})
				return
			}
			data = append(data, map[string]any{"id": id, "name": name, "app_type": appType, "created_at": createdAt})
		}
		if err := rows.Err(); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not read applications"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": data})
	case http.MethodPost:
		if !a.requirePermission(r, "deployment.create") {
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
		id := uuid.New()
		if _, err := a.db.Exec(r.Context(), `INSERT INTO applications(id,organization_id,name,app_type)
			VALUES($1,$2,$3,'docker')`, id, claims.OrgID, input.Name); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not create application"})
			return
		}
		a.audit(r.Context(), claims.OrgID, claims.UserID, "application.create", "application", id.String(), "SUCCESS", r.RemoteAddr, nil)
		writeJSON(w, http.StatusCreated, map[string]any{"id": id, "name": input.Name, "app_type": "docker"})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
	}
}

func (a *API) applicationRoute(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) < 4 || parts[2] != "applications" {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "application not found"})
		return
	}
	applicationID, err := uuid.Parse(parts[3])
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "application not found"})
		return
	}
	if len(parts) == 5 && parts[4] == "environments" {
		a.applicationEnvironments(w, r, applicationID)
		return
	}
	if len(parts) == 5 && parts[4] == "deployments" {
		a.applicationDeployments(w, r, applicationID)
		return
	}
	if len(parts) == 5 && parts[4] == "artifacts" {
		a.applicationArtifacts(w, r, applicationID)
		return
	}
	if len(parts) == 5 && parts[4] == "github" {
		a.applicationGitHubRepository(w, r, applicationID)
		return
	}
	if len(parts) == 5 && parts[4] == "domains" {
		a.applicationDomains(w, r, applicationID)
		return
	}
	if (len(parts) == 6 || len(parts) == 7) && parts[4] == "domains" &&
		(len(parts) == 6 || parts[6] == "verify") {
		domainID, err := uuid.Parse(parts[5])
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "domain not found"})
			return
		}
		action := ""
		if len(parts) == 7 {
			action = "verify"
		}
		a.applicationDomainRoute(w, r, applicationID, domainID, action)
		return
	}
	if len(parts) == 6 && parts[4] == "artifacts" {
		artifactID, err := uuid.Parse(parts[5])
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "artifact not found"})
			return
		}
		a.applicationArtifactRoute(w, r, applicationID, artifactID)
		return
	}
	if len(parts) == 7 && parts[4] == "environments" && parts[6] == "variables" {
		environmentID, err := uuid.Parse(parts[5])
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "environment not found"})
			return
		}
		a.environmentVariables(w, r, applicationID, environmentID)
		return
	}
	writeJSON(w, http.StatusNotFound, map[string]any{"error": "application route not found"})
}

func (a *API) applicationEnvironments(w http.ResponseWriter, r *http.Request, applicationID uuid.UUID) {
	claims := claimsFrom(r)
	if r.Method == http.MethodGet {
		if !a.requirePermission(r, "deployment.read") {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden", "code": "FORBIDDEN"})
			return
		}
		rows, err := a.db.Query(r.Context(), `SELECT e.id,e.name,e.environment_type,e.server_id,s.name
			FROM environments e JOIN applications a ON a.id=e.application_id
			LEFT JOIN servers s ON s.id=e.server_id
			WHERE e.application_id=$1 AND a.organization_id=$2 ORDER BY e.name`, applicationID, claims.OrgID)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not list environments"})
			return
		}
		defer rows.Close()
		data := make([]map[string]any, 0)
		for rows.Next() {
			var id, name, environmentType string
			var serverID, serverName sql.NullString
			if err := rows.Scan(&id, &name, &environmentType, &serverID, &serverName); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not read environments"})
				return
			}
			data = append(data, map[string]any{
				"id": id, "name": name, "environment_type": environmentType,
				"server_id": nullableString(serverID), "server_name": nullableString(serverName),
			})
		}
		if err := rows.Err(); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not read environments"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": data})
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	if !a.requirePermission(r, "deployment.create") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden", "code": "FORBIDDEN"})
		return
	}
	var input struct {
		Name            string `json:"name"`
		EnvironmentType string `json:"environment_type"`
		ServerID        string `json:"server_id"`
		Domain          string `json:"domain"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	input.Name = strings.TrimSpace(input.Name)
	input.EnvironmentType = strings.TrimSpace(input.EnvironmentType)
	input.Domain = strings.TrimSpace(input.Domain)
	serverID, err := uuid.Parse(input.ServerID)
	if err != nil || input.Name == "" || len(input.Name) > 50 ||
		(input.EnvironmentType != "development" && input.EnvironmentType != "staging" && input.EnvironmentType != "production") ||
		len(input.Domain) > 255 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid environment name, type, server_id or domain", "code": "VALIDATION_ERROR"})
		return
	}
	id := uuid.New()
	command, err := a.db.Exec(r.Context(), `INSERT INTO environments(id,application_id,name,environment_type,server_id,domain)
		SELECT $1,a.id,$4,$5,s.id,NULLIF($6,'')
		FROM applications a JOIN servers s ON s.id=$3 AND s.organization_id=a.organization_id
		WHERE a.id=$2 AND a.organization_id=$7`,
		id, applicationID, serverID, input.Name, input.EnvironmentType, input.Domain, claims.OrgID)
	if err != nil {
		if isUniqueConstraintViolation(err) {
			writeJSON(w, http.StatusConflict, map[string]any{"error": "an environment with this name already exists"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not create environment"})
		return
	}
	if command.RowsAffected() != 1 {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "application or server not found"})
		return
	}
	a.audit(r.Context(), claims.OrgID, claims.UserID, "environment.create", "environment", id.String(), "SUCCESS", r.RemoteAddr, nil)
	writeJSON(w, http.StatusCreated, map[string]any{
		"id": id, "application_id": applicationID, "name": input.Name,
		"environment_type": input.EnvironmentType, "server_id": serverID,
	})
}

func (a *API) applicationDeployments(w http.ResponseWriter, r *http.Request, applicationID uuid.UUID) {
	claims := claimsFrom(r)
	if r.Method == http.MethodGet {
		if !a.requirePermission(r, "deployment.read") {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden", "code": "FORBIDDEN"})
			return
		}
		rows, err := a.db.Query(r.Context(), `SELECT d.id,d.environment_id,e.name,d.deployment_type,
			CASE WHEN d.deployment_type='compose' THEN 'Compose ('||jsonb_array_length(d.compose_spec->'services')||' services)' ELSE d.image_ref END,
			d.container_port,d.host_port,
			d.status,d.container_id,d.error_message,d.created_at,d.started_at,d.completed_at
			FROM deployments d JOIN applications a ON a.id=d.application_id
			JOIN environments e ON e.id=d.environment_id
			WHERE d.application_id=$1 AND a.organization_id=$2 ORDER BY d.created_at DESC LIMIT 100`,
			applicationID, claims.OrgID)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not list deployments"})
			return
		}
		defer rows.Close()
		data := make([]map[string]any, 0)
		for rows.Next() {
			var id, environmentID, environmentName, deploymentType, image, status string
			var containerPort int
			var hostPort sql.NullInt64
			var containerID, errorMessage sql.NullString
			var createdAt time.Time
			var startedAt, completedAt sql.NullTime
			if err := rows.Scan(&id, &environmentID, &environmentName, &deploymentType, &image, &containerPort, &hostPort,
				&status, &containerID, &errorMessage, &createdAt, &startedAt, &completedAt); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not read deployments"})
				return
			}
			data = append(data, map[string]any{
				"id": id, "environment_id": environmentID, "environment_name": environmentName,
				"deployment_type": deploymentType, "image": image, "container_port": containerPort, "host_port": nullableInt64(hostPort),
				"status": status, "container_id": nullableString(containerID), "error": nullableString(errorMessage),
				"created_at": createdAt, "started_at": nullableTime(startedAt), "completed_at": nullableTime(completedAt),
			})
		}
		if err := rows.Err(); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not read deployments"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": data})
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	a.createDeployment(w, r, applicationID)
}

func (a *API) createDeployment(w http.ResponseWriter, r *http.Request, applicationID uuid.UUID) {
	claims := claimsFrom(r)
	if !a.requirePermission(r, "deployment.create") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden", "code": "FORBIDDEN"})
		return
	}
	var input struct {
		EnvironmentID string `json:"environment_id"`
		Image         string `json:"image"`
		ComposeYAML   string `json:"compose_yaml"`
		ContainerPort int    `json:"container_port"`
		HostPort      int    `json:"host_port"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	if input.ComposeYAML != "" {
		if input.Image != "" || input.ContainerPort != 0 || input.HostPort != 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Compose deployment cannot include image deployment fields", "code": "VALIDATION_ERROR"})
			return
		}
		a.createComposeDeployment(w, r, applicationID, input.EnvironmentID, input.ComposeYAML)
		return
	}
	environmentID, err := uuid.Parse(input.EnvironmentID)
	if err != nil || input.ContainerPort < 1 || input.ContainerPort > 65535 ||
		input.HostPort < 0 || input.HostPort > 65535 ||
		strings.TrimSpace(input.Image) != input.Image || len(input.Image) == 0 || len(input.Image) > 512 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid environment, image or port", "code": "VALIDATION_ERROR"})
		return
	}
	image, err := normalizeDockerHubImage(input.Image)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "code": "VALIDATION_ERROR"})
		return
	}
	idempotencyKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if len(idempotencyKey) > 128 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Idempotency-Key must not exceed 128 characters", "code": "VALIDATION_ERROR"})
		return
	}

	tx, err := a.db.Begin(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "database unavailable"})
		return
	}
	defer tx.Rollback(r.Context())
	var serverID uuid.UUID
	var serverStatus string
	err = tx.QueryRow(r.Context(), `SELECT e.server_id,`+effectiveServerStatusSQL+`
		FROM environments e JOIN applications app ON app.id=e.application_id
		JOIN servers s ON s.id=e.server_id
		WHERE e.id=$1 AND e.application_id=$2 AND app.organization_id=$3
		FOR UPDATE OF e,s`, environmentID, applicationID, claims.OrgID).Scan(&serverID, &serverStatus)
	if errors.Is(err, pgx.ErrNoRows) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "environment or server not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not validate deployment target"})
		return
	}
	if idempotencyKey != "" {
		var existingID, existingEnvironmentID uuid.UUID
		var existingImage, existingStatus string
		var existingContainerPort, existingHostPort int
		err = tx.QueryRow(r.Context(), `SELECT id,environment_id,image_ref,container_port,COALESCE(host_port,0),status
			FROM deployments WHERE application_id=$1 AND idempotency_key=$2`,
			applicationID, idempotencyKey).Scan(&existingID, &existingEnvironmentID, &existingImage, &existingContainerPort, &existingHostPort, &existingStatus)
		if err == nil {
			if existingEnvironmentID != environmentID || existingImage != image ||
				existingContainerPort != input.ContainerPort || existingHostPort != input.HostPort {
				writeJSON(w, http.StatusConflict, map[string]any{"error": "Idempotency-Key was already used with a different deployment request"})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"id": existingID, "status": existingStatus})
			return
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not check deployment idempotency"})
			return
		}
	}
	if err := validateDomainDeploymentPort(r.Context(), tx, environmentID, input.HostPort, false); err != nil {
		if strings.Contains(err.Error(), "must preserve") {
			writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not validate custom domain deployment ports"})
		return
	}
	if serverStatus != "online" {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "deployment target Agent is not online"})
		return
	}

	deploymentID, dispatchJobID := uuid.New(), uuid.New()
	var rollbackContainerID sql.NullString
	err = tx.QueryRow(r.Context(), `SELECT container_id FROM deployments
		WHERE environment_id=$1 AND status='succeeded' AND container_id IS NOT NULL
		ORDER BY completed_at DESC,created_at DESC LIMIT 1`, environmentID).Scan(&rollbackContainerID)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not load previous deployment"})
		return
	}
	payload, err := json.Marshal(map[string]string{"deployment_id": deploymentID.String()})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not encode deployment request"})
		return
	}
	var hostPort any
	if input.HostPort > 0 {
		hostPort = input.HostPort
	}
	var rollbackContainerValue any
	if rollbackContainerID.Valid {
		rollbackContainerValue = rollbackContainerID.String
	}
	if _, err := tx.Exec(r.Context(), `INSERT INTO jobs
		(id,organization_id,server_id,type,payload,status,retry_safe,execution_target)
		VALUES($1,$2,$3,'deployment.dispatch',$4,'pending',TRUE,'worker')`,
		dispatchJobID, claims.OrgID, serverID, payload); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not queue deployment dispatch"})
		return
	}
	inserted, err := tx.Exec(r.Context(), `INSERT INTO deployments
		(id,application_id,environment_id,image_ref,container_port,host_port,rollback_container_id,status,started_at,idempotency_key,dispatch_job_id)
		VALUES($1,$2,$3,$4,$5,$6,$7,'queued',NOW(),NULLIF($8,''),$9)
		ON CONFLICT (application_id,idempotency_key) WHERE idempotency_key IS NOT NULL DO NOTHING`,
		deploymentID, applicationID, environmentID, image, input.ContainerPort, hostPort, rollbackContainerValue, idempotencyKey, dispatchJobID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not create deployment"})
		return
	}
	if inserted.RowsAffected() == 0 {
		var existingID, existingEnvironmentID uuid.UUID
		var existingImage, existingStatus string
		var existingContainerPort, existingHostPort int
		err := tx.QueryRow(r.Context(), `SELECT id,environment_id,image_ref,container_port,COALESCE(host_port,0),status
			FROM deployments WHERE application_id=$1 AND idempotency_key=$2`,
			applicationID, idempotencyKey).Scan(&existingID, &existingEnvironmentID, &existingImage, &existingContainerPort, &existingHostPort, &existingStatus)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not load existing idempotent deployment"})
			return
		}
		if existingEnvironmentID != environmentID || existingImage != image ||
			existingContainerPort != input.ContainerPort || existingHostPort != input.HostPort {
			writeJSON(w, http.StatusConflict, map[string]any{"error": "Idempotency-Key was already used with a different deployment request"})
			return
		}
		if err := tx.Rollback(r.Context()); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not discard duplicate deployment request"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"id": existingID, "status": existingStatus})
		return
	}
	if _, err := tx.Exec(r.Context(), `INSERT INTO outbox(aggregate_type,aggregate_id,event_type,payload)
		VALUES('job',$1,'job.created',$2)`, dispatchJobID, payload); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not persist deployment dispatch"})
		return
	}
	if _, err := tx.Exec(r.Context(), `INSERT INTO deployment_logs(deployment_id,level,message)
		VALUES($1,'info','Deployment queued for Agent dispatch')`, deploymentID); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not record deployment event"})
		return
	}
	if err := tx.Commit(r.Context()); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not commit deployment"})
		return
	}
	if err := a.redis.LPush(r.Context(), "infrapilot:worker:jobs", dispatchJobID.String()).Err(); err != nil {
		log.Printf("deployment dispatch job %s is persisted; Redis enqueue deferred to outbox: %v", dispatchJobID, err)
	} else if _, err := a.db.Exec(r.Context(), `UPDATE outbox SET delivered_at=NOW(),attempts=attempts+1
		WHERE aggregate_id=$1 AND delivered_at IS NULL`, dispatchJobID); err != nil {
		log.Printf("deployment dispatch job %s queued; outbox acknowledgement failed: %v", dispatchJobID, err)
	}
	a.audit(r.Context(), claims.OrgID, claims.UserID, "deployment.create", "deployment", deploymentID.String(), "QUEUED", r.RemoteAddr, map[string]any{"image": image})
	writeJSON(w, http.StatusAccepted, map[string]any{"id": deploymentID, "status": "queued", "dispatch_job_id": dispatchJobID})
}

func (a *API) deploymentRoute(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) < 4 || parts[2] != "deployments" {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "deployment not found"})
		return
	}
	deploymentID, err := uuid.Parse(parts[3])
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "deployment not found"})
		return
	}
	if len(parts) == 5 && parts[4] == "logs" {
		a.deploymentLogs(w, r, deploymentID)
		return
	}
	if len(parts) == 5 && parts[4] == "rollback" {
		a.rollbackDeployment(w, r, deploymentID)
		return
	}
	if len(parts) != 4 || r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	if !a.requirePermission(r, "deployment.read") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden", "code": "FORBIDDEN"})
		return
	}
	claims := claimsFrom(r)
	var applicationID, environmentID, image, status string
	var containerPort int
	var hostPort sql.NullInt64
	var containerID, errorMessage sql.NullString
	var createdAt time.Time
	var startedAt, completedAt sql.NullTime
	err = a.db.QueryRow(r.Context(), `SELECT d.application_id,d.environment_id,d.image_ref,d.container_port,d.host_port,
		d.status,d.container_id,d.error_message,d.created_at,d.started_at,d.completed_at
		FROM deployments d JOIN applications a ON a.id=d.application_id
		WHERE d.id=$1 AND a.organization_id=$2`, deploymentID, claims.OrgID).Scan(
		&applicationID, &environmentID, &image, &containerPort, &hostPort, &status,
		&containerID, &errorMessage, &createdAt, &startedAt, &completedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "deployment not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not load deployment"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id": deploymentID, "application_id": applicationID, "environment_id": environmentID,
		"image": image, "container_port": containerPort, "host_port": nullableInt64(hostPort), "status": status,
		"container_id": nullableString(containerID), "error": nullableString(errorMessage),
		"created_at": createdAt, "started_at": nullableTime(startedAt), "completed_at": nullableTime(completedAt),
	})
}

func (a *API) deploymentLogs(w http.ResponseWriter, r *http.Request, deploymentID uuid.UUID) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	if !a.requirePermission(r, "deployment.read") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden", "code": "FORBIDDEN"})
		return
	}
	claims := claimsFrom(r)
	rows, err := a.db.Query(r.Context(), `SELECT l.id,l.level,l.message,l.created_at
		FROM deployment_logs l JOIN deployments d ON d.id=l.deployment_id
		JOIN applications a ON a.id=d.application_id
		WHERE l.deployment_id=$1 AND a.organization_id=$2 ORDER BY l.created_at,l.id`,
		deploymentID, claims.OrgID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not list deployment logs"})
		return
	}
	defer rows.Close()
	data := make([]map[string]any, 0)
	for rows.Next() {
		var id int64
		var level, message string
		var createdAt time.Time
		if err := rows.Scan(&id, &level, &message, &createdAt); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not read deployment logs"})
			return
		}
		data = append(data, map[string]any{"id": id, "level": level, "message": message, "created_at": createdAt})
	}
	if err := rows.Err(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not read deployment logs"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": data})
}

func normalizeDockerHubImage(image string) (string, error) {
	named, err := reference.ParseNormalizedNamed(image)
	if err != nil {
		return "", errors.New("invalid Docker image reference")
	}
	if reference.Domain(named) != "docker.io" {
		return "", errors.New("only valid public Docker Hub image references are supported")
	}
	return reference.TagNameOnly(named).String(), nil
}

func isUniqueConstraintViolation(err error) bool {
	var postgresError *pgconn.PgError
	return errors.As(err, &postgresError) && postgresError.Code == "23505"
}

func nullableString(value sql.NullString) any {
	if !value.Valid {
		return nil
	}
	return value.String
}

func nullableInt64(value sql.NullInt64) any {
	if !value.Valid {
		return nil
	}
	return value.Int64
}

func nullableTime(value sql.NullTime) any {
	if !value.Valid {
		return nil
	}
	return value.Time
}
