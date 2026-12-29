package main

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func (a *API) rollbackDeployment(w http.ResponseWriter, r *http.Request, targetDeploymentID uuid.UUID) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	if !a.requirePermission(r, "deployment.rollback") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden", "code": "FORBIDDEN"})
		return
	}
	claims := claimsFrom(r)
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

	var applicationID, environmentID, serverID, currentContainerID string
	var image, targetStatus, serverStatus string
	var containerPort, hostPort int
	err = tx.QueryRow(r.Context(), `SELECT d.application_id,d.environment_id,e.server_id,d.image_ref,
		d.container_port,COALESCE(d.host_port,0),d.status,d.container_id,`+effectiveServerStatusSQL+`
		FROM deployments d
		JOIN applications a ON a.id=d.application_id
		JOIN environments e ON e.id=d.environment_id
		JOIN servers s ON s.id=e.server_id
		WHERE d.id=$1 AND a.organization_id=$2 AND d.status='succeeded' AND d.deployment_type='image'
			AND d.container_id IS NOT NULL
		FOR UPDATE OF d,e,s`, targetDeploymentID, claims.OrgID).Scan(
		&applicationID, &environmentID, &serverID, &image, &containerPort, &hostPort,
		&targetStatus, &currentContainerID, &serverStatus)
	if errors.Is(err, pgx.ErrNoRows) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "successful deployment not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not load rollback target"})
		return
	}
	if serverStatus != "online" {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "deployment target Agent is not online"})
		return
	}
	var latestDeploymentID, latestContainerID string
	err = tx.QueryRow(r.Context(), `SELECT id,container_id FROM deployments
		WHERE environment_id=$1 AND status='succeeded' AND container_id IS NOT NULL
		ORDER BY completed_at DESC,created_at DESC LIMIT 1`, environmentID).
		Scan(&latestDeploymentID, &latestContainerID)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not determine active deployment"})
		return
	}
	if latestDeploymentID == targetDeploymentID.String() {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "deployment is already the latest successful version"})
		return
	}
	if idempotencyKey != "" {
		var existingID, existingEnvironmentID, existingImage, existingStatus, existingVersion string
		var existingContainerPort, existingHostPort int
		err = tx.QueryRow(r.Context(), `SELECT id,environment_id,image_ref,container_port,COALESCE(host_port,0),status,COALESCE(version,'')
			FROM deployments WHERE application_id=$1 AND idempotency_key=$2`,
			applicationID, "rollback:"+idempotencyKey).Scan(
			&existingID, &existingEnvironmentID, &existingImage, &existingContainerPort, &existingHostPort, &existingStatus, &existingVersion)
		if err == nil {
			if existingEnvironmentID != environmentID || existingImage != image ||
				existingContainerPort != containerPort || existingHostPort != hostPort ||
				existingVersion != "rollback:"+targetDeploymentID.String() {
				writeJSON(w, http.StatusConflict, map[string]any{"error": "Idempotency-Key was already used for another rollback"})
				return
			}
			writeJSON(w, http.StatusAccepted, map[string]any{"id": existingID, "status": existingStatus})
			return
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not check rollback idempotency"})
			return
		}
	}
	environmentUUID, parseErr := uuid.Parse(environmentID)
	if parseErr != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "invalid rollback environment"})
		return
	}
	if err := validateDomainDeploymentPort(r.Context(), tx, environmentUUID, hostPort, false); err != nil {
		if strings.Contains(err.Error(), "must preserve") {
			writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not validate custom domain rollback port"})
		return
	}

	deploymentID, dispatchJobID := uuid.New(), uuid.New()
	payload, err := json.Marshal(map[string]string{"deployment_id": deploymentID.String()})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not encode rollback request"})
		return
	}
	var hostPortValue any
	if hostPort > 0 {
		hostPortValue = hostPort
	}
	var rollbackContainerValue any
	if currentContainerID != "" && latestDeploymentID != "" {
		rollbackContainerValue = latestContainerID
	}
	if _, err := tx.Exec(r.Context(), `INSERT INTO jobs
		(id,organization_id,server_id,type,payload,status,retry_safe,execution_target)
		VALUES($1,$2,$3,'deployment.dispatch',$4,'pending',TRUE,'worker')`,
		dispatchJobID, claims.OrgID, serverID, payload); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not queue rollback"})
		return
	}
	key := ""
	if idempotencyKey != "" {
		key = "rollback:" + idempotencyKey
	}
	inserted, err := tx.Exec(r.Context(), `INSERT INTO deployments
		(id,application_id,environment_id,image_ref,container_port,host_port,rollback_container_id,
			status,started_at,idempotency_key,dispatch_job_id,version)
		VALUES($1,$2,$3,$4,$5,$6,$7,'queued',NOW(),NULLIF($8,''),$9,$10)
		ON CONFLICT (application_id,idempotency_key)
		WHERE idempotency_key IS NOT NULL DO NOTHING`,
		deploymentID, applicationID, environmentID, image, containerPort, hostPortValue,
		rollbackContainerValue, key, dispatchJobID, "rollback:"+targetDeploymentID.String())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not create rollback deployment"})
		return
	}
	if inserted.RowsAffected() == 0 {
		var existingID, existingEnvironmentID, existingImage, existingStatus, existingVersion string
		var existingContainerPort, existingHostPort int
		err := tx.QueryRow(r.Context(), `SELECT id,environment_id,image_ref,container_port,COALESCE(host_port,0),status,COALESCE(version,'')
			FROM deployments WHERE application_id=$1 AND idempotency_key=$2`,
			applicationID, key).Scan(
			&existingID, &existingEnvironmentID, &existingImage, &existingContainerPort, &existingHostPort, &existingStatus, &existingVersion)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not load existing rollback"})
			return
		}
		if existingEnvironmentID != environmentID || existingImage != image ||
			existingContainerPort != containerPort || existingHostPort != hostPort ||
			existingVersion != "rollback:"+targetDeploymentID.String() {
			writeJSON(w, http.StatusConflict, map[string]any{"error": "Idempotency-Key was already used for another rollback"})
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]any{"id": existingID, "status": existingStatus})
		return
	}
	if _, err := tx.Exec(r.Context(), `INSERT INTO outbox(aggregate_type,aggregate_id,event_type,payload)
		VALUES('job',$1,'job.created',$2)`, dispatchJobID, payload); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not persist rollback dispatch"})
		return
	}
	if _, err := tx.Exec(r.Context(), `INSERT INTO deployment_logs(deployment_id,level,message)
		VALUES($1,'info',$2)`, deploymentID, "Manual rollback queued for deployment "+targetDeploymentID.String()); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not record rollback event"})
		return
	}
	if err := tx.Commit(r.Context()); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not commit rollback"})
		return
	}
	if err := a.redis.LPush(r.Context(), "infrapilot:worker:jobs", dispatchJobID.String()).Err(); err != nil {
		log.Printf("rollback dispatch job %s is persisted; Redis enqueue deferred to outbox: %v", dispatchJobID, err)
	} else if _, err := a.db.Exec(r.Context(), `UPDATE outbox SET delivered_at=NOW(),attempts=attempts+1
		WHERE aggregate_id=$1 AND delivered_at IS NULL`, dispatchJobID); err != nil {
		log.Printf("rollback dispatch job %s queued; outbox acknowledgement failed: %v", dispatchJobID, err)
	}
	a.audit(r.Context(), claims.OrgID, claims.UserID, "deployment.rollback", "deployment", deploymentID.String(),
		"QUEUED", r.RemoteAddr, map[string]any{"target_deployment_id": targetDeploymentID.String()})
	writeJSON(w, http.StatusAccepted, map[string]any{"id": deploymentID, "status": "queued", "target_deployment_id": targetDeploymentID})
}
