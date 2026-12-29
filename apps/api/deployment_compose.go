package main

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	restrictedcompose "github.com/infrapilot/infrapilot/internal/compose"
)

func (a *API) createComposeDeployment(w http.ResponseWriter, r *http.Request, applicationID uuid.UUID, environmentIDText, yamlText string) {
	environmentID, err := uuid.Parse(environmentIDText)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid environment ID", "code": "VALIDATION_ERROR"})
		return
	}
	spec, err := restrictedcompose.Parse([]byte(yamlText))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "code": "VALIDATION_ERROR"})
		return
	}
	specJSON, err := json.Marshal(spec)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not encode restricted Compose definition"})
		return
	}
	idempotencyKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if len(idempotencyKey) > 128 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Idempotency-Key must not exceed 128 characters", "code": "VALIDATION_ERROR"})
		return
	}
	claims := claimsFrom(r)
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
	if serverStatus != "online" {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "deployment target Agent is not online"})
		return
	}
	if idempotencyKey != "" {
		var existingID, existingEnvironmentID uuid.UUID
		var existingStatus string
		var matches bool
		err = tx.QueryRow(r.Context(), `SELECT id,environment_id,status,
				(deployment_type='compose' AND compose_spec=$3::jsonb)
			FROM deployments WHERE application_id=$1 AND idempotency_key=$2`,
			applicationID, idempotencyKey, specJSON).Scan(&existingID, &existingEnvironmentID, &existingStatus, &matches)
		if err == nil {
			if existingEnvironmentID != environmentID || !matches {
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
	if err := validateDomainDeploymentPort(r.Context(), tx, environmentID, 0, true); err != nil {
		if strings.Contains(err.Error(), "cannot replace") {
			writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not validate custom domain deployment"})
		return
	}
	deploymentID, dispatchJobID := uuid.New(), uuid.New()
	dispatchPayload, err := json.Marshal(map[string]string{"deployment_id": deploymentID.String()})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not encode deployment request"})
		return
	}
	if _, err := tx.Exec(r.Context(), `INSERT INTO jobs
		(id,organization_id,server_id,type,payload,status,retry_safe,execution_target)
		VALUES($1,$2,$3,'deployment.dispatch',$4,'pending',TRUE,'worker')`,
		dispatchJobID, claims.OrgID, serverID, dispatchPayload); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not queue deployment dispatch"})
		return
	}
	inserted, err := tx.Exec(r.Context(), `INSERT INTO deployments
		(id,application_id,environment_id,image_ref,container_port,status,started_at,idempotency_key,
			dispatch_job_id,deployment_type,compose_spec)
		VALUES($1,$2,$3,'',80,'queued',NOW(),NULLIF($4,''),$5,'compose',$6::jsonb)
		ON CONFLICT (application_id,idempotency_key)
		WHERE idempotency_key IS NOT NULL DO NOTHING`,
		deploymentID, applicationID, environmentID, idempotencyKey, dispatchJobID, specJSON)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not create Compose deployment"})
		return
	}
	if inserted.RowsAffected() == 0 {
		var existingID, existingEnvironmentID uuid.UUID
		var existingStatus string
		var matches bool
		err := tx.QueryRow(r.Context(), `SELECT id,environment_id,status,
				(deployment_type='compose' AND compose_spec=$3::jsonb)
			FROM deployments WHERE application_id=$1 AND idempotency_key=$2`,
			applicationID, idempotencyKey, specJSON).Scan(&existingID, &existingEnvironmentID, &existingStatus, &matches)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not load existing idempotent deployment"})
			return
		}
		if existingEnvironmentID != environmentID || !matches {
			writeJSON(w, http.StatusConflict, map[string]any{"error": "Idempotency-Key was already used with a different deployment request"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"id": existingID, "status": existingStatus})
		return
	}
	if _, err := tx.Exec(r.Context(), `INSERT INTO outbox(aggregate_type,aggregate_id,event_type,payload)
		VALUES('job',$1,'job.created',$2)`, dispatchJobID, dispatchPayload); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not persist deployment dispatch"})
		return
	}
	if _, err := tx.Exec(r.Context(), `INSERT INTO deployment_logs(deployment_id,level,message)
		VALUES($1,'info','Restricted Compose deployment queued for Agent dispatch')`, deploymentID); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not record deployment event"})
		return
	}
	if err := tx.Commit(r.Context()); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not commit deployment"})
		return
	}
	if err := a.redis.LPush(r.Context(), "infrapilot:worker:jobs", dispatchJobID.String()).Err(); err != nil {
		log.Printf("Compose dispatch job %s is persisted; Redis enqueue deferred to outbox: %v", dispatchJobID, err)
	} else if _, err := a.db.Exec(r.Context(), `UPDATE outbox SET delivered_at=NOW(),attempts=attempts+1
		WHERE aggregate_id=$1 AND delivered_at IS NULL`, dispatchJobID); err != nil {
		log.Printf("Compose dispatch job %s queued; outbox acknowledgement failed: %v", dispatchJobID, err)
	}
	a.audit(r.Context(), claims.OrgID, claims.UserID, "deployment.create", "deployment", deploymentID.String(),
		"QUEUED", r.RemoteAddr, map[string]any{"deployment_type": "compose", "service_count": len(spec.Services)})
	writeJSON(w, http.StatusAccepted, map[string]any{"id": deploymentID, "status": "queued", "dispatch_job_id": dispatchJobID})
}
