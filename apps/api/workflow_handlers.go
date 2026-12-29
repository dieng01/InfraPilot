package main

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	infrapilot_workflow "github.com/infrapilot/infrapilot/internal/workflow"
)

func (a *API) workflows(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		if !a.requirePermission(r, "workflow.read") {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden", "code": "FORBIDDEN"})
			return
		}
		claims := claimsFrom(r)
		rows, err := a.db.Query(r.Context(), `SELECT id,name,enabled,definition,created_at,updated_at
			FROM workflows WHERE organization_id=$1 ORDER BY created_at DESC LIMIT 100`, claims.OrgID)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not list workflows"})
			return
		}
		defer rows.Close()
		data := make([]map[string]any, 0)
		for rows.Next() {
			var id uuid.UUID
			var name string
			var enabled bool
			var definition []byte
			var createdAt, updatedAt time.Time
			if err := rows.Scan(&id, &name, &enabled, &definition, &createdAt, &updatedAt); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not read workflows"})
				return
			}
			data = append(data, map[string]any{
				"id": id, "name": name, "enabled": enabled, "definition": json.RawMessage(definition),
				"created_at": createdAt, "updated_at": updatedAt,
			})
		}
		if err := rows.Err(); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not read workflows"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": data})
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	if !a.requirePermission(r, "workflow.create") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden", "code": "FORBIDDEN"})
		return
	}
	var input struct {
		Name       string          `json:"name"`
		Definition json.RawMessage `json:"definition"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	input.Name = strings.TrimSpace(input.Name)
	if input.Name == "" || len(input.Name) > 150 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "name must be between 1 and 150 characters", "code": "VALIDATION_ERROR"})
		return
	}
	definition, err := infrapilot_workflow.Decode(input.Definition)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "code": "VALIDATION_ERROR"})
		return
	}
	if err := a.validateWorkflowPermissions(r, definition); err != nil {
		var permissionError workflowPermissionError
		if errors.As(err, &permissionError) {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": permissionError.Error(), "code": "FORBIDDEN"})
			return
		}
		var scopeError workflowScopeError
		if errors.As(err, &scopeError) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": scopeError.Error(), "code": "NOT_FOUND"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not validate workflow definition"})
		return
	}
	encoded, err := json.Marshal(definition)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not encode workflow definition"})
		return
	}
	claims := claimsFrom(r)
	workflowID := uuid.New()
	if _, err := a.db.Exec(r.Context(), `INSERT INTO workflows(id,organization_id,name,definition)
		VALUES($1,$2,$3,$4)`, workflowID, claims.OrgID, input.Name, encoded); err != nil {
		if isUniqueConstraintViolation(err) {
			writeJSON(w, http.StatusConflict, map[string]any{"error": "workflow name already exists"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not create workflow"})
		return
	}
	a.audit(r.Context(), claims.OrgID, claims.UserID, "workflow.create", "workflow", workflowID.String(),
		"CREATED", r.RemoteAddr, map[string]any{"steps": len(definition.Steps)})
	writeJSON(w, http.StatusCreated, map[string]any{"id": workflowID, "name": input.Name, "enabled": true})
}

func (a *API) workflowRoute(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) != 5 || parts[0] != "api" || parts[1] != "v1" || parts[2] != "workflows" ||
		parts[4] != "run" || r.Method != http.MethodPost {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "workflow route not found"})
		return
	}
	if !a.requirePermission(r, "workflow.run") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden", "code": "FORBIDDEN"})
		return
	}
	workflowID, err := uuid.Parse(parts[3])
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "workflow not found"})
		return
	}
	claims := claimsFrom(r)
	tx, err := a.db.Begin(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not start workflow"})
		return
	}
	defer tx.Rollback(r.Context())
	var definitionBytes []byte
	var enabled bool
	err = tx.QueryRow(r.Context(), `SELECT definition,enabled FROM workflows
		WHERE id=$1 AND organization_id=$2 FOR SHARE`, workflowID, claims.OrgID).
		Scan(&definitionBytes, &enabled)
	if errors.Is(err, pgx.ErrNoRows) || !enabled {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "workflow not found or disabled"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not load workflow"})
		return
	}
	definition, err := infrapilot_workflow.Decode(definitionBytes)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "stored workflow definition is invalid"})
		return
	}
	if err := a.validateWorkflowPermissions(r, definition); err != nil {
		var permissionError workflowPermissionError
		if errors.As(err, &permissionError) {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": permissionError.Error(), "code": "FORBIDDEN"})
			return
		}
		var scopeError workflowScopeError
		if errors.As(err, &scopeError) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": scopeError.Error(), "code": "NOT_FOUND"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not validate workflow permissions"})
		return
	}
	runID, jobID := uuid.New(), uuid.New()
	payload, err := json.Marshal(map[string]string{"workflow_run_id": runID.String()})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not encode workflow run"})
		return
	}
	if _, err := tx.Exec(r.Context(), `INSERT INTO jobs
		(id,organization_id,type,payload,status,retry_safe,execution_target,max_attempts,idempotency_key)
		VALUES($1,$2,'workflow.run',$3,'pending',TRUE,'worker',20,$4)`,
		jobID, claims.OrgID, payload, "workflow-run:"+runID.String()); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not queue workflow run"})
		return
	}
	if _, err := tx.Exec(r.Context(), `INSERT INTO workflow_runs
		(id,workflow_id,organization_id,status,requested_by,job_id)
		VALUES($1,$2,$3,'queued',$4,$5)`, runID, workflowID, claims.OrgID, claims.UserID, jobID); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not persist workflow run"})
		return
	}
	if _, err := tx.Exec(r.Context(), `INSERT INTO outbox(aggregate_type,aggregate_id,event_type,payload)
		VALUES('job',$1,'job.created',$2)`, jobID, payload); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not persist workflow outbox event"})
		return
	}
	if err := tx.Commit(r.Context()); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not queue workflow run"})
		return
	}
	if a.redis == nil {
		log.Printf("workflow run %s persisted; Redis wake-up unavailable and database polling remains active", runID)
	} else if err := a.redis.LPush(r.Context(), "infrapilot:worker:jobs", jobID.String()).Err(); err != nil {
		log.Printf("workflow run %s persisted; Redis enqueue deferred to outbox: %v", runID, err)
	} else {
		if _, err := a.db.Exec(r.Context(), `UPDATE outbox SET delivered_at=NOW(),attempts=attempts+1
			WHERE aggregate_id=$1 AND delivered_at IS NULL`, jobID); err != nil {
			log.Printf("workflow run %s queued; outbox acknowledgement failed: %v", runID, err)
		}
	}
	a.audit(r.Context(), claims.OrgID, claims.UserID, "workflow.run", "workflow", workflowID.String(),
		"QUEUED", r.RemoteAddr, map[string]any{"run_id": runID})
	writeJSON(w, http.StatusAccepted, map[string]any{"id": runID, "status": "queued"})
}

func (a *API) workflowRunRoute(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) != 4 || parts[0] != "api" || parts[1] != "v1" || parts[2] != "workflow-runs" ||
		r.Method != http.MethodGet {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "workflow run not found"})
		return
	}
	if !a.requirePermission(r, "workflow.read") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden", "code": "FORBIDDEN"})
		return
	}
	runID, err := uuid.Parse(parts[3])
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "workflow run not found"})
		return
	}
	claims := claimsFrom(r)
	var workflowID uuid.UUID
	var name, status string
	var errorMessage *string
	var createdAt time.Time
	var startedAt, completedAt *time.Time
	err = a.db.QueryRow(r.Context(), `SELECT wr.workflow_id,w.name,wr.status,wr.error_message,
		wr.created_at,wr.started_at,wr.completed_at
		FROM workflow_runs wr JOIN workflows w ON w.id=wr.workflow_id
		WHERE wr.id=$1 AND wr.organization_id=$2`, runID, claims.OrgID).
		Scan(&workflowID, &name, &status, &errorMessage, &createdAt, &startedAt, &completedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "workflow run not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not load workflow run"})
		return
	}
	rows, err := a.db.Query(r.Context(), `SELECT step_key,step_type,status,input,output,error_message,
		started_at,completed_at FROM workflow_step_runs WHERE workflow_run_id=$1 ORDER BY step_order`, runID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not load workflow steps"})
		return
	}
	defer rows.Close()
	steps := make([]map[string]any, 0)
	for rows.Next() {
		var key, stepType, stepStatus string
		var input, output []byte
		var stepError *string
		var stepStarted, stepCompleted *time.Time
		if err := rows.Scan(&key, &stepType, &stepStatus, &input, &output, &stepError, &stepStarted, &stepCompleted); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not read workflow steps"})
			return
		}
		steps = append(steps, map[string]any{
			"key": key, "type": stepType, "status": stepStatus,
			"input": json.RawMessage(input), "output": rawJSONOrNil(output),
			"error": nullableStringValue(stepError), "started_at": stepStarted, "completed_at": stepCompleted,
		})
	}
	if err := rows.Err(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not read workflow steps"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id": runID, "workflow_id": workflowID, "name": name, "status": status,
		"error": nullableStringValue(errorMessage), "created_at": createdAt,
		"started_at": startedAt, "completed_at": completedAt, "steps": steps,
	})
}

type workflowPermissionError struct{ message string }

func (e workflowPermissionError) Error() string { return e.message }

type workflowScopeError struct{ message string }

func (e workflowScopeError) Error() string { return e.message }

func (a *API) validateWorkflowPermissions(r *http.Request, definition infrapilot_workflow.Definition) error {
	claims := claimsFrom(r)
	permissions, err := loadUserPermissions(r.Context(), a.db, claims.UserID, claims.OrgID)
	if err != nil {
		return err
	}
	granted := make(map[string]bool, len(permissions))
	for _, permission := range permissions {
		granted[permission] = true
	}
	for _, step := range definition.Steps {
		switch step.Type {
		case "server.service.restart":
			if !granted["server.service.restart"] {
				return workflowPermissionError{message: "workflow contains a service restart but the caller lacks server.service.restart"}
			}
			var config struct {
				ServerID string `json:"server_id"`
			}
			if err := json.Unmarshal(step.Config, &config); err != nil {
				return err
			}
			var exists bool
			if err := a.db.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM servers WHERE id=$1 AND organization_id=$2)`,
				config.ServerID, claims.OrgID).Scan(&exists); err != nil {
				return err
			}
			if !exists {
				return workflowScopeError{message: "workflow server is not in the current organization"}
			}
		case "server.container.restart":
			if !granted["server.update"] {
				return workflowPermissionError{message: "workflow contains a container restart but the caller lacks server.update"}
			}
			var config struct {
				ServerID string `json:"server_id"`
			}
			if err := json.Unmarshal(step.Config, &config); err != nil {
				return err
			}
			var exists bool
			if err := a.db.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM servers WHERE id=$1 AND organization_id=$2)`,
				config.ServerID, claims.OrgID).Scan(&exists); err != nil {
				return err
			}
			if !exists {
				return workflowScopeError{message: "workflow server is not in the current organization"}
			}
		case "deployment.wait":
			if !granted["deployment.read"] {
				return workflowPermissionError{message: "workflow contains a deployment wait but the caller lacks deployment.read"}
			}
			var config struct {
				DeploymentID string `json:"deployment_id"`
			}
			if err := json.Unmarshal(step.Config, &config); err != nil {
				return err
			}
			var exists bool
			if err := a.db.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM deployments d
				JOIN applications a ON a.id=d.application_id WHERE d.id=$1 AND a.organization_id=$2)`,
				config.DeploymentID, claims.OrgID).Scan(&exists); err != nil {
				return err
			}
			if !exists {
				return workflowScopeError{message: "workflow deployment is not in the current organization"}
			}
		case "backup.verify":
			if !granted["security.manage"] {
				return workflowPermissionError{message: "workflow contains a control-plane backup verification requiring security.manage"}
			}
		}
	}
	return nil
}

func rawJSONOrNil(value []byte) any {
	if len(value) == 0 || string(value) == "null" {
		return nil
	}
	return json.RawMessage(value)
}

func nullableStringValue(value *string) any {
	if value == nil {
		return nil
	}
	return *value
}
