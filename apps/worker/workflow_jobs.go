package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	infrapilot_workflow "github.com/infrapilot/infrapilot/internal/workflow"
)

func newWorkflowJobHandlers(db *pgxpool.Pool, store backupObjectStore) map[string]workerJobHandler {
	return map[string]workerJobHandler{
		"workflow.run": func(ctx context.Context, payload json.RawMessage) (any, error) {
			var input struct {
				WorkflowRunID string `json:"workflow_run_id"`
			}
			if err := decodeWorkerPayload(payload, &input); err != nil {
				return nil, permanent(fmt.Errorf("invalid workflow.run payload: %w", err))
			}
			runID, err := uuid.Parse(input.WorkflowRunID)
			if err != nil {
				return nil, permanent(errors.New("invalid workflow run ID"))
			}
			var runStatus string
			var organizationID uuid.UUID
			var rawDefinition []byte
			err = db.QueryRow(ctx, `SELECT wr.status,wr.organization_id,w.definition
				FROM workflow_runs wr JOIN workflows w ON w.id=wr.workflow_id
				WHERE wr.id=$1`, runID).Scan(&runStatus, &organizationID, &rawDefinition)
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, permanent(errors.New("workflow run does not exist"))
			}
			if err != nil {
				return nil, fmt.Errorf("load workflow run: %w", err)
			}
			if runStatus == "succeeded" {
				return map[string]any{"workflow_run_id": runID, "status": runStatus}, nil
			}
			if runStatus != "queued" && runStatus != "running" {
				return nil, permanent(fmt.Errorf("workflow run cannot execute from status %q", runStatus))
			}
			definition, err := infrapilot_workflow.Decode(rawDefinition)
			if err != nil {
				return nil, permanent(fmt.Errorf("invalid stored workflow definition: %w", err))
			}
			if _, err := db.Exec(ctx, `UPDATE workflow_runs SET status='running',started_at=COALESCE(started_at,NOW()),
				error_message=NULL WHERE id=$1`, runID); err != nil {
				return nil, fmt.Errorf("mark workflow run as running: %w", err)
			}
			for index, step := range definition.Steps {
				stepID, done, err := prepareWorkflowStep(ctx, db, runID, index, step)
				if err != nil {
					return nil, err
				}
				if done {
					continue
				}
				output, err := executeWorkflowStep(ctx, db, store, runID, organizationID, stepID, step)
				if err != nil {
					if _, updateErr := db.Exec(ctx, `UPDATE workflow_step_runs SET status='failed',
						error_message=$2,completed_at=NOW() WHERE id=$1`,
						stepID, boundedError(err.Error(), 4096)); updateErr != nil {
						return nil, fmt.Errorf("%w; save workflow step error: %v", err, updateErr)
					}
					return nil, err
				}
				encoded, err := json.Marshal(output)
				if err != nil {
					return nil, permanent(fmt.Errorf("encode workflow step output: %w", err))
				}
				if len(encoded) > 64*1024 {
					return nil, permanent(errors.New("workflow step output exceeds 64 KiB"))
				}
				if _, err := db.Exec(ctx, `UPDATE workflow_step_runs SET status='succeeded',output=$2,
					error_message=NULL,completed_at=NOW() WHERE id=$1`, stepID, encoded); err != nil {
					return nil, fmt.Errorf("save workflow step output: %w", err)
				}
			}
			if _, err := db.Exec(ctx, `UPDATE workflow_runs SET status='succeeded',completed_at=NOW(),
				error_message=NULL WHERE id=$1`, runID); err != nil {
				return nil, fmt.Errorf("mark workflow run as succeeded: %w", err)
			}
			return map[string]any{"workflow_run_id": runID, "status": "succeeded"}, nil
		},
	}
}

func prepareWorkflowStep(
	ctx context.Context,
	db *pgxpool.Pool,
	runID uuid.UUID,
	order int,
	step infrapilot_workflow.Step,
) (uuid.UUID, bool, error) {
	stepID := uuid.New()
	if _, err := db.Exec(ctx, `INSERT INTO workflow_step_runs
		(id,workflow_run_id,step_key,step_type,step_order,status,input)
		VALUES($1,$2,$3,$4,$5,'pending',$6)
		ON CONFLICT (workflow_run_id,step_key) DO NOTHING`,
		stepID, runID, step.Key, step.Type, order, step.Config); err != nil {
		return uuid.Nil, false, fmt.Errorf("create workflow step run: %w", err)
	}
	var status string
	err := db.QueryRow(ctx, `SELECT id,status FROM workflow_step_runs
		WHERE workflow_run_id=$1 AND step_key=$2 FOR UPDATE`, runID, step.Key).Scan(&stepID, &status)
	if err != nil {
		return uuid.Nil, false, fmt.Errorf("load workflow step run: %w", err)
	}
	if status == "succeeded" {
		return stepID, true, nil
	}
	if _, err := db.Exec(ctx, `UPDATE workflow_step_runs SET status='running',input=$2,
		error_message=NULL,started_at=COALESCE(started_at,NOW()),completed_at=NULL WHERE id=$1`,
		stepID, step.Config); err != nil {
		return uuid.Nil, false, fmt.Errorf("mark workflow step as running: %w", err)
	}
	return stepID, false, nil
}

func executeWorkflowStep(
	ctx context.Context,
	db *pgxpool.Pool,
	store backupObjectStore,
	runID, organizationID, stepID uuid.UUID,
	step infrapilot_workflow.Step,
) (any, error) {
	switch step.Type {
	case "workflow.delay":
		var config struct {
			Seconds int `json:"seconds"`
		}
		if err := json.Unmarshal(step.Config, &config); err != nil {
			return nil, permanent(err)
		}
		timer := time.NewTimer(time.Duration(config.Seconds) * time.Second)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-timer.C:
			return map[string]int{"waited_seconds": config.Seconds}, nil
		}
	case "workflow.condition":
		var config struct {
			Left     json.RawMessage `json:"left"`
			Operator string          `json:"operator"`
			Right    json.RawMessage `json:"right"`
		}
		if err := json.Unmarshal(step.Config, &config); err != nil {
			return nil, permanent(err)
		}
		var left, right any
		if err := json.Unmarshal(config.Left, &left); err != nil {
			return nil, permanent(err)
		}
		if err := json.Unmarshal(config.Right, &right); err != nil {
			return nil, permanent(err)
		}
		matches := reflect.DeepEqual(left, right)
		if config.Operator == "not_equals" {
			matches = !matches
		}
		if !matches {
			return nil, permanent(errors.New("workflow condition evaluated to false"))
		}
		return map[string]bool{"condition": true}, nil
	case "backup.verify":
		var config struct {
			BackupID string `json:"backup_id"`
		}
		if err := json.Unmarshal(step.Config, &config); err != nil {
			return nil, permanent(err)
		}
		return verifyBackupRun(ctx, db, store, config.BackupID)
	case "deployment.wait":
		var config struct {
			DeploymentID string `json:"deployment_id"`
		}
		if err := json.Unmarshal(step.Config, &config); err != nil {
			return nil, permanent(err)
		}
		return waitForDeployment(ctx, db, organizationID, config.DeploymentID)
	case "server.service.restart":
		var config struct {
			ServerID string `json:"server_id"`
			Service  string `json:"service"`
		}
		if err := json.Unmarshal(step.Config, &config); err != nil {
			return nil, permanent(err)
		}
		return runAgentWorkflowStep(ctx, db, organizationID, runID, stepID,
			config.ServerID, "system.service.restart", map[string]string{"service": config.Service})
	case "server.container.restart":
		var config struct {
			ServerID    string `json:"server_id"`
			ContainerID string `json:"container_id"`
		}
		if err := json.Unmarshal(step.Config, &config); err != nil {
			return nil, permanent(err)
		}
		return runAgentWorkflowStep(ctx, db, organizationID, runID, stepID,
			config.ServerID, "docker.container.restart", map[string]string{"container_id": config.ContainerID})
	default:
		return nil, permanent(fmt.Errorf("unsupported workflow step type %q", step.Type))
	}
}

func verifyBackupRun(ctx context.Context, db *pgxpool.Pool, store backupObjectStore, backupIDValue string) (any, error) {
	backupID, err := uuid.Parse(backupIDValue)
	if err != nil {
		return nil, permanent(errors.New("invalid backup ID"))
	}
	if store == nil {
		return nil, errors.New("S3-compatible backup storage is not configured")
	}
	var status, objectKey, checksum string
	var size int64
	err = db.QueryRow(ctx, `SELECT status,object_key,size_bytes,trim(checksum_sha256)
		FROM backup_runs WHERE id=$1`, backupID).Scan(&status, &objectKey, &size, &checksum)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, permanent(errors.New("backup run does not exist"))
	}
	if err != nil {
		return nil, fmt.Errorf("load backup metadata: %w", err)
	}
	if status != "succeeded" || size <= 0 || checksum == "" {
		return nil, permanent(errors.New("backup is not ready for verification"))
	}
	if err := store.verify(ctx, objectKey, size, checksum); err != nil {
		return nil, err
	}
	if _, err := db.Exec(ctx, `UPDATE backup_runs SET verified_at=NOW() WHERE id=$1`, backupID); err != nil {
		return nil, fmt.Errorf("save backup verification: %w", err)
	}
	return map[string]any{"backup_id": backupID, "verified": true}, nil
}

func waitForDeployment(ctx context.Context, db *pgxpool.Pool, organizationID uuid.UUID, deploymentIDValue string) (any, error) {
	deploymentID, err := uuid.Parse(deploymentIDValue)
	if err != nil {
		return nil, permanent(errors.New("invalid deployment ID"))
	}
	var status string
	var containerID sql.NullString
	err = db.QueryRow(ctx, `SELECT d.status,d.container_id FROM deployments d
		JOIN applications a ON a.id=d.application_id
		WHERE d.id=$1 AND a.organization_id=$2`, deploymentID, organizationID).Scan(&status, &containerID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, permanent(errors.New("deployment does not exist in workflow organization"))
	}
	if err != nil {
		return nil, fmt.Errorf("load deployment status: %w", err)
	}
	switch status {
	case "succeeded":
		var containerValue any
		if containerID.Valid {
			containerValue = containerID.String
		}
		return map[string]any{"deployment_id": deploymentID, "status": status, "container_id": containerValue}, nil
	case "failed":
		return nil, permanent(errors.New("deployment failed"))
	default:
		return nil, fmt.Errorf("deployment is still %s", status)
	}
}

func runAgentWorkflowStep(
	ctx context.Context,
	db *pgxpool.Pool,
	organizationID, runID, stepID uuid.UUID,
	serverIDValue, jobType string,
	jobPayload any,
) (any, error) {
	serverID, err := uuid.Parse(serverIDValue)
	if err != nil {
		return nil, permanent(errors.New("invalid server ID"))
	}
	if jobType != "system.service.restart" && jobType != "docker.container.restart" {
		return nil, permanent(errors.New("workflow Agent action is not allowlisted"))
	}
	if err := insertAgentWorkflowJob(ctx, db, organizationID, serverID, runID, stepID, jobType, jobPayload); err != nil {
		return nil, err
	}
	var jobID uuid.UUID
	idempotencyKey := "workflow-step:" + stepID.String()
	if err := db.QueryRow(ctx, `SELECT id FROM jobs WHERE organization_id=$1 AND idempotency_key=$2`,
		organizationID, idempotencyKey).Scan(&jobID); err != nil {
		return nil, fmt.Errorf("load workflow Agent job: %w", err)
	}
	waitCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		var status string
		var result []byte
		var errorMessage *string
		err := db.QueryRow(ctx, `SELECT status,result,error_message FROM jobs WHERE id=$1`, jobID).
			Scan(&status, &result, &errorMessage)
		if err != nil {
			return nil, fmt.Errorf("poll workflow Agent job: %w", err)
		}
		switch status {
		case "succeeded":
			var output any
			if len(result) > 0 {
				if err := json.Unmarshal(result, &output); err != nil {
					return nil, fmt.Errorf("decode workflow Agent job result: %w", err)
				}
			}
			return output, nil
		case "failed":
			message := "Agent action failed"
			if errorMessage != nil && *errorMessage != "" {
				message = *errorMessage
			}
			return nil, permanent(errors.New(message))
		}
		select {
		case <-waitCtx.Done():
			return nil, waitCtx.Err()
		case <-ticker.C:
		}
	}
}

func insertAgentWorkflowJob(
	ctx context.Context,
	db *pgxpool.Pool,
	organizationID, serverID, runID, stepID uuid.UUID,
	jobType string,
	payloadValue any,
) error {
	var exists bool
	if err := db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM servers WHERE id=$1 AND organization_id=$2)`,
		serverID, organizationID).Scan(&exists); err != nil {
		return fmt.Errorf("validate workflow server scope: %w", err)
	}
	if !exists {
		return permanent(errors.New("workflow server is outside its organization"))
	}
	payload, err := json.Marshal(payloadValue)
	if err != nil {
		return permanent(fmt.Errorf("encode workflow Agent payload: %w", err))
	}
	jobID := uuid.New()
	idempotencyKey := "workflow-step:" + stepID.String()
	tx, err := db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin workflow Agent job: %w", err)
	}
	defer tx.Rollback(ctx)
	command, err := tx.Exec(ctx, `INSERT INTO jobs
		(id,organization_id,server_id,type,payload,status,retry_safe,execution_target,idempotency_key)
		VALUES($1,$2,$3,$4,$5,'pending',TRUE,'agent',$6)
		ON CONFLICT (organization_id,idempotency_key) WHERE idempotency_key IS NOT NULL DO NOTHING`,
		jobID, organizationID, serverID, jobType, payload, idempotencyKey)
	if err != nil {
		return fmt.Errorf("create workflow Agent job: %w", err)
	}
	if command.RowsAffected() == 1 {
		if _, err := tx.Exec(ctx, `INSERT INTO outbox(aggregate_type,aggregate_id,event_type,payload)
			VALUES('job',$1,'job.created',$2)`, jobID, payload); err != nil {
			return fmt.Errorf("persist workflow Agent outbox event: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit workflow Agent job: %w", err)
	}
	return nil
}
