package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func newDeploymentDispatchHandler(db *pgxpool.Pool) workerJobHandler {
	return func(ctx context.Context, payload json.RawMessage) (any, error) {
		var input struct {
			DeploymentID string `json:"deployment_id"`
		}
		decoder := json.NewDecoder(strings.NewReader(string(payload)))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&input); err != nil {
			return nil, permanent(fmt.Errorf("invalid deployment dispatch payload: %w", err))
		}
		deploymentID, err := uuid.Parse(input.DeploymentID)
		if err != nil {
			return nil, permanent(errors.New("invalid deployment ID in dispatch payload"))
		}

		tx, err := db.Begin(ctx)
		if err != nil {
			return nil, fmt.Errorf("begin deployment dispatch: %w", err)
		}
		defer tx.Rollback(ctx)

		var organizationID, status, existingAgentJobID string
		var serverID, applicationID, environmentID uuid.UUID
		var image, rollbackContainerID, deploymentType string
		var composeSpec []byte
		var containerPort, hostPort int
		err = tx.QueryRow(ctx, `SELECT a.organization_id,d.status,COALESCE(d.agent_job_id::text,''),
			e.server_id,a.id,e.id,d.image_ref,d.container_port,COALESCE(d.host_port,0),COALESCE(d.rollback_container_id,''),
			d.deployment_type,d.compose_spec
			FROM deployments d JOIN applications a ON a.id=d.application_id
			JOIN environments e ON e.id=d.environment_id
			WHERE d.id=$1 FOR UPDATE OF d`, deploymentID).Scan(
			&organizationID, &status, &existingAgentJobID, &serverID, &applicationID,
			&environmentID, &image, &containerPort, &hostPort, &rollbackContainerID, &deploymentType, &composeSpec)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, permanent(errors.New("deployment does not exist"))
		}
		if err != nil {
			return nil, fmt.Errorf("load deployment for dispatch: %w", err)
		}
		if status == "deploying" && existingAgentJobID != "" {
			if err := tx.Commit(ctx); err != nil {
				return nil, fmt.Errorf("commit idempotent deployment dispatch: %w", err)
			}
			return map[string]string{"agent_job_id": existingAgentJobID}, nil
		}
		if status != "queued" {
			return nil, permanent(fmt.Errorf("deployment cannot be dispatched from status %q", status))
		}

		agentJobID := uuid.New()
		agentJobType := "docker.image.deploy"
		agentPayloadFields := map[string]any{
			"deployment_id": deploymentID, "application_id": applicationID,
			"environment_id": environmentID,
		}
		if deploymentType == "compose" {
			if len(composeSpec) == 0 {
				return nil, permanent(errors.New("Compose deployment has no validated specification"))
			}
			agentJobType = "docker.compose.deploy"
			agentPayloadFields["compose_spec"] = json.RawMessage(composeSpec)
		} else if deploymentType != "image" {
			return nil, permanent(errors.New("unsupported deployment type"))
		} else {
			agentPayloadFields["image"] = image
			agentPayloadFields["container_port"] = containerPort
			agentPayloadFields["host_port"] = hostPort
			agentPayloadFields["rollback_container_id"] = rollbackContainerID
		}
		agentPayload, err := json.Marshal(agentPayloadFields)
		if err != nil {
			return nil, permanent(fmt.Errorf("encode Agent deployment request: %w", err))
		}
		idempotencyKey := "deployment:" + deploymentID.String()
		command, err := tx.Exec(ctx, `INSERT INTO jobs
			(id,organization_id,server_id,type,payload,status,retry_safe,execution_target,idempotency_key)
			VALUES($1,$2,$3,$4,$5,'pending',TRUE,'agent',$6)
			ON CONFLICT (organization_id,idempotency_key) WHERE idempotency_key IS NOT NULL DO NOTHING`,
			agentJobID, organizationID, serverID, agentJobType, agentPayload, idempotencyKey)
		if err != nil {
			return nil, fmt.Errorf("create Agent deployment job: %w", err)
		}
		if command.RowsAffected() == 0 {
			if err := tx.QueryRow(ctx, `SELECT id FROM jobs
				WHERE organization_id=$1 AND idempotency_key=$2`, organizationID, idempotencyKey).Scan(&agentJobID); err != nil {
				return nil, fmt.Errorf("load existing Agent deployment job: %w", err)
			}
		} else if _, err := tx.Exec(ctx, `INSERT INTO outbox(aggregate_type,aggregate_id,event_type,payload)
			VALUES('job',$1,'job.created',$2)`, agentJobID, agentPayload); err != nil {
			return nil, fmt.Errorf("persist Agent deployment outbox event: %w", err)
		}
		if _, err := tx.Exec(ctx, `UPDATE deployments SET status='deploying',agent_job_id=$2,error_message=NULL
			WHERE id=$1 AND status='queued'`, deploymentID, agentJobID); err != nil {
			return nil, fmt.Errorf("mark deployment as dispatched: %w", err)
		}
		message := "Deployment dispatched to Agent job " + agentJobID.String()
		if _, err := tx.Exec(ctx, `INSERT INTO deployment_logs(deployment_id,level,message) VALUES($1,'info',$2)`,
			deploymentID, message); err != nil {
			return nil, fmt.Errorf("record deployment dispatch: %w", err)
		}
		if err := tx.Commit(ctx); err != nil {
			return nil, fmt.Errorf("commit deployment dispatch: %w", err)
		}
		return map[string]string{"agent_job_id": agentJobID.String()}, nil
	}
}
