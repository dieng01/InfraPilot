package main

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestDeploymentDispatchIntegration(t *testing.T) {
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set TEST_DATABASE_URL to run deployment dispatch integration tests")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	db, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatalf("create integration database pool: %v", err)
	}
	if err := db.Ping(ctx); err != nil {
		db.Close()
		t.Fatalf("connect to integration database: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	orgID, serverID, applicationID := uuid.New(), uuid.New(), uuid.New()
	environmentID, deploymentID := uuid.New(), uuid.New()
	slug := "dispatch-test-" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := db.Exec(ctx, `INSERT INTO organizations(id,name,slug) VALUES($1,$2,$3)`,
		orgID, "Deployment Dispatch Integration Test", slug); err != nil {
		t.Fatalf("create test organization: %v", err)
	}
	t.Cleanup(func() {
		_, err := db.Exec(context.Background(), `DELETE FROM outbox WHERE aggregate_id IN
			(SELECT id FROM jobs WHERE organization_id=$1)`, orgID)
		if err != nil {
			t.Errorf("delete dispatch integration outbox records: %v", err)
		}
		if _, err := db.Exec(context.Background(), `DELETE FROM organizations WHERE id=$1`, orgID); err != nil {
			t.Errorf("delete dispatch integration organization: %v", err)
		}
	})
	if _, err := db.Exec(ctx, `INSERT INTO servers(id,organization_id,name,status,last_seen_at) VALUES($1,$2,'dispatch-test','online',NOW())`,
		serverID, orgID); err != nil {
		t.Fatalf("create test server: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO applications(id,organization_id,name,app_type)
		VALUES($1,$2,'dispatch-test-app','docker')`, applicationID, orgID); err != nil {
		t.Fatalf("create test application: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO environments(id,application_id,name,environment_type,server_id)
		VALUES($1,$2,'production','production',$3)`, environmentID, applicationID, serverID); err != nil {
		t.Fatalf("create test environment: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO deployments
		(id,application_id,environment_id,image_ref,container_port,rollback_container_id,status,started_at)
		VALUES($1,$2,$3,'docker.io/library/nginx:stable',80,'previous-container','queued',NOW())`,
		deploymentID, applicationID, environmentID); err != nil {
		t.Fatalf("create queued deployment: %v", err)
	}

	handler := newDeploymentDispatchHandler(db)
	payload, _ := json.Marshal(map[string]string{"deployment_id": deploymentID.String()})
	result, err := handler(ctx, payload)
	if err != nil {
		t.Fatalf("dispatch deployment: %v", err)
	}
	var dispatched struct {
		AgentJobID string `json:"agent_job_id"`
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(encoded, &dispatched); err != nil {
		t.Fatal(err)
	}
	agentJobID, err := uuid.Parse(dispatched.AgentJobID)
	if err != nil {
		t.Fatalf("invalid dispatched Agent job ID %q: %v", dispatched.AgentJobID, err)
	}

	var jobType, target, jobStatus string
	var retrySafe bool
	var agentPayload []byte
	if err := db.QueryRow(ctx, `SELECT type,execution_target,status,retry_safe,payload
		FROM jobs WHERE id=$1`, agentJobID).Scan(&jobType, &target, &jobStatus, &retrySafe, &agentPayload); err != nil {
		t.Fatalf("load dispatched Agent job: %v", err)
	}
	if jobType != "docker.image.deploy" || target != "agent" || jobStatus != "pending" || !retrySafe {
		t.Fatalf("Agent job type=%q target=%q status=%q retry_safe=%t", jobType, target, jobStatus, retrySafe)
	}
	var agentRequest map[string]any
	if err := json.Unmarshal(agentPayload, &agentRequest); err != nil {
		t.Fatal(err)
	}
	if agentRequest["rollback_container_id"] != "previous-container" {
		t.Fatalf("rollback target was not forwarded to Agent: %#v", agentRequest)
	}

	replayed, err := handler(ctx, payload)
	if err != nil {
		t.Fatalf("replay deployment dispatch: %v", err)
	}
	replayedBytes, err := json.Marshal(replayed)
	if err != nil {
		t.Fatal(err)
	}
	var replayedResult struct {
		AgentJobID string `json:"agent_job_id"`
	}
	if err := json.Unmarshal(replayedBytes, &replayedResult); err != nil {
		t.Fatal(err)
	}
	if replayedResult.AgentJobID != agentJobID.String() {
		t.Fatalf("replay Agent job ID=%q, want %q", replayedResult.AgentJobID, agentJobID)
	}
	var count int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM jobs
		WHERE organization_id=$1 AND idempotency_key=$2`,
		orgID, "deployment:"+deploymentID.String()).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("idempotent dispatch created %d Agent jobs, want one", count)
	}
}

func TestComposeDeploymentDispatchIntegration(t *testing.T) {
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set TEST_DATABASE_URL to run deployment dispatch integration tests")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	db, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatalf("create integration database pool: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	orgID, serverID, appID := uuid.New(), uuid.New(), uuid.New()
	envID, deploymentID := uuid.New(), uuid.New()
	slug := "compose-dispatch-" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := db.Exec(ctx, `INSERT INTO organizations(id,name,slug) VALUES($1,'Compose Dispatch Test',$2)`, orgID, slug); err != nil {
		t.Fatalf("create test organization: %v", err)
	}
	t.Cleanup(func() {
		if _, err := db.Exec(context.Background(), `DELETE FROM outbox WHERE aggregate_id IN
			(SELECT id FROM jobs WHERE organization_id=$1)`, orgID); err != nil {
			t.Errorf("delete compose dispatch outbox: %v", err)
		}
		if _, err := db.Exec(context.Background(), `DELETE FROM organizations WHERE id=$1`, orgID); err != nil {
			t.Errorf("delete compose dispatch organization: %v", err)
		}
	})
	if _, err := db.Exec(ctx, `INSERT INTO servers(id,organization_id,name,status,last_seen_at) VALUES($1,$2,'compose-dispatch','online',NOW())`, serverID, orgID); err != nil {
		t.Fatalf("create server: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO applications(id,organization_id,name,app_type) VALUES($1,$2,'compose-dispatch','docker')`, appID, orgID); err != nil {
		t.Fatalf("create application: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO environments(id,application_id,name,environment_type,server_id)
		VALUES($1,$2,'production','production',$3)`, envID, appID, serverID); err != nil {
		t.Fatalf("create environment: %v", err)
	}
	spec := []byte(`{"services":[{"name":"web","image":"docker.io/library/nginx:stable","container_port":80,"host_port":8080}]}`)
	if _, err := db.Exec(ctx, `INSERT INTO deployments
		(id,application_id,environment_id,image_ref,container_port,status,started_at,deployment_type,compose_spec)
		VALUES($1,$2,$3,'',80,'queued',NOW(),'compose',$4::jsonb)`, deploymentID, appID, envID, spec); err != nil {
		t.Fatalf("create Compose deployment: %v", err)
	}
	payload, _ := json.Marshal(map[string]string{"deployment_id": deploymentID.String()})
	result, err := newDeploymentDispatchHandler(db)(ctx, payload)
	if err != nil {
		t.Fatalf("dispatch Compose deployment: %v", err)
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	var dispatch struct {
		AgentJobID string `json:"agent_job_id"`
	}
	if err := json.Unmarshal(encoded, &dispatch); err != nil {
		t.Fatal(err)
	}
	var jobType string
	var agentPayload []byte
	if err := db.QueryRow(ctx, `SELECT type,payload FROM jobs WHERE id=$1`, dispatch.AgentJobID).Scan(&jobType, &agentPayload); err != nil {
		t.Fatal(err)
	}
	var request map[string]any
	if err := json.Unmarshal(agentPayload, &request); err != nil {
		t.Fatal(err)
	}
	if jobType != "docker.compose.deploy" || request["compose_spec"] == nil {
		t.Fatalf("dispatched job type=%q payload=%#v", jobType, request)
	}
}
