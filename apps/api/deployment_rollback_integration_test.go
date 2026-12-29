package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	infrapilot_auth "github.com/infrapilot/infrapilot/internal/auth"
)

func TestManualDeploymentRollbackIntegration(t *testing.T) {
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set TEST_DATABASE_URL to run deployment rollback integration tests")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	db, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatalf("create integration database pool: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.Ping(ctx); err != nil {
		t.Fatalf("connect to integration database: %v", err)
	}

	orgID, serverID, appID, environmentID, targetID, currentID :=
		uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	slug := "deployment-rollback-" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := db.Exec(ctx, `INSERT INTO organizations(id,name,slug) VALUES($1,'Deployment Rollback Test',$2)`, orgID, slug); err != nil {
		t.Fatalf("create organization: %v", err)
	}
	t.Cleanup(func() {
		_, err := db.Exec(context.Background(), `DELETE FROM outbox WHERE aggregate_id IN
			(SELECT id FROM jobs WHERE organization_id=$1)`, orgID)
		if err != nil {
			t.Errorf("delete rollback outbox records: %v", err)
		}
		if _, err := db.Exec(context.Background(), `DELETE FROM organizations WHERE id=$1`, orgID); err != nil {
			t.Errorf("delete integration organization: %v", err)
		}
	})
	if _, err := db.Exec(ctx, `INSERT INTO servers(id,organization_id,name,status,last_seen_at) VALUES($1,$2,'rollback-test','online',NOW())`, serverID, orgID); err != nil {
		t.Fatalf("create server: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO applications(id,organization_id,name,app_type) VALUES($1,$2,'rollback-test','docker')`, appID, orgID); err != nil {
		t.Fatalf("create application: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO environments(id,application_id,name,environment_type,server_id)
		VALUES($1,$2,'production','production',$3)`, environmentID, appID, serverID); err != nil {
		t.Fatalf("create environment: %v", err)
	}
	for _, deployment := range []struct {
		id, image, containerID string
		completed              time.Time
	}{
		{targetID.String(), "docker.io/library/nginx:stable", "older-container", time.Now().Add(-time.Hour)},
		{currentID.String(), "docker.io/library/nginx:latest", "current-container", time.Now()},
	} {
		if _, err := db.Exec(ctx, `INSERT INTO deployments
			(id,application_id,environment_id,image_ref,container_port,host_port,status,container_id,started_at,completed_at)
			VALUES($1,$2,$3,$4,80,8080,'succeeded',$5,NOW(),$6)`,
			deployment.id, appID, environmentID, deployment.image, deployment.containerID, deployment.completed); err != nil {
			t.Fatalf("create successful deployment fixture: %v", err)
		}
	}

	redisClient := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", DialTimeout: 100 * time.Millisecond, ReadTimeout: 100 * time.Millisecond, WriteTimeout: 100 * time.Millisecond})
	defer redisClient.Close()
	api := &API{db: db, redis: redisClient}
	claims := &infrapilot_auth.Claims{
		OrgID: orgID.String(), Permissions: []string{"deployment.rollback"},
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/deployments/"+targetID.String()+"/rollback", nil)
	request.Header.Set("Idempotency-Key", "rollback-test-key")
	request = request.WithContext(context.WithValue(request.Context(), claimsContextKey{}, claims))
	response := httptest.NewRecorder()
	api.rollbackDeployment(response, request, targetID)
	if response.Code != http.StatusAccepted {
		t.Fatalf("rollback status=%d body=%s", response.Code, response.Body.String())
	}
	var responseBody struct {
		ID     uuid.UUID `json:"id"`
		Status string    `json:"status"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &responseBody); err != nil {
		t.Fatal(err)
	}
	if responseBody.Status != "queued" || responseBody.ID == uuid.Nil {
		t.Fatalf("rollback response = %#v", responseBody)
	}
	var image, rollbackContainerID, status, idempotencyKey string
	if err := db.QueryRow(ctx, `SELECT image_ref,rollback_container_id,status,idempotency_key
		FROM deployments WHERE id=$1`, responseBody.ID).Scan(&image, &rollbackContainerID, &status, &idempotencyKey); err != nil {
		t.Fatal(err)
	}
	if image != "docker.io/library/nginx:stable" || rollbackContainerID != "current-container" ||
		status != "queued" || idempotencyKey != "rollback:rollback-test-key" {
		t.Fatalf("queued rollback image=%q previous=%q status=%q key=%q", image, rollbackContainerID, status, idempotencyKey)
	}

	replay := httptest.NewRequest(http.MethodPost, "/api/v1/deployments/"+targetID.String()+"/rollback", nil)
	replay.Header.Set("Idempotency-Key", "rollback-test-key")
	replay = replay.WithContext(context.WithValue(replay.Context(), claimsContextKey{}, claims))
	replayResponse := httptest.NewRecorder()
	api.rollbackDeployment(replayResponse, replay, targetID)
	if replayResponse.Code != http.StatusAccepted {
		t.Fatalf("idempotent rollback status=%d body=%s", replayResponse.Code, replayResponse.Body.String())
	}
}
