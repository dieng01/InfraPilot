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

func TestRestrictedComposeDeploymentIntegration(t *testing.T) {
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set TEST_DATABASE_URL to run Compose deployment integration tests")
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
	orgID, serverID, appID, environmentID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	slug := "compose-api-" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := db.Exec(ctx, `INSERT INTO organizations(id,name,slug) VALUES($1,'Compose API Test',$2)`, orgID, slug); err != nil {
		t.Fatalf("create organization: %v", err)
	}
	t.Cleanup(func() {
		_, err := db.Exec(context.Background(), `DELETE FROM outbox WHERE aggregate_id IN
			(SELECT id FROM jobs WHERE organization_id=$1)`, orgID)
		if err != nil {
			t.Errorf("delete Compose outbox rows: %v", err)
		}
		if _, err := db.Exec(context.Background(), `DELETE FROM organizations WHERE id=$1`, orgID); err != nil {
			t.Errorf("delete Compose organization: %v", err)
		}
	})
	if _, err := db.Exec(ctx, `INSERT INTO servers(id,organization_id,name,status,last_seen_at) VALUES($1,$2,'compose-api','online',NOW())`, serverID, orgID); err != nil {
		t.Fatalf("create server: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO applications(id,organization_id,name,app_type) VALUES($1,$2,'compose-api','docker')`, appID, orgID); err != nil {
		t.Fatalf("create application: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO environments(id,application_id,name,environment_type,server_id)
		VALUES($1,$2,'production','production',$3)`, environmentID, appID, serverID); err != nil {
		t.Fatalf("create environment: %v", err)
	}
	redisClient := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", DialTimeout: 100 * time.Millisecond, ReadTimeout: 100 * time.Millisecond, WriteTimeout: 100 * time.Millisecond})
	defer redisClient.Close()
	api := &API{db: db, redis: redisClient}
	claims := &infrapilot_auth.Claims{OrgID: orgID.String(), Permissions: []string{"deployment.create"}}
	yamlText := "services:\n  web:\n    image: nginx:stable\n    ports: [\"8080:80\"]\n"
	request := httptest.NewRequest(http.MethodPost, "/api/v1/applications/"+appID.String()+"/deployments", nil)
	request.Header.Set("Idempotency-Key", "compose-idempotency-key")
	request = request.WithContext(context.WithValue(request.Context(), claimsContextKey{}, claims))
	response := httptest.NewRecorder()
	api.createComposeDeployment(response, request, appID, environmentID.String(), yamlText)
	if response.Code != http.StatusAccepted {
		t.Fatalf("Compose create status=%d body=%s", response.Code, response.Body.String())
	}
	var responseBody struct {
		ID uuid.UUID `json:"id"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &responseBody); err != nil {
		t.Fatal(err)
	}
	var deploymentType, status string
	var spec []byte
	if err := db.QueryRow(ctx, `SELECT deployment_type,status,compose_spec FROM deployments WHERE id=$1`, responseBody.ID).Scan(
		&deploymentType, &status, &spec); err != nil {
		t.Fatal(err)
	}
	if deploymentType != "compose" || status != "queued" || strings.Contains(string(spec), "environment") ||
		!strings.Contains(string(spec), "docker.io/library/nginx:stable") {
		t.Fatalf("stored Compose deployment type=%q status=%q spec=%s", deploymentType, status, spec)
	}
	replay := httptest.NewRecorder()
	api.createComposeDeployment(replay, request, appID, environmentID.String(), yamlText)
	if replay.Code != http.StatusOK {
		t.Fatalf("idempotent Compose create status=%d body=%s", replay.Code, replay.Body.String())
	}
	invalid := httptest.NewRecorder()
	api.createComposeDeployment(invalid, request, appID, environmentID.String(), "services:\n  web:\n    build: .\n")
	if invalid.Code != http.StatusBadRequest {
		t.Fatalf("unsafe Compose create status=%d body=%s", invalid.Code, invalid.Body.String())
	}
}
