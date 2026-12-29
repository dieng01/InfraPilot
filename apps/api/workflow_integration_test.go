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

	infrapilot_auth "github.com/infrapilot/infrapilot/internal/auth"
)

func TestWorkflowRunLifecycleIntegration(t *testing.T) {
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set TEST_DATABASE_URL to run workflow integration tests")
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

	orgID, userID, roleID, sessionID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	slug := "workflow-" + strings.ReplaceAll(uuid.NewString(), "-", "")
	email := uuid.NewString() + "@workflow.integration.invalid"
	if _, err := db.Exec(ctx, `INSERT INTO organizations(id,name,slug) VALUES($1,'Workflow Integration',$2)`, orgID, slug); err != nil {
		t.Fatalf("create organization fixture: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO users(id,email) VALUES($1,$2)`, userID, email); err != nil {
		t.Fatalf("create user fixture: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO roles(id,organization_id,name,is_system) VALUES($1,$2,'Workflow Test',TRUE)`, roleID, orgID); err != nil {
		t.Fatalf("create role fixture: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO role_permissions(role_id,permission_id)
		SELECT $1,id FROM permissions WHERE code IN ('workflow.read','workflow.create','workflow.run')`, roleID); err != nil {
		t.Fatalf("grant workflow permissions: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO organization_members(organization_id,user_id,role_id)
		VALUES($1,$2,$3)`, orgID, userID, roleID); err != nil {
		t.Fatalf("create organization membership: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO auth_sessions(id,user_id,organization_id,expires_at)
		VALUES($1,$2,$3,NOW()+INTERVAL '1 hour')`, sessionID, userID, orgID); err != nil {
		t.Fatalf("create auth session: %v", err)
	}
	t.Cleanup(func() {
		if _, err := db.Exec(context.Background(), `DELETE FROM outbox WHERE aggregate_id IN
			(SELECT id FROM jobs WHERE organization_id=$1)`, orgID); err != nil {
			t.Errorf("delete workflow integration outbox records: %v", err)
		}
		if _, err := db.Exec(context.Background(), `DELETE FROM organization_members WHERE organization_id=$1`, orgID); err != nil {
			t.Errorf("delete workflow integration membership: %v", err)
		}
		if _, err := db.Exec(context.Background(), `DELETE FROM roles WHERE organization_id=$1`, orgID); err != nil {
			t.Errorf("delete workflow integration role: %v", err)
		}
		if _, err := db.Exec(context.Background(), `DELETE FROM organizations WHERE id=$1`, orgID); err != nil {
			t.Errorf("delete workflow integration organization: %v", err)
		}
		if _, err := db.Exec(context.Background(), `DELETE FROM users WHERE id=$1`, userID); err != nil {
			t.Errorf("delete workflow integration user: %v", err)
		}
	})

	const secret = "workflow-integration-secret"
	token, err := infrapilot_auth.SignForSession(secret, userID.String(), orgID.String(), sessionID.String(),
		"Workflow Test", []string{"workflow.read", "workflow.create", "workflow.run"}, time.Hour)
	if err != nil {
		t.Fatalf("sign integration access token: %v", err)
	}
	api := &API{db: db, secret: secret}
	mux := http.NewServeMux()
	mux.Handle("/api/v1/workflows", api.requireAuth(http.HandlerFunc(api.workflows)))
	mux.Handle("/api/v1/workflows/", api.requireAuth(http.HandlerFunc(api.workflowRoute)))
	mux.Handle("/api/v1/workflow-runs/", api.requireAuth(http.HandlerFunc(api.workflowRunRoute)))
	request := func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		recorder := httptest.NewRecorder()
		mux.ServeHTTP(recorder, req)
		return recorder
	}

	created := request(http.MethodPost, "/api/v1/workflows",
		`{"name":"Integration delay","definition":{"steps":[{"key":"wait","type":"workflow.delay","config":{"seconds":1}}]}}`)
	if created.Code != http.StatusCreated {
		t.Fatalf("create workflow status = %d: %s", created.Code, created.Body)
	}
	var workflow struct {
		ID uuid.UUID `json:"id"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &workflow); err != nil || workflow.ID == uuid.Nil {
		t.Fatalf("workflow create response = %s, error = %v", created.Body, err)
	}

	runResponse := request(http.MethodPost, "/api/v1/workflows/"+workflow.ID.String()+"/run", "")
	if runResponse.Code != http.StatusAccepted {
		t.Fatalf("queue workflow status = %d: %s", runResponse.Code, runResponse.Body)
	}
	var run struct {
		ID     uuid.UUID `json:"id"`
		Status string    `json:"status"`
	}
	if err := json.Unmarshal(runResponse.Body.Bytes(), &run); err != nil || run.ID == uuid.Nil || run.Status != "queued" {
		t.Fatalf("workflow run response = %s, error = %v", runResponse.Body, err)
	}

	runResult := request(http.MethodGet, "/api/v1/workflow-runs/"+run.ID.String(), "")
	if runResult.Code != http.StatusOK {
		t.Fatalf("get workflow run status = %d: %s", runResult.Code, runResult.Body)
	}
	var result struct {
		Status string `json:"status"`
		Steps  []struct {
			Key    string `json:"key"`
			Status string `json:"status"`
		} `json:"steps"`
	}
	if err := json.Unmarshal(runResult.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode workflow run response: %v", err)
	}
	if result.Status != "queued" || len(result.Steps) != 0 {
		t.Fatalf("workflow result = %#v", result)
	}

	var linkedJobType, jobStatus string
	if err := db.QueryRow(ctx, `SELECT j.type,j.status FROM workflow_runs wr
		JOIN jobs j ON j.id=wr.job_id WHERE wr.id=$1`, run.ID).
		Scan(&linkedJobType, &jobStatus); err != nil {
		t.Fatalf("read persisted workflow job: %v", err)
	}
	if linkedJobType != "workflow.run" || jobStatus != "pending" {
		t.Fatalf("workflow job type=%q status=%q", linkedJobType, jobStatus)
	}
}
