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
)

func TestGitHubPushWebhookReplayAndSandboxGateIntegration(t *testing.T) {
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set TEST_DATABASE_URL to run GitHub webhook integration tests")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	db, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatalf("create integration database pool: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.Ping(ctx); err != nil {
		t.Fatalf("connect to integration database: %v", err)
	}

	orgID, userID, appID, environmentID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	slug := "github-hook-" + strings.ReplaceAll(uuid.NewString(), "-", "")
	email := "github-hook-" + uuid.NewString() + "@example.test"
	if _, err := db.Exec(ctx, `INSERT INTO organizations(id,name,slug) VALUES($1,'GitHub webhook test',$2)`,
		orgID, slug); err != nil {
		t.Fatalf("create test organization: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO users(id,email) VALUES($1,$2)`, userID, email); err != nil {
		t.Fatalf("create test user: %v", err)
	}
	t.Cleanup(func() {
		if _, err := db.Exec(context.Background(), `DELETE FROM organizations WHERE id=$1`, orgID); err != nil {
			t.Errorf("delete test organization: %v", err)
		}
		if _, err := db.Exec(context.Background(), `DELETE FROM users WHERE id=$1`, userID); err != nil {
			t.Errorf("delete test user: %v", err)
		}
	})
	if _, err := db.Exec(ctx, `INSERT INTO applications(id,organization_id,name,app_type)
		VALUES($1,$2,'github-webhook-test','docker')`, appID, orgID); err != nil {
		t.Fatalf("create test application: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO environments(id,application_id,name,environment_type)
		VALUES($1,$2,'production','production')`, environmentID, appID); err != nil {
		t.Fatalf("create test environment: %v", err)
	}
	installationID := time.Now().UnixNano()
	repositoryID := installationID + 1
	if _, err := db.Exec(ctx, `INSERT INTO github_installations
		(installation_id,organization_id,account_login,account_type,status,connected_by)
		VALUES($1,$2,'test-org','Organization','active',$3)`, installationID, orgID, userID); err != nil {
		t.Fatalf("create test installation: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO application_github_repositories
		(application_id,organization_id,installation_id,repository_id,full_name,branch,environment_id,connected_by)
		VALUES($1,$2,$3,$4,'test-org/test-repo','main',$5,$6)`,
		appID, orgID, installationID, repositoryID, environmentID, userID); err != nil {
		t.Fatalf("create test repository connection: %v", err)
	}

	secret := []byte(strings.Repeat("s", 32))
	api := &API{db: db, githubApp: &githubApp{webhookSecret: secret}}
	commit := strings.Repeat("a", 40)
	body, err := json.Marshal(map[string]any{
		"installation": map[string]any{"id": installationID},
		"repository":   map[string]any{"id": repositoryID},
		"ref":          "refs/heads/main", "after": commit, "deleted": false,
	})
	if err != nil {
		t.Fatalf("encode webhook payload: %v", err)
	}
	send := func(deliveryID string, payload []byte, signature string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/github", strings.NewReader(string(payload)))
		request.Header.Set("X-GitHub-Delivery", deliveryID)
		request.Header.Set("X-GitHub-Event", "push")
		request.Header.Set("X-Hub-Signature-256", signature)
		response := httptest.NewRecorder()
		api.githubWebhook(response, request)
		return response
	}

	deliveryID := uuid.NewString()
	first := send(deliveryID, body, githubWebhookSignature(secret, body))
	if first.Code != http.StatusAccepted || !strings.Contains(first.Body.String(), "blocked_sandbox") {
		t.Fatalf("push trigger response status=%d body=%s", first.Code, first.Body.String())
	}
	replayed := send(deliveryID, body, githubWebhookSignature(secret, body))
	if replayed.Code != http.StatusAccepted || !strings.Contains(replayed.Body.String(), "duplicate") {
		t.Fatalf("replayed delivery status=%d body=%s", replayed.Code, replayed.Body.String())
	}

	secondDelivery := send(uuid.NewString(), body, githubWebhookSignature(secret, body))
	if secondDelivery.Code != http.StatusAccepted {
		t.Fatalf("same commit with a new delivery ID status=%d body=%s", secondDelivery.Code, secondDelivery.Body.String())
	}
	var triggerCount int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM github_push_triggers
		WHERE application_id=$1 AND repository_id=$2 AND ref='main' AND commit_sha=$3`,
		appID, repositoryID, commit).Scan(&triggerCount); err != nil {
		t.Fatalf("count push triggers: %v", err)
	}
	if triggerCount != 1 {
		t.Fatalf("push trigger count=%d, want 1", triggerCount)
	}

	conflictingBody := []byte(`{"repository":{"id":1}}`)
	conflicting := send(deliveryID, conflictingBody, githubWebhookSignature(secret, conflictingBody))
	if conflicting.Code != http.StatusConflict {
		t.Fatalf("reused delivery ID with different body status=%d body=%s", conflicting.Code, conflicting.Body.String())
	}
	invalidSignature := send(uuid.NewString(), body, "sha256="+strings.Repeat("0", 64))
	if invalidSignature.Code != http.StatusUnauthorized {
		t.Fatalf("invalid signature status=%d body=%s", invalidSignature.Code, invalidSignature.Body.String())
	}

	if _, err := db.Exec(ctx, `UPDATE github_installations SET status='suspended' WHERE installation_id=$1`,
		installationID); err != nil {
		t.Fatalf("suspend test installation: %v", err)
	}
	suspendedPayload, err := json.Marshal(map[string]any{
		"installation": map[string]any{"id": installationID},
		"repository":   map[string]any{"id": repositoryID},
		"ref":          "refs/heads/main", "after": strings.Repeat("b", 40), "deleted": false,
	})
	if err != nil {
		t.Fatalf("encode suspended webhook payload: %v", err)
	}
	suspended := send(uuid.NewString(), suspendedPayload, githubWebhookSignature(secret, suspendedPayload))
	if suspended.Code != http.StatusAccepted || !strings.Contains(suspended.Body.String(), "ignored") {
		t.Fatalf("suspended installation push status=%d body=%s", suspended.Code, suspended.Body.String())
	}
	if err := db.QueryRow(ctx, `SELECT count(*) FROM github_push_triggers WHERE application_id=$1`, appID).
		Scan(&triggerCount); err != nil {
		t.Fatalf("count triggers after suspended push: %v", err)
	}
	if triggerCount != 1 {
		t.Fatalf("suspended installation created %d triggers, want 0 new triggers", triggerCount-1)
	}
}
