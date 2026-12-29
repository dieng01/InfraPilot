package main

import (
	"context"
	"encoding/json"
	"fmt"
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

func TestMonitoringAPITenantScopeIntegration(t *testing.T) {
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set TEST_DATABASE_URL to run monitoring API integration tests")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	db, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatalf("create monitoring API integration database pool: %v", err)
	}
	if err := db.Ping(ctx); err != nil {
		db.Close()
		t.Fatalf("connect to monitoring API integration database: %v", err)
	}
	t.Cleanup(func() { db.Close() })

	orgID, foreignOrgID, userID := uuid.New(), uuid.New(), uuid.New()
	ownServerID, foreignServerID := uuid.Nil, uuid.Nil
	for _, item := range []struct {
		id   uuid.UUID
		name string
	}{
		{orgID, "Monitoring API Test"},
		{foreignOrgID, "Foreign Monitoring API Test"},
	} {
		slug := "monitor-api-" + strings.ReplaceAll(uuid.NewString(), "-", "")
		if _, err := db.Exec(ctx, `INSERT INTO organizations(id,name,slug) VALUES($1,$2,$3)`,
			item.id, item.name, slug); err != nil {
			t.Fatalf("create test organization: %v", err)
		}
	}
	if _, err := db.Exec(ctx, `INSERT INTO users(id,email) VALUES($1,$2)`,
		userID, "monitor-api-"+strings.ReplaceAll(userID.String(), "-", "")+"@example.invalid"); err != nil {
		t.Fatalf("create test user: %v", err)
	}
	t.Cleanup(func() {
		if _, err := db.Exec(context.Background(), `DELETE FROM users WHERE id=$1`, userID); err != nil {
			t.Errorf("delete monitoring API test user: %v", err)
		}
	})
	t.Cleanup(func() {
		for _, id := range []uuid.UUID{orgID, foreignOrgID} {
			if _, err := db.Exec(context.Background(), `DELETE FROM organizations WHERE id=$1`, id); err != nil {
				t.Errorf("delete monitoring API test organization: %v", err)
			}
		}
	})
	for _, item := range []struct {
		id     uuid.UUID
		orgID  uuid.UUID
		name   string
		status string
	}{
		{uuid.New(), orgID, "own-server", "online"},
		{uuid.New(), foreignOrgID, "foreign-server", "online"},
	} {
		if _, err := db.Exec(ctx, `INSERT INTO servers(id,organization_id,name,status) VALUES($1,$2,$3,$4)`,
			item.id, item.orgID, item.name, item.status); err != nil {
			t.Fatalf("create test server: %v", err)
		}
		if item.orgID == orgID {
			ownServerID = item.id
		} else {
			foreignServerID = item.id
		}
	}
	api := &API{db: db}
	claims := &infrapilot_auth.Claims{
		UserID: userID.String(), OrgID: orgID.String(),
		Permissions: []string{"monitor.read", "monitor.manage", "logs.read", "status-page.manage"},
	}
	createRequest := httptest.NewRequest(http.MethodPost, "/api/v1/monitors",
		strings.NewReader(`{"name":"Public TCP","type":"tcp","target":"1.1.1.1:53","interval_seconds":60,"timeout_seconds":1,"retries":0,"failure_threshold":2}`))
	createRequest = createRequest.WithContext(context.WithValue(createRequest.Context(), claimsContextKey{}, claims))
	createResponse := httptest.NewRecorder()
	api.monitors(createResponse, createRequest)
	if createResponse.Code != http.StatusCreated {
		t.Fatalf("create monitor status = %d: %s", createResponse.Code, createResponse.Body)
	}
	var created struct {
		ID uuid.UUID `json:"id"`
	}
	if err := json.Unmarshal(createResponse.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.ID == uuid.Nil {
		t.Fatal("monitor create response omitted monitor ID")
	}
	if _, err := db.Exec(ctx, `INSERT INTO monitor_checks(monitor_id,organization_id,status,latency_ms)
		VALUES($1,$2,'up',24)`, created.ID, orgID); err != nil {
		t.Fatalf("create monitor history sample: %v", err)
	}
	historyRequest := httptest.NewRequest(http.MethodGet,
		"/api/v1/monitors/"+created.ID.String()+"/history?limit=1", nil)
	historyRequest = historyRequest.WithContext(context.WithValue(historyRequest.Context(), claimsContextKey{}, claims))
	historyResponse := httptest.NewRecorder()
	api.monitorRoute(historyResponse, historyRequest)
	if historyResponse.Code != http.StatusOK || !strings.Contains(historyResponse.Body.String(), `"latency_ms":24`) {
		t.Fatalf("monitor history status = %d: %s", historyResponse.Code, historyResponse.Body)
	}

	pageID := uuid.New()
	statusSlug := "monitor-api-" + strings.ReplaceAll(pageID.String(), "-", "")
	if _, err := db.Exec(ctx, `INSERT INTO status_pages(id,organization_id,name,slug,published)
		VALUES($1,$2,'Public uptime',$3,TRUE)`, pageID, orgID, statusSlug); err != nil {
		t.Fatalf("create status page: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO status_page_monitors(page_id,monitor_id,organization_id)
		VALUES($1,$2,$3)`, pageID, created.ID, orgID); err != nil {
		t.Fatalf("associate status monitor: %v", err)
	}
	publicRequest := httptest.NewRequest(http.MethodGet, "/api/v1/status/"+statusSlug, nil)
	publicResponse := httptest.NewRecorder()
	api.publicStatusPage(publicResponse, publicRequest)
	if publicResponse.Code != http.StatusOK || strings.Contains(publicResponse.Body.String(), orgID.String()) ||
		strings.Contains(publicResponse.Body.String(), "1.1.1.1") {
		t.Fatalf("public status response = %d: %s", publicResponse.Code, publicResponse.Body)
	}

	loki := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Query().Get("query"), ownServerID.String()) ||
			strings.Contains(r.URL.Query().Get("query"), foreignServerID.String()) {
			t.Errorf("Loki query is not organization-scoped: %s", r.URL.Query().Get("query"))
		}
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"streams","result":[]}}`))
	}))
	defer loki.Close()
	api.lokiURL = loki.URL
	api.lokiClient = loki.Client()
	now := time.Now().UTC()
	logRequest := httptest.NewRequest(http.MethodGet,
		fmt.Sprintf("/api/v1/logs?server_id=%s&from=%s&to=%s", ownServerID,
			now.Add(-time.Hour).Format(time.RFC3339), now.Format(time.RFC3339)), nil)
	logRequest = logRequest.WithContext(context.WithValue(logRequest.Context(), claimsContextKey{}, claims))
	logResponse := httptest.NewRecorder()
	api.searchLogs(logResponse, logRequest)
	if logResponse.Code != http.StatusOK {
		t.Fatalf("tenant log search status = %d: %s", logResponse.Code, logResponse.Body)
	}
	foreignRequest := httptest.NewRequest(http.MethodGet, "/api/v1/logs?server_id="+foreignServerID.String(), nil)
	foreignRequest = foreignRequest.WithContext(context.WithValue(foreignRequest.Context(), claimsContextKey{}, claims))
	foreignResponse := httptest.NewRecorder()
	api.searchLogs(foreignResponse, foreignRequest)
	if foreignResponse.Code != http.StatusBadRequest {
		t.Fatalf("foreign server log search status = %d, want 400: %s", foreignResponse.Code, foreignResponse.Body)
	}
}
