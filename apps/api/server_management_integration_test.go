package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	agentfirewall "github.com/infrapilot/infrapilot/agent/firewall"
	"github.com/infrapilot/infrapilot/internal/agentpki"
	infrapilot_auth "github.com/infrapilot/infrapilot/internal/auth"
	infrapilot_redis "github.com/infrapilot/infrapilot/internal/platform/redis"
)

func TestServerManagementIntegration(t *testing.T) {
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set TEST_DATABASE_URL to run Server Management API integration tests")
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

	orgID := uuid.New()
	userID := uuid.New()
	serverID := uuid.New()
	otherServerID := uuid.New()
	foreignServerID := uuid.New()
	slug := "test-" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := db.Exec(ctx, `INSERT INTO organizations(id,name,slug) VALUES($1,$2,$3)`,
		orgID, "Server Management Integration Test", slug); err != nil {
		t.Fatalf("create test organization: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO users(id,email) VALUES($1,$2)`, userID, uuid.NewString()+"@integration.invalid"); err != nil {
		t.Fatalf("create test user: %v", err)
	}
	otherOrgID := uuid.New()
	otherOrgSlug := "other-" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := db.Exec(ctx, `INSERT INTO organizations(id,name,slug) VALUES($1,$2,$3)`,
		otherOrgID, "Other Integration Organization", otherOrgSlug); err != nil {
		t.Fatalf("create other organization: %v", err)
	}
	t.Cleanup(func() {
		_, err := db.Exec(context.Background(), `DELETE FROM outbox WHERE aggregate_id IN
			(SELECT id FROM jobs WHERE organization_id=$1)`, orgID)
		if err != nil {
			t.Errorf("delete integration outbox records: %v", err)
		}
		if _, err := db.Exec(context.Background(), `DELETE FROM organizations WHERE id=$1`, orgID); err != nil {
			t.Errorf("delete integration organization: %v", err)
		}
		if _, err := db.Exec(context.Background(), `DELETE FROM organizations WHERE id=$1`, otherOrgID); err != nil {
			t.Errorf("delete other integration organization: %v", err)
		}
		if _, err := db.Exec(context.Background(), `DELETE FROM users WHERE id=$1`, userID); err != nil {
			t.Errorf("delete integration user: %v", err)
		}
	})

	now := time.Now().UTC().Truncate(time.Microsecond)
	for _, server := range []struct {
		id   uuid.UUID
		org  uuid.UUID
		name string
	}{
		{id: serverID, org: orgID, name: "integration-server"},
		{id: otherServerID, org: orgID, name: "integration-other-server"},
		{id: foreignServerID, org: otherOrgID, name: "integration-foreign-server"},
	} {
		if _, err := db.Exec(ctx, `INSERT INTO servers
			(id,organization_id,name,hostname,os_name,os_version,architecture,agent_version,status,last_seen_at)
			VALUES($1,$2,$3,$4,'linux','test-os','amd64','test-agent','online',$5)`,
			server.id, server.org, server.name, server.name+".example", now); err != nil {
			t.Fatalf("create test server %s: %v", server.name, err)
		}
	}
	for generation := int64(1); generation <= 2; generation++ {
		if _, err := db.Exec(ctx, `INSERT INTO server_credentials
			(server_id,certificate_serial,certificate_fingerprint,status,expires_at,credential_generation)
			VALUES($1,$2,$3,'active',NOW()+INTERVAL '1 year',$4)`,
			serverID, fmt.Sprintf("serial-%d", generation), fmt.Sprintf("fingerprint-%d", generation), generation); err != nil {
			t.Fatalf("create test Agent credential generation %d: %v", generation, err)
		}
	}
	for index, sample := range []struct {
		cpu float64
		at  time.Time
	}{
		{cpu: 12.5, at: now.Add(-time.Minute)},
		{cpu: 42.5, at: now},
	} {
		if _, err := db.Exec(ctx, `INSERT INTO server_metrics
			(server_id,cpu_usage,memory_used,memory_total,disk_used,disk_total,network_rx,network_tx,collected_at)
			VALUES($1,$2,100,200,300,400,500,600,$3)`, serverID, sample.cpu, sample.at); err != nil {
			t.Fatalf("insert metric sample %d: %v", index, err)
		}
	}
	if _, err := db.Exec(ctx, `INSERT INTO server_services(server_id,service_name,service_status,enabled,updated_at)
		VALUES($1,'ssh.service','active/running',TRUE,$2)`, serverID, now); err != nil {
		t.Fatalf("insert service inventory: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO server_containers(server_id,container_id,names,image,state,status,updated_at)
		VALUES($1,'container-123','["/api"]'::jsonb,'nginx:stable','running','Up 10 minutes',$2)`, serverID, now); err != nil {
		t.Fatalf("insert container inventory: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO server_process_inventory(server_id,truncated,collected_at)
		VALUES($1,FALSE,$2)`, serverID, now); err != nil {
		t.Fatalf("insert process inventory metadata: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO server_processes(server_id,pid,name,status)
		VALUES($1,1,'systemd','S')`, serverID); err != nil {
		t.Fatalf("insert process inventory: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO server_port_inventory(server_id,truncated,collected_at)
		VALUES($1,FALSE,$2)`, serverID, now); err != nil {
		t.Fatalf("insert listening port inventory metadata: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO server_listening_ports(server_id,protocol,address,port,pid)
		VALUES($1,'tcp','0.0.0.0',22,1)`, serverID); err != nil {
		t.Fatalf("insert listening port inventory: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO server_firewall_inventory(server_id,snapshot,collected_at)
		VALUES($1,jsonb_build_object(
			'status','active',
			'providers',jsonb_build_array(jsonb_build_object(
				'name','ufw','status','active',
				'rules',jsonb_build_array(jsonb_build_object('detail','22/tcp ALLOW IN Anywhere')),
				'truncated',FALSE)),
			'truncated',FALSE,'collected_at',$2::timestamptz),$2)`, serverID, now); err != nil {
		t.Fatalf("insert firewall inventory: %v", err)
	}
	otherJobID := uuid.New()
	if _, err := db.Exec(ctx, `INSERT INTO jobs(id,organization_id,server_id,type,payload,status)
		VALUES($1,$2,$3,'docker.container.list','{}'::jsonb,'succeeded')`, otherJobID, orgID, otherServerID); err != nil {
		t.Fatalf("insert other-server job: %v", err)
	}

	const secret = "server-management-integration-secret"
	pki, err := agentpki.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("create test Agent CA: %v", err)
	}
	api := &API{db: db, secret: secret, pki: pki}
	var dnsRecords []string
	api.domainTXTLookup = func(context.Context, string) ([]string, error) {
		return dnsRecords, nil
	}
	api.redis = infrapilot_redis.New(env("REDIS_URL", "redis://localhost:6379"))
	defer api.redis.Close()
	mux := http.NewServeMux()
	mux.Handle("/api/v1/servers", api.requireAuth(http.HandlerFunc(api.servers)))
	mux.Handle("/api/v1/servers/", api.requireAuth(http.HandlerFunc(api.serverRoute)))
	mux.Handle("/api/v1/jobs", api.requireAuth(http.HandlerFunc(api.jobs)))
	mux.Handle("/api/v1/applications", api.requireAuth(http.HandlerFunc(api.applications)))
	mux.Handle("/api/v1/applications/", api.requireAuth(http.HandlerFunc(api.applicationRoute)))
	mux.Handle("/api/v1/deployments/", api.requireAuth(http.HandlerFunc(api.deploymentRoute)))
	handler := cors(mux)

	fullToken := integrationToken(t, db, secret, userID, orgID, []string{
		"server.read", "server.update", "job.read", "server.service.restart", "deployment.read", "deployment.create",
	})
	readOnlyToken := integrationToken(t, db, secret, userID, orgID, []string{"job.read"})
	otherOrgToken := integrationToken(t, db, secret, userID, otherOrgID, []string{
		"server.read", "server.update", "job.read", "deployment.read", "deployment.create",
	})
	request := func(method, path, token, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, req)
		return recorder
	}
	requestWithHeader := func(method, path, token, header, value, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		req.Header.Set(header, value)
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, req)
		return recorder
	}
	completeAgentJob := func(targetServerID, jobID uuid.UUID, jobType string, result any) *httptest.ResponseRecorder {
		t.Helper()
		leaseToken := uuid.New()
		if _, err := db.Exec(ctx, `INSERT INTO jobs
			(id,organization_id,server_id,type,payload,status,retry_safe,execution_target,lease_token,lease_until)
			VALUES($1,$2,$3,$4,'{}'::jsonb,'running',TRUE,'agent',$5,NOW()+INTERVAL '1 minute')`,
			jobID, orgID, targetServerID, jobType, leaseToken); err != nil {
			t.Fatalf("insert running Agent job: %v", err)
		}
		body, err := json.Marshal(map[string]any{"status": "succeeded", "result": result, "lease_token": leaseToken})
		if err != nil {
			t.Fatalf("encode Agent result: %v", err)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/v1/jobs/"+jobID.String()+"/result", strings.NewReader(string(body)))
		req = req.WithContext(context.WithValue(req.Context(), agentIdentityContextKey{}, targetServerID))
		recorder := httptest.NewRecorder()
		api.completeAgentJob(recorder, req, jobID)
		return recorder
	}

	t.Run("server list is scoped to the organization", func(t *testing.T) {
		response := request(http.MethodGet, "/api/v1/servers", fullToken, "")
		if response.Code != http.StatusOK {
			t.Fatalf("GET /servers status = %d, want 200: %s", response.Code, response.Body)
		}
		data := integrationData(t, response)
		if len(data) != 2 {
			t.Fatalf("server list contains %d entries, want 2", len(data))
		}
	})

	t.Run("server detail includes Agent status", func(t *testing.T) {
		response := request(http.MethodGet, "/api/v1/servers/"+serverID.String(), fullToken, "")
		if response.Code != http.StatusOK {
			t.Fatalf("GET server detail status = %d, want 200: %s", response.Code, response.Body)
		}
		var result map[string]any
		if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		if result["name"] != "integration-server" || result["status"] != "online" || result["agent_version"] != "test-agent" {
			t.Fatalf("unexpected server detail: %#v", result)
		}
	})

	t.Run("server status expires after missed heartbeats", func(t *testing.T) {
		if _, err := db.Exec(ctx, `UPDATE servers SET status='online',last_seen_at=NOW()-INTERVAL '2 minutes' WHERE id=$1`, otherServerID); err != nil {
			t.Fatalf("make Agent heartbeat stale: %v", err)
		}
		listResponse := request(http.MethodGet, "/api/v1/servers", fullToken, "")
		if listResponse.Code != http.StatusOK {
			t.Fatalf("GET servers status = %d, want 200: %s", listResponse.Code, listResponse.Body)
		}
		var listed []map[string]any
		for _, server := range integrationData(t, listResponse) {
			if server["id"] == otherServerID.String() {
				listed = append(listed, server)
			}
		}
		if len(listed) != 1 || listed[0]["status"] != "offline" {
			t.Fatalf("stale server list entry = %#v, want offline", listed)
		}

		detailResponse := request(http.MethodGet, "/api/v1/servers/"+otherServerID.String(), fullToken, "")
		if detailResponse.Code != http.StatusOK {
			t.Fatalf("GET stale server detail status = %d, want 200: %s", detailResponse.Code, detailResponse.Body)
		}
		var detail map[string]any
		if err := json.Unmarshal(detailResponse.Body.Bytes(), &detail); err != nil {
			t.Fatal(err)
		}
		if detail["status"] != "offline" {
			t.Fatalf("stale server detail status = %#v, want offline", detail["status"])
		}
		if _, err := db.Exec(ctx, `UPDATE servers SET last_seen_at=NOW() WHERE id=$1`, otherServerID); err != nil {
			t.Fatalf("restore fresh Agent heartbeat: %v", err)
		}
	})

	t.Run("credential listing, revocation and same-server re-enrollment", func(t *testing.T) {
		basePath := "/api/v1/servers/" + serverID.String() + "/credentials"
		listed := request(http.MethodGet, basePath, fullToken, "")
		if listed.Code != http.StatusOK {
			t.Fatalf("GET credentials status = %d, want 200: %s", listed.Code, listed.Body)
		}
		var credentials struct {
			Data []struct {
				ID         string `json:"id"`
				Generation int64  `json:"generation"`
			} `json:"data"`
		}
		if err := json.Unmarshal(listed.Body.Bytes(), &credentials); err != nil {
			t.Fatal(err)
		}
		if len(credentials.Data) != 2 || credentials.Data[0].Generation != 2 || credentials.Data[1].Generation != 1 {
			t.Fatalf("listed credentials = %#v, want generations [2,1]", credentials.Data)
		}
		if denied := request(http.MethodGet, basePath, readOnlyToken, ""); denied.Code != http.StatusForbidden {
			t.Fatalf("credential listing without server.read status = %d, want 403", denied.Code)
		}
		if denied := request(http.MethodPost, basePath+"/revoke-all", readOnlyToken, `{}`); denied.Code != http.StatusForbidden {
			t.Fatalf("credential revocation without server.update status = %d, want 403", denied.Code)
		}
		foreign := request(http.MethodGet, "/api/v1/servers/"+foreignServerID.String()+"/credentials", fullToken, "")
		if foreign.Code != http.StatusNotFound {
			t.Fatalf("cross-organization credential listing status = %d, want 404", foreign.Code)
		}

		revokeOne := request(http.MethodPost, basePath+"/"+credentials.Data[1].ID+"/revoke", fullToken, `{"reason":"key exposure"}`)
		if revokeOne.Code != http.StatusNoContent {
			t.Fatalf("revoke one credential status = %d, want 204: %s", revokeOne.Code, revokeOne.Body)
		}
		revokeAll := request(http.MethodPost, basePath+"/revoke-all", fullToken, `{}`)
		if revokeAll.Code != http.StatusNoContent {
			t.Fatalf("revoke all credentials status = %d, want 204: %s", revokeAll.Code, revokeAll.Body)
		}
		var revokedCount int
		if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM server_credentials
			WHERE server_id=$1 AND status='revoked' AND revoked_at IS NOT NULL`, serverID).Scan(&revokedCount); err != nil {
			t.Fatal(err)
		}
		if revokedCount != 2 {
			t.Fatalf("revoked credential count = %d, want 2", revokedCount)
		}

		tokenResponse := request(http.MethodPost, basePath+"/re-enrollment-token", fullToken, `{}`)
		if tokenResponse.Code != http.StatusCreated {
			t.Fatalf("create re-enrollment token status = %d, want 201: %s", tokenResponse.Code, tokenResponse.Body)
		}
		var tokenResult struct {
			Token      string `json:"registration_token"`
			ServerName string `json:"server_name"`
		}
		if err := json.Unmarshal(tokenResponse.Body.Bytes(), &tokenResult); err != nil {
			t.Fatal(err)
		}
		if tokenResult.Token == "" || tokenResult.ServerName != "integration-server" {
			t.Fatalf("re-enrollment token response = %#v", tokenResult)
		}

		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
			Subject: pkix.Name{CommonName: "integration-host"},
		}, key)
		if err != nil {
			t.Fatal(err)
		}
		body, err := json.Marshal(map[string]string{
			"registration_token": tokenResult.Token,
			"name":               tokenResult.ServerName,
			"hostname":           "integration-host",
			"os_name":            "linux",
			"os_version":         "test-os",
			"architecture":       "amd64",
			"agent_version":      "test-agent",
			"csr_pem":            string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})),
		})
		if err != nil {
			t.Fatal(err)
		}
		registerRequest := httptest.NewRequest(http.MethodPost, "/api/v1/agent/v1/register", strings.NewReader(string(body)))
		registerResponse := httptest.NewRecorder()
		api.agentHandler().ServeHTTP(registerResponse, registerRequest)
		if registerResponse.Code != http.StatusCreated {
			t.Fatalf("re-enroll Agent status = %d, want 201: %s", registerResponse.Code, registerResponse.Body)
		}
		var registered struct {
			ServerID string `json:"server_id"`
		}
		if err := json.Unmarshal(registerResponse.Body.Bytes(), &registered); err != nil {
			t.Fatal(err)
		}
		if registered.ServerID != serverID.String() {
			t.Fatalf("re-enrolled server id = %q, want existing id %q", registered.ServerID, serverID)
		}
		reusedRequest := httptest.NewRequest(http.MethodPost, "/api/v1/agent/v1/register", strings.NewReader(string(body)))
		reusedResponse := httptest.NewRecorder()
		api.agentHandler().ServeHTTP(reusedResponse, reusedRequest)
		if reusedResponse.Code != http.StatusUnauthorized {
			t.Fatalf("reused re-enrollment token status = %d, want 401: %s", reusedResponse.Code, reusedResponse.Body)
		}
		var generation int64
		if err := db.QueryRow(ctx, `SELECT credential_generation FROM server_credentials
			WHERE server_id=$1 AND status='active'`, serverID).Scan(&generation); err != nil {
			t.Fatal(err)
		}
		if generation != 3 {
			t.Fatalf("re-enrolled credential generation = %d, want 3", generation)
		}
		if _, err := db.Exec(ctx, `UPDATE servers SET status='online',last_seen_at=NOW() WHERE id=$1`, serverID); err != nil {
			t.Fatalf("restore server online status after re-enrollment test: %v", err)
		}
	})

	t.Run("metrics limit selects newest samples in chronological order", func(t *testing.T) {
		response := request(http.MethodGet, fmt.Sprintf("/api/v1/servers/%s/metrics?limit=1", serverID), fullToken, "")
		if response.Code != http.StatusOK {
			t.Fatalf("GET metrics status = %d, want 200: %s", response.Code, response.Body)
		}
		data := integrationData(t, response)
		if len(data) != 1 || data[0]["cpu_usage"] != 42.5 {
			t.Fatalf("limited metrics = %#v, want the newest sample", data)
		}
	})

	t.Run("service, process, port and container inventories are returned", func(t *testing.T) {
		for _, path := range []string{
			"/api/v1/servers/" + serverID.String() + "/services/inventory",
			"/api/v1/servers/" + serverID.String() + "/processes/inventory",
			"/api/v1/servers/" + serverID.String() + "/ports/inventory",
			"/api/v1/servers/" + serverID.String() + "/containers/inventory",
		} {
			response := request(http.MethodGet, path, fullToken, "")
			if response.Code != http.StatusOK {
				t.Fatalf("GET %s status = %d, want 200: %s", path, response.Code, response.Body)
			}
			if data := integrationData(t, response); len(data) != 1 {
				t.Fatalf("GET %s returned %d rows, want 1", path, len(data))
			}
		}
	})

	t.Run("service logs can only be queued for inventoried service units", func(t *testing.T) {
		path := "/api/v1/servers/" + serverID.String() + "/services/ssh.service/logs"
		response := request(http.MethodGet, path, fullToken, "")
		if response.Code != http.StatusAccepted {
			t.Fatalf("GET service logs status = %d, want 202: %s", response.Code, response.Body)
		}
		var queued struct {
			JobID string `json:"job_id"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &queued); err != nil {
			t.Fatal(err)
		}
		var jobType string
		var payload []byte
		if err := db.QueryRow(ctx, `SELECT type,payload::text FROM jobs WHERE id=$1`, queued.JobID).Scan(&jobType, &payload); err != nil {
			t.Fatalf("read queued service logs job: %v", err)
		}
		var jobInput struct {
			Service string `json:"service"`
		}
		if err := json.Unmarshal(payload, &jobInput); err != nil {
			t.Fatalf("decode queued service logs payload: %v", err)
		}
		if jobType != "system.service.logs" || jobInput.Service != "ssh.service" {
			t.Fatalf("queued service logs job = %q %s", jobType, payload)
		}

		invalidUnit := request(http.MethodGet, "/api/v1/servers/"+serverID.String()+"/services/ssh.service%3Bid/logs", fullToken, "")
		if invalidUnit.Code != http.StatusBadRequest {
			t.Fatalf("invalid service unit status = %d, want 400: %s", invalidUnit.Code, invalidUnit.Body)
		}
		missingService := request(http.MethodGet, "/api/v1/servers/"+serverID.String()+"/services/other.service/logs", fullToken, "")
		if missingService.Code != http.StatusNotFound {
			t.Fatalf("uninventoried service status = %d, want 404: %s", missingService.Code, missingService.Body)
		}
	})

	t.Run("firewall inventory returns its provider snapshot", func(t *testing.T) {
		response := request(http.MethodGet, "/api/v1/servers/"+serverID.String()+"/firewall/inventory", fullToken, "")
		if response.Code != http.StatusOK {
			t.Fatalf("GET firewall inventory status = %d, want 200: %s", response.Code, response.Body)
		}
		var result struct {
			Status    string `json:"status"`
			Providers []struct {
				Name  string `json:"name"`
				Rules []struct {
					Detail string `json:"detail"`
				} `json:"rules"`
			} `json:"providers"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		if result.Status != "active" || len(result.Providers) != 1 || result.Providers[0].Name != "ufw" ||
			len(result.Providers[0].Rules) != 1 || result.Providers[0].Rules[0].Detail != "22/tcp ALLOW IN Anywhere" {
			t.Fatalf("firewall snapshot = %#v", result)
		}
	})

	t.Run("server settings can update the name with server.update", func(t *testing.T) {
		response := request(http.MethodPut, "/api/v1/servers/"+serverID.String(), fullToken, `{"name":"renamed-server"}`)
		if response.Code != http.StatusOK {
			t.Fatalf("PUT server settings status = %d, want 200: %s", response.Code, response.Body)
		}
		var result map[string]any
		if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		if result["name"] != "renamed-server" {
			t.Fatalf("updated settings response = %#v", result)
		}
	})

	t.Run("Agent firewall result is persisted as a snapshot", func(t *testing.T) {
		collectedAt := time.Now().UTC()
		snapshot := agentfirewall.Snapshot{
			Status: "active",
			Providers: []agentfirewall.Provider{{
				Name: "ufw", Status: "active",
				Rules: []agentfirewall.Rule{{Detail: "443/tcp ALLOW IN Anywhere"}},
			}},
			CollectedAt: collectedAt,
		}
		response := completeAgentJob(serverID, uuid.New(), "system.firewall.list", snapshot)
		if response.Code != http.StatusNoContent {
			t.Fatalf("complete firewall job status = %d, want 204: %s", response.Code, response.Body)
		}
		inventory := request(http.MethodGet, "/api/v1/servers/"+serverID.String()+"/firewall/inventory", fullToken, "")
		if inventory.Code != http.StatusOK {
			t.Fatalf("GET saved firewall inventory status = %d, want 200: %s", inventory.Code, inventory.Body)
		}
		var saved agentfirewall.Snapshot
		if err := json.Unmarshal(inventory.Body.Bytes(), &saved); err != nil {
			t.Fatal(err)
		}
		if saved.Status != "active" || len(saved.Providers) != 1 || saved.Providers[0].Rules[0].Detail != "443/tcp ALLOW IN Anywhere" {
			t.Fatalf("saved firewall snapshot = %#v", saved)
		}
	})

	t.Run("empty port snapshot replaces previously collected listeners", func(t *testing.T) {
		result := map[string]any{
			"ports":        []any{},
			"truncated":    false,
			"collected_at": time.Now().UTC(),
		}
		response := completeAgentJob(serverID, uuid.New(), "system.port.list", result)
		if response.Code != http.StatusNoContent {
			t.Fatalf("complete empty port job status = %d, want 204: %s", response.Code, response.Body)
		}
		inventory := request(http.MethodGet, "/api/v1/servers/"+serverID.String()+"/ports/inventory", fullToken, "")
		if inventory.Code != http.StatusOK {
			t.Fatalf("GET empty port inventory status = %d, want 200: %s", inventory.Code, inventory.Body)
		}
		if rows := integrationData(t, inventory); len(rows) != 0 {
			t.Fatalf("empty snapshot left stale listening ports: %#v", rows)
		}
	})

	t.Run("process inventory request creates a retry-safe Agent job", func(t *testing.T) {
		path := "/api/v1/servers/" + serverID.String() + "/processes"
		response := request(http.MethodGet, path, fullToken, "")
		if response.Code != http.StatusAccepted {
			t.Fatalf("GET process inventory status = %d, want 202: %s", response.Code, response.Body)
		}
		var queued struct {
			JobID string `json:"job_id"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &queued); err != nil {
			t.Fatal(err)
		}
		var jobType string
		var retrySafe bool
		if err := db.QueryRow(ctx, `SELECT type,retry_safe FROM jobs WHERE id=$1`, queued.JobID).Scan(&jobType, &retrySafe); err != nil {
			t.Fatalf("load queued process job: %v", err)
		}
		if jobType != "system.process.list" || !retrySafe {
			t.Fatalf("process job type=%q retry_safe=%t", jobType, retrySafe)
		}
	})

	t.Run("port inventory request creates a retry-safe Agent job", func(t *testing.T) {
		path := "/api/v1/servers/" + serverID.String() + "/ports"
		response := request(http.MethodGet, path, fullToken, "")
		if response.Code != http.StatusAccepted {
			t.Fatalf("GET port inventory status = %d, want 202: %s", response.Code, response.Body)
		}
		var queued struct {
			JobID string `json:"job_id"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &queued); err != nil {
			t.Fatal(err)
		}
		var jobType string
		var retrySafe bool
		if err := db.QueryRow(ctx, `SELECT type,retry_safe FROM jobs WHERE id=$1`, queued.JobID).Scan(&jobType, &retrySafe); err != nil {
			t.Fatalf("load queued port job: %v", err)
		}
		if jobType != "system.port.list" || !retrySafe {
			t.Fatalf("port job type=%q retry_safe=%t", jobType, retrySafe)
		}
	})

	t.Run("firewall inventory request creates a retry-safe Agent job", func(t *testing.T) {
		path := "/api/v1/servers/" + serverID.String() + "/firewall"
		response := request(http.MethodGet, path, fullToken, "")
		if response.Code != http.StatusAccepted {
			t.Fatalf("GET firewall inventory status = %d, want 202: %s", response.Code, response.Body)
		}
		var queued struct {
			JobID string `json:"job_id"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &queued); err != nil {
			t.Fatal(err)
		}
		var jobType string
		var retrySafe bool
		if err := db.QueryRow(ctx, `SELECT type,retry_safe FROM jobs WHERE id=$1`, queued.JobID).Scan(&jobType, &retrySafe); err != nil {
			t.Fatalf("load queued firewall job: %v", err)
		}
		if jobType != "system.firewall.list" || !retrySafe {
			t.Fatalf("firewall job type=%q retry_safe=%t", jobType, retrySafe)
		}
	})

	t.Run("Agent reconnects by reclaiming a retry-safe job after disconnect", func(t *testing.T) {
		jobID := uuid.New()
		if _, err := db.Exec(ctx, `INSERT INTO jobs
			(id,organization_id,server_id,type,payload,status,retry_safe,execution_target,attempts,max_attempts,lease_until)
			VALUES($1,$2,$3,'system.firewall.list','{}'::jsonb,'leased',TRUE,'agent',1,3,NOW()-INTERVAL '1 second')`,
			jobID, orgID, otherServerID); err != nil {
			t.Fatalf("insert expired Agent lease: %v", err)
		}
		req := httptest.NewRequest(http.MethodGet, "/api/v1/agent/v1/jobs/poll", nil)
		req = req.WithContext(context.WithValue(req.Context(), agentIdentityContextKey{}, otherServerID))
		recorder := httptest.NewRecorder()
		api.pollAgentJob(recorder, req)
		if recorder.Code != http.StatusOK {
			t.Fatalf("Agent poll status = %d, want 200: %s", recorder.Code, recorder.Body)
		}
		var response struct {
			Job struct {
				ID string `json:"id"`
			} `json:"job"`
		}
		if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		var status string
		var attempts int
		if err := db.QueryRow(ctx, `SELECT status,attempts FROM jobs WHERE id=$1`, jobID).Scan(&status, &attempts); err != nil {
			t.Fatal(err)
		}
		if response.Job.ID != jobID.String() || status != "leased" || attempts != 2 {
			t.Fatalf("recovered job id=%q status=%q attempts=%d", response.Job.ID, status, attempts)
		}

		unsafeJobID := uuid.New()
		if _, err := db.Exec(ctx, `INSERT INTO jobs
			(id,organization_id,server_id,type,payload,status,retry_safe,execution_target,attempts,max_attempts,lease_until)
			VALUES($1,$2,$3,'docker.container.restart','{}'::jsonb,'running',FALSE,'agent',1,3,NOW()-INTERVAL '1 second')`,
			unsafeJobID, orgID, otherServerID); err != nil {
			t.Fatalf("insert expired non-retry-safe Agent lease: %v", err)
		}
		req = httptest.NewRequest(http.MethodGet, "/api/v1/agent/v1/jobs/poll", nil)
		req = req.WithContext(context.WithValue(req.Context(), agentIdentityContextKey{}, otherServerID))
		recorder = httptest.NewRecorder()
		api.pollAgentJob(recorder, req)
		if recorder.Code != http.StatusNoContent {
			t.Fatalf("poll after non-retry-safe disconnect status = %d, want 204: %s", recorder.Code, recorder.Body)
		}
		var unsafeStatus, failure string
		if err := db.QueryRow(ctx, `SELECT status,error_message FROM jobs WHERE id=$1`, unsafeJobID).Scan(&unsafeStatus, &failure); err != nil {
			t.Fatal(err)
		}
		if unsafeStatus != "failed" || !strings.Contains(failure, "lease expired") {
			t.Fatalf("non-retry-safe job status=%q error=%q", unsafeStatus, failure)
		}
	})

	t.Run("service actions create a filtered Agent job", func(t *testing.T) {
		path := "/api/v1/servers/" + serverID.String() + "/services/restart?name=ssh.service"
		response := request(http.MethodPost, path, fullToken, "")
		if response.Code != http.StatusAccepted {
			t.Fatalf("POST service restart status = %d, want 202: %s", response.Code, response.Body)
		}
		var queued struct {
			JobID string `json:"job_id"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &queued); err != nil {
			t.Fatal(err)
		}
		var payload []byte
		var retrySafe bool
		if err := db.QueryRow(ctx, `SELECT payload,retry_safe FROM jobs WHERE id=$1`, queued.JobID).Scan(&payload, &retrySafe); err != nil {
			t.Fatalf("load queued service job: %v", err)
		}
		var decodedPayload map[string]string
		if err := json.Unmarshal(payload, &decodedPayload); err != nil {
			t.Fatalf("decode queued service payload: %v", err)
		}
		if len(decodedPayload) != 1 || decodedPayload["service"] != "ssh.service" || retrySafe {
			t.Fatalf("service job payload=%s decoded=%#v retry_safe=%t", payload, decodedPayload, retrySafe)
		}

		jobsResponse := request(http.MethodGet, "/api/v1/jobs?server_id="+serverID.String(), fullToken, "")
		if jobsResponse.Code != http.StatusOK {
			t.Fatalf("GET filtered jobs status = %d, want 200: %s", jobsResponse.Code, jobsResponse.Body)
		}
		jobs := integrationData(t, jobsResponse)
		foundServiceJob := false
		foundProcessJob := false
		foundPortJob := false
		foundFirewallJob := false
		for _, job := range jobs {
			foundServiceJob = foundServiceJob || job["id"] == queued.JobID
			foundProcessJob = foundProcessJob || job["type"] == "system.process.list"
			foundPortJob = foundPortJob || job["type"] == "system.port.list"
			foundFirewallJob = foundFirewallJob || job["type"] == "system.firewall.list"
		}
		if len(jobs) != 6 || !foundServiceJob || !foundProcessJob || !foundPortJob || !foundFirewallJob {
			t.Fatalf("filtered job history = %#v, want only the requested server's service, process, port and firewall jobs", jobs)
		}
	})

	t.Run("Docker deployments are idempotent and tenant scoped", func(t *testing.T) {
		applicationResponse := request(http.MethodPost, "/api/v1/applications", fullToken, `{"name":"integration-app"}`)
		if applicationResponse.Code != http.StatusCreated {
			t.Fatalf("create application status = %d, want 201: %s", applicationResponse.Code, applicationResponse.Body)
		}
		var application struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(applicationResponse.Body.Bytes(), &application); err != nil {
			t.Fatal(err)
		}

		environmentResponse := request(http.MethodPost, "/api/v1/applications/"+application.ID+"/environments", fullToken,
			`{"name":"production","environment_type":"production","server_id":"`+serverID.String()+`"}`)
		if environmentResponse.Code != http.StatusCreated {
			t.Fatalf("create environment status = %d, want 201: %s", environmentResponse.Code, environmentResponse.Body)
		}
		var environment struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(environmentResponse.Body.Bytes(), &environment); err != nil {
			t.Fatal(err)
		}

		const key = "deployment-integration-idempotency"
		body := `{"environment_id":"` + environment.ID + `","image":"nginx:stable","container_port":80,"host_port":0}`
		created := requestWithHeader(http.MethodPost, "/api/v1/applications/"+application.ID+"/deployments",
			fullToken, "Idempotency-Key", key, body)
		if created.Code != http.StatusAccepted {
			t.Fatalf("create deployment status = %d, want 202: %s", created.Code, created.Body)
		}
		var deployment struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(created.Body.Bytes(), &deployment); err != nil {
			t.Fatal(err)
		}
		replayed := requestWithHeader(http.MethodPost, "/api/v1/applications/"+application.ID+"/deployments",
			fullToken, "Idempotency-Key", key, body)
		if replayed.Code != http.StatusOK {
			t.Fatalf("replay deployment status = %d, want 200: %s", replayed.Code, replayed.Body)
		}
		var replayedDeployment struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(replayed.Body.Bytes(), &replayedDeployment); err != nil {
			t.Fatal(err)
		}
		if replayedDeployment.ID != deployment.ID {
			t.Fatalf("idempotent replay returned deployment %q, want %q", replayedDeployment.ID, deployment.ID)
		}
		const concurrentKey = "deployment-integration-concurrent-idempotency"
		type concurrentResponse struct {
			code int
			body []byte
		}
		start := make(chan struct{})
		responses := make(chan concurrentResponse, 2)
		var wait sync.WaitGroup
		for i := 0; i < 2; i++ {
			wait.Add(1)
			go func() {
				defer wait.Done()
				<-start
				response := requestWithHeader(http.MethodPost, "/api/v1/applications/"+application.ID+"/deployments",
					fullToken, "Idempotency-Key", concurrentKey, body)
				responses <- concurrentResponse{code: response.Code, body: response.Body.Bytes()}
			}()
		}
		close(start)
		wait.Wait()
		close(responses)
		var concurrentDeploymentID string
		concurrentResponseCount := 0
		for response := range responses {
			if response.code != http.StatusAccepted && response.code != http.StatusOK {
				t.Fatalf("concurrent deployment status = %d, want 202 or 200: %s", response.code, response.body)
			}
			var result struct {
				ID string `json:"id"`
			}
			if err := json.Unmarshal(response.body, &result); err != nil {
				t.Fatal(err)
			}
			if result.ID == "" {
				t.Fatal("concurrent deployment response omitted its ID")
			}
			concurrentResponseCount++
			if concurrentDeploymentID == "" {
				concurrentDeploymentID = result.ID
			} else if result.ID != concurrentDeploymentID {
				t.Fatalf("concurrent idempotent requests returned different deployments %q and %q",
					concurrentDeploymentID, result.ID)
			}
		}
		var concurrentDeploymentCount int
		if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM deployments WHERE application_id=$1 AND idempotency_key=$2`,
			application.ID, concurrentKey).Scan(&concurrentDeploymentCount); err != nil {
			t.Fatalf("count concurrent idempotent deployments: %v", err)
		}
		if concurrentResponseCount != 2 || concurrentDeploymentCount != 1 {
			t.Fatalf("concurrent idempotent requests created %d deployments, want 1", concurrentDeploymentCount)
		}
		var orphanDispatchCount int
		if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM jobs j
			LEFT JOIN deployments d ON d.dispatch_job_id=j.id
			WHERE j.organization_id=$1 AND j.type='deployment.dispatch' AND d.id IS NULL`,
			orgID).Scan(&orphanDispatchCount); err != nil {
			t.Fatalf("count orphan concurrent dispatch jobs: %v", err)
		}
		if orphanDispatchCount != 0 {
			t.Fatalf("concurrent idempotency left %d orphan dispatch jobs", orphanDispatchCount)
		}
		conflicting := requestWithHeader(http.MethodPost, "/api/v1/applications/"+application.ID+"/deployments",
			fullToken, "Idempotency-Key", key, strings.Replace(body, "nginx:stable", "busybox:latest", 1))
		if conflicting.Code != http.StatusConflict {
			t.Fatalf("conflicting idempotency key status = %d, want 409: %s", conflicting.Code, conflicting.Body)
		}
		externalImage := request(http.MethodPost, "/api/v1/applications/"+application.ID+"/deployments",
			fullToken, strings.Replace(body, "nginx:stable", "registry.example.invalid/acme/app:latest", 1))
		if externalImage.Code != http.StatusBadRequest {
			t.Fatalf("external registry image status = %d, want 400: %s", externalImage.Code, externalImage.Body)
		}

		var deploymentStatus, jobType, executionTarget string
		var dispatchJobID uuid.UUID
		var retrySafe bool
		if err := db.QueryRow(ctx, `SELECT d.status,d.dispatch_job_id,j.type,j.execution_target,j.retry_safe
			FROM deployments d JOIN jobs j ON j.id=d.dispatch_job_id WHERE d.id=$1`, deployment.ID).
			Scan(&deploymentStatus, &dispatchJobID, &jobType, &executionTarget, &retrySafe); err != nil {
			t.Fatalf("load deployment dispatch: %v", err)
		}
		if (deploymentStatus != "queued" && deploymentStatus != "deploying") ||
			jobType != "deployment.dispatch" || executionTarget != "worker" || !retrySafe {
			t.Fatalf("deployment status=%q dispatch=%q target=%q retry_safe=%t", deploymentStatus, jobType, executionTarget, retrySafe)
		}

		foreign := request(http.MethodGet, "/api/v1/deployments/"+deployment.ID, otherOrgToken, "")
		if foreign.Code != http.StatusNotFound {
			t.Fatalf("cross-organization deployment read status = %d, want 404", foreign.Code)
		}
		denied := request(http.MethodGet, "/api/v1/applications", readOnlyToken, "")
		if denied.Code != http.StatusForbidden {
			t.Fatalf("application read without deployment.read status = %d, want 403", denied.Code)
		}

		agentJobID, leaseToken := uuid.New(), uuid.New()
		if _, err := db.Exec(ctx, `INSERT INTO jobs
			(id,organization_id,server_id,type,payload,status,retry_safe,execution_target,lease_token,lease_until)
			VALUES($1,$2,$3,'docker.image.deploy','{}'::jsonb,'running',TRUE,'agent',$4,NOW()+INTERVAL '1 minute')`,
			agentJobID, orgID, serverID, leaseToken); err != nil {
			t.Fatalf("insert running deployment Agent job: %v", err)
		}
		if _, err := db.Exec(ctx, `UPDATE deployments SET status='deploying',agent_job_id=$2 WHERE id=$1`,
			deployment.ID, agentJobID); err != nil {
			t.Fatalf("mark deployment as running: %v", err)
		}
		resultBody, err := json.Marshal(map[string]any{
			"status": "succeeded", "lease_token": leaseToken,
			"result": map[string]string{
				"container_id": "managed-container", "state": "running", "health_status": "running_unchecked",
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		resultRequest := httptest.NewRequest(http.MethodPost,
			"/api/v1/agent/v1/jobs/"+agentJobID.String()+"/result", strings.NewReader(string(resultBody)))
		resultRequest = resultRequest.WithContext(context.WithValue(resultRequest.Context(), agentIdentityContextKey{}, serverID))
		resultResponse := httptest.NewRecorder()
		api.completeAgentJob(resultResponse, resultRequest, agentJobID)
		if resultResponse.Code != http.StatusNoContent {
			t.Fatalf("complete deployment Agent job status = %d, want 204: %s", resultResponse.Code, resultResponse.Body)
		}
		var completedStatus, containerID string
		if err := db.QueryRow(ctx, `SELECT status,container_id FROM deployments WHERE id=$1`, deployment.ID).
			Scan(&completedStatus, &containerID); err != nil {
			t.Fatal(err)
		}
		if completedStatus != "succeeded" || containerID != "managed-container" {
			t.Fatalf("completed deployment status=%q container=%q", completedStatus, containerID)
		}
		if _, err := db.Exec(ctx, `UPDATE deployments SET host_port=8080 WHERE id=$1`, deployment.ID); err != nil {
			t.Fatalf("set test deployment loopback port: %v", err)
		}
		if _, err := db.Exec(ctx, `UPDATE jobs j SET status='failed',error_message='superseded by integration fixture'
			FROM deployments d
			WHERE d.dispatch_job_id=j.id
				AND d.environment_id=(SELECT environment_id FROM deployments WHERE id=$1)
				AND d.id<>$1 AND d.status IN ('queued','deploying')`, deployment.ID); err != nil {
			t.Fatalf("fail competing test dispatch jobs: %v", err)
		}
		if _, err := db.Exec(ctx, `UPDATE deployments SET status='failed',completed_at=NOW()
			WHERE environment_id=(SELECT environment_id FROM deployments WHERE id=$1)
				AND id<>$1 AND status IN ('queued','deploying')`, deployment.ID); err != nil {
			t.Fatalf("fail competing test deployments: %v", err)
		}
		domainRequest := request(http.MethodPost, "/api/v1/applications/"+application.ID+"/domains",
			fullToken, `{"domain":"app.example.com","deployment_id":"`+deployment.ID+`"}`)
		if domainRequest.Code != http.StatusCreated {
			t.Fatalf("create domain mapping status = %d, want 201: %s", domainRequest.Code, domainRequest.Body)
		}
		var domainResponse struct {
			ID             string `json:"id"`
			ChallengeName  string `json:"challenge_name"`
			ChallengeValue string `json:"challenge_value"`
			Status         string `json:"status"`
		}
		if err := json.Unmarshal(domainRequest.Body.Bytes(), &domainResponse); err != nil {
			t.Fatal(err)
		}
		if domainResponse.Status != "pending_dns" || domainResponse.ChallengeName != "_infrapilot-challenge.app.example.com" ||
			domainResponse.ChallengeValue == "" {
			t.Fatalf("unexpected domain challenge response: %#v", domainResponse)
		}
		foreignDomain := request(http.MethodPost, "/api/v1/applications/"+application.ID+"/domains",
			otherOrgToken, `{"domain":"foreign.example.com","deployment_id":"`+deployment.ID+`"}`)
		if foreignDomain.Code != http.StatusConflict {
			t.Fatalf("cross-tenant domain mapping status = %d, want 409: %s", foreignDomain.Code, foreignDomain.Body)
		}
		dnsRecords = []string{"infrapilot-domain-verification=wrong"}
		verifyDomain := "/api/v1/applications/" + application.ID + "/domains/" + domainResponse.ID + "/verify"
		invalidProof := request(http.MethodPost, verifyDomain, fullToken, "")
		if invalidProof.Code != http.StatusUnprocessableEntity {
			t.Fatalf("invalid DNS proof status = %d, want 422: %s", invalidProof.Code, invalidProof.Body)
		}
		var queuedCaddyJobs int
		if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM jobs WHERE type='caddy.domain.apply' AND payload->>'route_id'=$1`,
			domainResponse.ID).Scan(&queuedCaddyJobs); err != nil {
			t.Fatal(err)
		}
		if queuedCaddyJobs != 0 {
			t.Fatalf("invalid DNS proof queued %d Caddy route jobs", queuedCaddyJobs)
		}
		dnsRecords = []string{"infrapilot-domain-verification=" + domainResponse.ChallengeValue}
		validProof := request(http.MethodPost, verifyDomain, fullToken, "")
		if validProof.Code != http.StatusAccepted {
			t.Fatalf("valid DNS proof status = %d, want 202: %s", validProof.Code, validProof.Body)
		}
		var domainStatus, caddyJobType, caddyTarget string
		var caddyJobID uuid.UUID
		if err := db.QueryRow(ctx, `SELECT d.status,j.type,j.execution_target,j.id
			FROM application_domains d JOIN jobs j ON j.id=d.agent_job_id WHERE d.id=$1`, domainResponse.ID).
			Scan(&domainStatus, &caddyJobType, &caddyTarget, &caddyJobID); err != nil {
			t.Fatal(err)
		}
		if domainStatus != "provisioning" || caddyJobType != "caddy.domain.apply" || caddyTarget != "agent" {
			t.Fatalf("domain status=%q Caddy job=%q target=%q", domainStatus, caddyJobType, caddyTarget)
		}
		if _, err := db.Exec(ctx, `DELETE FROM application_domains WHERE id=$1`, domainResponse.ID); err != nil {
			t.Fatalf("remove test domain mapping: %v", err)
		}
		if _, err := db.Exec(ctx, `DELETE FROM outbox WHERE aggregate_id=$1`, caddyJobID); err != nil {
			t.Fatalf("remove test Caddy job outbox entry: %v", err)
		}
		if _, err := db.Exec(ctx, `DELETE FROM jobs WHERE id=$1`, caddyJobID); err != nil {
			t.Fatalf("remove test Caddy job: %v", err)
		}

		expiring := requestWithHeader(http.MethodPost, "/api/v1/applications/"+application.ID+"/deployments",
			fullToken, "Idempotency-Key", "deployment-agent-lease-expiry", body)
		if expiring.Code != http.StatusAccepted {
			t.Fatalf("create expiring deployment status = %d, want 202: %s", expiring.Code, expiring.Body)
		}
		var expiringDeployment struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(expiring.Body.Bytes(), &expiringDeployment); err != nil {
			t.Fatal(err)
		}
		expiredJobID := uuid.New()
		if _, err := db.Exec(ctx, `INSERT INTO jobs
			(id,organization_id,server_id,type,payload,status,retry_safe,execution_target,attempts,max_attempts,lease_until)
			VALUES($1,$2,$3,'docker.image.deploy','{}'::jsonb,'leased',TRUE,'agent',5,5,NOW()-INTERVAL '1 second')`,
			expiredJobID, orgID, serverID); err != nil {
			t.Fatalf("insert expired deployment Agent lease: %v", err)
		}
		if _, err := db.Exec(ctx, `UPDATE deployments SET status='deploying',agent_job_id=$2 WHERE id=$1`,
			expiringDeployment.ID, expiredJobID); err != nil {
			t.Fatalf("mark expiring deployment as running: %v", err)
		}
		pollRequest := httptest.NewRequest(http.MethodGet, "/api/v1/agent/v1/jobs/poll", nil)
		pollRequest = pollRequest.WithContext(context.WithValue(pollRequest.Context(), agentIdentityContextKey{}, serverID))
		pollResponse := httptest.NewRecorder()
		api.pollAgentJob(pollResponse, pollRequest)
		if pollResponse.Code != http.StatusNoContent && pollResponse.Code != http.StatusOK {
			t.Fatalf("poll after deployment lease expiry status = %d, want 200 or 204: %s", pollResponse.Code, pollResponse.Body)
		}
		if pollResponse.Code == http.StatusOK {
			var leased struct {
				Job struct {
					ID string `json:"id"`
				} `json:"job"`
			}
			if err := json.Unmarshal(pollResponse.Body.Bytes(), &leased); err != nil {
				t.Fatal(err)
			}
			if leased.Job.ID == expiredJobID.String() {
				t.Fatal("Agent reclaimed a job whose attempts were exhausted")
			}
		}
		var expiredDeploymentStatus string
		if err := db.QueryRow(ctx, `SELECT status FROM deployments WHERE id=$1`, expiringDeployment.ID).Scan(&expiredDeploymentStatus); err != nil {
			t.Fatal(err)
		}
		if expiredDeploymentStatus != "failed" {
			t.Fatalf("expired Agent lease left deployment in %q status", expiredDeploymentStatus)
		}

		logs := request(http.MethodGet, "/api/v1/deployments/"+deployment.ID+"/logs", fullToken, "")
		if logs.Code != http.StatusOK || len(integrationData(t, logs)) < 2 {
			t.Fatalf("deployment logs status=%d body=%s", logs.Code, logs.Body)
		}
	})

	t.Run("bad filters, missing auth and insufficient permissions are rejected", func(t *testing.T) {
		tests := []struct {
			name   string
			path   string
			token  string
			status int
		}{
			{name: "invalid metric limit", path: "/api/v1/servers/" + serverID.String() + "/metrics?limit=501", token: fullToken, status: http.StatusBadRequest},
			{name: "invalid server filter", path: "/api/v1/jobs?server_id=bad-id", token: fullToken, status: http.StatusBadRequest},
			{name: "port inventory requires server permission", path: "/api/v1/servers/" + serverID.String() + "/ports/inventory", token: readOnlyToken, status: http.StatusForbidden},
			{name: "port refresh requires server permission", path: "/api/v1/servers/" + serverID.String() + "/ports", token: readOnlyToken, status: http.StatusForbidden},
			{name: "firewall inventory requires server permission", path: "/api/v1/servers/" + serverID.String() + "/firewall/inventory", token: readOnlyToken, status: http.StatusForbidden},
			{name: "firewall refresh requires server permission", path: "/api/v1/servers/" + serverID.String() + "/firewall", token: readOnlyToken, status: http.StatusForbidden},
			{name: "server settings require server.update", path: "/api/v1/servers/" + serverID.String(), token: readOnlyToken, status: http.StatusForbidden},
			{name: "missing token", path: "/api/v1/servers", status: http.StatusUnauthorized},
			{name: "missing server permission", path: "/api/v1/servers/" + serverID.String() + "/metrics", token: readOnlyToken, status: http.StatusForbidden},
		}
		for _, test := range tests {
			t.Run(test.name, func(t *testing.T) {
				response := request(http.MethodGet, test.path, test.token, "")
				if response.Code != test.status {
					t.Fatalf("GET %s status = %d, want %d: %s", test.path, response.Code, test.status, response.Body)
				}
			})
		}
	})

	t.Run("other organizations cannot read server details or jobs", func(t *testing.T) {
		detail := request(http.MethodGet, "/api/v1/servers/"+serverID.String(), otherOrgToken, "")
		if detail.Code != http.StatusNotFound {
			t.Fatalf("cross-organization server detail status = %d, want 404", detail.Code)
		}
		ports := request(http.MethodGet, "/api/v1/servers/"+serverID.String()+"/ports/inventory", otherOrgToken, "")
		if ports.Code != http.StatusNotFound {
			t.Fatalf("cross-organization port inventory status = %d, want 404", ports.Code)
		}
		firewall := request(http.MethodGet, "/api/v1/servers/"+serverID.String()+"/firewall/inventory", otherOrgToken, "")
		if firewall.Code != http.StatusNotFound {
			t.Fatalf("cross-organization firewall inventory status = %d, want 404", firewall.Code)
		}
		settings := request(http.MethodPut, "/api/v1/servers/"+serverID.String(), otherOrgToken, `{"name":"not-authorized"}`)
		if settings.Code != http.StatusNotFound {
			t.Fatalf("cross-organization server update status = %d, want 404", settings.Code)
		}
		jobs := request(http.MethodGet, "/api/v1/jobs?server_id="+serverID.String(), otherOrgToken, "")
		if jobs.Code != http.StatusOK || len(integrationData(t, jobs)) != 0 {
			t.Fatalf("cross-organization job response status=%d body=%s", jobs.Code, jobs.Body)
		}
	})
}

func integrationToken(t *testing.T, db *pgxpool.Pool, secret string, userID, orgID uuid.UUID, permissions []string) string {
	t.Helper()
	sessionID := uuid.New()
	expiresAt := time.Now().Add(time.Hour)
	if _, err := db.Exec(context.Background(), `INSERT INTO auth_sessions(id,user_id,organization_id,expires_at)
		VALUES($1,$2,$3,$4)`, sessionID, userID, orgID, expiresAt); err != nil {
		t.Fatalf("create integration auth session: %v", err)
	}
	token, err := infrapilot_auth.SignForSession(secret, userID.String(), orgID.String(), sessionID.String(),
		"Owner", permissions, time.Hour)
	if err != nil {
		t.Fatalf("sign test token: %v", err)
	}
	return token
}

func integrationData(t *testing.T, response *httptest.ResponseRecorder) []map[string]any {
	t.Helper()
	var result struct {
		Data []map[string]any `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode API response: %v", err)
	}
	return result.Data
}
