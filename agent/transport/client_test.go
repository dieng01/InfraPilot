package transport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/infrapilot/infrapilot/agent/collector"
	"github.com/infrapilot/infrapilot/agent/config"
	"github.com/infrapilot/infrapilot/agent/telemetry"
	"github.com/infrapilot/infrapilot/internal/agentpki"
)

func TestClientRegistrationAndMTLSJobFlow(t *testing.T) {
	authority, err := agentpki.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	serverCertificate, err := authority.ServerCertificate([]string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}

	serverID := uuid.New()
	var gotInventory map[string]string
	var gotMetrics collector.Metrics
	var gotAck, gotSuccess, gotFailure bool
	var gotLogBatch bool
	var certificateBeforeRenewal, certificateAfterRenewal string
	leaseToken := uuid.NewString()
	mux := http.NewServeMux()
	mux.HandleFunc(apiPrefix+"/register", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || len(r.TLS.PeerCertificates) != 0 {
			t.Errorf("registration request method or client certificate is unexpected")
			http.Error(w, "unexpected registration request", http.StatusBadRequest)
			return
		}
		var input struct {
			RegistrationToken string `json:"registration_token"`
			Name              string `json:"name"`
			Hostname          string `json:"hostname"`
			OSName            string `json:"os_name"`
			OSVersion         string `json:"os_version"`
			Architecture      string `json:"architecture"`
			AgentVersion      string `json:"agent_version"`
			CSRpem            string `json:"csr_pem"`
		}
		if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
			t.Errorf("decode registration request: %v", err)
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		gotInventory = map[string]string{
			"registration_token": input.RegistrationToken,
			"name":               input.Name,
			"hostname":           input.Hostname,
			"os_name":            input.OSName,
			"os_version":         input.OSVersion,
			"architecture":       input.Architecture,
			"agent_version":      input.AgentVersion,
		}
		certificatePEM, _, err := authority.IssueClientCertificate(serverID, []byte(input.CSRpem))
		if err != nil {
			t.Errorf("issue agent certificate from CSR: %v", err)
			http.Error(w, "invalid CSR", http.StatusBadRequest)
			return
		}
		writeTestJSON(t, w, http.StatusCreated, registrationResponse{
			ServerID:       serverID.String(),
			CertificatePEM: string(certificatePEM),
		})
	})
	mux.HandleFunc(apiPrefix+"/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		assertTestAgentCertificate(t, authority, r, serverID)
		certificateAfterRenewal = agentpki.Fingerprint(r.TLS.PeerCertificates[0])
		var input map[string]string
		if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
			t.Errorf("decode heartbeat: %v", err)
		}
		if input["agent_version"] != "test-version" {
			t.Errorf("heartbeat agent_version = %q, want test-version", input["agent_version"])
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc(apiPrefix+"/credentials/renew", func(w http.ResponseWriter, r *http.Request) {
		assertTestAgentCertificate(t, authority, r, serverID)
		certificateBeforeRenewal = agentpki.Fingerprint(r.TLS.PeerCertificates[0])
		var input struct {
			CSRpem string `json:"csr_pem"`
		}
		if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
			t.Errorf("decode renewal request: %v", err)
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		certificatePEM, certificate, err := authority.IssueClientCertificate(serverID, []byte(input.CSRpem))
		if err != nil {
			t.Errorf("issue renewed certificate from CSR: %v", err)
			http.Error(w, "invalid CSR", http.StatusBadRequest)
			return
		}
		writeTestJSON(t, w, http.StatusCreated, registrationResponse{
			CertificatePEM:       string(certificatePEM),
			CertificateExpiry:    certificate.NotAfter,
			CredentialGeneration: 2,
		})
	})
	mux.HandleFunc(apiPrefix+"/metrics", func(w http.ResponseWriter, r *http.Request) {
		assertTestAgentCertificate(t, authority, r, serverID)
		if err := json.NewDecoder(r.Body).Decode(&gotMetrics); err != nil {
			t.Errorf("decode metrics: %v", err)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc(apiPrefix+"/logs/batch", func(w http.ResponseWriter, r *http.Request) {
		assertTestAgentCertificate(t, authority, r, serverID)
		var input struct {
			Entries []telemetry.Entry `json:"entries"`
		}
		if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
			t.Errorf("decode Agent log batch: %v", err)
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		gotLogBatch = len(input.Entries) == 1 && input.Entries[0].Source == "agent" &&
			!strings.Contains(input.Entries[0].Message, "secret-value") &&
			strings.Contains(input.Entries[0].Message, "[REDACTED]")
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc(apiPrefix+"/jobs/poll", func(w http.ResponseWriter, r *http.Request) {
		assertTestAgentCertificate(t, authority, r, serverID)
		writeTestJSON(t, w, http.StatusOK, map[string]any{
			"job": Job{ID: "job-123", Type: "docker.container.list", Payload: json.RawMessage(`{}`), LeaseToken: leaseToken},
		})
	})
	mux.HandleFunc(apiPrefix+"/jobs/job-123/ack", func(w http.ResponseWriter, r *http.Request) {
		assertTestAgentCertificate(t, authority, r, serverID)
		var input map[string]string
		if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
			t.Errorf("decode job acknowledgement: %v", err)
		}
		gotAck = input["lease_token"] == leaseToken
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc(apiPrefix+"/jobs/job-123/result", func(w http.ResponseWriter, r *http.Request) {
		assertTestAgentCertificate(t, authority, r, serverID)
		var result struct {
			Status     string          `json:"status"`
			Result     json.RawMessage `json:"result"`
			Error      string          `json:"error"`
			LeaseToken string          `json:"lease_token"`
		}
		if err := json.NewDecoder(r.Body).Decode(&result); err != nil {
			t.Errorf("decode successful job result: %v", err)
		}
		gotSuccess = result.Status == "succeeded" && string(result.Result) == `{"containers":[]}` && result.Error == "" && result.LeaseToken == leaseToken
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc(apiPrefix+"/jobs/job-failed/result", func(w http.ResponseWriter, r *http.Request) {
		assertTestAgentCertificate(t, authority, r, serverID)
		var result struct {
			Status     string `json:"status"`
			Error      string `json:"error"`
			LeaseToken string `json:"lease_token"`
		}
		if err := json.NewDecoder(r.Body).Decode(&result); err != nil {
			t.Errorf("decode failed job result: %v", err)
		}
		gotFailure = result.Status == "failed" && result.Error == "operation unavailable" && result.LeaseToken == leaseToken
		w.WriteHeader(http.StatusNoContent)
	})

	server := httptest.NewUnstartedServer(mux)
	server.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{serverCertificate},
		ClientAuth:   tls.RequestClientCert,
	}
	server.StartTLS()
	defer server.Close()

	stateDir := t.TempDir()
	caPath := filepath.Join(stateDir, "control-plane-ca.crt")
	if err := os.WriteFile(caPath, authority.CertificatePEM(), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{
		ServerURL:         server.URL,
		ServerCAFile:      caPath,
		RegistrationToken: "one-time-registration-token",
		ServerName:        "test-agent",
		CertificateFile:   filepath.Join(stateDir, "agent.crt"),
		PrivateKeyFile:    filepath.Join(stateDir, "agent.key"),
	}
	inventory := collector.Inventory{
		Hostname:     "test-host",
		OS:           "linux",
		OSVersion:    "test-os",
		Architecture: "amd64",
		AgentVersion: "test-version",
	}
	client, err := New(context.Background(), cfg, inventory)
	if err != nil {
		t.Fatalf("register Agent: %v", err)
	}
	if client.ServerID() != serverID.String() {
		t.Fatalf("ServerID() = %q, want %q", client.ServerID(), serverID)
	}
	wantInventory := map[string]string{
		"registration_token": "one-time-registration-token",
		"name":               "test-agent",
		"hostname":           "test-host",
		"os_name":            "linux",
		"os_version":         "test-os",
		"architecture":       "amd64",
		"agent_version":      "test-version",
	}
	if !reflect.DeepEqual(gotInventory, wantInventory) {
		t.Fatalf("registration inventory = %#v, want %#v", gotInventory, wantInventory)
	}
	for _, path := range []string{cfg.CertificateFile, cfg.PrivateKeyFile} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("registration did not persist %s: %v", filepath.Base(path), err)
		}
	}
	if err := client.Renew(context.Background()); err != nil {
		t.Fatalf("renew agent certificate: %v", err)
	}
	if err := client.SubmitLogs(context.Background(), []telemetry.Entry{{
		Timestamp: time.Now().UTC(),
		Level:     "INFO",
		Source:    "untrusted",
		Message:   "api_token=secret-value",
	}}); err != nil {
		t.Fatalf("submit Agent log batch: %v", err)
	}
	if !gotLogBatch {
		t.Fatal("Agent log batch did not enforce source and redact its secret")
	}

	if err := client.Heartbeat(context.Background(), inventory); err != nil {
		t.Fatalf("send heartbeat: %v", err)
	}
	if certificateBeforeRenewal == "" || certificateAfterRenewal == "" || certificateBeforeRenewal == certificateAfterRenewal {
		t.Fatalf("heartbeat did not use renewed certificate: before=%q after=%q", certificateBeforeRenewal, certificateAfterRenewal)
	}
	wantMetrics := collector.Metrics{CPUUsage: 23.5, MemoryUsed: 20, MemoryTotal: 40}
	if err := client.SubmitMetrics(context.Background(), wantMetrics); err != nil {
		t.Fatalf("submit metrics: %v", err)
	}
	if gotMetrics != wantMetrics {
		t.Fatalf("submitted metrics = %#v, want %#v", gotMetrics, wantMetrics)
	}
	job, err := client.Poll(context.Background())
	if err != nil {
		t.Fatalf("poll jobs: %v", err)
	}
	if job == nil || job.ID != "job-123" || job.Type != "docker.container.list" || string(job.Payload) != `{}` {
		t.Fatalf("polled job = %#v, unexpected job response", job)
	}
	if err := client.Acknowledge(context.Background(), job.ID, job.LeaseToken); err != nil {
		t.Fatalf("acknowledge job: %v", err)
	}
	if err := client.Complete(context.Background(), job.ID, job.LeaseToken, json.RawMessage(`{"containers":[]}`), nil); err != nil {
		t.Fatalf("report successful job: %v", err)
	}
	if err := client.Complete(context.Background(), "job-failed", leaseToken, nil, errors.New("operation unavailable")); err != nil {
		t.Fatalf("report failed job: %v", err)
	}
	if !gotAck || !gotSuccess || !gotFailure {
		t.Fatalf("job protocol results: ack=%t success=%t failure=%t", gotAck, gotSuccess, gotFailure)
	}

	cfg.RegistrationToken = ""
	reloaded, err := New(context.Background(), cfg, inventory)
	if err != nil {
		t.Fatalf("load persisted Agent credentials: %v", err)
	}
	if reloaded.ServerID() != serverID.String() {
		t.Fatalf("reloaded ServerID() = %q, want %q", reloaded.ServerID(), serverID)
	}
	currentFingerprint := certificateAfterRenewal
	cfg.ReenrollmentToken = "one-time-reenrollment-token"
	reenrolled, err := New(context.Background(), cfg, inventory)
	if err != nil {
		t.Fatalf("re-enroll Agent: %v", err)
	}
	if reenrolled.ServerID() != serverID.String() {
		t.Fatalf("re-enrolled ServerID() = %q, want %q", reenrolled.ServerID(), serverID)
	}
	if err := reenrolled.Heartbeat(context.Background(), inventory); err != nil {
		t.Fatalf("send heartbeat after re-enrollment: %v", err)
	}
	if certificateAfterRenewal == currentFingerprint {
		t.Fatal("re-enrollment did not replace the client certificate")
	}
}

func TestNormalizeLogSourceAllowsOnlyAgentCollectors(t *testing.T) {
	tests := map[string]string{
		"agent": "agent", "systemd": "systemd", "docker": "docker", "untrusted": "agent",
	}
	for input, expected := range tests {
		if got := normalizeLogSource(input); got != expected {
			t.Errorf("normalizeLogSource(%q) = %q, want %q", input, got, expected)
		}
	}
}

func TestNormalizeServerURL(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{input: "https://control-plane.example/", want: "https://control-plane.example"},
		{input: "https://control-plane.example:8443", want: "https://control-plane.example:8443"},
		{input: "http://control-plane.example", want: ""},
		{input: "https://user@control-plane.example", want: ""},
		{input: "https://control-plane.example/api", want: ""},
		{input: "https://control-plane.example/?query=1", want: ""},
	}

	for _, test := range tests {
		t.Run(test.input, func(t *testing.T) {
			got, err := normalizeServerURL(test.input)
			if test.want == "" {
				if err == nil {
					t.Fatalf("normalizeServerURL(%q) = %q, want error", test.input, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("normalizeServerURL(%q): %v", test.input, err)
			}
			if got != test.want {
				t.Fatalf("normalizeServerURL(%q) = %q, want %q", test.input, got, test.want)
			}
		})
	}
}

func assertTestAgentCertificate(t *testing.T, authority *agentpki.Authority, r *http.Request, serverID uuid.UUID) {
	t.Helper()
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		t.Error("request did not include an Agent client certificate")
		return
	}
	certificate := r.TLS.PeerCertificates[0]
	if certificate.Subject.CommonName != serverID.String() {
		t.Errorf("client certificate identity = %q, want %q", certificate.Subject.CommonName, serverID)
	}
	if _, err := certificate.Verify(x509.VerifyOptions{
		Roots:     authority.ClientCAs(),
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		t.Errorf("client certificate did not verify: %v", err)
	}
}

func writeTestJSON(t *testing.T, w http.ResponseWriter, status int, value any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(value); err != nil {
		t.Errorf("encode test response: %v", err)
	}
}
