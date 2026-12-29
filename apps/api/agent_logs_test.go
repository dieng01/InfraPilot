package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestAgentLogBatchRedactsAndPushesBoundedLokiStreams(t *testing.T) {
	serverID := uuid.New()
	var gotPath string
	var pushed lokiPushRequest
	loki := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("unexpected Loki request: method=%s content-type=%s", r.Method, r.Header.Get("Content-Type"))
		}
		if err := json.NewDecoder(r.Body).Decode(&pushed); err != nil {
			t.Errorf("decode Loki push body: %v", err)
			http.Error(w, "invalid body", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer loki.Close()
	api := &API{lokiURL: loki.URL, lokiClient: loki.Client()}

	body := fmt.Sprintf(`{"entries":[{"timestamp":%q,"level":"info","source":"agent","message":"password=hunter2"}]}`,
		time.Now().UTC().Format(time.RFC3339Nano))
	request := httptest.NewRequest(http.MethodPost, "/api/v1/agent/v1/logs/batch", strings.NewReader(body))
	request = request.WithContext(context.WithValue(request.Context(), agentIdentityContextKey{}, serverID))
	response := httptest.NewRecorder()
	api.agentLogBatch(response, request)

	if response.Code != http.StatusNoContent {
		t.Fatalf("log batch status = %d, want 204: %s", response.Code, response.Body)
	}
	if gotPath != "/loki/api/v1/push" || len(pushed.Streams) != 1 || len(pushed.Streams[0].Values) != 1 {
		t.Fatalf("unexpected Loki push: path=%q streams=%#v", gotPath, pushed.Streams)
	}
	stream := pushed.Streams[0]
	if stream.Stream["server_id"] != serverID.String() || stream.Stream["job"] != "infrapilot-agent" ||
		stream.Stream["source"] != "agent" {
		t.Fatalf("unexpected Loki labels: %#v", stream.Stream)
	}
	var line struct {
		ServerID string `json:"server_id"`
		Level    string `json:"level"`
		Message  string `json:"message"`
	}
	if err := json.Unmarshal([]byte(stream.Values[0][1]), &line); err != nil {
		t.Fatalf("decode stored log line: %v", err)
	}
	if line.ServerID != serverID.String() || line.Level != "INFO" ||
		strings.Contains(line.Message, "hunter2") || !strings.Contains(line.Message, "[REDACTED]") {
		t.Fatalf("Loki log line was not normalized/redacted: %#v", line)
	}
}

func TestAgentLogBatchRejectsInvalidInputs(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{
			name: "empty batch",
			body: `{"entries":[]}`,
		},
		{
			name: "unsupported source",
			body: fmt.Sprintf(`{"entries":[{"timestamp":%q,"level":"INFO","source":"custom","message":"event"}]}`,
				time.Now().UTC().Format(time.RFC3339Nano)),
		},
		{
			name: "oversized message",
			body: fmt.Sprintf(`{"entries":[{"timestamp":%q,"level":"INFO","source":"agent","message":%q}]}`,
				time.Now().UTC().Format(time.RFC3339Nano), strings.Repeat("x", maxAgentLogMessage+1)),
		},
		{
			name: "stale timestamp",
			body: fmt.Sprintf(`{"entries":[{"timestamp":%q,"level":"INFO","source":"agent","message":"event"}]}`,
				time.Now().UTC().Add(-maxAgentLogAge-time.Second).Format(time.RFC3339Nano)),
		},
		{
			name: "oversized request",
			body: `{"entries":[{"timestamp":"` + time.Now().UTC().Format(time.RFC3339Nano) +
				`","level":"INFO","source":"agent","message":"` + strings.Repeat("x", maxAgentLogBatchBytes) + `"}]}`,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			api := &API{lokiURL: "http://127.0.0.1:1"}
			request := httptest.NewRequest(http.MethodPost, "/api/v1/agent/v1/logs/batch", strings.NewReader(test.body))
			request = request.WithContext(context.WithValue(request.Context(), agentIdentityContextKey{}, uuid.New()))
			response := httptest.NewRecorder()
			api.agentLogBatch(response, request)
			if response.Code != http.StatusBadRequest {
				t.Fatalf("invalid batch status = %d, want 400: %s", response.Code, response.Body)
			}
		})
	}
}

func TestAgentLogBatchRequiresMethodPostAndHandlesLokiFailure(t *testing.T) {
	api := &API{lokiURL: "http://127.0.0.1:1"}
	getRequest := httptest.NewRequest(http.MethodGet, "/api/v1/agent/v1/logs/batch", nil)
	getRequest = getRequest.WithContext(context.WithValue(getRequest.Context(), agentIdentityContextKey{}, uuid.New()))
	getResponse := httptest.NewRecorder()
	api.agentLogBatch(getResponse, getRequest)
	if getResponse.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET batch status = %d, want 405", getResponse.Code)
	}

	body := fmt.Sprintf(`{"entries":[{"timestamp":%q,"level":"INFO","source":"agent","message":"event"}]}`,
		time.Now().UTC().Format(time.RFC3339Nano))
	postRequest := httptest.NewRequest(http.MethodPost, "/api/v1/agent/v1/logs/batch", strings.NewReader(body))
	postRequest = postRequest.WithContext(context.WithValue(postRequest.Context(), agentIdentityContextKey{}, uuid.New()))
	postResponse := httptest.NewRecorder()
	api.agentLogBatch(postResponse, postRequest)
	if postResponse.Code != http.StatusBadGateway {
		t.Fatalf("Loki failure status = %d, want 502", postResponse.Code)
	}
}

func TestAgentLogBatchRouteRequiresMTLS(t *testing.T) {
	api := &API{}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/agent/v1/logs/batch", strings.NewReader(`{"entries":[]}`))
	response := httptest.NewRecorder()
	api.agentHandler().ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("log batch without client certificate status = %d, want 401", response.Code)
	}
}

type lokiPushRequest struct {
	Streams []struct {
		Stream map[string]string `json:"stream"`
		Values [][2]string       `json:"values"`
	} `json:"streams"`
}
