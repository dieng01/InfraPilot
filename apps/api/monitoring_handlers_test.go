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
	"gopkg.in/yaml.v3"
)

func TestOpenAPIDocumentIsValidYAML(t *testing.T) {
	content, err := os.ReadFile("../../docs/openapi/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := yaml.Unmarshal(content, &document); err != nil {
		t.Fatalf("parse OpenAPI YAML: %v", err)
	}
	paths, ok := document["paths"].(map[string]any)
	if !ok || paths["/monitors"] == nil || paths["/logs"] == nil || paths["/status/{slug}"] == nil {
		t.Fatalf("OpenAPI document is missing Week 5 routes")
	}
	for _, route := range []string{
		"/monitors/{monitorId}", "/incidents/{incidentId}/events",
		"/maintenance-windows/{windowId}", "/notification-channels/{channelId}",
		"/status-pages/{pageId}",
	} {
		if paths[route] == nil {
			t.Errorf("OpenAPI document is missing Week 5 route %s", route)
		}
	}
}

func TestValidateMonitorInputDefaultsAndPreservesZeroRetries(t *testing.T) {
	input := monitorInput{Name: "API", Type: "http", Target: "https://example.com/health"}
	if err := validateMonitorInput(&input); err != nil {
		t.Fatal(err)
	}
	if input.IntervalSeconds == nil || *input.IntervalSeconds != 60 ||
		input.TimeoutSeconds == nil || *input.TimeoutSeconds != 10 ||
		input.Retries == nil || *input.Retries != 1 ||
		input.FailureThreshold == nil || *input.FailureThreshold != 2 {
		t.Fatalf("monitor defaults = %#v", input)
	}
	retries := 0
	input.Retries = &retries
	if err := validateMonitorInput(&input); err != nil {
		t.Fatal(err)
	}
	if *input.Retries != 0 {
		t.Fatalf("explicit retries=0 was changed to %d", *input.Retries)
	}
}

func TestBuildLogQLIncludesTenantAndStructuredFilters(t *testing.T) {
	serverID := uuid.New().String()
	query := buildLogQL([]string{serverID}, "docker", "ERROR", `bad" |~ ".*`,
		uuid.New().String(), uuid.New().String(), uuid.New().String())
	for _, expected := range []string{
		`{job="infrapilot-agent",source="docker"}`,
		`server_id=~"^(` + serverID + `)$"`,
		`level="ERROR"`, `application_id=`, `environment_id=`, `deployment_id=`,
		`|= "bad\" |~ \".*"`,
	} {
		if !strings.Contains(query, expected) {
			t.Errorf("query %q does not contain %q", query, expected)
		}
	}
}

func TestParseLogTimeRangeRejectsUnboundedRanges(t *testing.T) {
	now := time.Now().UTC()
	tests := []struct {
		name string
		from string
		to   string
	}{
		{name: "over 24 hours", from: now.Add(-25 * time.Hour).Format(time.RFC3339), to: now.Format(time.RFC3339)},
		{name: "reversed", from: now.Format(time.RFC3339), to: now.Add(-time.Minute).Format(time.RFC3339)},
		{name: "future", from: now.Add(time.Hour).Format(time.RFC3339), to: now.Add(2 * time.Hour).Format(time.RFC3339)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, _, err := parseLogTimeRange(test.from, test.to); err == nil {
				t.Fatal("parseLogTimeRange() unexpectedly succeeded")
			}
		})
	}
}

func TestQueryLokiRedactsStoredLogLines(t *testing.T) {
	loki := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/loki/api/v1/query_range" || r.URL.Query().Get("limit") != "5" {
			t.Errorf("unexpected Loki query: %s", r.URL.String())
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"streams","result":[{"stream":{},"values":[["1","password=hunter2"]]}]}}`))
	}))
	defer loki.Close()
	api := &API{lokiURL: loki.URL, lokiClient: loki.Client()}
	result, err := api.queryLoki(context.Background(), `{job="infrapilot-agent"}`,
		time.Now().Add(-time.Hour), time.Now(), 5)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(result, &decoded); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(result), "hunter2") || !strings.Contains(string(result), "[REDACTED]") {
		t.Fatalf("Loki response not redacted: %s", result)
	}
}
