package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestValidateServiceLogsResult(t *testing.T) {
	payload := json.RawMessage(`{"service":"nginx.service"}`)
	valid := json.RawMessage(`{"service":"nginx.service","logs":"nginx ready\npassword=secret"}`)
	result, err := validateServiceLogsResult(payload, valid)
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Logs string `json:"logs"`
	}
	if err := json.Unmarshal(result, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Logs != "nginx ready\npassword=[REDACTED]" {
		t.Fatalf("sanitized logs = %q", decoded.Logs)
	}

	for _, invalid := range []struct {
		name, payload, result string
	}{
		{name: "unit mismatch", payload: `{"service":"ssh.service"}`, result: `{"service":"nginx.service","logs":"ready"}`},
		{name: "invalid unit", payload: `{"service":"nginx.service;id"}`, result: `{"service":"nginx.service;id","logs":"ready"}`},
		{name: "oversized output", payload: `{"service":"nginx.service"}`, result: `{"service":"nginx.service","logs":"` + strings.Repeat("x", 64*1024+1) + `"}`},
		{name: "too many lines", payload: `{"service":"nginx.service"}`, result: `{"service":"nginx.service","logs":"` + strings.Repeat("x\n", 200) + `"}`},
	} {
		t.Run(invalid.name, func(t *testing.T) {
			if _, err := validateServiceLogsResult(json.RawMessage(invalid.payload), json.RawMessage(invalid.result)); err == nil {
				t.Fatal("invalid service logs result was accepted")
			}
		})
	}
}

func TestIsAgentJob(t *testing.T) {
	tests := []struct {
		jobType string
		want    bool
	}{
		{jobType: "server.inventory", want: true},
		{jobType: "system.service.status", want: true},
		{jobType: "system.service.logs", want: true},
		{jobType: "system.process.list", want: true},
		{jobType: "system.port.list", want: true},
		{jobType: "system.firewall.list", want: true},
		{jobType: "docker.container.list", want: true},
		{jobType: "docker.image.list", want: true},
		{jobType: "docker.image.deploy", want: true},
		{jobType: "docker.compose.deploy", want: true},
		{jobType: "deployment.create", want: false},
		{jobType: "docker.image.remove", want: false},
	}

	for _, test := range tests {
		t.Run(test.jobType, func(t *testing.T) {
			if got := isAgentJob(test.jobType); got != test.want {
				t.Fatalf("isAgentJob(%q) = %t, want %t", test.jobType, got, test.want)
			}
		})
	}
}

func TestRetrySafeAgentJob(t *testing.T) {
	tests := []struct {
		jobType string
		want    bool
	}{
		{jobType: "server.inventory", want: true},
		{jobType: "system.service.list", want: true},
		{jobType: "system.service.logs", want: true},
		{jobType: "system.process.list", want: true},
		{jobType: "system.port.list", want: true},
		{jobType: "system.firewall.list", want: true},
		{jobType: "system.service.restart", want: false},
		{jobType: "docker.container.list", want: true},
		{jobType: "docker.container.restart", want: false},
		{jobType: "docker.image.list", want: true},
		{jobType: "docker.image.deploy", want: true},
		{jobType: "docker.compose.deploy", want: true},
		{jobType: "docker.image.remove", want: false},
	}

	for _, test := range tests {
		t.Run(test.jobType, func(t *testing.T) {
			if got := retrySafeAgentJob(test.jobType); got != test.want {
				t.Fatalf("retrySafeAgentJob(%q) = %t, want %t", test.jobType, got, test.want)
			}
		})
	}
}
