package systemd

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

type fakeRunner struct {
	calls         [][]string
	journalOutput []byte
}

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, append([]string{name}, args...))
	if name == "journalctl" {
		if f.journalOutput != nil {
			return f.journalOutput, nil
		}
		return []byte("2025-01-01T00:00:00+00:00 agent started\n"), nil
	}
	if name != "systemctl" {
		return nil, errors.New("unexpected command")
	}
	if len(args) > 0 && args[0] == "show" {
		return []byte("active\nrunning\nenabled\n"), nil
	}
	return nil, nil
}

func TestJournalReadsOnlyBoundedInfraPilotAgentUnit(t *testing.T) {
	runner := &fakeRunner{}
	manager := NewManager(runner)
	lines, err := manager.Journal(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 1 || lines[0] != "2025-01-01T00:00:00+00:00 agent started" {
		t.Fatalf("journal lines = %#v", lines)
	}
	want := [][]string{{
		"journalctl", "--unit=infrapilot-agent.service", "--since=-1 minute",
		"--lines=50", "--no-pager", "--output=short-iso",
	}}
	if !reflect.DeepEqual(runner.calls, want) {
		t.Fatalf("journal command = %#v, want %#v", runner.calls, want)
	}
}

func TestServiceLogsReadsValidatedBoundedRedactedJournal(t *testing.T) {
	runner := &fakeRunner{journalOutput: []byte("first line\npassword=hunter2\n")}
	manager := NewManager(runner)
	logs, err := manager.ServiceLogs(context.Background(), "nginx.service")
	if err != nil {
		t.Fatal(err)
	}
	if logs != "first line\npassword=[REDACTED]" {
		t.Fatalf("service logs = %q", logs)
	}
	want := [][]string{{
		"journalctl", "--unit=nginx.service", "--since=-1 hour",
		"--lines=200", "--no-pager", "--output=short-iso",
	}}
	if !reflect.DeepEqual(runner.calls, want) {
		t.Fatalf("journal command = %#v, want %#v", runner.calls, want)
	}
}

func TestServiceLogsRejectsInvalidUnitAndEnforcesOutputBounds(t *testing.T) {
	runner := &fakeRunner{}
	manager := NewManager(runner)
	if _, err := manager.ServiceLogs(context.Background(), "nginx.service;id"); err == nil {
		t.Fatal("invalid unit was accepted")
	}
	if len(runner.calls) != 0 {
		t.Fatalf("invalid unit invoked journalctl: %#v", runner.calls)
	}

	runner.journalOutput = []byte(strings.Repeat("entry\n", 250))
	logs, err := manager.ServiceLogs(context.Background(), "nginx.service")
	if err != nil {
		t.Fatal(err)
	}
	if got := len(strings.Split(logs, "\n")); got != 200 {
		t.Fatalf("returned %d log lines, want 200", got)
	}

	runner.journalOutput = []byte(strings.Repeat("x", 70*1024))
	logs, err = manager.ServiceLogs(context.Background(), "nginx.service")
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) > 64*1024 {
		t.Fatalf("returned %d bytes, want at most 64 KiB", len(logs))
	}
}

func TestActionUsesFixedSystemctlArguments(t *testing.T) {
	runner := &fakeRunner{}
	manager := NewManager(runner)
	service, err := manager.Action(context.Background(), "nginx.service", "restart")
	if err != nil {
		t.Fatal(err)
	}
	if service.ActiveState != "active" {
		t.Fatalf("service state = %q", service.ActiveState)
	}
	want := [][]string{
		{"systemctl", "restart", "--", "nginx.service"},
		{"systemctl", "show", "--property=ActiveState", "--property=SubState", "--property=UnitFileState", "--value", "--", "nginx.service"},
	}
	if !reflect.DeepEqual(runner.calls, want) {
		t.Fatalf("systemctl calls = %#v, want %#v", runner.calls, want)
	}
}

func TestActionRejectsInvalidUnitAndAction(t *testing.T) {
	runner := &fakeRunner{}
	manager := NewManager(runner)
	for _, test := range []struct {
		unit, action string
	}{
		{"nginx.service; id", "restart"},
		{"nginx.service", "shell"},
	} {
		if _, err := manager.Action(context.Background(), test.unit, test.action); err == nil {
			t.Errorf("Action(%q, %q) accepted invalid input", test.unit, test.action)
		}
	}
	if len(runner.calls) != 0 {
		t.Fatalf("invalid requests invoked systemctl: %#v", runner.calls)
	}
}
