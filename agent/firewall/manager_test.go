package firewall

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"
)

type fakeRunner struct {
	outputs map[string][]byte
	errors  map[string]error
}

func (f fakeRunner) Run(_ context.Context, _ string, args ...string) ([]byte, error) {
	key := strings.Join(args, " ")
	return f.outputs[key], f.errors[key]
}

func TestListReadsActiveUFWRules(t *testing.T) {
	manager := NewManager(fakeRunner{
		outputs: map[string][]byte{
			"status verbose":  []byte("Status: active\nLogging: on"),
			"status numbered": []byte("Status: active\n\n[ 1] 22/tcp ALLOW IN Anywhere\n[ 2] 80/tcp DENY IN Anywhere"),
		},
	})
	manager.goos = "linux"
	manager.lookPath = func(name string) (string, error) {
		if name == "ufw" {
			return "/usr/sbin/ufw", nil
		}
		return "", exec.ErrNotFound
	}

	snapshot, err := manager.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Status != "active" || len(snapshot.Providers) != 1 {
		t.Fatalf("snapshot = %#v", snapshot)
	}
	if snapshot.Providers[0].Name != "ufw" || len(snapshot.Providers[0].Rules) != 2 ||
		snapshot.Providers[0].Rules[0].Detail != "22/tcp ALLOW IN Anywhere" {
		t.Fatalf("UFW inventory = %#v", snapshot.Providers[0])
	}
}

func TestListReadsFirewalldRulesAndCapsLargeSnapshots(t *testing.T) {
	var output strings.Builder
	output.WriteString("public (active)\n  services: ssh\n  ports:")
	for index := 1; index <= maxRulesPerProvider+1; index++ {
		fmt.Fprintf(&output, " port-%03d/tcp", index)
	}
	output.WriteByte('\n')
	manager := NewManager(fakeRunner{
		outputs: map[string][]byte{"--state": []byte("running"), "--list-all": []byte(output.String())},
	})
	manager.goos = "linux"
	manager.lookPath = func(name string) (string, error) {
		if name == "firewall-cmd" {
			return "/usr/bin/firewall-cmd", nil
		}
		return "", exec.ErrNotFound
	}

	snapshot, err := manager.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Status != "active" || len(snapshot.Providers) != 1 {
		t.Fatalf("snapshot = %#v", snapshot)
	}
	provider := snapshot.Providers[0]
	if provider.Name != "firewalld" || len(provider.Rules) != maxRulesPerProvider ||
		!provider.Truncated || !snapshot.Truncated {
		t.Fatalf("firewalld rules count=%d truncated=%t snapshot truncated=%t", len(provider.Rules), provider.Truncated, snapshot.Truncated)
	}
}

func TestListReturnsUnavailableWhenFirewallToolsAreMissing(t *testing.T) {
	manager := NewManager(fakeRunner{})
	manager.goos = "linux"
	manager.lookPath = func(string) (string, error) { return "", exec.ErrNotFound }

	snapshot, err := manager.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Status != "unavailable" || len(snapshot.Providers) != 0 {
		t.Fatalf("snapshot = %#v", snapshot)
	}
}

func TestListSurfacesPermissionErrors(t *testing.T) {
	manager := NewManager(fakeRunner{
		outputs: map[string][]byte{"status verbose": []byte("ERROR: permission denied")},
		errors:  map[string]error{"status verbose": errors.New("exit status 1")},
	})
	manager.goos = "linux"
	manager.lookPath = func(name string) (string, error) {
		if name == "ufw" {
			return "/usr/sbin/ufw", nil
		}
		return "", exec.ErrNotFound
	}

	_, err := manager.List(context.Background())
	if err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("List() error = %v, want permission error surfaced", err)
	}
}

func TestListReportsUnsupportedPlatforms(t *testing.T) {
	manager := NewManager(fakeRunner{})
	manager.goos = "windows"

	snapshot, err := manager.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Status != "unsupported" || len(snapshot.Providers) != 0 {
		t.Fatalf("snapshot = %#v", snapshot)
	}
}

func TestBoundedRulesCapsAndDeduplicatesRules(t *testing.T) {
	rules := make([]Rule, 0, maxRulesPerProvider+2)
	for index := 0; index < maxRulesPerProvider+1; index++ {
		rules = append(rules, Rule{Detail: "port-" + string(rune('a'+index%26)) + "-" + string(rune('A'+index/26))})
	}
	rules = append(rules, rules[0])

	got, truncated, err := boundedRules(rules)
	if err != nil {
		t.Fatal(err)
	}
	if !truncated || len(got) != maxRulesPerProvider {
		t.Fatalf("rule count=%d truncated=%t", len(got), truncated)
	}
}

func TestValidateSnapshotRejectsInvalidRules(t *testing.T) {
	snapshot, err := NewManager(nil).List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	snapshot.Providers = []Provider{{Name: "ufw", Status: "active", Rules: []Rule{{Detail: strings.Repeat("x", maxRuleLength+1)}}}}
	snapshot.Status = "active"
	if err := ValidateSnapshot(snapshot); err == nil {
		t.Fatal("invalid oversized rule was accepted")
	}
}

func TestValidateSnapshotRejectsMissingArrays(t *testing.T) {
	collectedAt := time.Now().UTC()
	tests := []Snapshot{
		{Status: "unavailable", CollectedAt: collectedAt},
		{Status: "active", Providers: []Provider{{Name: "ufw", Status: "active"}}, CollectedAt: collectedAt},
	}
	for _, snapshot := range tests {
		if err := ValidateSnapshot(snapshot); err == nil {
			t.Fatalf("snapshot with missing arrays was accepted: %#v", snapshot)
		}
	}
}
