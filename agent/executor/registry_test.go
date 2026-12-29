package executor

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	firewallManager "github.com/infrapilot/infrapilot/agent/firewall"
	portManager "github.com/infrapilot/infrapilot/agent/ports"
	processManager "github.com/infrapilot/infrapilot/agent/process"
)

type fakePrivilegedExecutor struct {
	operation string
	payload   json.RawMessage
}

func (f *fakePrivilegedExecutor) Execute(_ context.Context, operation string, payload json.RawMessage) (json.RawMessage, error) {
	f.operation = operation
	f.payload = append(json.RawMessage(nil), payload...)
	if operation == "" {
		return nil, errors.New("operation is required")
	}
	return json.RawMessage(`{"state":"active"}`), nil
}

func TestRegistryRejectsUnregisteredJob(t *testing.T) {
	registry := &Registry{handlers: make(map[string]Handler)}
	if _, err := registry.Execute(context.Background(), Job{Type: "system.shell"}); err == nil {
		t.Fatal("unregistered job type was accepted")
	}
}

func TestAgentRegistryDelegatesPrivilegedJobs(t *testing.T) {
	privileged := &fakePrivilegedExecutor{}
	registry := NewAgentRegistry(privileged)
	payload := json.RawMessage(`{"service":"nginx.service"}`)
	output, err := registry.Execute(context.Background(), Job{Type: "system.service.restart", Payload: payload})
	if err != nil {
		t.Fatal(err)
	}
	if privileged.operation != "system.service.restart" || string(privileged.payload) != string(payload) {
		t.Fatalf("privileged request = %q %s", privileged.operation, privileged.payload)
	}
	if string(output) != `{"state":"active"}` {
		t.Fatalf("result = %s", output)
	}
}

func TestRegistryExecutesOnlyRegisteredHandler(t *testing.T) {
	registry := &Registry{handlers: make(map[string]Handler)}
	registry.Register("test.echo", func(_ context.Context, payload json.RawMessage) (any, error) {
		return map[string]json.RawMessage{"payload": payload}, nil
	})
	output, err := registry.Execute(context.Background(), Job{Type: "test.echo", Payload: json.RawMessage(`{"value":"ok"}`)})
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(output) {
		t.Fatalf("handler returned invalid JSON: %s", output)
	}
}

func TestRegistryExecutesProcessInventoryJob(t *testing.T) {
	registry := NewRegistry(nil, nil, processManager.NewManager(), portManager.NewManager(), firewallManager.NewManager(nil))
	output, err := registry.Execute(context.Background(), Job{Type: "system.process.list"})
	if err != nil {
		t.Fatal(err)
	}
	var snapshot processManager.Snapshot
	if err := json.Unmarshal(output, &snapshot); err != nil {
		t.Fatalf("decode process snapshot: %v", err)
	}
	if err := processManager.ValidateSnapshot(snapshot); err != nil {
		t.Fatalf("invalid process snapshot: %v", err)
	}
}

func TestRegistryExecutesListeningPortInventoryJob(t *testing.T) {
	registry := NewRegistry(nil, nil, processManager.NewManager(), portManager.NewManager(), firewallManager.NewManager(nil))
	output, err := registry.Execute(context.Background(), Job{Type: "system.port.list"})
	if err != nil {
		t.Fatal(err)
	}
	var snapshot portManager.Snapshot
	if err := json.Unmarshal(output, &snapshot); err != nil {
		t.Fatalf("decode port snapshot: %v", err)
	}
	if err := portManager.ValidateSnapshot(snapshot); err != nil {
		t.Fatalf("invalid port snapshot: %v", err)
	}
}

func TestDockerImageDeployRejectsMalformedPayloadBeforeDockerAccess(t *testing.T) {
	registry := NewRegistry(nil, nil, processManager.NewManager(), portManager.NewManager(), firewallManager.NewManager(nil))
	_, err := registry.Execute(context.Background(), Job{
		Type:    "docker.image.deploy",
		Payload: json.RawMessage(`{"deployment_id":"not-a-uuid"}`),
	})
	if err == nil {
		t.Fatal("invalid deployment payload was accepted")
	}
}
