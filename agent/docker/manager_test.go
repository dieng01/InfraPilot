package docker

import (
	"context"
	"testing"
)

func TestRejectsInvalidContainerAndActionBeforeDockerCall(t *testing.T) {
	manager := &Manager{}
	if err := manager.Action(context.Background(), "name;touch /tmp/pwned", "restart"); err == nil {
		t.Fatal("unsafe container id was accepted")
	}
	if err := manager.Action(context.Background(), "valid-name", "exec"); err == nil {
		t.Fatal("unregistered container action was accepted")
	}
	if _, err := manager.Inspect(context.Background(), "bad/name"); err == nil {
		t.Fatal("unsafe inspect id was accepted")
	}
}
