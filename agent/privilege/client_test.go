package privilege

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestClientExecutesAllowedOperationThroughUnixSocket(t *testing.T) {
	listener := listenUnix(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var handled atomic.Bool
	go func() {
		_ = Serve(ctx, listener, func(_ context.Context, operation string, payload json.RawMessage) (json.RawMessage, error) {
			if operation != "system.service.restart" || string(payload) != `{"service":"nginx.service"}` {
				return nil, errors.New("unexpected request")
			}
			handled.Store(true)
			return json.RawMessage(`{"active_state":"active"}`), nil
		})
	}()

	requestCtx, requestCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer requestCancel()
	result, err := NewClient(listener.Addr().String()).Execute(
		requestCtx,
		"system.service.restart",
		json.RawMessage(`{"service":"nginx.service"}`),
	)
	if err != nil {
		t.Fatal(err)
	}
	if string(result) != `{"active_state":"active"}` {
		t.Fatalf("result = %s", result)
	}
	if !handled.Load() {
		t.Fatal("privileged handler was not called")
	}
}

func TestClientRejectsUnregisteredOperationBeforeConnecting(t *testing.T) {
	_, err := NewClient(filepath.Join(t.TempDir(), "missing.sock")).Execute(
		context.Background(),
		"system.shell",
		json.RawMessage(`{}`),
	)
	if err == nil || !strings.Contains(err.Error(), "not available") {
		t.Fatalf("Execute() error = %v, want operation rejection", err)
	}
}

func TestServiceLogsIsAnAllowedPrivilegedOperation(t *testing.T) {
	if !Allows("system.service.logs") {
		t.Fatal("system.service.logs is not available through the privileged helper")
	}
}

func TestSystemdListenerRequiresSocketActivation(t *testing.T) {
	t.Setenv("LISTEN_PID", "0")
	t.Setenv("LISTEN_FDS", "1")
	if _, err := SystemdListener(); err == nil {
		t.Fatal("helper accepted a socket without systemd activation")
	}
}

func TestServerRejectsUnregisteredOperation(t *testing.T) {
	listener := listenUnix(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var called atomic.Bool
	go func() {
		_ = Serve(ctx, listener, func(context.Context, string, json.RawMessage) (json.RawMessage, error) {
			called.Store(true)
			return json.RawMessage(`{}`), nil
		})
	}()

	connection, err := net.Dial("unix", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := connection.Write([]byte("{\"operation\":\"system.shell\",\"payload\":{}}\n")); err != nil {
		t.Fatal(err)
	}
	responseBytes := make([]byte, 1024)
	n, err := connection.Read(responseBytes)
	if err != nil {
		t.Fatal(err)
	}
	_ = connection.Close()
	if !strings.Contains(string(responseBytes[:n]), "not available") {
		t.Fatalf("response = %s, want operation rejection", responseBytes[:n])
	}
	if called.Load() {
		t.Fatal("handler was called for an unregistered operation")
	}
}

func listenUnix(t *testing.T) net.Listener {
	t.Helper()
	path := filepath.Join(t.TempDir(), "helper.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = listener.Close()
		_ = os.Remove(path)
	})
	return listener
}
