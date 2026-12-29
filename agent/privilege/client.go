package privilege

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"time"
)

const (
	defaultSocketPath = "/run/infrapilot/privileged.sock"
	maxMessageSize    = 256 * 1024
)

var allowedOperations = map[string]struct{}{
	"system.service.list":      {},
	"system.service.status":    {},
	"system.service.logs":      {},
	"system.service.start":     {},
	"system.service.stop":      {},
	"system.service.restart":   {},
	"system.service.enable":    {},
	"system.service.disable":   {},
	"system.process.list":      {},
	"system.port.list":         {},
	"system.firewall.list":     {},
	"docker.container.list":    {},
	"docker.container.inspect": {},
	"docker.container.logs":    {},
	"server.logs.collect":      {},
	"docker.container.start":   {},
	"docker.container.stop":    {},
	"docker.container.restart": {},
	"docker.image.list":        {},
	"docker.image.deploy":      {},
	"docker.compose.deploy":    {},
	"caddy.domain.apply":       {},
	"caddy.domain.remove":      {},
}

type Client struct {
	socketPath string
}

type request struct {
	Operation string          `json:"operation"`
	Payload   json.RawMessage `json:"payload"`
}

type response struct {
	Result json.RawMessage `json:"result,omitempty"`
	Error  string          `json:"error,omitempty"`
}

func NewClient(socketPath string) *Client {
	if socketPath == "" {
		socketPath = defaultSocketPath
	}
	return &Client{socketPath: socketPath}
}

func Allows(operation string) bool {
	_, ok := allowedOperations[operation]
	return ok
}

func Operations() []string {
	operations := make([]string, 0, len(allowedOperations))
	for operation := range allowedOperations {
		operations = append(operations, operation)
	}
	sort.Strings(operations)
	return operations
}

func (c *Client) Execute(ctx context.Context, operation string, payload json.RawMessage) (json.RawMessage, error) {
	if !Allows(operation) {
		return nil, errors.New("operation is not available through the privileged helper")
	}
	encoded, err := json.Marshal(request{Operation: operation, Payload: payload})
	if err != nil {
		return nil, fmt.Errorf("encode privileged request: %w", err)
	}
	if len(encoded) > maxMessageSize {
		return nil, errors.New("privileged request exceeds 256 KiB limit")
	}

	dialer := net.Dialer{Timeout: 5 * time.Second}
	connection, err := dialer.DialContext(ctx, "unix", c.socketPath)
	if err != nil {
		return nil, fmt.Errorf("connect to privileged helper: %w", err)
	}
	defer connection.Close()
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(2 * time.Minute)
	}
	if err := connection.SetDeadline(deadline); err != nil {
		return nil, fmt.Errorf("set privileged request deadline: %w", err)
	}
	message := append(encoded, '\n')
	for len(message) > 0 {
		written, err := connection.Write(message)
		if err != nil {
			return nil, fmt.Errorf("send privileged request: %w", err)
		}
		if written == 0 {
			return nil, fmt.Errorf("send privileged request: %w", io.ErrShortWrite)
		}
		message = message[written:]
	}

	raw, err := io.ReadAll(io.LimitReader(connection, maxMessageSize+1))
	if err != nil {
		return nil, fmt.Errorf("read privileged response: %w", err)
	}
	if len(raw) > maxMessageSize {
		return nil, errors.New("privileged response exceeds 256 KiB limit")
	}
	var result response
	if err := decodeMessage(raw, &result); err != nil {
		return nil, fmt.Errorf("decode privileged response: %w", err)
	}
	if result.Error != "" {
		return nil, errors.New(result.Error)
	}
	if len(result.Result) == 0 || !json.Valid(result.Result) {
		return nil, errors.New("privileged helper returned an invalid result")
	}
	return result.Result, nil
}

func decodeMessage(raw []byte, destination any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		if err == nil {
			return errors.New("multiple JSON values")
		}
		return err
	}
	return nil
}
