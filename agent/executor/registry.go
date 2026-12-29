package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	caddyManager "github.com/infrapilot/infrapilot/agent/caddy"
	dockerManager "github.com/infrapilot/infrapilot/agent/docker"
	firewallManager "github.com/infrapilot/infrapilot/agent/firewall"
	portManager "github.com/infrapilot/infrapilot/agent/ports"
	"github.com/infrapilot/infrapilot/agent/privilege"
	processManager "github.com/infrapilot/infrapilot/agent/process"
	"github.com/infrapilot/infrapilot/agent/systemd"
	"github.com/infrapilot/infrapilot/agent/telemetry"
)

type Job struct {
	ID      string          `json:"id"`
	Type    string          `json:"type"`
	Payload json.RawMessage `json:"payload"`
}

type Handler func(context.Context, json.RawMessage) (any, error)

type Registry struct {
	handlers map[string]Handler
}

type PrivilegedExecutor interface {
	Execute(context.Context, string, json.RawMessage) (json.RawMessage, error)
}

func NewRegistry(services *systemd.Manager, containers *dockerManager.Manager, processes *processManager.Manager, ports *portManager.Manager, firewalls *firewallManager.Manager) *Registry {
	registry := &Registry{handlers: make(map[string]Handler)}
	registerPrivilegedHandlers(registry, services, containers, processes, ports, firewalls)
	registry.registerLocalHandlers()
	return registry
}

func NewPrivilegedRegistry(services *systemd.Manager, containers *dockerManager.Manager, processes *processManager.Manager, ports *portManager.Manager, firewalls *firewallManager.Manager) *Registry {
	registry := &Registry{handlers: make(map[string]Handler)}
	registerPrivilegedHandlers(registry, services, containers, processes, ports, firewalls)
	return registry
}

func NewAgentRegistry(privileged PrivilegedExecutor) *Registry {
	registry := &Registry{handlers: make(map[string]Handler)}
	for _, operation := range privilege.Operations() {
		operation := operation
		registry.Register(operation, func(ctx context.Context, payload json.RawMessage) (any, error) {
			if privileged == nil {
				return nil, errors.New("privileged helper client is unavailable")
			}
			result, err := privileged.Execute(ctx, operation, payload)
			if err != nil {
				return nil, err
			}
			return json.RawMessage(result), nil
		})
	}
	registry.registerLocalHandlers()
	return registry
}

func registerPrivilegedHandlers(registry *Registry, services *systemd.Manager, containers *dockerManager.Manager, processes *processManager.Manager, ports *portManager.Manager, firewalls *firewallManager.Manager) {
	registry.registerSystemd(services)
	registry.registerDocker(containers)
	registry.Register("system.process.list", func(ctx context.Context, _ json.RawMessage) (any, error) {
		return processes.List(ctx)
	})
	registry.Register("system.port.list", func(ctx context.Context, _ json.RawMessage) (any, error) {
		return ports.List(ctx)
	})
	registry.Register("system.firewall.list", func(ctx context.Context, _ json.RawMessage) (any, error) {
		return firewalls.List(ctx)
	})
	registry.Register("server.logs.collect", func(ctx context.Context, _ json.RawMessage) (any, error) {
		entries := make([]telemetry.Entry, 0, 100)
		if services != nil {
			lines, err := services.Journal(ctx)
			if err != nil {
				entries = append(entries, telemetry.Entry{Timestamp: time.Now().UTC(), Level: "WARN",
					Source: "systemd", Message: "Could not read Agent service journal"})
			} else {
				for _, line := range lines {
					entries = append(entries, telemetry.Entry{Timestamp: time.Now().UTC(), Level: "INFO", Source: "systemd", Message: line})
				}
			}
		}
		if containers != nil {
			containerEntries, err := containers.CollectManagedLogs(ctx)
			if err != nil {
				containerEntries = []telemetry.Entry{{Timestamp: time.Now().UTC(), Level: "WARN",
					Source: "docker", Message: "Could not read managed container logs"}}
			}
			remaining := 100 - len(entries)
			if len(containerEntries) > remaining {
				containerEntries = containerEntries[:remaining]
			}
			entries = append(entries, containerEntries...)
		}
		return map[string]any{"entries": entries}, nil
	})
	caddy := caddyManager.NewManager()
	registry.Register("caddy.domain.apply", func(ctx context.Context, payload json.RawMessage) (any, error) {
		var input struct {
			RouteID      string `json:"route_id"`
			Domain       string `json:"domain"`
			HostPort     uint16 `json:"host_port"`
			DeploymentID string `json:"deployment_id"`
		}
		if err := decodePayload(payload, &input); err != nil {
			return nil, err
		}
		if err := containers.ValidateLoopbackDeploymentPort(ctx, input.DeploymentID, input.HostPort); err != nil {
			return nil, err
		}
		if err := caddy.Apply(ctx, input.RouteID, input.Domain, input.HostPort); err != nil {
			return nil, err
		}
		return map[string]string{"route_id": input.RouteID, "status": "active"}, nil
	})
	registry.Register("caddy.domain.remove", func(ctx context.Context, payload json.RawMessage) (any, error) {
		var input struct {
			RouteID string `json:"route_id"`
		}
		if err := decodePayload(payload, &input); err != nil {
			return nil, err
		}
		if err := caddy.Remove(ctx, input.RouteID); err != nil {
			return nil, err
		}
		return map[string]string{"route_id": input.RouteID, "status": "removed"}, nil
	})
}

func (r *Registry) registerLocalHandlers() {
	r.Register("server.inventory", func(context.Context, json.RawMessage) (any, error) {
		return map[string]string{"status": "inventory_received"}, nil
	})
}

func (r *Registry) Register(name string, handler Handler) {
	if name == "" || handler == nil {
		return
	}
	r.handlers[name] = handler
}

func (r *Registry) Execute(ctx context.Context, job Job) (json.RawMessage, error) {
	handler, ok := r.handlers[job.Type]
	if !ok {
		return nil, errors.New("unsupported job type")
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	result, err := handler(ctx, job.Payload)
	if err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		return nil, fmt.Errorf("encode job result: %w", err)
	}
	if len(encoded) > 256*1024 {
		return nil, errors.New("job result exceeds 256 KiB limit")
	}
	return encoded, nil
}

func (r *Registry) registerSystemd(manager *systemd.Manager) {
	r.Register("system.service.list", func(ctx context.Context, _ json.RawMessage) (any, error) {
		return manager.List(ctx)
	})
	r.Register("system.service.status", func(ctx context.Context, payload json.RawMessage) (any, error) {
		var input struct {
			Service string `json:"service"`
		}
		if err := decodePayload(payload, &input); err != nil {
			return nil, err
		}
		return manager.Status(ctx, input.Service)
	})
	r.Register("system.service.logs", func(ctx context.Context, payload json.RawMessage) (any, error) {
		var input struct {
			Service string `json:"service"`
		}
		if err := decodePayload(payload, &input); err != nil {
			return nil, err
		}
		logs, err := manager.ServiceLogs(ctx, input.Service)
		if err != nil {
			return nil, err
		}
		return map[string]string{"service": input.Service, "logs": logs}, nil
	})
	for _, action := range []string{"start", "stop", "restart", "enable", "disable"} {
		action := action
		r.Register("system.service."+action, func(ctx context.Context, payload json.RawMessage) (any, error) {
			var input struct {
				Service string `json:"service"`
			}
			if err := decodePayload(payload, &input); err != nil {
				return nil, err
			}
			return manager.Action(ctx, input.Service, action)
		})
	}
}

func (r *Registry) registerDocker(manager *dockerManager.Manager) {
	r.Register("docker.image.deploy", func(ctx context.Context, payload json.RawMessage) (any, error) {
		var input dockerManager.ImageDeploymentRequest
		if err := decodePayload(payload, &input); err != nil {
			return nil, err
		}
		result, err := manager.DeployImage(ctx, input)
		if err != nil {
			return nil, dockerManager.RedactDeploymentError(err, input.EnvironmentVariables)
		}
		return result, nil
	})
	r.Register("docker.compose.deploy", func(ctx context.Context, payload json.RawMessage) (any, error) {
		var input dockerManager.ComposeDeploymentRequest
		if err := decodePayload(payload, &input); err != nil {
			return nil, err
		}
		result, err := manager.DeployCompose(ctx, input)
		if err != nil {
			return nil, dockerManager.RedactDeploymentError(err, input.EnvironmentVariables)
		}
		return result, nil
	})
	r.Register("docker.container.list", func(ctx context.Context, _ json.RawMessage) (any, error) {
		return manager.List(ctx)
	})
	r.Register("docker.image.list", func(ctx context.Context, _ json.RawMessage) (any, error) {
		return manager.Images(ctx)
	})
	r.Register("docker.container.inspect", func(ctx context.Context, payload json.RawMessage) (any, error) {
		var input struct {
			ContainerID string `json:"container_id"`
		}
		if err := decodePayload(payload, &input); err != nil {
			return nil, err
		}
		detail, err := manager.Inspect(ctx, input.ContainerID)
		if err != nil {
			return nil, err
		}
		name := strings.TrimPrefix(detail.Name, "/")
		state := ""
		if detail.State != nil {
			state = detail.State.Status
		}
		image := ""
		if detail.Config != nil {
			image = detail.Config.Image
		}
		return map[string]string{"id": detail.ID, "name": name, "image": image, "state": state}, nil
	})
	r.Register("docker.container.logs", func(ctx context.Context, payload json.RawMessage) (any, error) {
		var input struct {
			ContainerID string `json:"container_id"`
		}
		if err := decodePayload(payload, &input); err != nil {
			return nil, err
		}
		logs, err := manager.Logs(ctx, input.ContainerID)
		if err != nil {
			return nil, err
		}
		return map[string]string{"container_id": input.ContainerID, "logs": logs}, nil
	})
	for _, action := range []string{"start", "stop", "restart"} {
		action := action
		r.Register("docker.container."+action, func(ctx context.Context, payload json.RawMessage) (any, error) {
			var input struct {
				ContainerID string `json:"container_id"`
			}
			if err := decodePayload(payload, &input); err != nil {
				return nil, err
			}
			if err := manager.Action(ctx, input.ContainerID, action); err != nil {
				return nil, err
			}
			return map[string]string{"container_id": input.ContainerID, "action": action}, nil
		})
	}
}

func decodePayload(payload json.RawMessage, destination any) error {
	if len(payload) == 0 || string(payload) == "null" {
		return errors.New("job payload is required")
	}
	decoder := json.NewDecoder(strings.NewReader(string(payload)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return fmt.Errorf("invalid job payload: %w", err)
	}
	return nil
}
