package systemd

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/infrapilot/infrapilot/internal/logredact"
)

var validUnit = regexp.MustCompile(`^[a-zA-Z0-9_.@:-]+\.service$`)

type CommandRunner interface {
	Run(context.Context, string, ...string) ([]byte, error)
}

type execRunner struct{}

func (execRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	command := exec.CommandContext(ctx, name, args...)
	return command.CombinedOutput()
}

type Service struct {
	Name        string `json:"name"`
	ActiveState string `json:"active_state"`
	SubState    string `json:"sub_state"`
	Enabled     string `json:"enabled"`
}

type Manager struct {
	runner CommandRunner
}

func NewManager(runner CommandRunner) *Manager {
	if runner == nil {
		runner = execRunner{}
	}
	return &Manager{runner: runner}
}

func (m *Manager) List(ctx context.Context) ([]Service, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	output, err := m.runner.Run(ctx, "systemctl", "list-units", "--type=service", "--all", "--no-legend", "--no-pager")
	if err != nil {
		return nil, fmt.Errorf("list systemd services: %s: %w", strings.TrimSpace(string(output)), err)
	}
	services := make([]Service, 0)
	for _, line := range strings.Split(string(output), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 || !validUnit.MatchString(fields[0]) {
			continue
		}
		services = append(services, Service{Name: fields[0], ActiveState: fields[2], SubState: fields[3]})
	}
	return services, nil
}

func (m *Manager) Journal(ctx context.Context) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	output, err := m.runner.Run(ctx, "journalctl", "--unit=infrapilot-agent.service",
		"--since=-1 minute", "--lines=50", "--no-pager", "--output=short-iso")
	if err != nil {
		return nil, fmt.Errorf("read InfraPilot Agent journal: %s: %w", strings.TrimSpace(string(output)), err)
	}
	if len(output) > 64*1024 {
		output = output[len(output)-64*1024:]
	}
	lines := strings.Split(strings.TrimSpace(string(output)), "\n")
	if len(lines) > 50 {
		lines = lines[len(lines)-50:]
	}
	result := make([]string, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line != "" {
			if len(line) > 4*1024 {
				line = line[:4*1024]
			}
			result = append(result, line)
		}
	}
	return result, nil
}

func (m *Manager) ServiceLogs(ctx context.Context, unit string) (string, error) {
	if !validUnit.MatchString(unit) {
		return "", errors.New("invalid systemd service unit")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	output, err := m.runner.Run(ctx, "journalctl", "--unit="+unit,
		"--since=-1 hour", "--lines=200", "--no-pager", "--output=short-iso")
	if err != nil {
		return "", fmt.Errorf("read systemd service journal: %s: %w", strings.TrimSpace(string(output)), err)
	}
	if len(output) > 64*1024 {
		output = output[len(output)-64*1024:]
	}
	lines := strings.Split(strings.TrimSpace(string(output)), "\n")
	if len(lines) > 200 {
		lines = lines[len(lines)-200:]
	}
	result := make([]string, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if len(line) > 4*1024 {
			line = line[:4*1024]
		}
		result = append(result, logredact.String(line))
	}
	return strings.Join(result, "\n"), nil
}

func (m *Manager) Status(ctx context.Context, unit string) (Service, error) {
	if !validUnit.MatchString(unit) {
		return Service{}, errors.New("invalid systemd service unit")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	output, err := m.runner.Run(ctx, "systemctl", "show", "--property=ActiveState", "--property=SubState", "--property=UnitFileState", "--value", "--", unit)
	if err != nil {
		return Service{}, fmt.Errorf("read systemd service status: %s: %w", strings.TrimSpace(string(output)), err)
	}
	fields := strings.Split(strings.TrimSpace(string(output)), "\n")
	if len(fields) != 3 {
		return Service{}, errors.New("systemd returned an invalid service status")
	}
	return Service{Name: unit, ActiveState: fields[0], SubState: fields[1], Enabled: fields[2]}, nil
}

func (m *Manager) Action(ctx context.Context, unit, action string) (Service, error) {
	if !validUnit.MatchString(unit) {
		return Service{}, errors.New("invalid systemd service unit")
	}
	switch action {
	case "start", "stop", "restart", "enable", "disable":
	default:
		return Service{}, errors.New("unsupported systemd service action")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	output, err := m.runner.Run(ctx, "systemctl", action, "--", unit)
	if err != nil {
		return Service{}, fmt.Errorf("systemd %s failed: %s: %w", action, strings.TrimSpace(string(output)), err)
	}
	return m.Status(ctx, unit)
}
