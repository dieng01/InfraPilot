package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/infrapilot/infrapilot/agent/collector"
	"github.com/infrapilot/infrapilot/agent/config"
	dockerManager "github.com/infrapilot/infrapilot/agent/docker"
	"github.com/infrapilot/infrapilot/agent/executor"
	firewallManager "github.com/infrapilot/infrapilot/agent/firewall"
	portManager "github.com/infrapilot/infrapilot/agent/ports"
	"github.com/infrapilot/infrapilot/agent/privilege"
	processManager "github.com/infrapilot/infrapilot/agent/process"
	"github.com/infrapilot/infrapilot/agent/runner"
	"github.com/infrapilot/infrapilot/agent/systemd"
	"github.com/infrapilot/infrapilot/agent/telemetry"
	"github.com/infrapilot/infrapilot/agent/transport"
)

var version = "dev"

func main() {
	configPath := flag.String("config", "/etc/infrapilot/agent.yaml", "path to the agent YAML configuration")
	registerOnly := flag.Bool("register-only", false, "register this Agent identity and exit")
	privilegedHelper := flag.Bool("privileged-helper", false, "run the systemd-activated privileged helper")
	flag.Parse()

	logBuffer := telemetry.NewBuffer()
	logger := slog.New(telemetry.NewHandler(slog.NewJSONHandler(os.Stdout, nil), logBuffer))
	slog.SetDefault(logger)
	if *privilegedHelper {
		if err := runPrivilegedHelper(); err != nil {
			log.Fatalf("privileged helper stopped: %v", err)
		}
		return
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatalf("load configuration: %v", err)
	}
	inventory, err := collector.CollectInventory(context.Background(), version)
	if err != nil {
		log.Fatalf("collect host inventory: %v", err)
	}
	api, err := transport.New(context.Background(), cfg, inventory)
	if err != nil {
		log.Fatalf("connect agent to control plane: %v", err)
	}
	if *registerOnly {
		logger.Info("InfraPilot Agent registration complete", "server_id", api.ServerID(), "version", version)
		return
	}
	registry := executor.NewAgentRegistry(privilege.NewClient(""))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	logger.Info("InfraPilot Agent started", "server_id", api.ServerID(), "version", version)
	if err := runner.New(cfg, inventory, api, registry, logger, logBuffer).Run(ctx); err != nil {
		log.Fatalf("agent stopped: %v", err)
	}
}

func runPrivilegedHelper() error {
	if os.Geteuid() != 0 {
		return errors.New("privileged helper must run as root")
	}
	listener, err := privilege.SystemdListener()
	if err != nil {
		return err
	}
	docker, err := dockerManager.NewManager()
	if err != nil {
		_ = listener.Close()
		return fmt.Errorf("initialize Docker manager: %w", err)
	}
	defer docker.Close()
	registry := executor.NewPrivilegedRegistry(systemd.NewManager(nil), docker, processManager.NewManager(), portManager.NewManager(), firewallManager.NewManager(nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return privilege.Serve(ctx, listener, func(ctx context.Context, operation string, payload json.RawMessage) (json.RawMessage, error) {
		return registry.Execute(ctx, executor.Job{Type: operation, Payload: payload})
	})
}
