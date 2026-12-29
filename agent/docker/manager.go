package docker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/docker/docker/api/types"
	containertypes "github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/filters"
	imagetypes "github.com/docker/docker/api/types/image"
	"github.com/docker/docker/client"
	"github.com/docker/docker/pkg/stdcopy"
	"github.com/google/uuid"
	"github.com/infrapilot/infrapilot/agent/telemetry"
)

var validContainerID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)

type Container struct {
	ID     string   `json:"id"`
	Names  []string `json:"names"`
	Image  string   `json:"image"`
	State  string   `json:"state"`
	Status string   `json:"status"`
}

type Image struct {
	ID       string   `json:"id"`
	RepoTags []string `json:"repo_tags"`
	Size     int64    `json:"size"`
	Created  int64    `json:"created"`
}

type Manager struct {
	client *client.Client
}

func NewManager() (*Manager, error) {
	dockerClient, err := client.NewClientWithOpts(client.FromEnv, client.WithAPIVersionNegotiation())
	if err != nil {
		return nil, fmt.Errorf("create Docker client: %w", err)
	}
	return &Manager{client: dockerClient}, nil
}

func (m *Manager) Close() error {
	return m.client.Close()
}

func (m *Manager) List(ctx context.Context) ([]Container, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	items, err := m.client.ContainerList(ctx, containertypes.ListOptions{All: true})
	if err != nil {
		return nil, fmt.Errorf("list Docker containers: %w", err)
	}
	result := make([]Container, 0, len(items))
	for _, item := range items {
		result = append(result, Container{
			ID:     item.ID,
			Names:  item.Names,
			Image:  item.Image,
			State:  item.State,
			Status: item.Status,
		})
	}
	return result, nil
}

func (m *Manager) Inspect(ctx context.Context, id string) (types.ContainerJSON, error) {
	if !validContainerID.MatchString(id) {
		return types.ContainerJSON{}, errors.New("invalid Docker container identifier")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	detail, err := m.client.ContainerInspect(ctx, id)
	if err != nil {
		return types.ContainerJSON{}, fmt.Errorf("inspect Docker container: %w", err)
	}
	return detail, nil
}

func (m *Manager) ValidateLoopbackDeploymentPort(ctx context.Context, deploymentID string, hostPort uint16) error {
	if _, err := uuid.Parse(deploymentID); err != nil || hostPort == 0 {
		return errors.New("invalid managed deployment port request")
	}
	query := filters.NewArgs(
		filters.Arg("label", managedLabel+"=true"),
		filters.Arg("label", deploymentLabel+"="+deploymentID),
	)
	containers, err := m.client.ContainerList(ctx, containertypes.ListOptions{All: true, Filters: query})
	if err != nil {
		return fmt.Errorf("verify managed deployment port: %w", err)
	}
	if len(containers) != 1 {
		return errors.New("deployment must have exactly one managed image container")
	}
	detail, err := m.client.ContainerInspect(ctx, containers[0].ID)
	if err != nil {
		return fmt.Errorf("inspect managed deployment port: %w", err)
	}
	if detail.Config == nil || detail.Config.Labels[managedLabel] != "true" ||
		detail.Config.Labels[deploymentLabel] != deploymentID ||
		detail.Config.Labels["com.infrapilot.compose_service"] != "" ||
		detail.State == nil || !detail.State.Running || detail.HostConfig == nil {
		return errors.New("deployment container is not an active managed image")
	}
	for _, bindings := range detail.HostConfig.PortBindings {
		for _, binding := range bindings {
			if binding.HostIP == "127.0.0.1" && binding.HostPort == strconv.Itoa(int(hostPort)) {
				return nil
			}
		}
	}
	return errors.New("host port is not published by the deployment container on loopback")
}

func (m *Manager) Images(ctx context.Context) ([]Image, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	items, err := m.client.ImageList(ctx, imagetypes.ListOptions{All: true})
	if err != nil {
		return nil, fmt.Errorf("list Docker images: %w", err)
	}
	result := make([]Image, 0, len(items))
	for _, item := range items {
		result = append(result, Image{ID: item.ID, RepoTags: item.RepoTags, Size: item.Size, Created: item.Created})
	}
	return result, nil
}

func (m *Manager) Logs(ctx context.Context, id string) (string, error) {
	if !validContainerID.MatchString(id) {
		return "", errors.New("invalid Docker container identifier")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	stream, err := m.client.ContainerLogs(ctx, id, containertypes.LogsOptions{
		ShowStdout: true,
		ShowStderr: true,
		Timestamps: true,
		Tail:       "200",
	})
	if err != nil {
		return "", fmt.Errorf("read Docker container logs: %w", err)
	}
	defer stream.Close()
	output := &boundedBuffer{limit: 64 * 1024}
	if _, err := stdcopy.StdCopy(output, output, stream); err != nil {
		if errors.Is(err, errOutputLimit) {
			return "", errOutputLimit
		}
		return "", fmt.Errorf("decode Docker container logs: %w", err)
	}
	return output.String(), nil
}

func (m *Manager) CollectManagedLogs(ctx context.Context) ([]telemetry.Entry, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	query := filters.NewArgs(filters.Arg("label", managedLabel+"=true"))
	containers, err := m.client.ContainerList(ctx, containertypes.ListOptions{All: true, Filters: query})
	if err != nil {
		return nil, fmt.Errorf("list managed Docker containers for logs: %w", err)
	}
	sort.Slice(containers, func(i, j int) bool { return containers[i].ID < containers[j].ID })
	if len(containers) > 5 {
		containers = containers[:5]
	}
	entries := make([]telemetry.Entry, 0, 50)
	for _, container := range containers {
		if ctx.Err() != nil {
			return entries, ctx.Err()
		}
		stream, err := m.client.ContainerLogs(ctx, container.ID, containertypes.LogsOptions{
			ShowStdout: true, ShowStderr: true, Timestamps: true, Tail: "10",
		})
		if err != nil {
			continue
		}
		output := &boundedBuffer{limit: 24 * 1024}
		_, copyErr := stdcopy.StdCopy(output, output, stream)
		_ = stream.Close()
		if copyErr != nil && !errors.Is(copyErr, errOutputLimit) {
			continue
		}
		for _, line := range strings.Split(output.String(), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			stamp := time.Now().UTC()
			if split := strings.IndexByte(line, ' '); split > 0 {
				if parsed, parseErr := time.Parse(time.RFC3339Nano, line[:split]); parseErr == nil {
					stamp = parsed.UTC()
					line = strings.TrimSpace(line[split+1:])
				}
			}
			maximumMessage := telemetry.MaxLogMessageBytes - 32
			if len(line) > maximumMessage {
				line = line[:maximumMessage]
			}
			entries = append(entries, telemetry.Entry{
				Timestamp: stamp, Level: "INFO", Source: "docker", ContainerID: container.ID,
				Message: "[" + container.ID[:minInt(len(container.ID), 12)] + "] " + line,
			})
			if len(entries) >= 50 {
				return entries, nil
			}
		}
	}
	return entries, nil
}

func (m *Manager) Action(ctx context.Context, id, action string) error {
	if !validContainerID.MatchString(id) {
		return errors.New("invalid Docker container identifier")
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	switch strings.ToLower(action) {
	case "start":
		return wrapDockerError("start", m.client.ContainerStart(ctx, id, containertypes.StartOptions{}))
	case "stop":
		timeout := 15
		return wrapDockerError("stop", m.client.ContainerStop(ctx, id, containertypes.StopOptions{Timeout: &timeout}))
	case "restart":
		timeout := 15
		return wrapDockerError("restart", m.client.ContainerRestart(ctx, id, containertypes.StopOptions{Timeout: &timeout}))
	default:
		return errors.New("unsupported Docker container action")
	}
}

func minInt(left, right int) int {
	if left < right {
		return left
	}
	return right
}

func wrapDockerError(action string, err error) error {
	if err != nil {
		return fmt.Errorf("%s Docker container: %w", action, err)
	}
	return nil
}

var errOutputLimit = errors.New("Docker log output exceeds 64 KiB limit")

type boundedBuffer struct {
	bytes.Buffer
	limit int
}

func (b *boundedBuffer) Write(value []byte) (int, error) {
	remaining := b.limit - b.Len()
	if remaining <= 0 {
		return 0, errOutputLimit
	}
	if len(value) > remaining {
		written, _ := b.Buffer.Write(value[:remaining])
		return written, errOutputLimit
	}
	return b.Buffer.Write(value)
}
