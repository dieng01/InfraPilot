package docker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/distribution/reference"
	"github.com/docker/docker/api/types"
	containertypes "github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/filters"
	imagetypes "github.com/docker/docker/api/types/image"
	"github.com/docker/go-connections/nat"
	"github.com/google/uuid"
)

const (
	managedLabel     = "com.infrapilot.managed"
	deploymentLabel  = "com.infrapilot.deployment_id"
	environmentLabel = "com.infrapilot.environment_id"
	applicationLabel = "com.infrapilot.application_id"
)

type ImageDeploymentRequest struct {
	DeploymentID         string            `json:"deployment_id"`
	ApplicationID        string            `json:"application_id"`
	EnvironmentID        string            `json:"environment_id"`
	Image                string            `json:"image"`
	ContainerPort        int               `json:"container_port"`
	HostPort             int               `json:"host_port"`
	RollbackContainerID  string            `json:"rollback_container_id"`
	EnvironmentVariables map[string]string `json:"environment_variables"`
}

type ImageDeploymentResult struct {
	ContainerID        string   `json:"container_id"`
	ContainerName      string   `json:"container_name"`
	Image              string   `json:"image"`
	State              string   `json:"state"`
	HealthStatus       string   `json:"health_status"`
	PreviousContainers []string `json:"previous_containers"`
}

type previousContainer struct {
	id    string
	state string
}

func validateImageDeployment(input ImageDeploymentRequest) (ImageDeploymentRequest, error) {
	if _, err := uuid.Parse(input.DeploymentID); err != nil {
		return ImageDeploymentRequest{}, errors.New("invalid deployment ID")
	}
	if _, err := uuid.Parse(input.ApplicationID); err != nil {
		return ImageDeploymentRequest{}, errors.New("invalid application ID")
	}
	if _, err := uuid.Parse(input.EnvironmentID); err != nil {
		return ImageDeploymentRequest{}, errors.New("invalid environment ID")
	}
	if input.ContainerPort < 1 || input.ContainerPort > 65535 ||
		input.HostPort < 0 || input.HostPort > 65535 {
		return ImageDeploymentRequest{}, errors.New("container port must be 1 to 65535 and host port must be 0 to 65535")
	}
	if input.RollbackContainerID != "" && !validContainerID.MatchString(input.RollbackContainerID) {
		return ImageDeploymentRequest{}, errors.New("invalid rollback container ID")
	}
	if len(input.EnvironmentVariables) > 128 {
		return ImageDeploymentRequest{}, errors.New("deployment has more than 128 environment variables")
	}
	totalEnvironmentSize := 0
	for name, value := range input.EnvironmentVariables {
		if !validEnvironmentVariableName.MatchString(name) || len(value) > 16*1024 || strings.IndexByte(value, 0) >= 0 {
			return ImageDeploymentRequest{}, errors.New("invalid deployment environment variable")
		}
		totalEnvironmentSize += len(value)
	}
	if totalEnvironmentSize > 32*1024 {
		return ImageDeploymentRequest{}, errors.New("deployment environment variable values exceed 32 KiB")
	}
	if len(input.Image) == 0 || len(input.Image) > 512 || strings.TrimSpace(input.Image) != input.Image {
		return ImageDeploymentRequest{}, errors.New("image reference must contain 1 to 512 characters")
	}
	named, err := reference.ParseNormalizedNamed(input.Image)
	if err != nil {
		return ImageDeploymentRequest{}, fmt.Errorf("invalid Docker image reference: %w", err)
	}
	domain := reference.Domain(named)
	if domain != "docker.io" {
		return ImageDeploymentRequest{}, errors.New("MVP deployment only supports public Docker Hub images")
	}
	input.Image = reference.TagNameOnly(named).String()
	return input, nil
}

func deploymentContainerName(deploymentID string) string {
	return "infrapilot-" + strings.ReplaceAll(deploymentID, "-", "")
}

func (m *Manager) DeployImage(ctx context.Context, request ImageDeploymentRequest) (ImageDeploymentResult, error) {
	request, err := validateImageDeployment(request)
	if err != nil {
		return ImageDeploymentResult{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()

	name := deploymentContainerName(request.DeploymentID)
	containers, err := m.managedEnvironmentContainers(ctx, request.EnvironmentID)
	if err != nil {
		return ImageDeploymentResult{}, err
	}
	var candidateID string
	previous := make([]previousContainer, 0, len(containers))
	for _, item := range containers {
		if item.Labels[deploymentLabel] == request.DeploymentID {
			candidateID = item.ID
			continue
		}
		previous = append(previous, previousContainer{id: item.ID, state: item.State})
	}
	rollbackTarget := make([]previousContainer, 0, 1)
	for _, item := range previous {
		if item.id == request.RollbackContainerID {
			rollbackTarget = append(rollbackTarget, item)
			break
		}
	}

	if candidateID != "" {
		detail, err := m.client.ContainerInspect(ctx, candidateID)
		if err != nil {
			return ImageDeploymentResult{}, m.restorePreviousContainers(ctx, rollbackTarget, fmt.Errorf("inspect existing deployment container: %w", err))
		}
		if detail.Config == nil || detail.Config.Image != request.Image {
			return ImageDeploymentResult{}, m.restorePreviousContainers(ctx, rollbackTarget, errors.New("existing deployment container image does not match request"))
		}
		if ready, health := containerReady(detail); ready {
			stopped, err := m.stopPreviousContainers(ctx, previous)
			if err != nil {
				return ImageDeploymentResult{}, m.rollbackDeployment(ctx, candidateID, includeContainers(stopped, rollbackTarget), err)
			}
			return imageDeploymentResult(detail.ID, name, request.Image, health, previous), nil
		}
		if err := m.client.ContainerRemove(ctx, candidateID, containertypes.RemoveOptions{Force: true}); err != nil {
			return ImageDeploymentResult{}, m.restorePreviousContainers(ctx, rollbackTarget, fmt.Errorf("remove incomplete deployment container: %w", err))
		}
	}

	if err := m.pullImage(ctx, request.Image); err != nil {
		return ImageDeploymentResult{}, m.restorePreviousContainers(ctx, rollbackTarget, err)
	}
	stopped, err := m.stopPreviousContainers(ctx, previous)
	if err != nil {
		return ImageDeploymentResult{}, m.restorePreviousContainers(ctx, includeContainers(stopped, rollbackTarget), err)
	}
	restoreTargets := includeContainers(stopped, rollbackTarget)

	port, err := nat.NewPort("tcp", strconv.Itoa(request.ContainerPort))
	if err != nil {
		return ImageDeploymentResult{}, m.restorePreviousContainers(ctx, restoreTargets, fmt.Errorf("create container port: %w", err))
	}
	exposedPorts := nat.PortSet{port: struct{}{}}
	portBindings := nat.PortMap{}
	if request.HostPort > 0 {
		portBindings[port] = []nat.PortBinding{{
			HostIP: "127.0.0.1", HostPort: strconv.Itoa(request.HostPort),
		}}
	}
	labels := map[string]string{
		managedLabel:     "true",
		deploymentLabel:  request.DeploymentID,
		environmentLabel: request.EnvironmentID,
		applicationLabel: request.ApplicationID,
	}
	environment := make([]string, 0, len(request.EnvironmentVariables))
	for name, value := range request.EnvironmentVariables {
		environment = append(environment, name+"="+value)
	}
	sort.Strings(environment)
	response, err := m.client.ContainerCreate(ctx,
		&containertypes.Config{Image: request.Image, Labels: labels, ExposedPorts: exposedPorts, Env: environment},
		&containertypes.HostConfig{
			PortBindings:  portBindings,
			CapDrop:       []string{"ALL"},
			SecurityOpt:   []string{"no-new-privileges:true"},
			RestartPolicy: containertypes.RestartPolicy{Name: "unless-stopped"},
		},
		nil, nil, name)
	if err != nil {
		return ImageDeploymentResult{}, m.restorePreviousContainers(ctx, restoreTargets, fmt.Errorf("create deployment container: %w", err))
	}

	if err := m.client.ContainerStart(ctx, response.ID, containertypes.StartOptions{}); err != nil {
		cause := fmt.Errorf("start deployment container: %w", err)
		return ImageDeploymentResult{}, m.rollbackDeployment(ctx, response.ID, restoreTargets, cause)
	}
	health, err := m.waitForContainer(ctx, response.ID)
	if err != nil {
		return ImageDeploymentResult{}, m.rollbackDeployment(ctx, response.ID, restoreTargets, err)
	}
	detail, err := m.client.ContainerInspect(ctx, response.ID)
	if err != nil {
		return ImageDeploymentResult{}, m.rollbackDeployment(ctx, response.ID, restoreTargets, fmt.Errorf("inspect running deployment container: %w", err))
	}
	return imageDeploymentResult(detail.ID, name, request.Image, health, previous), nil
}

var validEnvironmentVariableName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

func RedactDeploymentError(err error, values map[string]string) error {
	if err == nil {
		return nil
	}
	message := err.Error()
	for _, value := range values {
		if value != "" {
			message = strings.ReplaceAll(message, value, "[REDACTED]")
		}
	}
	return errors.New(message)
}

func (m *Manager) managedEnvironmentContainers(ctx context.Context, environmentID string) ([]types.Container, error) {
	query := filters.NewArgs(
		filters.Arg("label", managedLabel+"=true"),
		filters.Arg("label", environmentLabel+"="+environmentID),
	)
	containers, err := m.client.ContainerList(ctx, containertypes.ListOptions{All: true, Filters: query})
	if err != nil {
		return nil, fmt.Errorf("list InfraPilot deployment containers: %w", err)
	}
	return containers, nil
}

func (m *Manager) pullImage(ctx context.Context, image string) error {
	stream, err := m.client.ImagePull(ctx, image, imagetypes.PullOptions{})
	if err != nil {
		return fmt.Errorf("pull Docker Hub image %q: %w", image, err)
	}
	defer stream.Close()
	decoder := json.NewDecoder(stream)
	for {
		var event struct {
			Error string `json:"error"`
		}
		if err := decoder.Decode(&event); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return fmt.Errorf("read image pull progress: %w", err)
		}
		if event.Error != "" {
			detail := strings.TrimSpace(event.Error)
			if len(detail) > 512 {
				detail = detail[:512]
			}
			return fmt.Errorf("pull Docker Hub image %q: %s", image, detail)
		}
	}
}

func (m *Manager) waitForContainer(ctx context.Context, id string) (string, error) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		detail, err := m.client.ContainerInspect(ctx, id)
		if err != nil {
			return "", fmt.Errorf("inspect deployment container health: %w", err)
		}
		if detail.State != nil {
			if ready, health := containerReady(detail); ready {
				return health, nil
			}
			if detail.State.Status == "exited" || detail.State.Status == "dead" {
				return "", fmt.Errorf("deployment container entered %s state", detail.State.Status)
			}
			if detail.State.Health != nil && detail.State.Health.Status == "unhealthy" {
				return "", errors.New("deployment container health check reported unhealthy")
			}
		}
		select {
		case <-ctx.Done():
			return "", fmt.Errorf("deployment container did not become ready: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

func containerReady(detail types.ContainerJSON) (bool, string) {
	if detail.State == nil || detail.State.Status != "running" {
		return false, ""
	}
	if detail.State.Health != nil {
		return detail.State.Health.Status == "healthy", detail.State.Health.Status
	}
	return true, "running_unchecked"
}

func (m *Manager) rollbackDeployment(ctx context.Context, candidateID string, stopped []previousContainer, cause error) error {
	if err := m.client.ContainerRemove(ctx, candidateID, containertypes.RemoveOptions{Force: true}); err != nil {
		cause = errors.Join(cause, fmt.Errorf("remove failed deployment container: %w", err))
	}
	return m.restorePreviousContainers(ctx, stopped, cause)
}

func (m *Manager) restorePreviousContainers(ctx context.Context, stopped []previousContainer, cause error) error {
	for _, item := range stopped {
		detail, err := m.client.ContainerInspect(ctx, item.id)
		if err != nil {
			cause = errors.Join(cause, fmt.Errorf("inspect previous deployment container %s during rollback: %w", item.id, err))
			continue
		}
		if detail.State != nil && detail.State.Status == "running" {
			continue
		}
		if err := m.client.ContainerStart(ctx, item.id, containertypes.StartOptions{}); err != nil {
			cause = errors.Join(cause, fmt.Errorf("restart previous deployment container %s: %w", item.id, err))
		}
	}
	return cause
}

func includeContainers(containers, included []previousContainer) []previousContainer {
	result := append([]previousContainer(nil), containers...)
	for _, candidate := range included {
		found := false
		for _, item := range result {
			if item.id == candidate.id {
				found = true
				break
			}
		}
		if !found {
			result = append(result, candidate)
		}
	}
	return result
}

func (m *Manager) stopPreviousContainers(ctx context.Context, previous []previousContainer) ([]previousContainer, error) {
	stopped := make([]previousContainer, 0, len(previous))
	for _, item := range previous {
		if item.state != "running" {
			continue
		}
		timeout := 15
		if err := m.client.ContainerStop(ctx, item.id, containertypes.StopOptions{Timeout: &timeout}); err != nil {
			return stopped, fmt.Errorf("stop previous deployment container %s: %w", item.id, err)
		}
		stopped = append(stopped, item)
	}
	return stopped, nil
}

func imageDeploymentResult(id, name, image, health string, previous []previousContainer) ImageDeploymentResult {
	previousIDs := make([]string, 0, len(previous))
	for _, item := range previous {
		previousIDs = append(previousIDs, item.id)
	}
	return ImageDeploymentResult{
		ContainerID: id, ContainerName: name, Image: image, State: "running",
		HealthStatus: health, PreviousContainers: previousIDs,
	}
}
