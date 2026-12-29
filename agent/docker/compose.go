package docker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	containertypes "github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/filters"
	imagetypes "github.com/docker/docker/api/types/image"
	networktypes "github.com/docker/docker/api/types/network"
	"github.com/docker/go-connections/nat"
	"github.com/google/uuid"

	restrictedcompose "github.com/infrapilot/infrapilot/internal/compose"
)

const (
	maxComposeImageBytes = int64(1024 * 1024 * 1024)
	maxComposeTotalBytes = int64(2 * 1024 * 1024 * 1024)
	maxComposeDiskSize   = "1G"
)

type ComposeDeploymentRequest struct {
	DeploymentID         string                 `json:"deployment_id"`
	ApplicationID        string                 `json:"application_id"`
	EnvironmentID        string                 `json:"environment_id"`
	ComposeSpec          restrictedcompose.Spec `json:"compose_spec"`
	EnvironmentVariables map[string]string      `json:"environment_variables"`
}

type ComposeDeploymentResult struct {
	ContainerID     string   `json:"container_id"`
	ContainerIDs    []string `json:"container_ids"`
	State           string   `json:"state"`
	HealthStatus    string   `json:"health_status"`
	ServiceCount    int      `json:"service_count"`
	CleanupWarnings []string `json:"cleanup_warnings,omitempty"`
}

func validateComposeRequest(input ComposeDeploymentRequest) (ComposeDeploymentRequest, error) {
	if _, err := uuid.Parse(input.DeploymentID); err != nil {
		return ComposeDeploymentRequest{}, errors.New("invalid Compose deployment ID")
	}
	if _, err := uuid.Parse(input.ApplicationID); err != nil {
		return ComposeDeploymentRequest{}, errors.New("invalid Compose application ID")
	}
	if _, err := uuid.Parse(input.EnvironmentID); err != nil {
		return ComposeDeploymentRequest{}, errors.New("invalid Compose environment ID")
	}
	spec, err := restrictedcompose.ValidateSpec(input.ComposeSpec)
	if err != nil {
		return ComposeDeploymentRequest{}, err
	}
	if len(input.EnvironmentVariables) > 128 {
		return ComposeDeploymentRequest{}, errors.New("deployment has more than 128 environment variables")
	}
	total := 0
	for name, value := range input.EnvironmentVariables {
		if !validEnvironmentVariableName.MatchString(name) || len(value) > 16*1024 || strings.IndexByte(value, 0) >= 0 {
			return ComposeDeploymentRequest{}, errors.New("invalid deployment environment variable")
		}
		total += len(value)
	}
	if total > 32*1024 {
		return ComposeDeploymentRequest{}, errors.New("deployment environment variable values exceed 32 KiB")
	}
	input.ComposeSpec = spec
	return input, nil
}

func composeContainerName(deploymentID, service string) string {
	return deploymentContainerName(deploymentID) + "-" + service
}

func composeNetworkName(deploymentID string) string {
	return deploymentContainerName(deploymentID) + "-net"
}

func (m *Manager) DeployCompose(ctx context.Context, request ComposeDeploymentRequest) (ComposeDeploymentResult, error) {
	request, err := validateComposeRequest(request)
	if err != nil {
		return ComposeDeploymentResult{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()

	containers, err := m.managedEnvironmentContainers(ctx, request.EnvironmentID)
	if err != nil {
		return ComposeDeploymentResult{}, err
	}
	previous := make([]previousContainer, 0, len(containers))
	for _, item := range containers {
		if item.Labels[deploymentLabel] == request.DeploymentID {
			if err := m.client.ContainerRemove(ctx, item.ID, containertypes.RemoveOptions{Force: true}); err != nil {
				return ComposeDeploymentResult{}, fmt.Errorf("remove incomplete Compose retry container: %w", err)
			}
			continue
		}
		previous = append(previous, previousContainer{id: item.ID, state: item.State})
	}
	networkName := composeNetworkName(request.DeploymentID)
	_ = m.client.NetworkRemove(ctx, networkName)
	stopped, err := m.stopPreviousContainers(ctx, previous)
	if err != nil {
		return ComposeDeploymentResult{}, m.restorePreviousContainers(ctx, stopped, err)
	}
	if _, err := m.client.NetworkCreate(ctx, networkName, networktypes.CreateOptions{
		Driver:   "bridge",
		Internal: true,
		Labels: map[string]string{
			managedLabel: "true", deploymentLabel: request.DeploymentID,
			environmentLabel: request.EnvironmentID,
		},
	}); err != nil {
		return ComposeDeploymentResult{}, m.restorePreviousContainers(ctx, stopped, fmt.Errorf("create isolated Compose network: %w", err))
	}
	created := make([]string, 0, len(request.ComposeSpec.Services))
	fail := func(cause error) (ComposeDeploymentResult, error) {
		for _, id := range created {
			if err := m.client.ContainerRemove(ctx, id, containertypes.RemoveOptions{Force: true}); err != nil {
				cause = errors.Join(cause, fmt.Errorf("remove failed Compose container %s: %w", id, err))
			}
		}
		if err := m.client.NetworkRemove(ctx, networkName); err != nil {
			cause = errors.Join(cause, fmt.Errorf("remove failed Compose network: %w", err))
		}
		return ComposeDeploymentResult{}, m.restorePreviousContainers(ctx, stopped, cause)
	}

	var totalImageBytes int64
	healthStatus := "healthy"
	for _, service := range request.ComposeSpec.Services {
		if err := m.pullComposeImage(ctx, service.Image); err != nil {
			return fail(err)
		}
		image, _, err := m.client.ImageInspectWithRaw(ctx, service.Image)
		if err != nil {
			return fail(fmt.Errorf("inspect Compose service image: %w", err))
		}
		if image.Size <= 0 || image.Size > maxComposeImageBytes {
			return fail(fmt.Errorf("Compose service image exceeds the 1 GiB disk limit"))
		}
		totalImageBytes += image.Size
		if totalImageBytes > maxComposeTotalBytes {
			return fail(errors.New("Compose deployment exceeds its aggregate image disk limit"))
		}
	}

	for _, service := range request.ComposeSpec.Services {
		var serviceEnvironmentBytes int
		for name, value := range request.EnvironmentVariables {
			serviceEnvironmentBytes += len(name) + len(value)
		}
		if serviceEnvironmentBytes > restrictedcompose.MaxVariableSize {
			return fail(fmt.Errorf("service %q environment exceeds the 32 KiB limit", service.Name))
		}
		environment := make([]string, 0, len(request.EnvironmentVariables))
		for name, value := range request.EnvironmentVariables {
			environment = append(environment, name+"="+value)
		}
		sort.Strings(environment)
		exposedPorts := nat.PortSet{}
		portBindings := nat.PortMap{}
		if service.ContainerPort > 0 {
			port, err := nat.NewPort("tcp", strconv.Itoa(service.ContainerPort))
			if err != nil {
				return fail(fmt.Errorf("create Compose service port: %w", err))
			}
			exposedPorts[port] = struct{}{}
			if service.HostPort > 0 {
				portBindings[port] = []nat.PortBinding{{HostIP: "127.0.0.1", HostPort: strconv.Itoa(service.HostPort)}}
			}
		}
		labels := map[string]string{
			managedLabel: "true", deploymentLabel: request.DeploymentID,
			environmentLabel: request.EnvironmentID, applicationLabel: request.ApplicationID,
			"com.infrapilot.compose_service": service.Name,
		}
		pidsLimit := int64(128)
		name := composeContainerName(request.DeploymentID, service.Name)
		response, err := m.client.ContainerCreate(ctx,
			&containertypes.Config{Image: service.Image, Env: environment, Labels: labels, ExposedPorts: exposedPorts, User: "65532:65532"},
			&containertypes.HostConfig{
				PortBindings:   portBindings,
				NetworkMode:    containertypes.NetworkMode(networkName),
				CapDrop:        []string{"ALL"},
				SecurityOpt:    []string{"no-new-privileges:true"},
				RestartPolicy:  containertypes.RestartPolicy{Name: "unless-stopped"},
				ReadonlyRootfs: true,
				Tmpfs:          map[string]string{"/tmp": "rw,noexec,nosuid,nodev,size=67108864"},
				Resources: containertypes.Resources{
					Memory:    512 * 1024 * 1024,
					NanoCPUs:  1_000_000_000,
					PidsLimit: &pidsLimit,
				},
				StorageOpt: map[string]string{"size": maxComposeDiskSize},
			},
			&networktypes.NetworkingConfig{EndpointsConfig: map[string]*networktypes.EndpointSettings{
				networkName: {Aliases: []string{service.Name}},
			}}, nil, name)
		if err != nil {
			return fail(fmt.Errorf("create restricted Compose service %q: %w", service.Name, err))
		}
		created = append(created, response.ID)
		if err := m.client.ContainerStart(ctx, response.ID, containertypes.StartOptions{}); err != nil {
			return fail(fmt.Errorf("start restricted Compose service %q: %w", service.Name, err))
		}
		health, err := m.waitForContainer(ctx, response.ID)
		if err != nil {
			return fail(fmt.Errorf("wait for restricted Compose service %q: %w", service.Name, err))
		}
		if health == "running_unchecked" {
			healthStatus = health
		}
	}

	warnings := make([]string, 0)
	for _, item := range previous {
		if err := m.client.ContainerRemove(ctx, item.id, containertypes.RemoveOptions{Force: true}); err != nil {
			warnings = append(warnings, "could not remove replaced managed container "+item.id)
		}
	}
	oldNetworks, err := m.client.NetworkList(ctx, networktypes.ListOptions{Filters: filters.NewArgs(
		filters.Arg("label", managedLabel+"=true"),
		filters.Arg("label", environmentLabel+"="+request.EnvironmentID),
	)})
	if err != nil {
		warnings = append(warnings, "could not list prior managed deployment networks")
	} else {
		for _, oldNetwork := range oldNetworks {
			if oldNetwork.Labels[deploymentLabel] != request.DeploymentID {
				if err := m.client.NetworkRemove(ctx, oldNetwork.ID); err != nil {
					warnings = append(warnings, "could not remove prior managed deployment network "+oldNetwork.ID)
				}
			}
		}
	}
	ids := append([]string(nil), created...)
	return ComposeDeploymentResult{
		ContainerID: ids[0], ContainerIDs: ids, State: "running",
		HealthStatus: healthStatus, ServiceCount: len(ids), CleanupWarnings: warnings,
	}, nil
}

func (m *Manager) pullComposeImage(ctx context.Context, image string) error {
	stream, err := m.client.ImagePull(ctx, image, imagetypes.PullOptions{})
	if err != nil {
		return fmt.Errorf("pull Compose image %q: %w", image, err)
	}
	defer stream.Close()
	layers := make(map[string]int64)
	decoder := json.NewDecoder(stream)
	for {
		var event struct {
			ID     string `json:"id"`
			Error  string `json:"error"`
			Detail struct {
				Total int64 `json:"total"`
			} `json:"progressDetail"`
		}
		if err := decoder.Decode(&event); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return fmt.Errorf("read Compose image pull progress: %w", err)
		}
		if event.Error != "" {
			detail := strings.TrimSpace(event.Error)
			if len(detail) > 256 {
				detail = detail[:256]
			}
			return fmt.Errorf("pull Compose image %q: %s", image, detail)
		}
		if event.ID == "" || event.Detail.Total <= layers[event.ID] {
			continue
		}
		layers[event.ID] = event.Detail.Total
		var total int64
		for _, layerSize := range layers {
			total += layerSize
		}
		if total > maxComposeImageBytes {
			return fmt.Errorf("Compose image %q exceeds the 1 GiB download limit", image)
		}
	}
}
