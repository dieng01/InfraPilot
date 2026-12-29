package docker

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/docker/docker/api/types"
	"github.com/docker/docker/client"
	"github.com/google/uuid"
)

func TestValidateImageDeployment(t *testing.T) {
	base := ImageDeploymentRequest{
		DeploymentID: uuid.NewString(), ApplicationID: uuid.NewString(),
		EnvironmentID: uuid.NewString(), Image: "nginx:stable",
		ContainerPort: 80,
	}

	got, err := validateImageDeployment(base)
	if err != nil {
		t.Fatalf("validate Docker Hub image: %v", err)
	}
	if got.Image != "docker.io/library/nginx:stable" {
		t.Fatalf("normalized image = %q", got.Image)
	}
}

func TestValidateImageDeploymentRejectsUnsafeReferencesAndPorts(t *testing.T) {
	tests := []struct {
		name   string
		change func(*ImageDeploymentRequest)
	}{
		{name: "non Docker Hub registry", change: func(input *ImageDeploymentRequest) { input.Image = "registry.example.invalid/acme/app:latest" }},
		{name: "invalid image reference", change: func(input *ImageDeploymentRequest) { input.Image = "nginx;echo unsafe" }},
		{name: "invalid container port", change: func(input *ImageDeploymentRequest) { input.ContainerPort = 65536 }},
		{name: "invalid host port", change: func(input *ImageDeploymentRequest) { input.HostPort = 65536 }},
		{name: "invalid rollback container", change: func(input *ImageDeploymentRequest) { input.RollbackContainerID = "bad/id" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			input := ImageDeploymentRequest{
				DeploymentID: uuid.NewString(), ApplicationID: uuid.NewString(),
				EnvironmentID: uuid.NewString(), Image: "nginx:latest",
				ContainerPort: 80,
			}
			test.change(&input)
			if _, err := validateImageDeployment(input); err == nil {
				t.Fatal("invalid deployment request was accepted")
			}
		})
	}
}

func TestDeploymentContainerNameIsDeterministic(t *testing.T) {
	id := uuid.NewString()
	first, second := deploymentContainerName(id), deploymentContainerName(id)
	if first != second || !strings.HasPrefix(first, "infrapilot-") {
		t.Fatalf("deployment container name is not deterministic: %q, %q", first, second)
	}
}

func TestContainerReadyRequiresHealthyWhenHealthcheckExists(t *testing.T) {
	tests := []struct {
		name       string
		status     string
		wantReady  bool
		wantHealth string
	}{
		{name: "no healthcheck", wantReady: true, wantHealth: "running_unchecked"},
		{name: "starting healthcheck", status: "starting", wantHealth: "starting"},
		{name: "healthy healthcheck", status: "healthy", wantReady: true, wantHealth: "healthy"},
		{name: "unhealthy healthcheck", status: "unhealthy", wantHealth: "unhealthy"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			state := &types.ContainerState{Status: "running"}
			if test.status != "" {
				state.Health = &types.Health{Status: test.status}
			}
			ready, health := containerReady(types.ContainerJSON{
				ContainerJSONBase: &types.ContainerJSONBase{State: state},
			})
			if ready != test.wantReady || health != test.wantHealth {
				t.Fatalf("containerReady = (%t, %q), want (%t, %q)", ready, health, test.wantReady, test.wantHealth)
			}
		})
	}
}

func TestIncludeContainersDeduplicatesRollbackTarget(t *testing.T) {
	items := []previousContainer{{id: "previous", state: "running"}}
	got := includeContainers(items, items)
	if len(got) != 1 || got[0].id != "previous" {
		t.Fatalf("rollback targets = %#v", got)
	}
}

func TestDeployImageBindsHostPortToLoopbackAndAppliesContainerRestrictions(t *testing.T) {
	request := validImageDeploymentRequest()
	request.EnvironmentVariables = map[string]string{"API_TOKEN": "private-token", "NODE_ENV": "production"}
	var createBody struct {
		Image      string            `json:"Image"`
		Labels     map[string]string `json:"Labels"`
		Env        []string          `json:"Env"`
		HostConfig struct {
			PortBindings map[string][]struct {
				HostIP   string `json:"HostIp"`
				HostPort string `json:"HostPort"`
			} `json:"PortBindings"`
			CapDrop       []string `json:"CapDrop"`
			SecurityOpt   []string `json:"SecurityOpt"`
			RestartPolicy struct {
				Name string `json:"Name"`
			} `json:"RestartPolicy"`
		} `json:"HostConfig"`
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1.41/containers/json":
			_, _ = w.Write([]byte("[]"))
		case r.Method == http.MethodPost && r.URL.Path == "/v1.41/images/create":
			if r.URL.Query().Get("fromImage") != "nginx" || r.URL.Query().Get("tag") != "stable" {
				t.Errorf("image pull query = %s", r.URL.RawQuery)
			}
			_, _ = w.Write([]byte("{\"status\":\"downloaded\"}\n"))
		case r.Method == http.MethodPost && r.URL.Path == "/v1.41/containers/create":
			if err := json.NewDecoder(r.Body).Decode(&createBody); err != nil {
				t.Errorf("decode Docker container create request: %v", err)
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"Id":"new-container","Warnings":[]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1.41/containers/new-container/start":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/v1.41/containers/new-container/json":
			_, _ = w.Write([]byte(`{"Id":"new-container","Config":{"Image":"docker.io/library/nginx:stable"},"State":{"Status":"running"}}`))
		default:
			t.Errorf("unexpected Docker API request %s %s", r.Method, r.URL.String())
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	manager := newTestDockerManager(t, server.URL)

	result, err := manager.DeployImage(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if result.ContainerID != "new-container" || result.HealthStatus != "running_unchecked" {
		t.Fatalf("deployment result = %#v", result)
	}
	bindings := createBody.HostConfig.PortBindings["80/tcp"]
	if len(bindings) != 1 || bindings[0].HostIP != "127.0.0.1" || bindings[0].HostPort != "8080" {
		t.Fatalf("Docker port bindings = %#v", bindings)
	}
	if createBody.Image != "docker.io/library/nginx:stable" ||
		createBody.Labels[deploymentLabel] != request.DeploymentID {
		t.Fatalf("Docker container config = %#v", createBody)
	}
	if strings.Join(createBody.Env, "|") != "API_TOKEN=private-token|NODE_ENV=production" {
		t.Fatalf("Docker environment = %#v", createBody.Env)
	}
	if len(createBody.HostConfig.CapDrop) != 1 || createBody.HostConfig.CapDrop[0] != "ALL" ||
		len(createBody.HostConfig.SecurityOpt) != 1 || createBody.HostConfig.SecurityOpt[0] != "no-new-privileges:true" ||
		createBody.HostConfig.RestartPolicy.Name != "unless-stopped" {
		t.Fatalf("Docker host restrictions = %#v", createBody.HostConfig)
	}
}

func TestRedactDeploymentError(t *testing.T) {
	err := RedactDeploymentError(errors.New("failed while using private-token"), map[string]string{"API_TOKEN": "private-token"})
	if strings.Contains(err.Error(), "private-token") || !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("error was not redacted: %q", err)
	}
}

func TestDeployImageReusesHealthyCandidateOnRetry(t *testing.T) {
	request := validImageDeploymentRequest()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1.41/containers/json":
			_, _ = w.Write([]byte(`[{"Id":"existing-container","State":"running","Labels":{
				"com.infrapilot.managed":"true",
				"com.infrapilot.deployment_id":"` + request.DeploymentID + `",
				"com.infrapilot.environment_id":"` + request.EnvironmentID + `"
			}}]`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1.41/containers/existing-container/json":
			_, _ = w.Write([]byte(`{"Id":"existing-container","Config":{"Image":"docker.io/library/nginx:stable"},"State":{"Status":"running"}}`))
		default:
			t.Errorf("unexpected Docker API request %s %s", r.Method, r.URL.String())
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	manager := newTestDockerManager(t, server.URL)

	result, err := manager.DeployImage(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if result.ContainerID != "existing-container" {
		t.Fatalf("replayed deployment container ID = %q", result.ContainerID)
	}
}

func TestDeployImageRestartsPreviousContainerWhenNewContainerFails(t *testing.T) {
	request := validImageDeploymentRequest()
	request.RollbackContainerID = "previous-container"
	var stoppedPrevious, removedCandidate, restartedPrevious bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1.41/containers/json":
			_, _ = w.Write([]byte(`[{"Id":"previous-container","State":"running","Labels":{
				"com.infrapilot.managed":"true",
				"com.infrapilot.deployment_id":"previous-deployment",
				"com.infrapilot.environment_id":"` + request.EnvironmentID + `"
			}}]`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1.41/images/create":
			_, _ = w.Write([]byte("{\"status\":\"downloaded\"}\n"))
		case r.Method == http.MethodPost && r.URL.Path == "/v1.41/containers/previous-container/stop":
			stoppedPrevious = true
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && r.URL.Path == "/v1.41/containers/create":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"Id":"new-container","Warnings":[]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1.41/containers/new-container/start":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/v1.41/containers/new-container/json":
			_, _ = w.Write([]byte(`{"Id":"new-container","Config":{"Image":"docker.io/library/nginx:stable"},"State":{"Status":"exited"}}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/v1.41/containers/new-container" && r.URL.Query().Get("force") == "1":
			removedCandidate = true
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/v1.41/containers/previous-container/json":
			_, _ = w.Write([]byte(`{"Id":"previous-container","Config":{"Image":"docker.io/library/old:stable"},"State":{"Status":"exited"}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1.41/containers/previous-container/start":
			restartedPrevious = true
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected Docker API request %s %s", r.Method, r.URL.String())
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	manager := newTestDockerManager(t, server.URL)

	if _, err := manager.DeployImage(context.Background(), request); err == nil {
		t.Fatal("deployment with an exited candidate unexpectedly succeeded")
	}
	if !stoppedPrevious || !removedCandidate || !restartedPrevious {
		t.Fatalf("rollback events: stopped=%t removed=%t restarted=%t", stoppedPrevious, removedCandidate, restartedPrevious)
	}
}

func TestValidateLoopbackDeploymentPort(t *testing.T) {
	deploymentID := uuid.NewString()
	for _, test := range []struct {
		name     string
		hostIP   string
		hostPort string
		compose  bool
		wantErr  bool
	}{
		{name: "managed image loopback", hostIP: "127.0.0.1", hostPort: "8080"},
		{name: "public bind rejected", hostIP: "0.0.0.0", hostPort: "8080", wantErr: true},
		{name: "other port rejected", hostIP: "127.0.0.1", hostPort: "8081", wantErr: true},
		{name: "compose service rejected", hostIP: "127.0.0.1", hostPort: "8080", compose: true, wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			labels := `"` + managedLabel + `":"true","` + deploymentLabel + `":"` + deploymentID + `"`
			if test.compose {
				labels += `,"com.infrapilot.compose_service":"web"`
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/v1.41/containers/json":
					_, _ = w.Write([]byte(`[{"Id":"managed-container"}]`))
				case r.Method == http.MethodGet && r.URL.Path == "/v1.41/containers/managed-container/json":
					_, _ = w.Write([]byte(`{"Config":{"Labels":{` + labels + `}},"State":{"Running":true},"HostConfig":{"PortBindings":{"80/tcp":[{"HostIp":"` + test.hostIP + `","HostPort":"` + test.hostPort + `"}]}}}`))
				default:
					t.Errorf("unexpected Docker API request %s %s", r.Method, r.URL.String())
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			manager := newTestDockerManager(t, server.URL)
			err := manager.ValidateLoopbackDeploymentPort(context.Background(), deploymentID, 8080)
			if (err != nil) != test.wantErr {
				t.Fatalf("ValidateLoopbackDeploymentPort error = %v, wantErr %v", err, test.wantErr)
			}
		})
	}
}

func validImageDeploymentRequest() ImageDeploymentRequest {
	return ImageDeploymentRequest{
		DeploymentID: uuid.NewString(), ApplicationID: uuid.NewString(),
		EnvironmentID: uuid.NewString(), Image: "nginx:stable",
		ContainerPort: 80, HostPort: 8080,
	}
}

func newTestDockerManager(t *testing.T, host string) *Manager {
	t.Helper()
	dockerClient, err := client.NewClientWithOpts(client.WithHost(host), client.WithVersion("1.41"))
	if err != nil {
		t.Fatalf("create test Docker client: %v", err)
	}
	t.Cleanup(func() {
		if err := dockerClient.Close(); err != nil {
			t.Errorf("close test Docker client: %v", err)
		}
	})
	return &Manager{client: dockerClient}
}
