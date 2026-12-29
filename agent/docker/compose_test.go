package docker

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	restrictedcompose "github.com/infrapilot/infrapilot/internal/compose"
)

func TestValidateComposeRequestRejectsUnsafeSpecs(t *testing.T) {
	tests := []struct {
		name string
		spec restrictedcompose.Spec
	}{
		{name: "external image", spec: restrictedcompose.Spec{Services: []restrictedcompose.Service{{Name: "web", Image: "registry.example/app"}}}},
		{name: "duplicate service", spec: restrictedcompose.Spec{Services: []restrictedcompose.Service{{Name: "web", Image: "nginx"}, {Name: "web", Image: "nginx"}}}},
		{name: "public host port is not representable", spec: restrictedcompose.Spec{Services: []restrictedcompose.Service{{Name: "web", Image: "nginx", ContainerPort: 80, HostPort: -1}}}},
		{name: "dynamic host port is not representable", spec: restrictedcompose.Spec{Services: []restrictedcompose.Service{{Name: "web", Image: "nginx", ContainerPort: 80, HostPort: 0}}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := validateComposeRequest(ComposeDeploymentRequest{
				DeploymentID: uuid.NewString(), ApplicationID: uuid.NewString(), EnvironmentID: uuid.NewString(),
				ComposeSpec: test.spec,
			})
			if err == nil {
				t.Fatal("unsafe Compose spec was accepted")
			}
		})
	}
}

func TestDeployComposeUsesInternalNetworkAndContainerLimits(t *testing.T) {
	spec, err := restrictedcompose.Parse([]byte(`services:
  web:
    image: nginx:stable
    ports: ["8080:80"]
`))
	if err != nil {
		t.Fatal(err)
	}

	request := ComposeDeploymentRequest{
		DeploymentID: uuid.NewString(), ApplicationID: uuid.NewString(),
		EnvironmentID: uuid.NewString(), ComposeSpec: spec,
	}
	var networkCreated, containerCreated bool
	var createBody struct {
		User       string `json:"User"`
		HostConfig struct {
			NetworkMode    string            `json:"NetworkMode"`
			Memory         int64             `json:"Memory"`
			NanoCPUs       int64             `json:"NanoCpus"`
			PidsLimit      int64             `json:"PidsLimit"`
			ReadonlyRootfs bool              `json:"ReadonlyRootfs"`
			StorageOpt     map[string]string `json:"StorageOpt"`
			CapDrop        []string          `json:"CapDrop"`
			SecurityOpt    []string          `json:"SecurityOpt"`
			PortBindings   map[string][]struct {
				HostIP   string `json:"HostIp"`
				HostPort string `json:"HostPort"`
			} `json:"PortBindings"`
		} `json:"HostConfig"`
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1.41/containers/json":
			_, _ = w.Write([]byte("[]"))
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/v1.41/networks/"):
			http.NotFound(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/v1.41/networks/create":
			var body struct {
				Internal bool `json:"Internal"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("decode network create body: %v", err)
			}
			networkCreated = body.Internal
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"Id":"compose-network"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1.41/images/create":
			_, _ = w.Write([]byte("{\"id\":\"layer\",\"progressDetail\":{\"total\":100}}\n"))
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1.41/images/") && strings.HasSuffix(r.URL.Path, "/json"):
			_, _ = w.Write([]byte(`{"Id":"sha256:image","Size":1024}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1.41/containers/create":
			if err := json.NewDecoder(r.Body).Decode(&createBody); err != nil {
				t.Errorf("decode container create body: %v", err)
			}
			containerCreated = true
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"Id":"compose-container"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1.41/containers/compose-container/start":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/v1.41/containers/compose-container/json":
			_, _ = w.Write([]byte(`{"Id":"compose-container","State":{"Status":"running"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1.41/networks":
			_, _ = w.Write([]byte("[]"))
		default:
			t.Errorf("unexpected Docker API request %s %s", r.Method, r.URL.String())
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	manager := newTestDockerManager(t, server.URL)
	result, err := manager.DeployCompose(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if !networkCreated || !containerCreated || result.State != "running" || result.ServiceCount != 1 {
		t.Fatalf("Compose result=%#v network=%t container=%t", result, networkCreated, containerCreated)
	}
	binding := createBody.HostConfig.PortBindings["80/tcp"]
	if createBody.HostConfig.NetworkMode == "" || !strings.Contains(createBody.HostConfig.NetworkMode, "-net") ||
		createBody.User != "65532:65532" || createBody.HostConfig.Memory != 512*1024*1024 ||
		createBody.HostConfig.NanoCPUs != 1_000_000_000 || createBody.HostConfig.PidsLimit != 128 ||
		!createBody.HostConfig.ReadonlyRootfs || createBody.HostConfig.StorageOpt["size"] != "1G" ||
		len(createBody.HostConfig.CapDrop) != 1 || createBody.HostConfig.CapDrop[0] != "ALL" ||
		len(createBody.HostConfig.SecurityOpt) != 1 || createBody.HostConfig.SecurityOpt[0] != "no-new-privileges:true" ||
		len(binding) != 1 || binding[0].HostIP != "127.0.0.1" || binding[0].HostPort != "8080" {
		t.Fatalf("Compose container restrictions = %#v", createBody)
	}
}

func TestDeployComposeReportsCleanupFailures(t *testing.T) {
	spec, err := restrictedcompose.Parse([]byte("services:\n  web:\n    image: nginx:stable\n"))
	if err != nil {
		t.Fatal(err)
	}
	request := ComposeDeploymentRequest{
		DeploymentID: uuid.NewString(), ApplicationID: uuid.NewString(),
		EnvironmentID: uuid.NewString(), ComposeSpec: spec,
	}
	var networkRemovals int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1.41/containers/json":
			_, _ = w.Write([]byte("[]"))
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/v1.41/networks/"):
			networkRemovals++
			if networkRemovals == 1 {
				http.NotFound(w, r)
				return
			}
			http.Error(w, `{"message":"network cleanup failed"}`, http.StatusInternalServerError)
		case r.Method == http.MethodPost && r.URL.Path == "/v1.41/networks/create":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"Id":"compose-network"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1.41/images/create":
			_, _ = w.Write([]byte("{\"id\":\"layer\",\"progressDetail\":{\"total\":100}}\n"))
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1.41/images/") && strings.HasSuffix(r.URL.Path, "/json"):
			_, _ = w.Write([]byte(`{"Id":"sha256:image","Size":1024}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1.41/containers/create":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"Id":"compose-container"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1.41/containers/compose-container/start":
			http.Error(w, `{"message":"container start failed"}`, http.StatusInternalServerError)
		case r.Method == http.MethodDelete && r.URL.Path == "/v1.41/containers/compose-container":
			http.Error(w, `{"message":"container cleanup failed"}`, http.StatusInternalServerError)
		default:
			t.Errorf("unexpected Docker API request %s %s", r.Method, r.URL.String())
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	manager := newTestDockerManager(t, server.URL)
	_, err = manager.DeployCompose(context.Background(), request)
	if err == nil || !strings.Contains(err.Error(), "remove failed Compose container") ||
		!strings.Contains(err.Error(), "remove failed Compose network") {
		t.Fatalf("Compose cleanup failures were not surfaced: %v", err)
	}
}
