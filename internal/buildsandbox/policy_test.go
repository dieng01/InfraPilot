package buildsandbox

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestBuildRequestRequiresConfiguredPrivateRegistryAndBounds(t *testing.T) {
	request := BuildRequest{
		DeploymentID:  uuid.New(),
		TenantID:      uuid.New(),
		ApplicationID: uuid.New(),
		ArtifactID:    uuid.New(),
		ImageName:     "registry.example.internal/infrapilot/org/app:deployment",
		SourceBytes:   1024,
	}
	quotas := DefaultQuotas()

	if err := request.Validate("registry.example.internal", "infrapilot", quotas); err != nil {
		t.Fatalf("valid source build request rejected: %v", err)
	}

	tests := []struct {
		name   string
		change func(*BuildRequest, *Quotas)
		host   string
		prefix string
	}{
		{
			name: "public registry",
			change: func(request *BuildRequest, _ *Quotas) {
				request.ImageName = "docker.io/library/app:latest"
			},
			host: "registry.example.internal", prefix: "infrapilot",
		},
		{
			name: "repository escape",
			change: func(request *BuildRequest, _ *Quotas) {
				request.ImageName = "registry.example.internal/other/app:latest"
			},
			host: "registry.example.internal", prefix: "infrapilot",
		},
		{
			name: "oversized source",
			change: func(request *BuildRequest, _ *Quotas) {
				request.SourceBytes = MaxSourceArchiveBytes + 1
			},
			host: "registry.example.internal", prefix: "infrapilot",
		},
		{
			name: "network enabled",
			change: func(_ *BuildRequest, quotas *Quotas) {
				quotas.Network = "bridge"
			},
			host: "registry.example.internal", prefix: "infrapilot",
		},
		{
			name: "unbounded timeout",
			change: func(_ *BuildRequest, quotas *Quotas) {
				quotas.Timeout = time.Hour + time.Second
			},
			host: "registry.example.internal", prefix: "infrapilot",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := request
			gotQuotas := quotas
			test.change(&got, &gotQuotas)
			if err := got.Validate(test.host, test.prefix, gotQuotas); err == nil {
				t.Fatal("invalid source build request was accepted")
			}
		})
	}
}

func TestBuildResultRejectsUnexpectedImageAndInvalidDigest(t *testing.T) {
	expectedImage := "registry.example.internal/infrapilot/org/app:deployment"
	valid := BuildResult{
		ImageRef: expectedImage,
		Digest:   "sha256:" + strings.Repeat("a", 64),
	}
	if err := valid.Validate(expectedImage); err != nil {
		t.Fatalf("valid sandbox result rejected: %v", err)
	}

	tests := []BuildResult{
		{ImageRef: "docker.io/library/app:latest", Digest: valid.Digest},
		{ImageRef: expectedImage, Digest: "sha256:invalid"},
		{ImageRef: expectedImage, Digest: valid.Digest, Log: strings.Repeat("x", MaxBuildLogBytes+1)},
	}
	for _, result := range tests {
		if err := result.Validate(expectedImage); err == nil {
			t.Fatalf("invalid sandbox result accepted: %#v", result)
		}
	}
}
