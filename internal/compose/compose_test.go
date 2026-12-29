package compose

import (
	"strings"
	"testing"
)

func TestParseRestrictedCompose(t *testing.T) {
	spec, err := Parse([]byte(`services:
  app:
    image: nginx:stable
    ports:
      - "127.0.0.1:8080:80"
`))
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.Services) != 1 || spec.Services[0].Image != "docker.io/library/nginx:stable" ||
		spec.Services[0].HostPort != 8080 || spec.Services[0].ContainerPort != 80 {
		t.Fatalf("parsed spec = %#v", spec)
	}
}

func TestParseRejectsUnsafeOrUnsupportedComposeFeatures(t *testing.T) {
	tests := []struct {
		name string
		yaml string
	}{
		{"build", "services:\n  app:\n    build: .\n"},
		{"plaintext environment", "services:\n  app:\n    image: nginx\n    environment: {API_KEY: plaintext}\n"},
		{"privileged", "services:\n  app:\n    image: nginx\n    privileged: true\n"},
		{"host network", "services:\n  app:\n    image: nginx\n    network_mode: host\n"},
		{"bind mount", "services:\n  app:\n    image: nginx\n    volumes: [\"/:/host\"]\n"},
		{"external registry", "services:\n  app:\n    image: registry.example/app:latest\n"},
		{"public binding", "services:\n  app:\n    image: nginx\n    ports: [\"0.0.0.0:8080:80\"]\n"},
		{"dynamic host port", "services:\n  app:\n    image: nginx\n    ports: [\"0:80\"]\n"},
		{"udp", "services:\n  app:\n    image: nginx\n    ports: [\"8080:80/udp\"]\n"},
		{"multiple documents", "services:\n  app:\n    image: nginx\n---\nservices: {}\n"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := Parse([]byte(test.yaml)); err == nil {
				t.Fatal("unsafe or unsupported Compose input was accepted")
			}
		})
	}
}

func TestParseBoundsInputAndServiceCount(t *testing.T) {
	if _, err := Parse([]byte(strings.Repeat(" ", MaxFileBytes+1))); err == nil {
		t.Fatal("oversized Compose document was accepted")
	}
	var services strings.Builder
	services.WriteString("services:\n")
	for i := 0; i <= MaxServices; i++ {
		services.WriteString("  app")
		services.WriteString(string(rune('a' + i)))
		services.WriteString(":\n    image: nginx\n")
	}
	if _, err := Parse([]byte(services.String())); err == nil {
		t.Fatal("too many services were accepted")
	}
}
