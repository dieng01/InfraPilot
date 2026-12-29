package compose

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/distribution/reference"
	"gopkg.in/yaml.v3"
)

const (
	MaxFileBytes    = 64 * 1024
	MaxServices     = 8
	MaxVariableSize = 32 * 1024
)

var validServiceName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}$`)

type Spec struct {
	Services []Service `json:"services"`
}

type Service struct {
	Name          string `json:"name"`
	Image         string `json:"image"`
	ContainerPort int    `json:"container_port,omitempty"`
	HostPort      int    `json:"host_port,omitempty"`
}

type composeFile struct {
	Services map[string]composeService `yaml:"services"`
}

type composeService struct {
	Image       string            `yaml:"image"`
	Ports       []string          `yaml:"ports"`
	Environment map[string]string `yaml:"environment"`
}

func Parse(input []byte) (Spec, error) {
	if len(input) == 0 || len(input) > MaxFileBytes {
		return Spec{}, errors.New("Compose document must be between 1 byte and 64 KiB")
	}
	decoder := yaml.NewDecoder(bytes.NewReader(input))
	decoder.KnownFields(true)
	var file composeFile
	if err := decoder.Decode(&file); err != nil {
		return Spec{}, fmt.Errorf("invalid restricted Compose document: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err == nil {
		return Spec{}, errors.New("Compose document must contain exactly one YAML document")
	} else if err != io.EOF {
		return Spec{}, fmt.Errorf("invalid trailing Compose document: %w", err)
	}
	if len(file.Services) == 0 || len(file.Services) > MaxServices {
		return Spec{}, fmt.Errorf("Compose document must define 1 to %d services", MaxServices)
	}
	names := make([]string, 0, len(file.Services))
	for name := range file.Services {
		names = append(names, name)
	}
	sort.Strings(names)

	spec := Spec{Services: make([]Service, 0, len(names))}
	for _, name := range names {
		service := file.Services[name]
		if !validServiceName.MatchString(name) {
			return Spec{}, fmt.Errorf("invalid Compose service name %q", name)
		}
		if len(service.Environment) > 0 {
			return Spec{}, fmt.Errorf("service %q environment is not accepted; configure encrypted environment variables instead", name)
		}
		if strings.TrimSpace(service.Image) != service.Image || len(service.Image) == 0 || len(service.Image) > 512 {
			return Spec{}, fmt.Errorf("service %q must specify a valid Docker Hub image", name)
		}
		named, err := reference.ParseNormalizedNamed(service.Image)
		if err != nil || reference.Domain(named) != "docker.io" {
			return Spec{}, fmt.Errorf("service %q must use a Docker Hub image", name)
		}
		item := Service{Name: name, Image: reference.TagNameOnly(named).String()}
		if len(service.Ports) > 1 {
			return Spec{}, fmt.Errorf("service %q may publish at most one TCP port", name)
		}
		if len(service.Ports) == 1 {
			hostPort, containerPort, err := parsePort(service.Ports[0])
			if err != nil {
				return Spec{}, fmt.Errorf("service %q: %w", name, err)
			}
			item.HostPort, item.ContainerPort = hostPort, containerPort
		}
		spec.Services = append(spec.Services, item)
	}
	return ValidateSpec(spec)
}

func ValidateSpec(spec Spec) (Spec, error) {
	if len(spec.Services) == 0 || len(spec.Services) > MaxServices {
		return Spec{}, fmt.Errorf("Compose specification must define 1 to %d services", MaxServices)
	}
	names := make(map[string]bool, len(spec.Services))
	hostPorts := make(map[int]bool)
	for index := range spec.Services {
		service := &spec.Services[index]
		if !validServiceName.MatchString(service.Name) || names[service.Name] {
			return Spec{}, fmt.Errorf("invalid or duplicate Compose service name %q", service.Name)
		}
		names[service.Name] = true
		named, err := reference.ParseNormalizedNamed(service.Image)
		if err != nil || reference.Domain(named) != "docker.io" {
			return Spec{}, fmt.Errorf("service %q must use a Docker Hub image", service.Name)
		}
		service.Image = reference.TagNameOnly(named).String()
		if service.ContainerPort == 0 {
			if service.HostPort != 0 {
				return Spec{}, fmt.Errorf("service %q has a host port without a container port", service.Name)
			}
		} else if service.ContainerPort < 1 || service.ContainerPort > 65535 ||
			service.HostPort < 1 || service.HostPort > 65535 {
			return Spec{}, fmt.Errorf("service %q has an invalid port", service.Name)
		} else if service.HostPort > 0 {
			if hostPorts[service.HostPort] {
				return Spec{}, fmt.Errorf("host port %d is assigned to multiple services", service.HostPort)
			}
			hostPorts[service.HostPort] = true
		}
	}
	sort.Slice(spec.Services, func(i, j int) bool { return spec.Services[i].Name < spec.Services[j].Name })
	return spec, nil
}

func parsePort(value string) (int, int, error) {
	if strings.ContainsAny(value, "/") {
		return 0, 0, errors.New("only TCP port mappings are allowed")
	}
	parts := strings.Split(value, ":")
	var host, container string
	switch len(parts) {
	case 2:
		host, container = parts[0], parts[1]
	case 3:
		if parts[0] != "127.0.0.1" {
			return 0, 0, errors.New("published ports must bind to 127.0.0.1")
		}
		host, container = parts[1], parts[2]
	default:
		return 0, 0, errors.New("port must use host:container or 127.0.0.1:host:container")
	}
	hostPort, hostErr := strconv.Atoi(host)
	containerPort, containerErr := strconv.Atoi(container)
	if hostErr != nil || containerErr != nil || hostPort < 1 || hostPort > 65535 ||
		containerPort < 1 || containerPort > 65535 {
		return 0, 0, errors.New("invalid host or container port")
	}
	return hostPort, containerPort, nil
}
