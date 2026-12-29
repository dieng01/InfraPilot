package domain

import (
	"errors"
	"net"
	"regexp"
	"strings"
)

var hostnameLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func NormalizeHostname(value string) (string, error) {
	if value == "" || strings.TrimSpace(value) != value || strings.Contains(value, "*") {
		return "", errors.New("invalid domain hostname")
	}
	value = strings.TrimSuffix(strings.ToLower(value), ".")
	if len(value) > 253 || net.ParseIP(value) != nil || !strings.Contains(value, ".") {
		return "", errors.New("domain must be a public DNS hostname")
	}
	labels := strings.Split(value, ".")
	for _, label := range labels {
		if !hostnameLabel.MatchString(label) {
			return "", errors.New("invalid domain hostname")
		}
	}
	switch labels[len(labels)-1] {
	case "localhost", "local", "internal", "test", "example", "invalid":
		return "", errors.New("domain must use a publicly routable DNS suffix")
	}
	return value, nil
}
