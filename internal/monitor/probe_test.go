package monitor

import (
	"net"
	"testing"
	"time"
)

func TestValidateConfigRejectsUnsafeTargetsAndBounds(t *testing.T) {
	tests := []struct {
		name   string
		config Config
	}{
		{name: "private HTTP target", config: Config{Type: "http", Target: "http://127.0.0.1/", Timeout: 5 * time.Second}},
		{name: "credential URL", config: Config{Type: "http", Target: "https://user:pass@example.com/", Timeout: 5 * time.Second}},
		{name: "redirect fragment", config: Config{Type: "http", Target: "https://example.com/#fragment", Timeout: 5 * time.Second}},
		{name: "invalid TCP port", config: Config{Type: "tcp", Target: "example.com:70000", Timeout: 5 * time.Second}},
		{name: "DNS IP literal", config: Config{Type: "dns", Target: "127.0.0.1", Timeout: 5 * time.Second}},
		{name: "too many retries", config: Config{Type: "dns", Target: "example.com", Timeout: 5 * time.Second, Retries: 6}},
		{name: "too short timeout", config: Config{Type: "dns", Target: "example.com", Timeout: 100 * time.Millisecond}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := ValidateConfig(test.config); err == nil {
				t.Fatal("ValidateConfig() unexpectedly succeeded")
			}
		})
	}
}

func TestIsPublicAddressRejectsPrivateAndMetadataRanges(t *testing.T) {
	for _, value := range []string{
		"127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1",
		"169.254.169.254", "100.64.0.1", "192.0.2.10", "::1", "fd00::1",
	} {
		if isPublicAddress(net.ParseIP(value)) {
			t.Errorf("isPublicAddress(%q) = true; want false", value)
		}
	}
	for _, value := range []string{"1.1.1.1", "2606:4700:4700::1111"} {
		if !isPublicAddress(net.ParseIP(value)) {
			t.Errorf("isPublicAddress(%q) = false; want true", value)
		}
	}
}
