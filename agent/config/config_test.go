package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadAppliesDefaultsAndRejectsUnknownFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.yaml")
	if err := os.WriteFile(path, []byte("server_url: https://control.example:8443\nserver_ca_file: ca.crt\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("INFRAPILOT_REGISTRATION_TOKEN", "")
	t.Setenv("INFRAPILOT_REENROLLMENT_TOKEN", "")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PollInterval <= 0 || cfg.MetricsInterval <= 0 || cfg.HeartbeatInterval <= 0 {
		t.Fatalf("interval defaults were not applied: %+v", cfg)
	}
	if cfg.PrivateKeyFile != filepath.Join(filepath.Dir(path), "agent.key") {
		t.Fatalf("unexpected private key path: %q", cfg.PrivateKeyFile)
	}

	t.Setenv("INFRAPILOT_REGISTRATION_TOKEN", "one-time-token")
	cfg, err = Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RegistrationToken != "one-time-token" {
		t.Fatalf("registration token environment override = %q", cfg.RegistrationToken)
	}
	t.Setenv("INFRAPILOT_REENROLLMENT_TOKEN", "one-time-reenrollment-token")
	cfg, err = Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ReenrollmentToken != "one-time-reenrollment-token" {
		t.Fatalf("re-enrollment token environment override = %q", cfg.ReenrollmentToken)
	}

	if err := os.WriteFile(path, []byte("server_url: http://control.example\nserver_ca_file: ca.crt\nunknown_field: true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("invalid HTTP URL and unknown field were accepted")
	}
}
