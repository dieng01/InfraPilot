package config

import (
	"bytes"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"gopkg.in/yaml.v3"
)

type Config struct {
	ServerURL         string        `yaml:"server_url"`
	ServerCAFile      string        `yaml:"server_ca_file"`
	RegistrationToken string        `yaml:"registration_token"`
	ReenrollmentToken string        `yaml:"-"`
	ServerName        string        `yaml:"server_name"`
	CertificateFile   string        `yaml:"certificate_file"`
	PrivateKeyFile    string        `yaml:"private_key_file"`
	RootPath          string        `yaml:"root_path"`
	HeartbeatInterval time.Duration `yaml:"heartbeat_interval"`
	MetricsInterval   time.Duration `yaml:"metrics_interval"`
	PollInterval      time.Duration `yaml:"poll_interval"`
}

func Load(path string) (Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read agent config: %w", err)
	}
	var cfg Config
	decoder := yaml.NewDecoder(bytes.NewReader(raw))
	decoder.KnownFields(true)
	if err := decoder.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("parse agent config: %w", err)
	}
	if token := os.Getenv("INFRAPILOT_REGISTRATION_TOKEN"); token != "" {
		cfg.RegistrationToken = token
	}
	if token := os.Getenv("INFRAPILOT_REENROLLMENT_TOKEN"); token != "" {
		cfg.ReenrollmentToken = token
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	baseDir := filepath.Dir(path)
	if cfg.CertificateFile == "" {
		cfg.CertificateFile = filepath.Join(baseDir, "agent.crt")
	}
	if cfg.PrivateKeyFile == "" {
		cfg.PrivateKeyFile = filepath.Join(baseDir, "agent.key")
	}
	if cfg.RootPath == "" {
		cfg.RootPath = string(os.PathSeparator)
	}
	if cfg.HeartbeatInterval == 0 {
		cfg.HeartbeatInterval = 15 * time.Second
	}
	if cfg.MetricsInterval == 0 {
		cfg.MetricsInterval = 15 * time.Second
	}
	if cfg.PollInterval == 0 {
		cfg.PollInterval = 3 * time.Second
	}
	return cfg, nil
}

func (c Config) Validate() error {
	parsed, err := url.Parse(c.ServerURL)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
		return errors.New("server_url must be an HTTPS URL without user info")
	}
	if c.ServerCAFile == "" {
		return errors.New("server_ca_file is required")
	}
	if c.HeartbeatInterval < 5*time.Second && c.HeartbeatInterval != 0 {
		return errors.New("heartbeat_interval must be at least 5 seconds")
	}
	if c.MetricsInterval < 5*time.Second && c.MetricsInterval != 0 {
		return errors.New("metrics_interval must be at least 5 seconds")
	}
	if c.PollInterval < time.Second && c.PollInterval != 0 {
		return errors.New("poll_interval must be at least 1 second")
	}
	return nil
}
