package firewall

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	maxRulesPerProvider = 200
	maxRuleLength       = 512
	maxCommandOutput    = 64 * 1024
)

var ufwRulePattern = regexp.MustCompile(`^\[\s*\d+\]\s+(.+)$`)

type Rule struct {
	Detail string `json:"detail"`
}

type Provider struct {
	Name      string `json:"name"`
	Status    string `json:"status"`
	Rules     []Rule `json:"rules"`
	Truncated bool   `json:"truncated"`
}

type Snapshot struct {
	Status      string     `json:"status"`
	Providers   []Provider `json:"providers"`
	Truncated   bool       `json:"truncated"`
	CollectedAt time.Time  `json:"collected_at"`
}

type CommandRunner interface {
	Run(context.Context, string, ...string) ([]byte, error)
}

type Manager struct {
	runner   CommandRunner
	lookPath func(string) (string, error)
	goos     string
}

type commandRunner struct{}

func (commandRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	command := exec.CommandContext(ctx, name, args...)
	output := &boundedOutput{limit: maxCommandOutput}
	command.Stdout = output
	command.Stderr = output
	if err := command.Run(); err != nil {
		return output.Bytes(), err
	}
	return output.Bytes(), nil
}

func NewManager(runner CommandRunner) *Manager {
	if runner == nil {
		runner = commandRunner{}
	}
	return &Manager{runner: runner, lookPath: exec.LookPath, goos: runtime.GOOS}
}

func (m *Manager) List(ctx context.Context) (Snapshot, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	snapshot := Snapshot{Providers: make([]Provider, 0), CollectedAt: time.Now().UTC()}
	if m.goos != "linux" {
		snapshot.Status = "unsupported"
		return snapshot, nil
	}

	ufw, found, err := m.readUFW(ctx)
	if err != nil {
		return Snapshot{}, err
	}
	if found {
		snapshot.Providers = append(snapshot.Providers, ufw)
	}
	firewalld, found, err := m.readFirewalld(ctx)
	if err != nil {
		return Snapshot{}, err
	}
	if found {
		snapshot.Providers = append(snapshot.Providers, firewalld)
	}

	if len(snapshot.Providers) == 0 {
		snapshot.Status = "unavailable"
	} else {
		snapshot.Status = "inactive"
		for _, provider := range snapshot.Providers {
			if provider.Status == "active" {
				snapshot.Status = "active"
			}
			snapshot.Truncated = snapshot.Truncated || provider.Truncated
		}
	}
	if err := ValidateSnapshot(snapshot); err != nil {
		return Snapshot{}, err
	}
	return snapshot, nil
}

func (m *Manager) readUFW(ctx context.Context) (Provider, bool, error) {
	path, err := m.findCommand("ufw")
	if err != nil || path == "" {
		return Provider{}, false, err
	}
	output, err := m.runner.Run(ctx, path, "status", "verbose")
	if err != nil {
		return Provider{}, false, fmt.Errorf("read UFW status: %s: %w", commandErrorDetail(output), err)
	}
	status, err := parseUFWStatus(string(output))
	if err != nil {
		return Provider{}, false, err
	}
	provider := Provider{Name: "ufw", Status: status, Rules: make([]Rule, 0)}
	if status == "inactive" {
		return provider, true, nil
	}
	output, err = m.runner.Run(ctx, path, "status", "numbered")
	if err != nil {
		return Provider{}, false, fmt.Errorf("read UFW rules: %s: %w", commandErrorDetail(output), err)
	}
	provider.Rules, provider.Truncated, err = parseUFWRules(string(output))
	if err != nil {
		return Provider{}, false, err
	}
	return provider, true, nil
}

func (m *Manager) readFirewalld(ctx context.Context) (Provider, bool, error) {
	path, err := m.findCommand("firewall-cmd")
	if err != nil || path == "" {
		return Provider{}, false, err
	}
	output, err := m.runner.Run(ctx, path, "--state")
	if err != nil {
		if strings.Contains(strings.ToLower(string(output)), "not running") {
			return Provider{Name: "firewalld", Status: "inactive", Rules: make([]Rule, 0)}, true, nil
		}
		return Provider{}, false, fmt.Errorf("read firewalld status: %s: %w", commandErrorDetail(output), err)
	}
	if strings.TrimSpace(string(output)) != "running" {
		return Provider{}, false, errors.New("firewalld returned an unknown status")
	}
	output, err = m.runner.Run(ctx, path, "--list-all")
	if err != nil {
		return Provider{}, false, fmt.Errorf("read firewalld rules: %s: %w", commandErrorDetail(output), err)
	}
	rules, truncated, err := parseFirewalldRules(string(output))
	if err != nil {
		return Provider{}, false, err
	}
	return Provider{Name: "firewalld", Status: "active", Rules: rules, Truncated: truncated}, true, nil
}

func (m *Manager) findCommand(name string) (string, error) {
	path, err := m.lookPath(name)
	if err == nil {
		return path, nil
	}
	if errors.Is(err, exec.ErrNotFound) {
		return "", nil
	}
	return "", fmt.Errorf("locate %s: %w", name, err)
}

func parseUFWStatus(output string) (string, error) {
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "Status:") {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(strings.TrimPrefix(line, "Status:"))) {
		case "active":
			return "active", nil
		case "inactive":
			return "inactive", nil
		default:
			return "", errors.New("UFW returned an unknown status")
		}
	}
	return "", errors.New("UFW status output did not contain a status")
}

func parseUFWRules(output string) ([]Rule, bool, error) {
	rules := make([]Rule, 0)
	for _, line := range strings.Split(output, "\n") {
		match := ufwRulePattern.FindStringSubmatch(strings.TrimSpace(line))
		if len(match) != 2 {
			continue
		}
		rules = append(rules, Rule{Detail: strings.TrimSpace(match[1])})
	}
	return boundedRules(rules)
}

func parseFirewalldRules(output string) ([]Rule, bool, error) {
	rules := make([]Rule, 0)
	section := ""
	included := map[string]bool{
		"services": true, "ports": true, "protocols": true, "rich rules": true,
		"source-ports": true, "icmp-blocks": true,
	}
	for _, line := range strings.Split(output, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if section == "rich rules" && strings.HasPrefix(trimmed, "rule ") {
			rules = append(rules, Rule{Detail: "rich rules: " + trimmed})
			continue
		}
		if index := strings.IndexByte(trimmed, ':'); index >= 0 {
			key := strings.TrimSpace(strings.TrimSuffix(trimmed[:index], ":"))
			value := strings.TrimSpace(trimmed[index+1:])
			section = strings.ToLower(key)
			if included[section] && value != "" {
				if section == "rich rules" {
					rules = append(rules, Rule{Detail: "rich rules: " + value})
					continue
				}
				for _, item := range strings.Fields(value) {
					rules = append(rules, Rule{Detail: section + ": " + item})
				}
			}
			continue
		}
	}
	return boundedRules(rules)
}

func boundedRules(rules []Rule) ([]Rule, bool, error) {
	result := make([]Rule, 0, min(len(rules), maxRulesPerProvider))
	seen := make(map[string]struct{}, len(rules))
	truncated := false
	for _, rule := range rules {
		rule.Detail = strings.TrimSpace(rule.Detail)
		if rule.Detail == "" {
			continue
		}
		if len(rule.Detail) > maxRuleLength || strings.ContainsAny(rule.Detail, "\r\n") {
			return nil, false, errors.New("firewall returned an invalid rule")
		}
		if _, exists := seen[rule.Detail]; exists {
			continue
		}
		seen[rule.Detail] = struct{}{}
		if len(result) == maxRulesPerProvider {
			truncated = true
			continue
		}
		result = append(result, rule)
	}
	return result, truncated, nil
}

func ValidateSnapshot(snapshot Snapshot) error {
	if snapshot.CollectedAt.IsZero() || snapshot.Providers == nil || len(snapshot.Providers) > 2 {
		return errors.New("invalid firewall inventory")
	}
	switch snapshot.Status {
	case "active", "inactive", "unavailable", "unsupported":
	default:
		return errors.New("invalid firewall inventory status")
	}
	seenProviders := make(map[string]struct{}, len(snapshot.Providers))
	expectedStatus := "inactive"
	expectedTruncated := false
	for _, provider := range snapshot.Providers {
		if (provider.Name != "ufw" && provider.Name != "firewalld") ||
			(provider.Status != "active" && provider.Status != "inactive") ||
			provider.Rules == nil || len(provider.Rules) > maxRulesPerProvider {
			return errors.New("invalid firewall provider inventory")
		}
		if _, exists := seenProviders[provider.Name]; exists {
			return errors.New("duplicate firewall provider")
		}
		seenProviders[provider.Name] = struct{}{}
		if provider.Status == "active" {
			expectedStatus = "active"
		}
		expectedTruncated = expectedTruncated || provider.Truncated
		validatedRules, truncated, err := boundedRules(provider.Rules)
		if err != nil || len(validatedRules) != len(provider.Rules) || truncated {
			return errors.New("invalid firewall rules")
		}
	}
	if len(snapshot.Providers) == 0 {
		if snapshot.Status != "unavailable" && snapshot.Status != "unsupported" {
			return errors.New("firewall status does not match providers")
		}
	} else if snapshot.Status != expectedStatus {
		return errors.New("firewall status does not match providers")
	}
	if snapshot.Truncated != expectedTruncated {
		return errors.New("firewall truncation does not match providers")
	}
	return nil
}

func commandErrorDetail(output []byte) string {
	detail := strings.TrimSpace(string(output))
	if len(detail) > 512 {
		detail = detail[:512]
	}
	return detail
}

type boundedOutput struct {
	mu sync.Mutex
	bytes.Buffer
	limit int
}

func (b *boundedOutput) Write(value []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	remaining := b.limit - b.Len()
	if remaining <= 0 {
		return 0, errors.New("command output exceeds configured limit")
	}
	if len(value) > remaining {
		written, _ := b.Buffer.Write(value[:remaining])
		return written, errors.New("command output exceeds configured limit")
	}
	return b.Buffer.Write(value)
}
