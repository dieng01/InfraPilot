package workflow

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/google/uuid"
)

type Definition struct {
	Steps []Step `json:"steps"`
}

type Step struct {
	Key    string          `json:"key"`
	Type   string          `json:"type"`
	Config json.RawMessage `json:"config"`
}

var keyPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$`)
var containerIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

func Decode(raw json.RawMessage) (Definition, error) {
	var definition Definition
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&definition); err != nil {
		return Definition{}, err
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return Definition{}, errors.New("definition must contain one JSON value")
	}
	if err := Validate(definition); err != nil {
		return Definition{}, err
	}
	return definition, nil
}

func Validate(definition Definition) error {
	if len(definition.Steps) == 0 || len(definition.Steps) > 20 {
		return errors.New("workflow must contain between 1 and 20 steps")
	}
	keys := make(map[string]struct{}, len(definition.Steps))
	for index, step := range definition.Steps {
		if !keyPattern.MatchString(step.Key) {
			return fmt.Errorf("step %d has an invalid key", index+1)
		}
		if _, exists := keys[step.Key]; exists {
			return fmt.Errorf("duplicate workflow step key %q", step.Key)
		}
		keys[step.Key] = struct{}{}
		if len(step.Config) == 0 || !json.Valid(step.Config) {
			return fmt.Errorf("step %q has an invalid config", step.Key)
		}
		if err := validateStep(step); err != nil {
			return fmt.Errorf("step %q: %w", step.Key, err)
		}
	}
	return nil
}

func validateStep(step Step) error {
	switch step.Type {
	case "workflow.delay":
		var config struct {
			Seconds int `json:"seconds"`
		}
		if err := decodeConfig(step.Config, &config); err != nil {
			return err
		}
		if config.Seconds < 1 || config.Seconds > 30 {
			return errors.New("seconds must be between 1 and 30")
		}
	case "workflow.condition":
		var config struct {
			Left     json.RawMessage `json:"left"`
			Operator string          `json:"operator"`
			Right    json.RawMessage `json:"right"`
		}
		if err := decodeConfig(step.Config, &config); err != nil {
			return err
		}
		if !json.Valid(config.Left) || !json.Valid(config.Right) ||
			(config.Operator != "equals" && config.Operator != "not_equals") {
			return errors.New("condition requires JSON left/right values and equals or not_equals operator")
		}
	case "backup.verify":
		var config struct {
			BackupID string `json:"backup_id"`
		}
		if err := decodeConfig(step.Config, &config); err != nil {
			return err
		}
		if _, err := uuid.Parse(config.BackupID); err != nil {
			return errors.New("backup_id must be a UUID")
		}
	case "deployment.wait":
		var config struct {
			DeploymentID string `json:"deployment_id"`
		}
		if err := decodeConfig(step.Config, &config); err != nil {
			return err
		}
		if _, err := uuid.Parse(config.DeploymentID); err != nil {
			return errors.New("deployment_id must be a UUID")
		}
	case "server.service.restart":
		var config struct {
			ServerID string `json:"server_id"`
			Service  string `json:"service"`
		}
		if err := decodeConfig(step.Config, &config); err != nil {
			return err
		}
		if _, err := uuid.Parse(config.ServerID); err != nil {
			return errors.New("server_id must be a UUID")
		}
		if strings.TrimSpace(config.Service) != config.Service || config.Service == "" ||
			len(config.Service) > 256 || strings.ContainsRune(config.Service, '\x00') {
			return errors.New("service must be a valid non-empty service name")
		}
	case "server.container.restart":
		var config struct {
			ServerID    string `json:"server_id"`
			ContainerID string `json:"container_id"`
		}
		if err := decodeConfig(step.Config, &config); err != nil {
			return err
		}
		if _, err := uuid.Parse(config.ServerID); err != nil {
			return errors.New("server_id must be a UUID")
		}
		if !containerIDPattern.MatchString(config.ContainerID) {
			return errors.New("container_id is invalid")
		}
	default:
		return fmt.Errorf("unsupported step type %q", step.Type)
	}
	return nil
}

func decodeConfig(raw json.RawMessage, destination any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return errors.New("config must contain one JSON value")
	}
	return nil
}
