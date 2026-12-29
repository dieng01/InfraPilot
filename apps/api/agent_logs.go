package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/infrapilot/infrapilot/agent/telemetry"
	"github.com/infrapilot/infrapilot/internal/logredact"
)

const (
	maxAgentLogBatchBytes = 256 * 1024
	maxAgentLokiPushBytes = 512 * 1024
	maxAgentLogBatchItems = 100
	maxAgentLogMessage    = 4 * 1024
	maxAgentLogAge        = 7 * 24 * time.Hour
	maxAgentLogFutureSkew = 5 * time.Minute
)

type agentLogBatch struct {
	Entries []telemetry.Entry `json:"entries"`
}

func (a *API) agentLogBatch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var input agentLogBatch
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAgentLogBatchBytes))
	if err := decoder.Decode(&input); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid or oversized log batch", "code": "INVALID_LOG_BATCH"})
		return
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "request body must contain one JSON value", "code": "INVALID_LOG_BATCH"})
		return
	}
	if len(input.Entries) == 0 || len(input.Entries) > maxAgentLogBatchItems {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "log batch must contain 1 to 100 entries", "code": "INVALID_LOG_BATCH"})
		return
	}
	now := time.Now().UTC()
	sanitized := make([]telemetry.Entry, 0, len(input.Entries))
	for _, entry := range input.Entries {
		entry.Level = strings.ToUpper(strings.TrimSpace(entry.Level))
		if !validAgentLogLevel(entry.Level) || !validAgentLogSource(entry.Source) ||
			entry.Timestamp.IsZero() || entry.Timestamp.Before(now.Add(-maxAgentLogAge)) ||
			entry.Timestamp.After(now.Add(maxAgentLogFutureSkew)) ||
			len(entry.Message) == 0 || len(entry.Message) > maxAgentLogMessage ||
			len(entry.ContainerID) > 128 || (entry.Source != "docker" && entry.ContainerID != "") {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "log entry has invalid level, source, timestamp, or message size", "code": "INVALID_LOG_ENTRY"})
			return
		}
		entry.Timestamp = entry.Timestamp.UTC()
		entry.Message = logredact.String(entry.Message)
		sanitized = append(sanitized, entry)
	}
	serverID := agentServerID(r)
	if serverID == uuid.Nil {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "agent identity is unavailable", "code": "INVALID_AGENT_CERTIFICATE"})
		return
	}
	if a.lokiURL == "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "log storage is not configured"})
		return
	}
	if err := a.pushAgentLogs(r.Context(), serverID, sanitized); err != nil {
		log.Printf("agent log batch push failed for server %s: %s", serverID, logredact.String(err.Error()))
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "could not store agent log batch"})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) pushAgentLogs(ctx context.Context, serverID uuid.UUID, entries []telemetry.Entry) error {
	type logStream struct {
		Stream map[string]string `json:"stream"`
		Values [][2]string       `json:"values"`
	}
	type pushRequest struct {
		Streams []logStream `json:"streams"`
	}
	streamsBySource := make(map[string]*logStream)
	deploymentMetadata, err := a.deploymentLogMetadata(ctx, serverID, entries)
	if err != nil {
		return fmt.Errorf("resolve managed deployment log context: %w", err)
	}
	for _, entry := range entries {
		stream := streamsBySource[entry.Source]
		if stream == nil {
			stream = &logStream{
				Stream: map[string]string{
					"job":       "infrapilot-agent",
					"server_id": serverID.String(),
					"source":    entry.Source,
				},
				Values: make([][2]string, 0, len(entries)),
			}
			streamsBySource[entry.Source] = stream
		}
		line, err := json.Marshal(struct {
			ServerID      string `json:"server_id"`
			Level         string `json:"level"`
			Message       string `json:"message"`
			ContainerID   string `json:"container_id,omitempty"`
			ApplicationID string `json:"application_id,omitempty"`
			EnvironmentID string `json:"environment_id,omitempty"`
			DeploymentID  string `json:"deployment_id,omitempty"`
		}{
			ServerID: serverID.String(), Level: entry.Level, Message: logredact.String(entry.Message),
			ContainerID: entry.ContainerID, ApplicationID: deploymentMetadata[entry.ContainerID].ApplicationID,
			EnvironmentID: deploymentMetadata[entry.ContainerID].EnvironmentID,
			DeploymentID:  deploymentMetadata[entry.ContainerID].DeploymentID,
		})
		if err != nil {
			return errors.New("encode sanitized log entry")
		}
		stream.Values = append(stream.Values, [2]string{strconv.FormatInt(entry.Timestamp.UTC().UnixNano(), 10), string(line)})
	}
	body := pushRequest{Streams: make([]logStream, 0, len(streamsBySource))}
	for _, stream := range streamsBySource {
		body.Streams = append(body.Streams, *stream)
	}
	encoded, err := json.Marshal(body)
	if err != nil {
		return errors.New("encode Loki push request")
	}
	if len(encoded) > maxAgentLokiPushBytes {
		return errors.New("Loki push request exceeds size limit")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, a.lokiURL+"/loki/api/v1/push", bytes.NewReader(encoded))
	if err != nil {
		return errors.New("create Loki push request")
	}
	request.Header.Set("Content-Type", "application/json")
	client := a.lokiClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1024))
		return errors.New("Loki rejected the log batch")
	}
	return nil
}

type deploymentLogContext struct {
	ApplicationID string
	EnvironmentID string
	DeploymentID  string
}

func (a *API) deploymentLogMetadata(ctx context.Context, serverID uuid.UUID, entries []telemetry.Entry) (map[string]deploymentLogContext, error) {
	ids := make([]string, 0)
	seen := make(map[string]bool)
	for _, entry := range entries {
		if entry.Source == "docker" && entry.ContainerID != "" && !seen[entry.ContainerID] {
			seen[entry.ContainerID] = true
			ids = append(ids, entry.ContainerID)
		}
	}
	result := make(map[string]deploymentLogContext)
	if len(ids) == 0 || a.db == nil {
		return result, nil
	}
	rows, err := a.db.Query(ctx, `SELECT d.container_id,d.application_id,e.id,d.id
		FROM deployments d JOIN environments e ON e.id=d.environment_id
		WHERE e.server_id=$1 AND d.container_id=ANY($2::text[]) AND d.status='succeeded'`, serverID, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var containerID string
		var applicationID, environmentID, deploymentID uuid.UUID
		if err := rows.Scan(&containerID, &applicationID, &environmentID, &deploymentID); err != nil {
			return nil, err
		}
		result[containerID] = deploymentLogContext{
			ApplicationID: applicationID.String(), EnvironmentID: environmentID.String(),
			DeploymentID: deploymentID.String(),
		}
	}
	return result, rows.Err()
}

func validAgentLogLevel(level string) bool {
	switch level {
	case "DEBUG", "INFO", "WARN", "ERROR":
		return true
	default:
		return false
	}
}

func validAgentLogSource(source string) bool {
	switch source {
	case "agent", "systemd", "docker":
		return true
	default:
		return false
	}
}
