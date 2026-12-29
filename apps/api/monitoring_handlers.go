package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/infrapilot/infrapilot/internal/logredact"
	infrapilot_monitor "github.com/infrapilot/infrapilot/internal/monitor"
	"github.com/infrapilot/infrapilot/internal/safeoutbound"
)

const maxLogQueryWindow = 24 * time.Hour

type monitorInput struct {
	Name             string `json:"name"`
	Type             string `json:"type"`
	Target           string `json:"target"`
	IntervalSeconds  *int   `json:"interval_seconds"`
	TimeoutSeconds   *int   `json:"timeout_seconds"`
	ExpectedStatus   int    `json:"expected_status"`
	ExpectedValue    string `json:"expected_value"`
	Retries          *int   `json:"retries"`
	FailureThreshold *int   `json:"failure_threshold"`
}

func (a *API) monitors(w http.ResponseWriter, r *http.Request) {
	c := claimsFrom(r)
	switch r.Method {
	case http.MethodGet:
		if !a.requirePermission(r, "monitor.read") {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
			return
		}
		rows, err := a.db.Query(r.Context(), `SELECT id,name,type,target,interval_seconds,timeout_seconds,
			COALESCE(expected_status,0),COALESCE(expected_value,''),retries,failure_threshold,
			current_status,last_checked_at,enabled
			FROM monitors WHERE organization_id=$1 ORDER BY created_at DESC`, c.OrgID)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not load monitors"})
			return
		}
		defer rows.Close()
		result := make([]map[string]any, 0)
		for rows.Next() {
			var id, name, monitorType, target, expectedValue, status string
			var intervalSeconds, timeoutSeconds, expectedStatus, retries, threshold int
			var checkedAt *time.Time
			var enabled bool
			if err := rows.Scan(&id, &name, &monitorType, &target, &intervalSeconds, &timeoutSeconds,
				&expectedStatus, &expectedValue, &retries, &threshold, &status, &checkedAt, &enabled); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not read monitors"})
				return
			}
			result = append(result, map[string]any{
				"id": id, "name": name, "type": monitorType, "target": target,
				"interval_seconds": intervalSeconds, "timeout_seconds": timeoutSeconds,
				"expected_status": expectedStatus, "expected_value": expectedValue,
				"retries": retries, "failure_threshold": threshold, "status": status,
				"last_checked_at": checkedAt, "enabled": enabled,
			})
		}
		if err := rows.Err(); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not read monitors"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": result})
	case http.MethodPost:
		if !a.requirePermission(r, "monitor.manage") {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
			return
		}
		var input monitorInput
		if !decodeJSON(w, r, &input) {
			return
		}
		if err := validateMonitorInput(&input); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "code": "VALIDATION_ERROR"})
			return
		}
		targetCtx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		targetErr := infrapilot_monitor.ValidatePublicTarget(targetCtx, infrapilot_monitor.Config{
			Type: input.Type, Target: input.Target, Timeout: time.Duration(*input.TimeoutSeconds) * time.Second,
			ExpectedStatus: input.ExpectedStatus, ExpectedValue: input.ExpectedValue, Retries: *input.Retries,
		})
		cancel()
		if targetErr != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": targetErr.Error(), "code": "INVALID_MONITOR_TARGET"})
			return
		}
		var activeCount int
		if err := a.db.QueryRow(r.Context(), `SELECT COUNT(*) FROM monitors
			WHERE organization_id=$1 AND enabled=TRUE`, c.OrgID).Scan(&activeCount); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not check monitor quota"})
			return
		}
		if activeCount >= 100 {
			writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "organization monitor limit reached"})
			return
		}
		userID, err := uuid.Parse(c.UserID)
		if err != nil {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid user identity"})
			return
		}
		var id uuid.UUID
		err = a.db.QueryRow(r.Context(), `INSERT INTO monitors
			(organization_id,name,type,target,interval_seconds,timeout_seconds,expected_status,
			expected_value,retries,failure_threshold,created_by)
			VALUES($1,$2,$3,$4,$5,$6,NULLIF($7,0),NULLIF($8,''),$9,$10,$11)
			RETURNING id`, c.OrgID, input.Name, input.Type, input.Target, *input.IntervalSeconds,
			*input.TimeoutSeconds, input.ExpectedStatus, input.ExpectedValue, *input.Retries,
			*input.FailureThreshold, userID).Scan(&id)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not create monitor"})
			return
		}
		a.audit(r.Context(), c.OrgID, c.UserID, "monitor.create", "monitor", id.String(), "CREATED", r.RemoteAddr, map[string]any{"type": input.Type})
		writeJSON(w, http.StatusCreated, map[string]any{"id": id, "status": "unknown"})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
	}
}

func validateMonitorInput(input *monitorInput) error {
	input.Name = strings.TrimSpace(input.Name)
	input.Target = strings.TrimSpace(input.Target)
	input.ExpectedValue = strings.TrimSpace(input.ExpectedValue)
	if input.Name == "" || len(input.Name) > 150 {
		return errors.New("name must contain 1 to 150 characters")
	}
	if input.IntervalSeconds == nil {
		value := 60
		input.IntervalSeconds = &value
	}
	if input.TimeoutSeconds == nil {
		value := 10
		input.TimeoutSeconds = &value
	}
	if input.Retries == nil {
		value := 1
		input.Retries = &value
	}
	if input.FailureThreshold == nil {
		value := 2
		input.FailureThreshold = &value
	}
	if *input.IntervalSeconds < 60 || *input.IntervalSeconds > 3600 ||
		*input.FailureThreshold < 1 || *input.FailureThreshold > 5 {
		return errors.New("interval must be 60 to 3600 seconds and failure threshold 1 to 5")
	}
	if *input.TimeoutSeconds < 1 || *input.TimeoutSeconds > 30 ||
		*input.Retries < 0 || *input.Retries > 5 {
		return errors.New("timeout must be 1 to 30 seconds and retries 0 to 5")
	}
	config := infrapilot_monitor.Config{
		Type: input.Type, Target: input.Target, Timeout: time.Duration(*input.TimeoutSeconds) * time.Second,
		ExpectedStatus: input.ExpectedStatus, ExpectedValue: input.ExpectedValue, Retries: *input.Retries,
	}
	return infrapilot_monitor.ValidateConfig(config)
}

func (a *API) monitorRoute(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) < 4 || parts[2] != "monitors" {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "monitor not found"})
		return
	}
	monitorID, err := uuid.Parse(parts[3])
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "monitor not found"})
		return
	}
	c := claimsFrom(r)
	switch {
	case len(parts) == 4 && r.Method == http.MethodDelete:
		if !a.requirePermission(r, "monitor.manage") {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
			return
		}
		organizationID, parseErr := uuid.Parse(c.OrgID)
		if parseErr != nil {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid organization identity"})
			return
		}
		userID, parseErr := uuid.Parse(c.UserID)
		if parseErr != nil {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid user identity"})
			return
		}
		tx, err := a.db.Begin(r.Context())
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "database unavailable"})
			return
		}
		defer tx.Rollback(r.Context())
		command, err := tx.Exec(r.Context(), `UPDATE monitors SET enabled=FALSE,current_status='unknown',updated_at=NOW()
			WHERE id=$1 AND organization_id=$2`, monitorID, c.OrgID)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not disable monitor"})
			return
		}
		if command.RowsAffected() == 0 {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "monitor not found"})
			return
		}
		rows, err := tx.Query(r.Context(), `UPDATE incidents SET status='resolved',resolved_at=NOW(),updated_at=NOW()
			WHERE monitor_id=$1 AND organization_id=$2 AND status IN ('open','acknowledged') RETURNING id`,
			monitorID, organizationID)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not resolve monitor incidents"})
			return
		}
		var incidentIDs []uuid.UUID
		for rows.Next() {
			var incidentID uuid.UUID
			if err := rows.Scan(&incidentID); err != nil {
				rows.Close()
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not read monitor incidents"})
				return
			}
			incidentIDs = append(incidentIDs, incidentID)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not read monitor incidents"})
			return
		}
		rows.Close()
		for _, incidentID := range incidentIDs {
			if err := insertIncidentEvent(r.Context(), tx, incidentID, &userID, "resolved", "Monitor disabled"); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not record incident resolution"})
				return
			}
			if err := queueAPIIncidentNotifications(r.Context(), tx, organizationID, incidentID, "resolved"); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not queue incident notifications"})
				return
			}
		}
		if err := tx.Commit(r.Context()); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not commit monitor disable"})
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case len(parts) == 5 && parts[4] == "history" && r.Method == http.MethodGet:
		if !a.requirePermission(r, "monitor.read") {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
			return
		}
		limit := 100
		if raw := r.URL.Query().Get("limit"); raw != "" {
			limit, err = strconv.Atoi(raw)
			if err != nil || limit < 1 || limit > 1000 {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "limit must be between 1 and 1000"})
				return
			}
		}
		var exists bool
		if err := a.db.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM monitors WHERE id=$1 AND organization_id=$2)`,
			monitorID, c.OrgID).Scan(&exists); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not verify monitor"})
			return
		}
		if !exists {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "monitor not found"})
			return
		}
		rows, err := a.db.Query(r.Context(), `SELECT id,status,latency_ms,response_status,error_message,checked_at
			FROM monitor_checks WHERE monitor_id=$1 AND organization_id=$2
			ORDER BY checked_at DESC LIMIT $3`, monitorID, c.OrgID, limit)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not load monitor history"})
			return
		}
		defer rows.Close()
		result := make([]map[string]any, 0)
		for rows.Next() {
			var id int64
			var status string
			var latency int
			var responseStatus *int
			var message *string
			var checked time.Time
			if err := rows.Scan(&id, &status, &latency, &responseStatus, &message, &checked); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not read monitor history"})
				return
			}
			result = append(result, map[string]any{"id": id, "status": status, "latency_ms": latency,
				"response_status": responseStatus, "error": message, "checked_at": checked})
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": result})
	default:
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "route not found"})
	}
}

func (a *API) searchLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	if !a.requirePermission(r, "logs.read") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
		return
	}
	if a.lokiURL == "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "log storage is not configured"})
		return
	}
	c := claimsFrom(r)
	serverIDs, err := a.organizationLogServers(r.Context(), c.OrgID, r.URL.Query().Get("server_id"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if len(serverIDs) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{"data": []any{}})
		return
	}
	filters := r.URL.Query()
	for _, scopedFilter := range []struct {
		key, table, column string
	}{
		{"application_id", "applications", "id"},
		{"environment_id", "environments", "id"},
		{"deployment_id", "deployments", "id"},
	} {
		if value := filters.Get(scopedFilter.key); value != "" {
			id, parseErr := uuid.Parse(value)
			if parseErr != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid " + scopedFilter.key})
				return
			}
			exists, checkErr := a.tenantLogFilterExists(r.Context(), c.OrgID, scopedFilter.key, id)
			if checkErr != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not validate log filter"})
				return
			}
			if !exists {
				writeJSON(w, http.StatusNotFound, map[string]any{"error": scopedFilter.key + " not found"})
				return
			}
		}
	}
	start, end, err := parseLogTimeRange(filters.Get("from"), filters.Get("to"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	limit := 200
	if raw := filters.Get("limit"); raw != "" {
		limit, err = strconv.Atoi(raw)
		if err != nil || limit < 1 || limit > 500 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "limit must be between 1 and 500"})
			return
		}
	}
	source := filters.Get("source")
	if source != "" && source != "agent" && source != "systemd" && source != "docker" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "unsupported log source"})
		return
	}
	level := strings.ToUpper(filters.Get("level"))
	if level != "" && !validAgentLogLevel(level) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "unsupported log level"})
		return
	}
	keyword := filters.Get("keyword")
	if len(keyword) > 200 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "keyword must be at most 200 characters"})
		return
	}
	query := buildLogQL(serverIDs, source, level, keyword, filters.Get("application_id"),
		filters.Get("environment_id"), filters.Get("deployment_id"))
	response, err := a.queryLoki(r.Context(), query, start, end, limit)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "log storage query failed"})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(response)
}

func (a *API) organizationLogServers(ctx context.Context, organizationID, requested string) ([]string, error) {
	if requested != "" {
		serverID, err := uuid.Parse(requested)
		if err != nil {
			return nil, errors.New("invalid server_id")
		}
		var exists bool
		if err := a.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM servers WHERE id=$1 AND organization_id=$2)`,
			serverID, organizationID).Scan(&exists); err != nil {
			return nil, err
		}
		if !exists {
			return nil, errors.New("server not found")
		}
		return []string{serverID.String()}, nil
	}
	rows, err := a.db.Query(ctx, `SELECT id FROM servers WHERE organization_id=$1 ORDER BY id LIMIT 501`, organizationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := make([]string, 0)
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id.String())
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(ids) > 500 {
		return nil, errors.New("more than 500 servers; specify server_id to narrow the log search")
	}
	return ids, nil
}

func (a *API) tenantLogFilterExists(ctx context.Context, organizationID, filterType string, id uuid.UUID) (bool, error) {
	var query string
	switch filterType {
	case "application_id":
		query = `SELECT EXISTS(SELECT 1 FROM applications WHERE id=$1 AND organization_id=$2)`
	case "environment_id":
		query = `SELECT EXISTS(SELECT 1 FROM environments e JOIN applications a ON a.id=e.application_id
			WHERE e.id=$1 AND a.organization_id=$2)`
	case "deployment_id":
		query = `SELECT EXISTS(SELECT 1 FROM deployments d JOIN applications a ON a.id=d.application_id
			WHERE d.id=$1 AND a.organization_id=$2)`
	default:
		return false, errors.New("unsupported log filter")
	}
	var exists bool
	err := a.db.QueryRow(ctx, query, id, organizationID).Scan(&exists)
	return exists, err
}

func parseLogTimeRange(fromValue, toValue string) (time.Time, time.Time, error) {
	now := time.Now().UTC()
	end := now
	start := now.Add(-time.Hour)
	var err error
	if fromValue != "" {
		start, err = time.Parse(time.RFC3339, fromValue)
		if err != nil {
			return time.Time{}, time.Time{}, errors.New("from and to must be RFC3339 timestamps")
		}
	}
	if toValue != "" {
		end, err = time.Parse(time.RFC3339, toValue)
		if err != nil {
			return time.Time{}, time.Time{}, errors.New("from and to must be RFC3339 timestamps")
		}
	}
	if !start.Before(end) || end.After(now.Add(5*time.Minute)) || end.Sub(start) > maxLogQueryWindow {
		return time.Time{}, time.Time{}, errors.New("log query range must be ordered, at most 24 hours, and not in the future")
	}
	return start.UTC(), end.UTC(), nil
}

func buildLogQL(serverIDs []string, source, level, keyword, applicationID, environmentID, deploymentID string) string {
	quotedIDs := make([]string, 0, len(serverIDs))
	for _, id := range serverIDs {
		quotedIDs = append(quotedIDs, id)
	}
	selector := `{job="infrapilot-agent"`
	if source != "" {
		selector += `,source=` + strconv.Quote(source)
	}
	selector += `}`
	filters := []string{`| json`, `| server_id=~` + strconv.Quote("^("+strings.Join(quotedIDs, "|")+")$")}
	if level != "" {
		filters = append(filters, `| level=`+strconv.Quote(level))
	}
	if applicationID != "" {
		filters = append(filters, `| application_id=`+strconv.Quote(applicationID))
	}
	if environmentID != "" {
		filters = append(filters, `| environment_id=`+strconv.Quote(environmentID))
	}
	if deploymentID != "" {
		filters = append(filters, `| deployment_id=`+strconv.Quote(deploymentID))
	}
	if keyword != "" {
		filters = append(filters, `|= `+strconv.Quote(keyword))
	}
	return selector + " " + strings.Join(filters, " ")
}

func (a *API) queryLoki(ctx context.Context, query string, start, end time.Time, limit int) ([]byte, error) {
	values := url.Values{
		"query":     []string{query},
		"start":     []string{strconv.FormatInt(start.UnixNano(), 10)},
		"end":       []string{strconv.FormatInt(end.UnixNano(), 10)},
		"limit":     []string{strconv.Itoa(limit)},
		"direction": []string{"backward"},
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet,
		a.lokiURL+"/loki/api/v1/query_range?"+values.Encode(), nil)
	if err != nil {
		return nil, errors.New("create Loki query")
	}
	client := a.lokiClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1024))
		return nil, fmt.Errorf("Loki returned HTTP %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 2<<20+1))
	if err != nil {
		return nil, err
	}
	if len(body) > 2<<20 {
		return nil, errors.New("Loki query response exceeded size limit")
	}
	var result struct {
		Status string `json:"status"`
		Data   struct {
			ResultType string `json:"resultType"`
			Result     []struct {
				Stream map[string]string `json:"stream"`
				Values [][2]string       `json:"values"`
			} `json:"result"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &result); err != nil || result.Status != "success" {
		return nil, errors.New("Loki returned an invalid query response")
	}
	for streamIndex := range result.Data.Result {
		for valueIndex := range result.Data.Result[streamIndex].Values {
			value := result.Data.Result[streamIndex].Values[valueIndex][1]
			result.Data.Result[streamIndex].Values[valueIndex][1] = logredact.String(value)
		}
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}
	return encoded, nil
}

var statusSlugPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,78}[a-z0-9])?$`)

func (a *API) incidents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	if !a.requirePermission(r, "incident.read") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
		return
	}
	c := claimsFrom(r)
	rows, err := a.db.Query(r.Context(), `SELECT i.id,i.title,i.summary,i.severity,i.status,i.opened_at,
		i.acknowledged_at,i.resolved_at,i.assigned_to,m.name
		FROM incidents i LEFT JOIN monitors m ON m.id=i.monitor_id
		WHERE i.organization_id=$1 ORDER BY i.opened_at DESC LIMIT 500`, c.OrgID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not load incidents"})
		return
	}
	defer rows.Close()
	result := make([]map[string]any, 0)
	for rows.Next() {
		var id, title, summary, severity, status string
		var opened time.Time
		var acknowledgedAt, resolvedAt *time.Time
		var assignedTo *uuid.UUID
		var monitorName *string
		if err := rows.Scan(&id, &title, &summary, &severity, &status, &opened,
			&acknowledgedAt, &resolvedAt, &assignedTo, &monitorName); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not read incidents"})
			return
		}
		result = append(result, map[string]any{
			"id": id, "title": title, "summary": summary, "severity": severity, "status": status,
			"opened_at": opened, "acknowledged_at": acknowledgedAt, "resolved_at": resolvedAt,
			"assigned_to": assignedTo, "monitor_name": monitorName,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": result})
}

func (a *API) incidentRoute(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) < 4 || parts[2] != "incidents" {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "incident not found"})
		return
	}
	incidentID, err := uuid.Parse(parts[3])
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "incident not found"})
		return
	}
	c := claimsFrom(r)
	if len(parts) == 5 && parts[4] == "events" && r.Method == http.MethodPost {
		if !a.requirePermission(r, "incident.manage") {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
			return
		}
		var input struct {
			Note string `json:"note"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		input.Note = strings.TrimSpace(input.Note)
		if input.Note == "" || len(input.Note) > 2000 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "note must contain 1 to 2000 characters"})
			return
		}
		userID, _ := uuid.Parse(c.UserID)
		command, err := a.db.Exec(r.Context(), `INSERT INTO incident_events(incident_id,actor_id,event_type,note)
			SELECT id,$3,'note',$4 FROM incidents WHERE id=$1 AND organization_id=$2`,
			incidentID, c.OrgID, userID, input.Note)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not add incident note"})
			return
		}
		if command.RowsAffected() == 0 {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "incident not found"})
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"status": "recorded"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		if !a.requirePermission(r, "incident.read") {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
			return
		}
		var incident map[string]any
		var id, title, summary, severity, status string
		var opened time.Time
		var acknowledgedAt, resolvedAt *time.Time
		var assignedTo *uuid.UUID
		err := a.db.QueryRow(r.Context(), `SELECT id,title,summary,severity,status,opened_at,
			acknowledged_at,resolved_at,assigned_to FROM incidents
			WHERE id=$1 AND organization_id=$2`, incidentID, c.OrgID).Scan(
			&id, &title, &summary, &severity, &status, &opened, &acknowledgedAt, &resolvedAt, &assignedTo)
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "incident not found"})
			return
		}
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not load incident"})
			return
		}
		events, err := a.db.Query(r.Context(), `SELECT actor_id,event_type,note,created_at
			FROM incident_events WHERE incident_id=$1 ORDER BY created_at`, incidentID)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not load incident timeline"})
			return
		}
		timeline := make([]map[string]any, 0)
		for events.Next() {
			var actor *uuid.UUID
			var eventType, note string
			var createdAt time.Time
			if err := events.Scan(&actor, &eventType, &note, &createdAt); err != nil {
				events.Close()
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not read incident timeline"})
				return
			}
			timeline = append(timeline, map[string]any{"actor_id": actor, "type": eventType, "note": note, "created_at": createdAt})
		}
		events.Close()
		incident = map[string]any{"id": id, "title": title, "summary": summary, "severity": severity,
			"status": status, "opened_at": opened, "acknowledged_at": acknowledgedAt,
			"resolved_at": resolvedAt, "assigned_to": assignedTo, "timeline": timeline}
		writeJSON(w, http.StatusOK, incident)
	case http.MethodPatch:
		if !a.requirePermission(r, "incident.manage") {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
			return
		}
		var input struct {
			Status     string  `json:"status"`
			AssignedTo *string `json:"assigned_to"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		if input.Status == "" && input.AssignedTo == nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "status or assigned_to is required"})
			return
		}
		if input.Status != "" && input.Status != "acknowledged" && input.Status != "resolved" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "status must be acknowledged or resolved"})
			return
		}
		userID, _ := uuid.Parse(c.UserID)
		organizationID, orgErr := uuid.Parse(c.OrgID)
		if orgErr != nil {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid organization identity"})
			return
		}
		tx, err := a.db.Begin(r.Context())
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "database unavailable"})
			return
		}
		defer tx.Rollback(r.Context())
		var currentStatus string
		if err := tx.QueryRow(r.Context(), `SELECT status FROM incidents WHERE id=$1 AND organization_id=$2 FOR UPDATE`,
			incidentID, c.OrgID).Scan(&currentStatus); errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "incident not found"})
			return
		} else if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not load incident"})
			return
		}
		if input.Status == "acknowledged" && currentStatus != "open" ||
			input.Status == "resolved" && currentStatus == "resolved" {
			writeJSON(w, http.StatusConflict, map[string]any{"error": "invalid incident status transition"})
			return
		}
		var assignedTo any
		if input.AssignedTo != nil && *input.AssignedTo != "" {
			assigneeID, parseErr := uuid.Parse(*input.AssignedTo)
			if parseErr != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "assigned_to must be a user UUID"})
				return
			}
			var member bool
			if err := tx.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM organization_members
				WHERE organization_id=$1 AND user_id=$2 AND status='active')`, c.OrgID, assigneeID).Scan(&member); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not validate assignee"})
				return
			}
			if !member {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "assignee must be an active organization member"})
				return
			}
			assignedTo = assigneeID
		}
		if input.Status != "" {
			if _, err := tx.Exec(r.Context(), `UPDATE incidents SET status=$3,
				acknowledged_at=CASE WHEN $3='acknowledged' THEN COALESCE(acknowledged_at,NOW()) ELSE acknowledged_at END,
				resolved_at=CASE WHEN $3='resolved' THEN NOW() ELSE resolved_at END,updated_at=NOW()
				WHERE id=$1 AND organization_id=$2`, incidentID, c.OrgID, input.Status); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not update incident"})
				return
			}
			eventType := input.Status
			if err := insertIncidentEvent(r.Context(), tx, incidentID, &userID, eventType, ""); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not record incident status"})
				return
			}
			if err := queueAPIIncidentNotifications(r.Context(), tx, organizationID, incidentID, input.Status); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not queue incident notifications"})
				return
			}
		}
		if input.AssignedTo != nil {
			if _, err := tx.Exec(r.Context(), `UPDATE incidents SET assigned_to=$3,updated_at=NOW()
				WHERE id=$1 AND organization_id=$2`, incidentID, c.OrgID, assignedTo); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not assign incident"})
				return
			}
			if err := insertIncidentEvent(r.Context(), tx, incidentID, &userID, "assigned", ""); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not record incident assignment"})
				return
			}
		}
		if err := tx.Commit(r.Context()); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not commit incident update"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": "updated"})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
	}
}

func insertIncidentEvent(ctx context.Context, tx pgx.Tx, incidentID uuid.UUID, actorID *uuid.UUID, eventType, note string) error {
	_, err := tx.Exec(ctx, `INSERT INTO incident_events(incident_id,actor_id,event_type,note)
		VALUES($1,$2,$3,$4)`, incidentID, actorID, eventType, note)
	return err
}

func queueAPIIncidentNotifications(ctx context.Context, tx pgx.Tx, organizationID, incidentID uuid.UUID, eventType string) error {
	var title, status, summary string
	if err := tx.QueryRow(ctx, `SELECT title,status,summary FROM incidents
		WHERE id=$1 AND organization_id=$2`, incidentID, organizationID).Scan(&title, &status, &summary); err != nil {
		return err
	}
	payload, err := json.Marshal(map[string]string{"incident_id": incidentID.String(), "title": title,
		"status": status, "summary": summary, "event": eventType})
	if err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `INSERT INTO notification_deliveries
		(organization_id,channel_id,incident_id,event_type,payload)
		SELECT $1,id,$2,$3,$4 FROM notification_channels
		WHERE organization_id=$1 AND enabled=TRUE RETURNING id`, organizationID, incidentID, eventType, payload)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var deliveryID uuid.UUID
		if err := rows.Scan(&deliveryID); err != nil {
			return err
		}
		jobPayload, err := json.Marshal(map[string]string{"delivery_id": deliveryID.String()})
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO jobs
			(organization_id,type,payload,status,idempotency_key,retry_safe,max_attempts)
			VALUES($1,'notification.deliver',$2,'pending',$3,TRUE,1)`,
			organizationID, jobPayload, "notification:"+deliveryID.String()+":0"); err != nil {
			return err
		}
	}
	return rows.Err()
}

func (a *API) maintenanceWindows(w http.ResponseWriter, r *http.Request) {
	c := claimsFrom(r)
	if !a.requirePermission(r, "incident.manage") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		rows, err := a.db.Query(r.Context(), `SELECT id,name,starts_at,ends_at,created_at
			FROM maintenance_windows WHERE organization_id=$1 AND ends_at>NOW()
			ORDER BY starts_at LIMIT 200`, c.OrgID)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not load maintenance windows"})
			return
		}
		defer rows.Close()
		data := make([]map[string]any, 0)
		for rows.Next() {
			var id, name string
			var startsAt, endsAt, createdAt time.Time
			if err := rows.Scan(&id, &name, &startsAt, &endsAt, &createdAt); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not read maintenance windows"})
				return
			}
			data = append(data, map[string]any{"id": id, "name": name, "starts_at": startsAt,
				"ends_at": endsAt, "created_at": createdAt})
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": data})
	case http.MethodPost:
		var input struct {
			Name       string    `json:"name"`
			StartsAt   time.Time `json:"starts_at"`
			EndsAt     time.Time `json:"ends_at"`
			MonitorIDs []string  `json:"monitor_ids"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		input.Name = strings.TrimSpace(input.Name)
		now := time.Now().UTC()
		if input.Name == "" || len(input.Name) > 150 || !input.EndsAt.After(input.StartsAt) ||
			input.EndsAt.Sub(input.StartsAt) > 30*24*time.Hour ||
			input.StartsAt.Before(now.Add(-time.Hour)) || input.StartsAt.After(now.Add(90*24*time.Hour)) ||
			len(input.MonitorIDs) > 100 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid maintenance window range or name"})
			return
		}
		userID, _ := uuid.Parse(c.UserID)
		tx, err := a.db.Begin(r.Context())
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "database unavailable"})
			return
		}
		defer tx.Rollback(r.Context())
		var windowID uuid.UUID
		if err := tx.QueryRow(r.Context(), `INSERT INTO maintenance_windows
			(organization_id,name,starts_at,ends_at,created_by) VALUES($1,$2,$3,$4,$5) RETURNING id`,
			c.OrgID, input.Name, input.StartsAt, input.EndsAt, userID).Scan(&windowID); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not create maintenance window"})
			return
		}
		for _, rawID := range input.MonitorIDs {
			monitorID, parseErr := uuid.Parse(rawID)
			if parseErr != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "monitor_ids must contain monitor UUIDs"})
				return
			}
			command, insertErr := tx.Exec(r.Context(), `INSERT INTO maintenance_window_monitors(window_id,monitor_id,organization_id)
				SELECT $1,id,$3 FROM monitors WHERE id=$2 AND organization_id=$3`, windowID, monitorID, c.OrgID)
			if insertErr != nil || command.RowsAffected() != 1 {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "monitor_ids must belong to this organization"})
				return
			}
		}
		if err := tx.Commit(r.Context()); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not commit maintenance window"})
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"id": windowID})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
	}
}

func (a *API) maintenanceWindowRoute(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) != 4 {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "maintenance window not found"})
		return
	}
	if !a.requirePermission(r, "incident.manage") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
		return
	}
	id, err := uuid.Parse(parts[3])
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "maintenance window not found"})
		return
	}
	if r.Method != http.MethodDelete {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	command, err := a.db.Exec(r.Context(), `DELETE FROM maintenance_windows WHERE id=$1 AND organization_id=$2`, id, claimsFrom(r).OrgID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not delete maintenance window"})
		return
	}
	if command.RowsAffected() == 0 {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "maintenance window not found"})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) notificationChannels(w http.ResponseWriter, r *http.Request) {
	c := claimsFrom(r)
	if !a.requirePermission(r, "notification.manage") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		rows, err := a.db.Query(r.Context(), `SELECT id,name,type,enabled,created_at
			FROM notification_channels WHERE organization_id=$1 ORDER BY created_at DESC`, c.OrgID)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not load notification channels"})
			return
		}
		defer rows.Close()
		data := make([]map[string]any, 0)
		for rows.Next() {
			var id, name, channelType string
			var enabled bool
			var createdAt time.Time
			if err := rows.Scan(&id, &name, &channelType, &enabled, &createdAt); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not read notification channels"})
				return
			}
			data = append(data, map[string]any{"id": id, "name": name, "type": channelType,
				"enabled": enabled, "created_at": createdAt})
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": data})
	case http.MethodPost:
		if a.deploymentSecrets == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "notification encryption is not configured"})
			return
		}
		var input struct {
			Name string `json:"name"`
			Type string `json:"type"`
			URL  string `json:"url"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		input.Name = strings.TrimSpace(input.Name)
		input.URL = strings.TrimSpace(input.URL)
		if input.Name == "" || len(input.Name) > 150 ||
			(input.Type != "webhook" && input.Type != "slack" && input.Type != "teams") ||
			safeoutbound.ValidateHTTPSURL(input.URL) != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid channel name, type, or HTTPS endpoint"})
			return
		}
		id := uuid.New()
		encryptedURL, err := a.deploymentSecrets.Encrypt(input.URL, "notification:"+c.OrgID+":"+id.String())
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not protect notification endpoint"})
			return
		}
		if _, err := a.db.Exec(r.Context(), `INSERT INTO notification_channels
			(id,organization_id,name,type,encrypted_url) VALUES($1,$2,$3,$4,$5)`,
			id, c.OrgID, input.Name, input.Type, encryptedURL); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not create notification channel"})
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"id": id, "name": input.Name, "type": input.Type, "enabled": true})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
	}
}

func (a *API) notificationChannelRoute(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) != 4 {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "notification channel not found"})
		return
	}
	if !a.requirePermission(r, "notification.manage") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
		return
	}
	id, err := uuid.Parse(parts[3])
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "notification channel not found"})
		return
	}
	if r.Method != http.MethodDelete {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	command, err := a.db.Exec(r.Context(), `UPDATE notification_channels SET enabled=FALSE,updated_at=NOW()
		WHERE id=$1 AND organization_id=$2`, id, claimsFrom(r).OrgID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not disable notification channel"})
		return
	}
	if command.RowsAffected() == 0 {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "notification channel not found"})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) statusPages(w http.ResponseWriter, r *http.Request) {
	if !a.requirePermission(r, "status-page.manage") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
		return
	}
	c := claimsFrom(r)
	switch r.Method {
	case http.MethodGet:
		rows, err := a.db.Query(r.Context(), `SELECT id,name,slug,description,published,created_at
			FROM status_pages WHERE organization_id=$1 ORDER BY created_at DESC`, c.OrgID)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not load status pages"})
			return
		}
		defer rows.Close()
		data := make([]map[string]any, 0)
		for rows.Next() {
			var id, name, slug, description string
			var published bool
			var createdAt time.Time
			if err := rows.Scan(&id, &name, &slug, &description, &published, &createdAt); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not read status pages"})
				return
			}
			data = append(data, map[string]any{"id": id, "name": name, "slug": slug,
				"description": description, "published": published, "created_at": createdAt})
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": data})
	case http.MethodPost:
		var input struct {
			Name        string   `json:"name"`
			Slug        string   `json:"slug"`
			Description string   `json:"description"`
			Published   bool     `json:"published"`
			MonitorIDs  []string `json:"monitor_ids"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		input.Name = strings.TrimSpace(input.Name)
		input.Slug = strings.ToLower(strings.TrimSpace(input.Slug))
		input.Description = strings.TrimSpace(input.Description)
		if input.Name == "" || len(input.Name) > 150 || !statusSlugPattern.MatchString(input.Slug) ||
			len(input.Description) > 1000 || len(input.MonitorIDs) == 0 || len(input.MonitorIDs) > 100 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid status page name, slug, description, or monitors"})
			return
		}
		tx, err := a.db.Begin(r.Context())
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "database unavailable"})
			return
		}
		defer tx.Rollback(r.Context())
		var pageID uuid.UUID
		if err := tx.QueryRow(r.Context(), `INSERT INTO status_pages
			(organization_id,name,slug,description,published) VALUES($1,$2,$3,$4,$5) RETURNING id`,
			c.OrgID, input.Name, input.Slug, input.Description, input.Published).Scan(&pageID); err != nil {
			writeJSON(w, http.StatusConflict, map[string]any{"error": "could not create status page; slug may already be in use"})
			return
		}
		for _, rawID := range input.MonitorIDs {
			monitorID, parseErr := uuid.Parse(rawID)
			if parseErr != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "monitor_ids must contain monitor UUIDs"})
				return
			}
			command, insertErr := tx.Exec(r.Context(), `INSERT INTO status_page_monitors(page_id,monitor_id,organization_id)
				SELECT $1,id,$3 FROM monitors WHERE id=$2 AND organization_id=$3 AND enabled=TRUE`,
				pageID, monitorID, c.OrgID)
			if insertErr != nil || command.RowsAffected() != 1 {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "status page monitors must be enabled and belong to this organization"})
				return
			}
		}
		if err := tx.Commit(r.Context()); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not save status page"})
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"id": pageID, "slug": input.Slug, "published": input.Published})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
	}
}

func (a *API) publicStatusPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	slug := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/status/"), "/")
	if !statusSlugPattern.MatchString(slug) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "status page not found"})
		return
	}
	var pageID, name, description string
	if err := a.db.QueryRow(r.Context(), `SELECT id,name,description FROM status_pages
		WHERE slug=$1 AND published=TRUE`, slug).Scan(&pageID, &name, &description); errors.Is(err, pgx.ErrNoRows) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "status page not found"})
		return
	} else if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not load status page"})
		return
	}
	rows, err := a.db.Query(r.Context(), `SELECT m.id,m.name,m.current_status,
		(SELECT COUNT(*) FROM monitor_checks mc WHERE mc.monitor_id=m.id AND mc.checked_at>NOW()-INTERVAL '24 hours'),
		(SELECT COUNT(*) FROM monitor_checks mc WHERE mc.monitor_id=m.id AND mc.status='up' AND mc.checked_at>NOW()-INTERVAL '24 hours')
		FROM status_page_monitors spm JOIN monitors m ON m.id=spm.monitor_id
		WHERE spm.page_id=$1 AND m.enabled=TRUE ORDER BY m.name`, pageID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not load status components"})
		return
	}
	defer rows.Close()
	components := make([]map[string]any, 0)
	overall := "operational"
	for rows.Next() {
		var id, monitorName, status string
		var total, up int
		if err := rows.Scan(&id, &monitorName, &status, &total, &up); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not read status components"})
			return
		}
		var uptime any
		if total > 0 {
			uptime = float64(up) / float64(total) * 100
		}
		if status == "down" {
			overall = "degraded"
		} else if status == "unknown" && overall == "operational" {
			overall = "unknown"
		}
		components = append(components, map[string]any{"id": id, "name": monitorName,
			"status": status, "uptime_24h_percent": uptime})
	}
	if err := rows.Err(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not read status components"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"name": name, "description": description, "status": overall, "components": components,
	})
}

func (a *API) statusPageRoute(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) != 4 {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "status page not found"})
		return
	}
	if !a.requirePermission(r, "status-page.manage") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
		return
	}
	pageID, err := uuid.Parse(parts[3])
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "status page not found"})
		return
	}
	if r.Method != http.MethodPatch {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var input struct {
		Published *bool `json:"published"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	if input.Published == nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "published is required"})
		return
	}
	command, err := a.db.Exec(r.Context(), `UPDATE status_pages SET published=$3,updated_at=NOW()
		WHERE id=$1 AND organization_id=$2`, pageID, claimsFrom(r).OrgID, *input.Published)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not update status page"})
		return
	}
	if command.RowsAffected() == 0 {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "status page not found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"published": *input.Published})
}
