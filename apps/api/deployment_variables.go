package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

var validEnvironmentVariableName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

const (
	maxEnvironmentVariables     = 128
	maxEnvironmentVariableValue = 16 * 1024
	maxEnvironmentVariablesSize = 32 * 1024
)

func (a *API) environmentVariables(w http.ResponseWriter, r *http.Request, applicationID, environmentID uuid.UUID) {
	claims := claimsFrom(r)
	if !a.requirePermission(r, "deployment.secrets.manage") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden", "code": "FORBIDDEN"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		var exists bool
		if err := a.db.QueryRow(r.Context(), `SELECT EXISTS(
			SELECT 1 FROM environments e JOIN applications a ON a.id=e.application_id
			WHERE e.id=$1 AND a.id=$2 AND a.organization_id=$3)`,
			environmentID, applicationID, claims.OrgID).Scan(&exists); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not validate environment"})
			return
		}
		if !exists {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "environment not found"})
			return
		}
		rows, err := a.db.Query(r.Context(), `SELECT v.name
			FROM environment_variables v
			JOIN environments e ON e.id=v.environment_id
			JOIN applications a ON a.id=e.application_id
			WHERE e.id=$1 AND a.id=$2 AND a.organization_id=$3 ORDER BY v.name`,
			environmentID, applicationID, claims.OrgID)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not list environment variable names"})
			return
		}
		defer rows.Close()
		data := make([]map[string]any, 0)
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not read environment variable names"})
				return
			}
			data = append(data, map[string]any{"name": name, "configured": true})
		}
		if err := rows.Err(); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not read environment variable names"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": data})
	case http.MethodPut:
		var input struct {
			Values map[string]string `json:"values"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		if input.Values == nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "values must be a JSON object", "code": "VALIDATION_ERROR"})
			return
		}
		if len(input.Values) > maxEnvironmentVariables {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "at most 128 environment variables are allowed", "code": "VALIDATION_ERROR"})
			return
		}
		totalValueSize := 0
		for name, value := range input.Values {
			totalValueSize += len(value)
			if !validEnvironmentVariableName.MatchString(name) || len(value) > maxEnvironmentVariableValue || strings.IndexByte(value, 0) >= 0 {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid environment variable name or value size", "code": "VALIDATION_ERROR"})
				return
			}
		}
		if totalValueSize > maxEnvironmentVariablesSize {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "environment variable values exceed the 32 KiB total limit", "code": "VALIDATION_ERROR"})
			return
		}
		if len(input.Values) > 0 && a.deploymentSecrets == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "deployment encryption is not configured"})
			return
		}
		tx, err := a.db.Begin(r.Context())
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "database unavailable"})
			return
		}
		defer tx.Rollback(r.Context())
		var organizationID string
		err = tx.QueryRow(r.Context(), `SELECT a.organization_id::text
			FROM environments e JOIN applications a ON a.id=e.application_id
			WHERE e.id=$1 AND e.application_id=$2 AND a.organization_id=$3
			FOR UPDATE OF e`, environmentID, applicationID, claims.OrgID).Scan(&organizationID)
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "environment not found"})
			return
		}
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not validate environment"})
			return
		}
		if _, err := tx.Exec(r.Context(), `DELETE FROM environment_variables WHERE environment_id=$1`, environmentID); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not replace environment variables"})
			return
		}
		for name, value := range input.Values {
			aad := environmentVariableAAD(organizationID, applicationID.String(), environmentID.String(), name)
			ciphertext, err := a.deploymentSecrets.Encrypt(value, aad)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not encrypt environment variables"})
				return
			}
			if _, err := tx.Exec(r.Context(), `INSERT INTO environment_variables(environment_id,name,encrypted_value)
				VALUES($1,$2,$3)`, environmentID, name, ciphertext); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not store environment variables"})
				return
			}
		}
		if err := tx.Commit(r.Context()); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not commit environment variables"})
			return
		}
		a.audit(r.Context(), claims.OrgID, claims.UserID, "deployment.environment_variables.replace",
			"environment", environmentID.String(), "SUCCESS", r.RemoteAddr, map[string]any{"count": len(input.Values)})
		writeJSON(w, http.StatusOK, map[string]any{"configured": len(input.Values)})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
	}
}

func environmentVariableAAD(organizationID, applicationID, environmentID, name string) string {
	return fmt.Sprintf("infrapilot/environment-variable/v1/%s/%s/%s/%s",
		organizationID, applicationID, environmentID, name)
}

func (a *API) decryptDeploymentVariables(ctx context.Context, deploymentID, agentJobID, serverID uuid.UUID) (map[string]string, error) {
	var exists bool
	if err := a.db.QueryRow(ctx, `SELECT EXISTS(
		SELECT 1 FROM deployments d JOIN environments e ON e.id=d.environment_id
		WHERE d.id=$1 AND d.agent_job_id=$2 AND e.server_id=$3 AND d.status='deploying')`,
		deploymentID, agentJobID, serverID).Scan(&exists); err != nil {
		return nil, fmt.Errorf("validate deployment environment target: %w", err)
	}
	if !exists {
		return nil, errors.New("deployment is not assigned to this Agent job")
	}
	rows, err := a.db.Query(ctx, `SELECT a.organization_id::text,d.application_id::text,e.id::text,v.name,v.encrypted_value
		FROM deployments d
		JOIN applications a ON a.id=d.application_id
		JOIN environments e ON e.id=d.environment_id
		JOIN environment_variables v ON v.environment_id=e.id
		WHERE d.id=$1 AND d.agent_job_id=$2 AND e.server_id=$3
			AND d.status='deploying'`, deploymentID, agentJobID, serverID)
	if err != nil {
		return nil, fmt.Errorf("load deployment environment variables: %w", err)
	}
	defer rows.Close()
	values := make(map[string]string)
	for rows.Next() {
		var organizationID, applicationID, environmentID, name, encrypted string
		if err := rows.Scan(&organizationID, &applicationID, &environmentID, &name, &encrypted); err != nil {
			return nil, fmt.Errorf("read encrypted deployment environment variable: %w", err)
		}
		if a.deploymentSecrets == nil {
			return nil, errors.New("deployment encryption is not configured")
		}
		value, err := a.deploymentSecrets.Decrypt(encrypted,
			environmentVariableAAD(organizationID, applicationID, environmentID, name))
		if err != nil {
			return nil, fmt.Errorf("decrypt deployment environment variable %q: %w", name, err)
		}
		values[name] = value
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate deployment environment variables: %w", err)
	}
	return values, nil
}
