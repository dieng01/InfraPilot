package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	domainname "github.com/infrapilot/infrapilot/internal/domain"
)

func (a *API) applicationDomains(w http.ResponseWriter, r *http.Request, applicationID uuid.UUID) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	if r.Method == http.MethodGet && !a.requirePermission(r, "deployment.read") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden", "code": "FORBIDDEN"})
		return
	}
	if r.Method == http.MethodPost && !a.requirePermission(r, "deployment.create") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden", "code": "FORBIDDEN"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		a.listApplicationDomains(w, r, applicationID)
	case http.MethodPost:
		a.createApplicationDomain(w, r, applicationID)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
	}
}

func (a *API) applicationDomainRoute(w http.ResponseWriter, r *http.Request, applicationID, domainID uuid.UUID, action string) {
	if action == "verify" && r.Method == http.MethodPost {
		if !a.requirePermission(r, "deployment.create") {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden", "code": "FORBIDDEN"})
			return
		}
		a.verifyApplicationDomain(w, r, applicationID, domainID)
		return
	}
	if action == "" && r.Method == http.MethodDelete {
		if !a.requirePermission(r, "deployment.create") {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden", "code": "FORBIDDEN"})
			return
		}
		a.removeApplicationDomain(w, r, applicationID, domainID)
		return
	}
	writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
}

func (a *API) listApplicationDomains(w http.ResponseWriter, r *http.Request, applicationID uuid.UUID) {
	claims := claimsFrom(r)
	rows, err := a.db.Query(r.Context(), `SELECT id,hostname,challenge_token,status,environment_id,deployment_id,
		server_id,COALESCE(error_message,'')
		FROM application_domains WHERE organization_id=$1 AND application_id=$2 ORDER BY created_at DESC`,
		claims.OrgID, applicationID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not list application domains"})
		return
	}
	defer rows.Close()
	data := make([]map[string]any, 0)
	for rows.Next() {
		var id, hostname, token, status, environmentID, deploymentID, serverID, message string
		if err := rows.Scan(&id, &hostname, &token, &status, &environmentID, &deploymentID, &serverID, &message); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not read application domains"})
			return
		}
		data = append(data, domainMappingResponse(id, hostname, token, status, environmentID, deploymentID, serverID, message))
	}
	if err := rows.Err(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not read application domains"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": data})
}

func (a *API) createApplicationDomain(w http.ResponseWriter, r *http.Request, applicationID uuid.UUID) {
	var input struct {
		Domain       string `json:"domain"`
		DeploymentID string `json:"deployment_id"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	hostname, err := domainname.NormalizeHostname(input.Domain)
	deploymentID, deploymentErr := uuid.Parse(input.DeploymentID)
	if err != nil || deploymentErr != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "a valid public domain and deployment_id are required", "code": "VALIDATION_ERROR"})
		return
	}
	claims := claimsFrom(r)
	var environmentID, serverID string
	var hostPort int
	err = a.db.QueryRow(r.Context(), `SELECT d.environment_id,e.server_id,d.host_port
		FROM deployments d
		JOIN applications a ON a.id=d.application_id
		JOIN environments e ON e.id=d.environment_id AND e.application_id=d.application_id
		JOIN servers s ON s.id=e.server_id AND s.organization_id=a.organization_id
		WHERE d.id=$1 AND d.application_id=$2 AND a.organization_id=$3
			AND d.deployment_type='image' AND d.status='succeeded' AND d.host_port>0
			AND `+effectiveServerStatusSQL+`='online'
			AND d.id=(SELECT latest.id FROM deployments latest
				WHERE latest.environment_id=d.environment_id AND latest.status='succeeded'
				ORDER BY latest.completed_at DESC NULLS LAST,latest.created_at DESC LIMIT 1)
			AND NOT EXISTS (SELECT 1 FROM deployments pending
				WHERE pending.environment_id=d.environment_id AND pending.status IN ('queued','deploying'))`,
		deploymentID, applicationID, claims.OrgID).Scan(&environmentID, &serverID, &hostPort)
	if errors.Is(err, pgx.ErrNoRows) {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "domain mapping requires a successful image deployment with a published host port on an online managed server"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not validate domain deployment"})
		return
	}
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not generate DNS ownership challenge"})
		return
	}
	token := base64.RawURLEncoding.EncodeToString(tokenBytes)
	domainID := uuid.New()
	_, err = a.db.Exec(r.Context(), `INSERT INTO application_domains
		(id,organization_id,application_id,environment_id,deployment_id,server_id,hostname,challenge_token)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, domainID, claims.OrgID, applicationID,
		environmentID, deploymentID, serverID, hostname, token)
	if err != nil {
		if isUniqueConstraintViolation(err) {
			writeJSON(w, http.StatusConflict, map[string]any{"error": "domain is already connected"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not create domain mapping"})
		return
	}
	a.audit(r.Context(), claims.OrgID, claims.UserID, "application.domain.create", "domain", domainID.String(), "SUCCESS", r.RemoteAddr, map[string]any{"application_id": applicationID.String()})
	writeJSON(w, http.StatusCreated, domainMappingResponse(
		domainID.String(), hostname, token, "pending_dns", environmentID, deploymentID.String(), serverID, "",
	))
}

func (a *API) verifyApplicationDomain(w http.ResponseWriter, r *http.Request, applicationID, domainID uuid.UUID) {
	claims := claimsFrom(r)
	var hostname, token string
	err := a.db.QueryRow(r.Context(), `SELECT hostname,challenge_token FROM application_domains
		WHERE id=$1 AND application_id=$2 AND organization_id=$3 AND status='pending_dns'`,
		domainID, applicationID, claims.OrgID).Scan(&hostname, &token)
	if errors.Is(err, pgx.ErrNoRows) {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "domain is not awaiting DNS verification"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not load domain challenge"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	var records []string
	if a.domainTXTLookup != nil {
		records, err = a.domainTXTLookup(ctx, "_infrapilot-challenge."+hostname)
	} else {
		records, err = net.DefaultResolver.LookupTXT(ctx, "_infrapilot-challenge."+hostname)
	}
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": "DNS TXT challenge could not be resolved"})
		return
	}
	if !containsDomainChallenge(records, token) {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": "DNS TXT challenge does not match"})
		return
	}
	tx, err := a.db.Begin(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "database unavailable"})
		return
	}
	defer tx.Rollback(r.Context())
	var serverID, organizationID string
	var environmentID, deploymentID uuid.UUID
	var hostPort int
	err = tx.QueryRow(r.Context(), `SELECT d.organization_id,d.server_id,d.environment_id,d.deployment_id,dp.host_port
		FROM application_domains d
		JOIN deployments dp ON dp.id=d.deployment_id AND dp.application_id=d.application_id
		JOIN environments e ON e.id=d.environment_id AND e.server_id=d.server_id
		JOIN servers s ON s.id=d.server_id AND `+effectiveServerStatusSQL+`='online'
		WHERE d.id=$1 AND d.application_id=$2 AND d.organization_id=$3
			AND d.status='pending_dns' AND dp.status='succeeded' AND dp.deployment_type='image' AND dp.host_port>0
			AND dp.id=(SELECT latest.id FROM deployments latest
				WHERE latest.environment_id=d.environment_id AND latest.status='succeeded'
				ORDER BY latest.completed_at DESC NULLS LAST,latest.created_at DESC LIMIT 1)
			AND NOT EXISTS (SELECT 1 FROM deployments pending
				WHERE pending.environment_id=d.environment_id AND pending.status IN ('queued','deploying'))
		FOR UPDATE OF d,e`, domainID, applicationID, claims.OrgID).Scan(
		&organizationID, &serverID, &environmentID, &deploymentID, &hostPort)
	if errors.Is(err, pgx.ErrNoRows) {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "domain deployment is no longer eligible for routing"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not validate domain mapping"})
		return
	}
	jobID := uuid.New()
	payload, err := json.Marshal(map[string]any{
		"route_id": domainID.String(), "domain": hostname, "host_port": hostPort,
		"deployment_id": deploymentID.String(),
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not encode Caddy job"})
		return
	}
	if _, err := tx.Exec(r.Context(), `INSERT INTO jobs
		(id,organization_id,server_id,type,payload,status,retry_safe,execution_target,max_attempts)
		VALUES($1,$2,$3,'caddy.domain.apply',$4,'pending',TRUE,'agent',5)`,
		jobID, organizationID, serverID, payload); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not queue Caddy route"})
		return
	}
	if _, err := tx.Exec(r.Context(), `INSERT INTO outbox(aggregate_type,aggregate_id,event_type,payload)
		VALUES('job',$1,'job.created',$2)`, jobID, payload); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not record Caddy job"})
		return
	}
	if _, err := tx.Exec(r.Context(), `UPDATE application_domains
		SET status='provisioning',agent_job_id=$2,error_message=NULL,updated_at=NOW()
		WHERE id=$1 AND status='pending_dns'`, domainID, jobID); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not update domain state"})
		return
	}
	if err := tx.Commit(r.Context()); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not commit Caddy route"})
		return
	}
	a.audit(r.Context(), claims.OrgID, claims.UserID, "application.domain.verify", "domain", domainID.String(), "SUCCESS", r.RemoteAddr, map[string]any{"job_id": jobID.String()})
	writeJSON(w, http.StatusAccepted, map[string]any{"id": domainID, "status": "provisioning", "job_id": jobID})
}

func (a *API) removeApplicationDomain(w http.ResponseWriter, r *http.Request, applicationID, domainID uuid.UUID) {
	claims := claimsFrom(r)
	tx, err := a.db.Begin(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "database unavailable"})
		return
	}
	defer tx.Rollback(r.Context())
	var organizationID, serverID, status, hostname string
	err = tx.QueryRow(r.Context(), `SELECT organization_id,server_id,status,hostname FROM application_domains
		WHERE id=$1 AND application_id=$2 AND organization_id=$3 FOR UPDATE`,
		domainID, applicationID, claims.OrgID).Scan(&organizationID, &serverID, &status, &hostname)
	if errors.Is(err, pgx.ErrNoRows) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "domain not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not load domain"})
		return
	}
	if status == "pending_dns" {
		if _, err := tx.Exec(r.Context(), `DELETE FROM application_domains WHERE id=$1`, domainID); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not delete pending domain"})
			return
		}
		if err := tx.Commit(r.Context()); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not commit domain deletion"})
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if status == "removing" {
		writeJSON(w, http.StatusAccepted, map[string]any{"id": domainID, "status": status})
		return
	}
	jobID := uuid.New()
	payload, err := json.Marshal(map[string]string{"route_id": domainID.String()})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not encode Caddy removal"})
		return
	}
	if _, err := tx.Exec(r.Context(), `INSERT INTO jobs
		(id,organization_id,server_id,type,payload,status,retry_safe,execution_target,max_attempts)
		VALUES($1,$2,$3,'caddy.domain.remove',$4,'pending',TRUE,'agent',5)`,
		jobID, organizationID, serverID, payload); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not queue Caddy removal"})
		return
	}
	if _, err := tx.Exec(r.Context(), `INSERT INTO outbox(aggregate_type,aggregate_id,event_type,payload)
		VALUES('job',$1,'job.created',$2)`, jobID, payload); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not record Caddy removal"})
		return
	}
	if _, err := tx.Exec(r.Context(), `UPDATE application_domains SET status='removing',agent_job_id=$2,updated_at=NOW()
		WHERE id=$1`, domainID, jobID); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not update domain state"})
		return
	}
	if err := tx.Commit(r.Context()); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not commit Caddy removal"})
		return
	}
	a.audit(r.Context(), claims.OrgID, claims.UserID, "application.domain.remove", "domain", domainID.String(), "SUCCESS", r.RemoteAddr, map[string]any{"hostname": hostname, "job_id": jobID.String()})
	writeJSON(w, http.StatusAccepted, map[string]any{"id": domainID, "status": "removing", "job_id": jobID})
}

func domainMappingResponse(id, hostname, token, status, environmentID, deploymentID, serverID, message string) map[string]any {
	return map[string]any{
		"id": id, "domain": hostname, "challenge_name": "_infrapilot-challenge." + hostname,
		"challenge_value": token, "status": status, "environment_id": environmentID,
		"deployment_id": deploymentID, "server_id": serverID, "error": nullableStringFromText(message),
	}
}

func containsDomainChallenge(records []string, token string) bool {
	expected := "infrapilot-domain-verification=" + token
	for _, record := range records {
		if strings.TrimSpace(record) == expected {
			return true
		}
	}
	return false
}

func validateDomainDeploymentPort(ctx context.Context, tx pgx.Tx, environmentID uuid.UUID, hostPort int, compose bool) error {
	var conflicts bool
	if compose {
		err := tx.QueryRow(ctx, `SELECT EXISTS(
			SELECT 1 FROM application_domains WHERE environment_id=$1
		)`, environmentID).Scan(&conflicts)
		if err != nil {
			return err
		}
		if conflicts {
			return errors.New("restricted Compose deployments cannot replace an environment with custom domains")
		}
		return nil
	}
	err := tx.QueryRow(ctx, `SELECT EXISTS(
		SELECT 1
		FROM application_domains d
		JOIN deployments mapped ON mapped.id=d.deployment_id
		WHERE d.environment_id=$1
			AND (d.status IN ('provisioning','removing')
				OR mapped.host_port IS DISTINCT FROM NULLIF($2,0))
	)`, environmentID, hostPort).Scan(&conflicts)
	if err != nil {
		return err
	}
	if conflicts {
		return errors.New("deployment must preserve the loopback host port used by mapped domains")
	}
	return nil
}

func nullableStringFromText(value string) any {
	if value == "" {
		return nil
	}
	return value
}
