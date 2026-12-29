package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/infrapilot/infrapilot/agent/collector"
	agentfirewall "github.com/infrapilot/infrapilot/agent/firewall"
	agentports "github.com/infrapilot/infrapilot/agent/ports"
	agentprocess "github.com/infrapilot/infrapilot/agent/process"
	"github.com/infrapilot/infrapilot/internal/agentpki"
	"github.com/infrapilot/infrapilot/internal/logredact"
)

type agentIdentityContextKey struct{}

func (a *API) agentHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/agent/v1/register", a.registerAgent)
	mux.Handle("/api/v1/agent/v1/heartbeat", a.requireAgentIdentity(http.HandlerFunc(a.agentHeartbeat)))
	mux.Handle("/api/v1/agent/v1/credentials/renew", a.requireAgentIdentity(http.HandlerFunc(a.renewAgentCertificate)))
	mux.Handle("/api/v1/agent/v1/metrics", a.requireAgentIdentity(http.HandlerFunc(a.agentMetrics)))
	mux.Handle("/api/v1/agent/v1/logs/batch", a.requireAgentIdentity(http.HandlerFunc(a.agentLogBatch)))
	mux.Handle("/api/v1/agent/v1/jobs/poll", a.requireAgentIdentity(http.HandlerFunc(a.pollAgentJob)))
	mux.Handle("/api/v1/agent/v1/jobs/", a.requireAgentIdentity(http.HandlerFunc(a.agentJobRoute)))
	return mux
}

func (a *API) createAgentRegistrationToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	if !a.requirePermission(r, "server.update") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden", "code": "FORBIDDEN"})
		return
	}
	var input struct {
		ServerName string `json:"server_name"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	input.ServerName = strings.TrimSpace(input.ServerName)
	if input.ServerName == "" || len(input.ServerName) > 150 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "server_name must contain 1 to 150 characters", "code": "VALIDATION_ERROR"})
		return
	}
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not generate registration token"})
		return
	}
	token := base64.RawURLEncoding.EncodeToString(tokenBytes)
	hash := sha256.Sum256([]byte(token))
	expiresAt := time.Now().UTC().Add(15 * time.Minute)
	claims := claimsFrom(r)
	_, err := a.db.Exec(r.Context(), `INSERT INTO server_agent_tokens(organization_id,token_hash,server_name,expires_at)
		VALUES($1,$2,$3,$4)`, claims.OrgID, hex.EncodeToString(hash[:]), input.ServerName, expiresAt)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not create registration token"})
		return
	}
	a.audit(r.Context(), claims.OrgID, claims.UserID, "server.registration_token.create", "server", input.ServerName, "SUCCESS", r.RemoteAddr, nil)
	writeJSON(w, http.StatusCreated, map[string]any{
		"registration_token": token,
		"server_name":        input.ServerName,
		"expires_at":         expiresAt,
		"agent_server_url":   env("AGENT_PUBLIC_URL", "https://localhost:8443"),
		"ca_certificate_pem": string(a.pki.CertificatePEM()),
	})
}

func (a *API) registerAgent(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var input struct {
		RegistrationToken string `json:"registration_token"`
		Name              string `json:"name"`
		Hostname          string `json:"hostname"`
		OSName            string `json:"os_name"`
		OSVersion         string `json:"os_version"`
		Architecture      string `json:"architecture"`
		AgentVersion      string `json:"agent_version"`
		CSRpem            string `json:"csr_pem"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	input.RegistrationToken = strings.TrimSpace(input.RegistrationToken)
	input.Name = strings.TrimSpace(input.Name)
	if input.RegistrationToken == "" || input.Name == "" || len(input.Name) > 150 ||
		len(input.Hostname) > 255 || len(input.OSName) > 100 || len(input.OSVersion) > 100 ||
		len(input.Architecture) > 50 || len(input.AgentVersion) > 50 || len(input.CSRpem) > 16*1024 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid agent registration payload", "code": "VALIDATION_ERROR"})
		return
	}

	tokenHash := sha256.Sum256([]byte(input.RegistrationToken))
	tx, err := a.db.Begin(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "database unavailable"})
		return
	}
	defer tx.Rollback(r.Context())
	var tokenID, organizationID, purpose string
	var reservedName sql.NullString
	var boundServerID sql.NullString
	err = tx.QueryRow(r.Context(), `SELECT id,organization_id,server_name,server_id,purpose
		FROM server_agent_tokens
		WHERE token_hash=$1 AND used_at IS NULL AND expires_at>NOW()
		FOR UPDATE`, hex.EncodeToString(tokenHash[:])).Scan(&tokenID, &organizationID, &reservedName, &boundServerID, &purpose)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "registration token is invalid, expired or already used", "code": "INVALID_REGISTRATION_TOKEN"})
		return
	}
	if reservedName.Valid && reservedName.String != "" && reservedName.String != input.Name {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "agent name does not match the registration token"})
		return
	}
	serverID := uuid.New()
	credentialGeneration := int64(1)
	if purpose == "reenroll" {
		if !boundServerID.Valid {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "re-enrollment token is no longer bound to a server", "code": "INVALID_REGISTRATION_TOKEN"})
			return
		}
		serverID, err = uuid.Parse(boundServerID.String)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "re-enrollment token has an invalid server identity"})
			return
		}
		var existingName string
		err = tx.QueryRow(r.Context(), `SELECT name FROM servers
			WHERE id=$1 AND organization_id=$2 FOR UPDATE`, serverID, organizationID).Scan(&existingName)
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "re-enrollment token server no longer exists", "code": "INVALID_REGISTRATION_TOKEN"})
			return
		}
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not lock re-enrollment server"})
			return
		}
		if reservedName.Valid && reservedName.String != existingName {
			writeJSON(w, http.StatusConflict, map[string]any{"error": "server name changed after the re-enrollment token was created"})
			return
		}
		if err := tx.QueryRow(r.Context(), `SELECT COALESCE(MAX(credential_generation),0)+1
			FROM server_credentials WHERE server_id=$1`, serverID).Scan(&credentialGeneration); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not allocate certificate generation"})
			return
		}
	} else if purpose != "register" || boundServerID.Valid {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "registration token has an invalid purpose"})
		return
	}
	certificatePEM, certificate, err := a.pki.IssueClientCertificate(serverID, []byte(input.CSRpem))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid agent certificate request"})
		return
	}
	if purpose == "reenroll" {
		_, err = tx.Exec(r.Context(), `UPDATE servers SET
			hostname=COALESCE(NULLIF($2,''),hostname),
			os_name=COALESCE(NULLIF($3,''),os_name),
			os_version=COALESCE(NULLIF($4,''),os_version),
			architecture=COALESCE(NULLIF($5,''),architecture),
			agent_version=COALESCE(NULLIF($6,''),agent_version),
			status='pending',updated_at=NOW()
			WHERE id=$1`, serverID, input.Hostname, input.OSName, input.OSVersion, input.Architecture, input.AgentVersion)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not update re-enrolled server"})
			return
		}
	} else {
		_, err = tx.Exec(r.Context(), `INSERT INTO servers
			(id,organization_id,name,hostname,os_name,os_version,architecture,agent_version,status)
			VALUES($1,$2,$3,NULLIF($4,''),NULLIF($5,''),NULLIF($6,''),NULLIF($7,''),NULLIF($8,''),'pending')`,
			serverID, organizationID, input.Name, input.Hostname, input.OSName, input.OSVersion, input.Architecture, input.AgentVersion)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not create registered server"})
			return
		}
	}
	_, err = tx.Exec(r.Context(), `INSERT INTO server_credentials
		(server_id,certificate_serial,certificate_fingerprint,status,expires_at,credential_generation)
		VALUES($1,$2,$3,'active',$4,$5)`, serverID, certificate.SerialNumber.Text(16), agentpki.Fingerprint(certificate), certificate.NotAfter, credentialGeneration)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not persist agent certificate"})
		return
	}
	if _, err = tx.Exec(r.Context(), `UPDATE server_agent_tokens SET used_at=NOW(),server_id=$2 WHERE id=$1`, tokenID, serverID); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not consume registration token"})
		return
	}
	if err := tx.Commit(r.Context()); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not complete agent registration"})
		return
	}
	action := "server.agent.register"
	if purpose == "reenroll" {
		action = "server.agent.reenroll"
	}
	a.audit(r.Context(), organizationID, "", action, "server", serverID.String(), "SUCCESS", r.RemoteAddr,
		map[string]any{"credential_generation": credentialGeneration})
	writeJSON(w, http.StatusCreated, map[string]any{
		"server_id":              serverID,
		"certificate_pem":        string(certificatePEM),
		"certificate_expires_at": certificate.NotAfter,
	})
}

func (a *API) renewAgentCertificate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var input struct {
		CSRpem string `json:"csr_pem"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	if input.CSRpem == "" || len(input.CSRpem) > 16*1024 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "csr_pem must contain a certificate request under 16 KiB", "code": "VALIDATION_ERROR"})
		return
	}
	serverID := agentServerID(r)
	peerCertificate := r.TLS.PeerCertificates[0]
	tx, err := a.db.Begin(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "database unavailable"})
		return
	}
	defer tx.Rollback(r.Context())
	var currentCredentialID string
	err = tx.QueryRow(r.Context(), `SELECT id FROM server_credentials
		WHERE server_id=$1 AND certificate_serial=$2 AND certificate_fingerprint=$3
			AND status='active' AND expires_at>NOW()
		FOR UPDATE`, serverID, peerCertificate.SerialNumber.Text(16), agentpki.Fingerprint(peerCertificate)).Scan(&currentCredentialID)
	if errors.Is(err, pgx.ErrNoRows) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "agent certificate is revoked or expired", "code": "INVALID_AGENT_CERTIFICATE"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not verify current agent credential"})
		return
	}
	var organizationID string
	if err := tx.QueryRow(r.Context(), `SELECT organization_id FROM servers WHERE id=$1 FOR UPDATE`, serverID).Scan(&organizationID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "registered server no longer exists", "code": "INVALID_AGENT_CERTIFICATE"})
		} else {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not lock registered server"})
		}
		return
	}
	var generation int64
	if err := tx.QueryRow(r.Context(), `SELECT COALESCE(MAX(credential_generation),0)+1
		FROM server_credentials WHERE server_id=$1`, serverID).Scan(&generation); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not allocate certificate generation"})
		return
	}
	certificatePEM, certificate, err := a.pki.IssueClientCertificate(serverID, []byte(input.CSRpem))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid agent certificate request"})
		return
	}
	if _, err := tx.Exec(r.Context(), `INSERT INTO server_credentials
		(server_id,certificate_serial,certificate_fingerprint,status,expires_at,credential_generation)
		VALUES($1,$2,$3,'active',$4,$5)`, serverID, certificate.SerialNumber.Text(16), agentpki.Fingerprint(certificate), certificate.NotAfter, generation); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not persist renewed agent credential"})
		return
	}
	if err := tx.Commit(r.Context()); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not complete certificate renewal"})
		return
	}
	a.audit(r.Context(), organizationID, "", "server.agent.credential.issue", "server", serverID.String(), "SUCCESS", r.RemoteAddr,
		map[string]any{"credential_generation": generation, "previous_credential_id": currentCredentialID})
	writeJSON(w, http.StatusCreated, map[string]any{
		"certificate_pem":        string(certificatePEM),
		"certificate_expires_at": certificate.NotAfter,
		"credential_generation":  generation,
	})
}

func (a *API) requireAgentIdentity(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "mTLS client certificate required", "code": "AGENT_CERTIFICATE_REQUIRED"})
			return
		}
		certificate := r.TLS.PeerCertificates[0]
		serverID, err := uuid.Parse(certificate.Subject.CommonName)
		if err != nil {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid agent identity", "code": "INVALID_AGENT_CERTIFICATE"})
			return
		}
		expectedURI := "urn:infrapilot:server:" + serverID.String()
		uriMatches := false
		for _, uri := range certificate.URIs {
			if uri.String() == expectedURI {
				uriMatches = true
				break
			}
		}
		if !uriMatches {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "agent certificate identity mismatch", "code": "INVALID_AGENT_CERTIFICATE"})
			return
		}
		tx, err := a.db.Begin(r.Context())
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "database unavailable"})
			return
		}
		defer tx.Rollback(r.Context())
		var credentialID, organizationID string
		var generation int64
		err = tx.QueryRow(r.Context(), `SELECT c.id,c.credential_generation,s.organization_id
			FROM server_credentials c
			JOIN servers s ON s.id=c.server_id
			WHERE c.server_id=$1 AND c.certificate_serial=$2 AND c.certificate_fingerprint=$3
				AND c.status='active' AND c.expires_at>NOW()`,
			serverID, certificate.SerialNumber.Text(16), agentpki.Fingerprint(certificate)).Scan(&credentialID, &generation, &organizationID)
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "agent certificate is revoked or expired", "code": "INVALID_AGENT_CERTIFICATE"})
			return
		}
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not verify agent certificate"})
			return
		}
		command, err := tx.Exec(r.Context(), `UPDATE server_credentials
			SET status='revoked',revoked_at=NOW(),revocation_reason='superseded by a newer credential'
			WHERE server_id=$1 AND status='active' AND credential_generation<$2`,
			serverID, generation)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not retire previous agent credentials"})
			return
		}
		if err := tx.Commit(r.Context()); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not validate agent credential"})
			return
		}
		if command.RowsAffected() > 0 {
			a.audit(r.Context(), organizationID, "", "server.agent.credentials.rotate", "server", serverID.String(), "SUCCESS", r.RemoteAddr,
				map[string]any{"credential_id": credentialID, "credential_generation": generation, "revoked_count": command.RowsAffected()})
		}
		ctx := context.WithValue(r.Context(), agentIdentityContextKey{}, serverID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func agentServerID(r *http.Request) uuid.UUID {
	id, _ := r.Context().Value(agentIdentityContextKey{}).(uuid.UUID)
	return id
}

func (a *API) agentHeartbeat(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var input struct {
		AgentVersion string `json:"agent_version"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	if len(input.AgentVersion) > 50 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "agent_version is too long"})
		return
	}
	serverID := agentServerID(r)
	result, err := a.db.Exec(r.Context(), `UPDATE servers
		SET status='online',last_seen_at=NOW(),agent_version=COALESCE(NULLIF($2,''),agent_version),updated_at=NOW()
		WHERE id=$1`, serverID, input.AgentVersion)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not record heartbeat"})
		return
	}
	if result.RowsAffected() != 1 {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "registered server not found"})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) agentMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var metrics collector.Metrics
	if !decodeJSON(w, r, &metrics) {
		return
	}
	now := time.Now().UTC()
	if metrics.CollectedAt.IsZero() {
		metrics.CollectedAt = now
	}
	if metrics.CollectedAt.Before(now.Add(-10*time.Minute)) || metrics.CollectedAt.After(now.Add(time.Minute)) ||
		metrics.CPUUsage < 0 || metrics.CPUUsage > 100 || metrics.MemoryUsed < 0 || metrics.MemoryTotal < 0 ||
		metrics.DiskUsed < 0 || metrics.DiskTotal < 0 || metrics.NetworkRX < 0 || metrics.NetworkTX < 0 ||
		metrics.MemoryUsed > metrics.MemoryTotal || metrics.DiskUsed > metrics.DiskTotal {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid metrics payload", "code": "VALIDATION_ERROR"})
		return
	}
	_, err := a.db.Exec(r.Context(), `INSERT INTO server_metrics
		(server_id,cpu_usage,memory_used,memory_total,disk_used,disk_total,network_rx,network_tx,collected_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`, agentServerID(r), metrics.CPUUsage,
		metrics.MemoryUsed, metrics.MemoryTotal, metrics.DiskUsed, metrics.DiskTotal,
		metrics.NetworkRX, metrics.NetworkTX, metrics.CollectedAt)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not persist server metrics"})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) pollAgentJob(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	serverID := agentServerID(r)
	tx, err := a.db.Begin(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not begin agent lease reconciliation"})
		return
	}
	defer tx.Rollback(r.Context())
	rows, err := tx.Query(r.Context(), `UPDATE jobs SET
		status=CASE WHEN retry_safe AND attempts<max_attempts THEN 'pending' ELSE 'failed' END,
		available_at=CASE WHEN retry_safe AND attempts<max_attempts THEN NOW() ELSE available_at END,
		error_message=CASE WHEN retry_safe AND attempts<max_attempts THEN error_message ELSE 'agent lease expired; retry is not safe' END,
		lease_until=NULL,lease_token=NULL,updated_at=NOW()
		WHERE server_id=$1 AND execution_target='agent' AND status IN ('leased','running') AND lease_until<NOW()
		RETURNING id,type,status,COALESCE(error_message,'')`, serverID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not reconcile expired agent jobs"})
		return
	}
	type expiredAgentJob struct {
		id                   uuid.UUID
		jobType, status, err string
	}
	var expiredJobs []expiredAgentJob
	for rows.Next() {
		var job expiredAgentJob
		if err := rows.Scan(&job.id, &job.jobType, &job.status, &job.err); err != nil {
			rows.Close()
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not read expired agent jobs"})
			return
		}
		expiredJobs = append(expiredJobs, job)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not read expired agent jobs"})
		return
	}
	rows.Close()
	for _, job := range expiredJobs {
		if job.status == "failed" && isDeploymentAgentJob(job.jobType) {
			if err := failDeploymentAgentJob(r.Context(), tx, job.id, job.err); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not mark expired deployment failed"})
				return
			}
		}
		if job.status == "failed" && isCaddyDomainAgentJob(job.jobType) {
			if err := failCaddyDomainJob(r.Context(), tx, job.id, job.err); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not mark expired domain job failed"})
				return
			}
		}
	}
	if err := tx.Commit(r.Context()); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not commit agent lease reconciliation"})
		return
	}
	var id, jobType, leaseToken string
	var payload []byte
	err = a.db.QueryRow(r.Context(), `WITH candidate AS (
		SELECT id FROM jobs
		WHERE server_id=$1 AND execution_target='agent' AND status IN ('pending','queued')
			AND attempts<max_attempts AND available_at<=NOW()
		ORDER BY created_at FOR UPDATE SKIP LOCKED LIMIT 1
	)
	UPDATE jobs SET status='leased',attempts=attempts+1,lease_until=NOW()+INTERVAL '5 minutes',
		lease_token=gen_random_uuid(),updated_at=NOW()
	FROM candidate WHERE jobs.id=candidate.id
	RETURNING jobs.id,jobs.type,jobs.payload,jobs.lease_token::text`, serverID).Scan(&id, &jobType, &payload, &leaseToken)
	if errors.Is(err, pgx.ErrNoRows) {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not claim agent job"})
		return
	}
	if isDeploymentAgentJob(jobType) {
		jobID, parseErr := uuid.Parse(id)
		var payloadFields map[string]json.RawMessage
		if parseErr != nil || json.Unmarshal(payload, &payloadFields) != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "deployment job payload is invalid"})
			return
		}
		var deploymentIDText string
		if json.Unmarshal(payloadFields["deployment_id"], &deploymentIDText) != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "deployment job is missing its deployment ID"})
			return
		}
		deploymentID, parseErr := uuid.Parse(deploymentIDText)
		if parseErr != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "deployment job has an invalid deployment ID"})
			return
		}
		variables, err := a.decryptDeploymentVariables(r.Context(), deploymentID, jobID, serverID)
		if err != nil {
			log.Printf("prepare deployment environment for Agent job %s failed: %v", jobID, err)
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not prepare deployment environment"})
			return
		}
		encodedVariables, err := json.Marshal(variables)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not encode deployment environment"})
			return
		}
		payloadFields["environment_variables"] = encodedVariables
		payload, err = json.Marshal(payloadFields)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not encode deployment job"})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"job": map[string]any{
		"id": id, "type": jobType, "payload": json.RawMessage(payload), "lease_token": leaseToken,
	}})
}

func failDeploymentAgentJob(ctx context.Context, tx pgx.Tx, jobID uuid.UUID, message string) error {
	if len(message) > 4096 {
		message = message[:4096]
	}
	var deploymentID uuid.UUID
	err := tx.QueryRow(ctx, `UPDATE deployments SET status='failed',error_message=$2,completed_at=NOW()
		WHERE agent_job_id=$1 AND status='deploying' RETURNING id`, jobID, message).Scan(&deploymentID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("mark deployment failed after Agent lease expiry: %w", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO deployment_logs(deployment_id,level,message)
		VALUES($1,'error',$2)`, deploymentID, message); err != nil {
		return fmt.Errorf("record expired deployment failure: %w", err)
	}
	return nil
}

func (a *API) agentJobRoute(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/agent/v1/jobs/"), "/"), "/")
	if len(parts) != 2 {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "agent job route not found"})
		return
	}
	jobID, err := uuid.Parse(parts[0])
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid job id"})
		return
	}
	switch {
	case parts[1] == "ack" && r.Method == http.MethodPost:
		var input struct {
			LeaseToken string `json:"lease_token"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		leaseToken, err := uuid.Parse(input.LeaseToken)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "valid lease_token is required"})
			return
		}
		result, err := a.db.Exec(r.Context(), `UPDATE jobs SET status='running',lease_until=NOW()+INTERVAL '5 minutes',updated_at=NOW()
			WHERE id=$1 AND server_id=$2 AND execution_target='agent' AND status='leased'
				AND lease_until>NOW() AND lease_token=$3`, jobID, agentServerID(r), leaseToken)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not acknowledge job"})
			return
		}
		if result.RowsAffected() != 1 {
			writeJSON(w, http.StatusConflict, map[string]any{"error": "job lease is invalid or expired"})
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case parts[1] == "result" && r.Method == http.MethodPost:
		a.completeAgentJob(w, r, jobID)
	default:
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "agent job route not found"})
	}
}

func (a *API) completeAgentJob(w http.ResponseWriter, r *http.Request, jobID uuid.UUID) {
	var input struct {
		Status     string          `json:"status"`
		Result     json.RawMessage `json:"result"`
		Error      string          `json:"error"`
		LeaseToken string          `json:"lease_token"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	if input.Status != "succeeded" && input.Status != "failed" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "status must be succeeded or failed"})
		return
	}
	if len(input.Result) == 0 {
		input.Result = json.RawMessage(`{}`)
	}
	if !json.Valid(input.Result) || len(input.Result) > 256*1024 || len(input.Error) > 4096 ||
		(input.Status == "failed" && strings.TrimSpace(input.Error) == "") {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid job result payload"})
		return
	}
	leaseToken, err := uuid.Parse(input.LeaseToken)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "valid lease_token is required"})
		return
	}
	serverID := agentServerID(r)
	tx, err := a.db.Begin(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "database unavailable"})
		return
	}
	defer tx.Rollback(r.Context())
	var jobType, organizationID string
	var payload []byte
	err = tx.QueryRow(r.Context(), `SELECT type,payload,organization_id::text FROM jobs
		WHERE id=$1 AND server_id=$2 AND execution_target='agent' AND status='running'
			AND lease_until>NOW() AND lease_token=$3 FOR UPDATE`, jobID, serverID, leaseToken).Scan(&jobType, &payload, &organizationID)
	if errors.Is(err, pgx.ErrNoRows) {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "job is not running for this agent"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not load agent job"})
		return
	}
	if input.Status == "succeeded" && jobType == "system.service.logs" {
		sanitized, err := validateServiceLogsResult(payload, input.Result)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid system service logs result"})
			return
		}
		input.Result = sanitized
	}
	if _, err := tx.Exec(r.Context(), `UPDATE jobs SET status=$2,result=$3,error_message=NULLIF($4,''),
		lease_until=NULL,lease_token=NULL,updated_at=NOW() WHERE id=$1`, jobID, input.Status, input.Result, input.Error); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not save agent job result"})
		return
	}
	if input.Status == "succeeded" && jobType == "system.service.list" {
		var services []struct {
			Name        string `json:"name"`
			ActiveState string `json:"active_state"`
			SubState    string `json:"sub_state"`
			Enabled     string `json:"enabled"`
		}
		if err := json.Unmarshal(input.Result, &services); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid system service inventory result"})
			return
		}
		for _, service := range services {
			if service.Name == "" || len(service.Name) > 255 {
				continue
			}
			serviceStatus := strings.TrimSpace(service.ActiveState + "/" + service.SubState)
			if _, err := tx.Exec(r.Context(), `INSERT INTO server_services(server_id,service_name,service_status,enabled,updated_at)
				VALUES($1,$2,$3,$4,NOW())
				ON CONFLICT(server_id,service_name) DO UPDATE SET service_status=EXCLUDED.service_status,
				enabled=EXCLUDED.enabled,updated_at=NOW()`, serverID, service.Name, serviceStatus, service.Enabled == "enabled"); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not update service inventory"})
				return
			}
		}
	}
	if input.Status == "succeeded" && strings.HasPrefix(jobType, "system.service.") &&
		jobType != "system.service.list" && jobType != "system.service.logs" {
		var jobInput struct {
			Service string `json:"service"`
		}
		var serviceResult struct {
			ActiveState string `json:"active_state"`
			SubState    string `json:"sub_state"`
			Enabled     string `json:"enabled"`
		}
		if json.Unmarshal(payload, &jobInput) == nil && jobInput.Service != "" &&
			json.Unmarshal(input.Result, &serviceResult) == nil {
			serviceStatus := strings.TrimSpace(serviceResult.ActiveState + "/" + serviceResult.SubState)
			enabled := serviceResult.Enabled == "enabled"
			if _, err := tx.Exec(r.Context(), `INSERT INTO server_services(server_id,service_name,service_status,enabled,updated_at)
				VALUES($1,$2,$3,$4,NOW())
				ON CONFLICT(server_id,service_name) DO UPDATE SET service_status=EXCLUDED.service_status,
				enabled=EXCLUDED.enabled,updated_at=NOW()`, serverID, jobInput.Service, serviceStatus, enabled); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not update service inventory"})
				return
			}
		}
	}
	if input.Status == "succeeded" && jobType == "docker.container.list" {
		var containers []struct {
			ID     string   `json:"id"`
			Names  []string `json:"names"`
			Image  string   `json:"image"`
			State  string   `json:"state"`
			Status string   `json:"status"`
		}
		if err := json.Unmarshal(input.Result, &containers); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid container inventory result"})
			return
		}
		for _, container := range containers {
			if strings.TrimSpace(container.ID) == "" || len(container.ID) > 128 ||
				len(container.Image) > 2048 || len(container.State) > 50 || len(container.Status) > 4096 {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid container inventory result"})
				return
			}
		}
		if _, err := tx.Exec(r.Context(), `DELETE FROM server_containers WHERE server_id=$1`, serverID); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not replace container inventory"})
			return
		}
		for _, container := range containers {
			names, err := json.Marshal(container.Names)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not encode container names"})
				return
			}
			if container.Names == nil {
				names = []byte("[]")
			}
			if _, err := tx.Exec(r.Context(), `INSERT INTO server_containers
				(server_id,container_id,names,image,state,status,updated_at)
				VALUES($1,$2,$3,$4,$5,$6,NOW())`,
				serverID, container.ID, names, container.Image, container.State, container.Status); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not save container inventory"})
				return
			}
		}
	}
	if input.Status == "succeeded" && jobType == "system.process.list" {
		var snapshot agentprocess.Snapshot
		if err := json.Unmarshal(input.Result, &snapshot); err != nil || agentprocess.ValidateSnapshot(snapshot) != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid process inventory result"})
			return
		}
		if _, err := tx.Exec(r.Context(), `INSERT INTO server_process_inventory(server_id,truncated,collected_at)
			VALUES($1,$2,$3) ON CONFLICT(server_id) DO UPDATE SET
			truncated=EXCLUDED.truncated,collected_at=EXCLUDED.collected_at`,
			serverID, snapshot.Truncated, snapshot.CollectedAt); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not save process inventory metadata"})
			return
		}
		if _, err := tx.Exec(r.Context(), `DELETE FROM server_processes WHERE server_id=$1`, serverID); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not replace process inventory"})
			return
		}
		for _, item := range snapshot.Processes {
			if _, err := tx.Exec(r.Context(), `INSERT INTO server_processes(server_id,pid,name,status)
				VALUES($1,$2,$3,$4)`, serverID, item.PID, item.Name, item.Status); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not save process inventory"})
				return
			}
		}
	}
	if input.Status == "succeeded" && jobType == "system.port.list" {
		var snapshot agentports.Snapshot
		if err := json.Unmarshal(input.Result, &snapshot); err != nil || agentports.ValidateSnapshot(snapshot) != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid listening port inventory result"})
			return
		}
		if _, err := tx.Exec(r.Context(), `INSERT INTO server_port_inventory(server_id,truncated,collected_at)
			VALUES($1,$2,$3) ON CONFLICT(server_id) DO UPDATE SET
			truncated=EXCLUDED.truncated,collected_at=EXCLUDED.collected_at`,
			serverID, snapshot.Truncated, snapshot.CollectedAt); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not save listening port inventory metadata"})
			return
		}
		if _, err := tx.Exec(r.Context(), `DELETE FROM server_listening_ports WHERE server_id=$1`, serverID); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not replace listening port inventory"})
			return
		}
		for _, item := range snapshot.Ports {
			if _, err := tx.Exec(r.Context(), `INSERT INTO server_listening_ports(server_id,protocol,address,port,pid)
				VALUES($1,$2,$3,$4,$5)`, serverID, item.Protocol, item.Address, item.Port, item.PID); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not save listening port inventory"})
				return
			}
		}
	}
	if input.Status == "succeeded" && jobType == "system.firewall.list" {
		var snapshot agentfirewall.Snapshot
		if err := json.Unmarshal(input.Result, &snapshot); err != nil || agentfirewall.ValidateSnapshot(snapshot) != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid firewall inventory result"})
			return
		}
		encoded, err := json.Marshal(snapshot)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not encode firewall inventory"})
			return
		}
		if _, err := tx.Exec(r.Context(), `INSERT INTO server_firewall_inventory(server_id,snapshot,collected_at)
			VALUES($1,$2,$3) ON CONFLICT(server_id) DO UPDATE SET
			snapshot=EXCLUDED.snapshot,collected_at=EXCLUDED.collected_at`,
			serverID, encoded, snapshot.CollectedAt); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not save firewall inventory"})
			return
		}
	}
	if isDeploymentAgentJob(jobType) {
		if input.Status == "succeeded" {
			var deploymentResult struct {
				ContainerID     string   `json:"container_id"`
				State           string   `json:"state"`
				HealthStatus    string   `json:"health_status"`
				CleanupWarnings []string `json:"cleanup_warnings"`
			}
			if err := json.Unmarshal(input.Result, &deploymentResult); err != nil ||
				strings.TrimSpace(deploymentResult.ContainerID) == "" || len(deploymentResult.ContainerID) > 128 ||
				deploymentResult.State != "running" || len(deploymentResult.HealthStatus) > 50 {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid Docker image deployment result"})
				return
			}
			command, err := tx.Exec(r.Context(), `UPDATE deployments SET status='succeeded',container_id=$2,
				error_message=NULL,completed_at=NOW()
				WHERE agent_job_id=$1 AND status='deploying'`, jobID, deploymentResult.ContainerID)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not save deployment result"})
				return
			}
			if command.RowsAffected() != 1 {
				writeJSON(w, http.StatusConflict, map[string]any{"error": "deployment is no longer awaiting this Agent result"})
				return
			}
			if _, err := tx.Exec(r.Context(), `UPDATE application_domains d
				SET deployment_id=updated.id,updated_at=NOW()
				FROM deployments updated
				WHERE updated.agent_job_id=$1 AND d.environment_id=updated.environment_id
					AND d.status IN ('pending_dns','active','failed')`,
				jobID); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not update custom domain deployment reference"})
				return
			}
			if _, err := tx.Exec(r.Context(), `INSERT INTO deployment_logs(deployment_id,level,message)
				SELECT id,'info',$2 FROM deployments WHERE agent_job_id=$1`,
				jobID, "Deployment succeeded; container "+deploymentResult.ContainerID+" is "+deploymentResult.HealthStatus); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not record deployment success"})
				return
			}
			if len(deploymentResult.CleanupWarnings) > 16 {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "too many deployment cleanup warnings"})
				return
			}
			for _, warning := range deploymentResult.CleanupWarnings {
				if len(warning) == 0 || len(warning) > 512 {
					writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid deployment cleanup warning"})
					return
				}
				if _, err := tx.Exec(r.Context(), `INSERT INTO deployment_logs(deployment_id,level,message)
					SELECT id,'warning',$2 FROM deployments WHERE agent_job_id=$1`, jobID, warning); err != nil {
					writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not record deployment cleanup warning"})
					return
				}
			}
		} else {
			message := strings.TrimSpace(input.Error)
			if len(message) > 4096 {
				message = message[:4096]
			}
			command, err := tx.Exec(r.Context(), `UPDATE deployments SET status='failed',error_message=$2,completed_at=NOW()
				WHERE agent_job_id=$1 AND status='deploying'`, jobID, message)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not save deployment failure"})
				return
			}
			if command.RowsAffected() != 1 {
				writeJSON(w, http.StatusConflict, map[string]any{"error": "deployment is no longer awaiting this Agent result"})
				return
			}
			if _, err := tx.Exec(r.Context(), `INSERT INTO deployment_logs(deployment_id,level,message)
				SELECT id,'error',$2 FROM deployments WHERE agent_job_id=$1`, jobID, message); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not record deployment failure"})
				return
			}
		}
	}
	if isCaddyDomainAgentJob(jobType) {
		if err := completeCaddyDomainJob(r.Context(), tx, jobID, jobType, payload, input.Status, input.Result, input.Error); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid or stale Caddy domain job result"})
			return
		}
	}
	if err := tx.Commit(r.Context()); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not commit agent job result"})
		return
	}
	a.audit(r.Context(), organizationID, "", "agent.job."+input.Status, "job", jobID.String(), strings.ToUpper(input.Status), r.RemoteAddr, map[string]any{"server_id": serverID})
	w.WriteHeader(http.StatusNoContent)
}

func validateServiceLogsResult(payload, result json.RawMessage) (json.RawMessage, error) {
	var jobInput struct {
		Service string `json:"service"`
	}
	var output struct {
		Service string `json:"service"`
		Logs    string `json:"logs"`
	}
	if json.Unmarshal(payload, &jobInput) != nil || !validServiceUnit.MatchString(jobInput.Service) ||
		json.Unmarshal(result, &output) != nil || output.Service != jobInput.Service ||
		len(output.Logs) > 64*1024 {
		return nil, errors.New("invalid service logs result")
	}
	logs := strings.TrimSuffix(output.Logs, "\n")
	if logs != "" && strings.Count(logs, "\n")+1 > 200 {
		return nil, errors.New("service logs result exceeds line limit")
	}
	output.Logs = logredact.String(output.Logs)
	if len(output.Logs) > 64*1024 {
		return nil, errors.New("service logs result exceeds byte limit after redaction")
	}
	return json.Marshal(output)
}

func isAgentJob(jobType string) bool {
	return jobType == "server.inventory" || jobType == "docker.image.list" || isDeploymentAgentJob(jobType) || jobType == "system.process.list" ||
		jobType == "system.port.list" || jobType == "system.firewall.list" || strings.HasPrefix(jobType, "system.service.") ||
		strings.HasPrefix(jobType, "docker.container.") || isCaddyDomainAgentJob(jobType)
}

func retrySafeAgentJob(jobType string) bool {
	switch jobType {
	case "server.inventory", "system.process.list", "system.port.list", "system.firewall.list", "docker.image.deploy", "docker.compose.deploy", "system.service.list", "system.service.status",
		"system.service.start", "system.service.stop", "system.service.enable", "system.service.disable",
		"system.service.logs", "docker.container.list", "docker.container.inspect", "docker.container.logs",
		"docker.container.start", "docker.container.stop", "docker.image.list", "caddy.domain.apply", "caddy.domain.remove":
		return true
	default:
		return false
	}

}

func isCaddyDomainAgentJob(jobType string) bool {
	return jobType == "caddy.domain.apply" || jobType == "caddy.domain.remove"
}

func isDeploymentAgentJob(jobType string) bool {
	return jobType == "docker.image.deploy" || jobType == "docker.compose.deploy"
}
