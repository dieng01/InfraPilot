package main

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func (a *API) serverCredentialRoute(w http.ResponseWriter, r *http.Request, serverID uuid.UUID, parts []string) {
	if len(parts) == 0 && r.Method == http.MethodGet {
		a.listServerCredentials(w, r, serverID)
		return
	}
	if len(parts) == 1 && parts[0] == "re-enrollment-token" && r.Method == http.MethodPost {
		a.createServerReenrollmentToken(w, r, serverID)
		return
	}
	if len(parts) == 1 && parts[0] == "revoke-all" && r.Method == http.MethodPost {
		a.revokeAllServerCredentials(w, r, serverID)
		return
	}
	if len(parts) == 2 && parts[1] == "revoke" && r.Method == http.MethodPost {
		a.revokeServerCredential(w, r, serverID, parts[0])
		return
	}
	writeJSON(w, http.StatusNotFound, map[string]any{"error": "credential route not found"})
}

func (a *API) listServerCredentials(w http.ResponseWriter, r *http.Request, serverID uuid.UUID) {
	if !a.requirePermission(r, "server.read") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden", "code": "FORBIDDEN"})
		return
	}
	rows, err := a.db.Query(r.Context(), `SELECT id,certificate_serial,certificate_fingerprint,
		CASE WHEN status='revoked' THEN 'revoked'
			WHEN expires_at IS NULL OR expires_at<=NOW() THEN 'expired' ELSE 'active' END,
		expires_at,created_at,revoked_at,revocation_reason,credential_generation
		FROM server_credentials WHERE server_id=$1
		ORDER BY credential_generation DESC LIMIT 100`, serverID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not list server credentials"})
		return
	}
	defer rows.Close()
	credentials := make([]map[string]any, 0)
	for rows.Next() {
		var id, status string
		var serial, fingerprint sql.NullString
		var expiresAt sql.NullTime
		var createdAt time.Time
		var revokedAt sql.NullTime
		var reason sql.NullString
		var generation int64
		if err := rows.Scan(&id, &serial, &fingerprint, &status, &expiresAt, &createdAt, &revokedAt, &reason, &generation); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not read server credentials"})
			return
		}
		var expiresAtValue any
		if expiresAt.Valid {
			expiresAtValue = expiresAt.Time
		}
		var revokedAtValue any
		if revokedAt.Valid {
			revokedAtValue = revokedAt.Time
		}
		credentials = append(credentials, map[string]any{
			"id": id, "serial": nullableString(serial), "fingerprint": nullableString(fingerprint), "status": status,
			"expires_at": expiresAtValue, "created_at": createdAt, "revoked_at": revokedAtValue,
			"revocation_reason": reason.String, "generation": generation,
		})
	}
	if err := rows.Err(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not read server credentials"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": credentials})
}

func (a *API) createServerReenrollmentToken(w http.ResponseWriter, r *http.Request, serverID uuid.UUID) {
	if !a.requirePermission(r, "server.update") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden", "code": "FORBIDDEN"})
		return
	}
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not generate re-enrollment token"})
		return
	}
	token := base64.RawURLEncoding.EncodeToString(tokenBytes)
	hash := sha256.Sum256([]byte(token))
	expiresAt := time.Now().UTC().Add(15 * time.Minute)
	claims := claimsFrom(r)

	tx, err := a.db.Begin(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "database unavailable"})
		return
	}
	defer tx.Rollback(r.Context())
	var serverName string
	if err := tx.QueryRow(r.Context(), `SELECT name FROM servers
		WHERE id=$1 AND organization_id=$2 FOR UPDATE`, serverID, claims.OrgID).Scan(&serverName); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "server not found"})
		} else {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not lock server"})
		}
		return
	}
	if _, err := tx.Exec(r.Context(), `UPDATE server_agent_tokens SET expires_at=NOW()
		WHERE server_id=$1 AND purpose='reenroll' AND used_at IS NULL AND expires_at>NOW()`, serverID); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not invalidate previous re-enrollment tokens"})
		return
	}
	if _, err := tx.Exec(r.Context(), `INSERT INTO server_agent_tokens
		(organization_id,token_hash,server_name,server_id,purpose,expires_at)
		VALUES($1,$2,$3,$4,'reenroll',$5)`, claims.OrgID, hex.EncodeToString(hash[:]), serverName, serverID, expiresAt); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not create re-enrollment token"})
		return
	}
	if err := tx.Commit(r.Context()); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not complete re-enrollment token creation"})
		return
	}
	a.audit(r.Context(), claims.OrgID, claims.UserID, "server.agent.reenrollment_token.create", "server", serverID.String(), "SUCCESS", r.RemoteAddr, nil)
	writeJSON(w, http.StatusCreated, map[string]any{
		"registration_token": token,
		"server_id":          serverID,
		"server_name":        serverName,
		"expires_at":         expiresAt,
		"agent_server_url":   env("AGENT_PUBLIC_URL", "https://localhost:8443"),
		"ca_certificate_pem": string(a.pki.CertificatePEM()),
	})
}

func (a *API) revokeServerCredential(w http.ResponseWriter, r *http.Request, serverID uuid.UUID, rawCredentialID string) {
	if !a.requirePermission(r, "server.update") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden", "code": "FORBIDDEN"})
		return
	}
	credentialID, err := uuid.Parse(rawCredentialID)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid credential id", "code": "VALIDATION_ERROR"})
		return
	}
	reason, ok := credentialRevocationReason(w, r)
	if !ok {
		return
	}
	claims := claimsFrom(r)
	tx, err := a.db.Begin(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "database unavailable"})
		return
	}
	defer tx.Rollback(r.Context())
	var status string
	err = tx.QueryRow(r.Context(), `SELECT status FROM server_credentials
		WHERE id=$1 AND server_id=$2 FOR UPDATE`, credentialID, serverID).Scan(&status)
	if errors.Is(err, pgx.ErrNoRows) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "credential not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not read credential"})
		return
	}
	revoked := status == "active"
	if revoked {
		if _, err := tx.Exec(r.Context(), `UPDATE server_credentials
			SET status='revoked',revoked_at=NOW(),revocation_reason=$3
			WHERE id=$1 AND server_id=$2`, credentialID, serverID, reason); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not revoke credential"})
			return
		}
	}
	if err := tx.Commit(r.Context()); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not complete credential revocation"})
		return
	}
	if revoked {
		a.audit(r.Context(), claims.OrgID, claims.UserID, "server.agent.credential.revoke", "server_credential",
			credentialID.String(), "SUCCESS", r.RemoteAddr, map[string]any{"server_id": serverID, "reason": reason})
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) revokeAllServerCredentials(w http.ResponseWriter, r *http.Request, serverID uuid.UUID) {
	if !a.requirePermission(r, "server.update") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden", "code": "FORBIDDEN"})
		return
	}
	reason, ok := credentialRevocationReason(w, r)
	if !ok {
		return
	}
	claims := claimsFrom(r)
	command, err := a.db.Exec(r.Context(), `UPDATE server_credentials
		SET status='revoked',revoked_at=NOW(),revocation_reason=$2
		WHERE server_id=$1 AND status='active'`, serverID, reason)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not revoke server credentials"})
		return
	}
	if command.RowsAffected() > 0 {
		a.audit(r.Context(), claims.OrgID, claims.UserID, "server.agent.credentials.revoke_all", "server",
			serverID.String(), "SUCCESS", r.RemoteAddr,
			map[string]any{"revoked_count": command.RowsAffected(), "reason": reason})
	}
	w.WriteHeader(http.StatusNoContent)
}

func credentialRevocationReason(w http.ResponseWriter, r *http.Request) (string, bool) {
	var input struct {
		Reason string `json:"reason"`
	}
	if !decodeJSON(w, r, &input) {
		return "", false
	}
	input.Reason = strings.TrimSpace(input.Reason)
	if len(input.Reason) > 250 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "reason must not exceed 250 characters", "code": "VALIDATION_ERROR"})
		return "", false
	}
	if input.Reason == "" {
		input.Reason = "operator revoked"
	}
	return input.Reason, true
}
