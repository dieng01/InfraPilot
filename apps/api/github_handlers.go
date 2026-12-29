package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

var validGitHubCommitSHA = regexp.MustCompile(`^[0-9a-f]{40,64}$`)

func (a *API) githubInstallations(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		if !a.requirePermission(r, "deployment.read") {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden", "code": "FORBIDDEN"})
			return
		}
		rows, err := a.db.Query(r.Context(), `SELECT installation_id,account_login,account_type,status,created_at
			FROM github_installations WHERE organization_id=$1 ORDER BY account_login`,
			claimsFrom(r).OrgID)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not list GitHub App installations"})
			return
		}
		defer rows.Close()
		data := make([]map[string]any, 0)
		for rows.Next() {
			var installationID int64
			var login, accountType, status string
			var createdAt time.Time
			if err := rows.Scan(&installationID, &login, &accountType, &status, &createdAt); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not read GitHub App installations"})
				return
			}
			data = append(data, map[string]any{
				"installation_id": installationID, "account_login": login,
				"account_type": accountType, "status": status, "created_at": createdAt,
			})
		}
		if err := rows.Err(); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not read GitHub App installations"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": data})
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	if !a.requirePermission(r, "security.manage") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden", "code": "FORBIDDEN"})
		return
	}
	if a.githubApp == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "GitHub App integration is not configured"})
		return
	}
	state, stateHash, err := newGitHubState()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not start GitHub App installation"})
		return
	}
	claims := claimsFrom(r)
	if _, err := a.db.Exec(r.Context(), `DELETE FROM github_installation_states WHERE expires_at<=NOW()`); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not prepare GitHub App installation"})
		return
	}
	if _, err := a.db.Exec(r.Context(), `INSERT INTO github_installation_states(state_hash,organization_id,user_id,expires_at)
		VALUES($1,$2,$3,NOW()+INTERVAL '10 minutes')`, stateHash, claims.OrgID, claims.UserID); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not save GitHub App installation state"})
		return
	}
	installURL, err := url.Parse(a.githubApp.installationURL())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not create GitHub App installation URL"})
		return
	}
	query := installURL.Query()
	query.Set("state", state)
	installURL.RawQuery = query.Encode()
	writeJSON(w, http.StatusOK, map[string]any{"url": installURL.String(), "expires_in_seconds": 600})
}

func (a *API) githubSetup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	if a.githubApp == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "GitHub App integration is not configured"})
		return
	}
	state := r.URL.Query().Get("state")
	installationID, err := strconv.ParseInt(r.URL.Query().Get("installation_id"), 10, 64)
	if err != nil || installationID < 1 || r.URL.Query().Get("setup_action") != "install" ||
		len(state) != 64 || strings.Trim(state, "0123456789abcdef") != "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid GitHub App setup callback"})
		return
	}
	stateHash := githubStateHash(state)
	var organizationID, userID string
	if err := a.db.QueryRow(r.Context(), `SELECT organization_id::text,user_id::text
		FROM github_installation_states WHERE state_hash=$1 AND expires_at>NOW()`,
		stateHash).Scan(&organizationID, &userID); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "GitHub App setup state is invalid or expired"})
		return
	}
	installation, err := a.githubApp.verifyInstallation(r.Context(), installationID)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "could not verify GitHub App installation"})
		return
	}
	tx, err := a.db.Begin(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "database unavailable"})
		return
	}
	defer tx.Rollback(r.Context())
	var consumedOrgID, consumedUserID string
	if err := tx.QueryRow(r.Context(), `DELETE FROM github_installation_states
		WHERE state_hash=$1 AND expires_at>NOW()
		RETURNING organization_id::text,user_id::text`, stateHash).Scan(&consumedOrgID, &consumedUserID); err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "GitHub App setup state was already used or expired"})
		return
	}
	if consumedOrgID != organizationID || consumedUserID != userID {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "GitHub App setup state changed"})
		return
	}
	command, err := tx.Exec(r.Context(), `INSERT INTO github_installations
		(installation_id,organization_id,account_login,account_type,status,connected_by)
		VALUES($1,$2,$3,$4,'active',$5)
		ON CONFLICT(installation_id) DO UPDATE SET
			account_login=EXCLUDED.account_login,account_type=EXCLUDED.account_type,status='active',
			connected_by=EXCLUDED.connected_by,updated_at=NOW()
		WHERE github_installations.organization_id=EXCLUDED.organization_id`,
		installation.ID, organizationID, installation.Account.Login, installation.Account.Type, userID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not save GitHub App installation"})
		return
	}
	if command.RowsAffected() != 1 {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "GitHub App installation is already connected to another organization"})
		return
	}
	if err := tx.Commit(r.Context()); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not commit GitHub App installation"})
		return
	}
	a.audit(r.Context(), organizationID, userID, "github.installation.connect", "github_installation",
		strconv.FormatInt(installationID, 10), "SUCCESS", r.RemoteAddr, map[string]any{"account": installation.Account.Login})
	http.Redirect(w, r, strings.TrimRight(a.passwordResetBaseURL, "/")+
		"/?github_app=connected&installation_id="+strconv.FormatInt(installationID, 10), http.StatusSeeOther)
}

func (a *API) githubInstallationRoute(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) != 6 || parts[0] != "api" || parts[1] != "v1" ||
		parts[2] != "github" || parts[3] != "installations" || parts[5] != "repositories" {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "GitHub installation route not found"})
		return
	}
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	if !a.requirePermission(r, "deployment.read") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden", "code": "FORBIDDEN"})
		return
	}
	if a.githubApp == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "GitHub App integration is not configured"})
		return
	}
	installationID, err := strconv.ParseInt(parts[4], 10, 64)
	if err != nil || installationID < 1 {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "GitHub installation not found"})
		return
	}
	var exists bool
	if err := a.db.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM github_installations
		WHERE installation_id=$1 AND organization_id=$2 AND status='active')`,
		installationID, claimsFrom(r).OrgID).Scan(&exists); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not validate GitHub installation"})
		return
	}
	if !exists {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "GitHub installation not found"})
		return
	}
	repositories, err := a.githubApp.repositories(r.Context(), installationID)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "could not list GitHub installation repositories"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": repositories})
}

func (a *API) applicationGitHubRepository(w http.ResponseWriter, r *http.Request, applicationID uuid.UUID) {
	if r.Method == http.MethodGet {
		if !a.requirePermission(r, "deployment.read") {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden", "code": "FORBIDDEN"})
			return
		}
		var connection struct {
			InstallationID int64     `json:"installation_id"`
			RepositoryID   int64     `json:"repository_id"`
			Repository     string    `json:"repository"`
			Branch         string    `json:"branch"`
			EnvironmentID  uuid.UUID `json:"environment_id"`
			CreatedAt      time.Time `json:"created_at"`
		}
		err := a.db.QueryRow(r.Context(), `SELECT c.installation_id,c.repository_id,c.full_name,c.branch,
			c.environment_id,c.created_at FROM application_github_repositories c
			JOIN applications a ON a.id=c.application_id
			WHERE c.application_id=$1 AND c.organization_id=$2`,
			applicationID, claimsFrom(r).OrgID).Scan(
			&connection.InstallationID, &connection.RepositoryID, &connection.Repository,
			&connection.Branch, &connection.EnvironmentID, &connection.CreatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusOK, map[string]any{"data": nil})
			return
		}
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not load GitHub repository connection"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": connection})
		return
	}
	if r.Method == http.MethodDelete {
		if !a.requirePermission(r, "deployment.create") {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden", "code": "FORBIDDEN"})
			return
		}
		command, err := a.db.Exec(r.Context(), `DELETE FROM application_github_repositories
			WHERE application_id=$1 AND organization_id=$2`, applicationID, claimsFrom(r).OrgID)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not disconnect GitHub repository"})
			return
		}
		if command.RowsAffected() == 0 {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "GitHub repository connection not found"})
			return
		}
		a.audit(r.Context(), claimsFrom(r).OrgID, claimsFrom(r).UserID, "github.repository.disconnect",
			"application", applicationID.String(), "SUCCESS", r.RemoteAddr, nil)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	if !a.requirePermission(r, "deployment.create") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden", "code": "FORBIDDEN"})
		return
	}
	if a.githubApp == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "GitHub App integration is not configured"})
		return
	}
	var input struct {
		InstallationID int64  `json:"installation_id"`
		RepositoryID   int64  `json:"repository_id"`
		Branch         string `json:"branch"`
		EnvironmentID  string `json:"environment_id"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	environmentID, err := uuid.Parse(input.EnvironmentID)
	if err != nil || input.InstallationID < 1 || input.RepositoryID < 1 || !validGitHubBranch(input.Branch) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid installation, repository, branch or environment", "code": "VALIDATION_ERROR"})
		return
	}
	claims := claimsFrom(r)
	var installationID int64
	if err := a.db.QueryRow(r.Context(), `SELECT installation_id FROM github_installations
		WHERE installation_id=$1 AND organization_id=$2 AND status='active'`,
		input.InstallationID, claims.OrgID).Scan(&installationID); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "GitHub App installation not found"})
		return
	}
	var environmentExists bool
	if err := a.db.QueryRow(r.Context(), `SELECT EXISTS(
		SELECT 1 FROM environments e JOIN applications app ON app.id=e.application_id
		WHERE e.id=$1 AND e.application_id=$2 AND app.organization_id=$3)`,
		environmentID, applicationID, claims.OrgID).Scan(&environmentExists); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not validate deployment environment"})
		return
	}
	if !environmentExists {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "deployment environment not found"})
		return
	}
	repository, err := a.githubApp.verifyRepository(r.Context(), installationID, input.RepositoryID)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "repository is not accessible through this GitHub App installation"})
		return
	}
	if err := a.githubApp.verifyBranch(r.Context(), installationID, repository.FullName, input.Branch); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "branch is not accessible through this GitHub App installation"})
		return
	}
	var createdAt time.Time
	err = a.db.QueryRow(r.Context(), `INSERT INTO application_github_repositories
		(application_id,organization_id,installation_id,repository_id,full_name,branch,environment_id,connected_by)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8)
		ON CONFLICT(application_id) DO UPDATE SET
			organization_id=EXCLUDED.organization_id,installation_id=EXCLUDED.installation_id,
			repository_id=EXCLUDED.repository_id,full_name=EXCLUDED.full_name,branch=EXCLUDED.branch,
			environment_id=EXCLUDED.environment_id,connected_by=EXCLUDED.connected_by,updated_at=NOW()
		RETURNING created_at`, applicationID, claims.OrgID, installationID, input.RepositoryID,
		repository.FullName, input.Branch, environmentID, claims.UserID).Scan(&createdAt)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not connect GitHub repository"})
		return
	}
	a.audit(r.Context(), claims.OrgID, claims.UserID, "github.repository.connect", "application",
		applicationID.String(), "SUCCESS", r.RemoteAddr, map[string]any{
			"repository": repository.FullName, "branch": input.Branch,
		})
	writeJSON(w, http.StatusOK, map[string]any{
		"data": map[string]any{
			"installation_id": installationID, "repository_id": repository.ID,
			"repository": repository.FullName, "branch": input.Branch,
			"environment_id": environmentID, "created_at": createdAt,
		},
	})
}

type githubWebhookPayload struct {
	Action       string `json:"action"`
	Installation struct {
		ID int64 `json:"id"`
	} `json:"installation"`
	Repository struct {
		ID int64 `json:"id"`
	} `json:"repository"`
	Ref     string `json:"ref"`
	After   string `json:"after"`
	Deleted bool   `json:"deleted"`
	Removed []struct {
		ID int64 `json:"id"`
	} `json:"repositories_removed"`
}

func (a *API) githubWebhook(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	if a.githubApp == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "GitHub App integration is not configured"})
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, githubWebhookLimit))
	if err != nil {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "GitHub webhook payload exceeds 1 MiB"})
		return
	}
	if !a.githubApp.verifyWebhookSignature(r.Header.Get("X-Hub-Signature-256"), body) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid GitHub webhook signature"})
		return
	}
	deliveryID, err := uuid.Parse(r.Header.Get("X-GitHub-Delivery"))
	eventType := strings.TrimSpace(r.Header.Get("X-GitHub-Event"))
	if err != nil || eventType == "" || len(eventType) > 64 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid GitHub webhook delivery headers"})
		return
	}
	var payload githubWebhookPayload
	if err := json.Unmarshal(body, &payload); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid GitHub webhook payload"})
		return
	}
	hash := sha256.Sum256(body)
	hashText := hex.EncodeToString(hash[:])
	tx, err := a.db.Begin(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "database unavailable"})
		return
	}
	defer tx.Rollback(r.Context())
	inserted, err := tx.Exec(r.Context(), `INSERT INTO github_webhook_events
		(delivery_id,event_type,action,installation_id,repository_id,payload_sha256,outcome)
		VALUES($1,$2,NULLIF($3,''),NULLIF($4::bigint,0),NULLIF($5::bigint,0),$6,'ignored')
		ON CONFLICT(delivery_id) DO NOTHING`,
		deliveryID, eventType, payload.Action, payload.Installation.ID, payload.Repository.ID, hashText)
	if err != nil {
		log.Printf("record GitHub webhook delivery %s failed: %v", deliveryID, err)
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not record GitHub webhook"})
		return
	}
	if inserted.RowsAffected() == 0 {
		var previousHash string
		if err := tx.QueryRow(r.Context(), `SELECT payload_sha256 FROM github_webhook_events WHERE delivery_id=$1`,
			deliveryID).Scan(&previousHash); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not verify GitHub webhook replay"})
			return
		}
		if previousHash != hashText {
			writeJSON(w, http.StatusConflict, map[string]any{"error": "GitHub delivery ID was reused with different content"})
			return
		}
		if err := tx.Commit(r.Context()); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not commit duplicate GitHub webhook"})
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]any{"status": "duplicate", "delivery_id": deliveryID})
		return
	}

	outcome := "ignored"
	switch eventType {
	case "installation":
		if payload.Installation.ID > 0 && payload.Action == "deleted" {
			if _, err := tx.Exec(r.Context(), `DELETE FROM github_installations WHERE installation_id=$1`,
				payload.Installation.ID); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not process GitHub App removal"})
				return
			}
		} else if payload.Installation.ID > 0 && (payload.Action == "suspend" || payload.Action == "unsuspend") {
			status := "suspended"
			if payload.Action == "unsuspend" {
				status = "active"
			}
			if _, err := tx.Exec(r.Context(), `UPDATE github_installations SET status=$2,updated_at=NOW()
				WHERE installation_id=$1`, payload.Installation.ID, status); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not update GitHub App installation status"})
				return
			}
		}
	case "installation_repositories":
		if payload.Action == "removed" && payload.Installation.ID > 0 {
			for _, repository := range payload.Removed {
				if repository.ID < 1 {
					continue
				}
				if _, err := tx.Exec(r.Context(), `DELETE FROM application_github_repositories
					WHERE installation_id=$1 AND repository_id=$2`,
					payload.Installation.ID, repository.ID); err != nil {
					writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not process removed GitHub repository"})
					return
				}
			}
		}
	case "push":
		outcome, err = recordGitHubPush(r.Context(), tx, deliveryID, payload)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not record GitHub push trigger"})
			return
		}
	}
	if _, err := tx.Exec(r.Context(), `UPDATE github_webhook_events SET outcome=$2 WHERE delivery_id=$1`,
		deliveryID, outcome); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not update GitHub webhook outcome"})
		return
	}
	if err := tx.Commit(r.Context()); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not commit GitHub webhook"})
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"status": outcome, "delivery_id": deliveryID})
}

func recordGitHubPush(ctx context.Context, tx pgx.Tx, deliveryID uuid.UUID, payload githubWebhookPayload) (string, error) {
	branch := strings.TrimPrefix(payload.Ref, "refs/heads/")
	if payload.Deleted || payload.Installation.ID < 1 || payload.Repository.ID < 1 ||
		!strings.HasPrefix(payload.Ref, "refs/heads/") || !validGitHubBranch(branch) ||
		!validGitHubCommitSHA.MatchString(payload.After) {
		return "ignored", nil
	}
	rows, err := tx.Query(ctx, `SELECT c.application_id FROM application_github_repositories c
		JOIN github_installations i ON i.installation_id=c.installation_id
		WHERE c.installation_id=$1 AND c.repository_id=$2 AND c.branch=$3 AND i.status='active'`,
		payload.Installation.ID, payload.Repository.ID, branch)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	applications := make([]uuid.UUID, 0)
	for rows.Next() {
		var applicationID uuid.UUID
		if err := rows.Scan(&applicationID); err != nil {
			return "", err
		}
		applications = append(applications, applicationID)
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	rows.Close()
	for _, applicationID := range applications {
		if _, err := tx.Exec(ctx, `INSERT INTO github_push_triggers
			(delivery_id,application_id,repository_id,ref,commit_sha,outcome)
			VALUES($1,$2,$3,$4,$5,'blocked_sandbox')
			ON CONFLICT(application_id,repository_id,ref,commit_sha) DO NOTHING`,
			deliveryID, applicationID, payload.Repository.ID, branch, payload.After); err != nil {
			return "", err
		}
	}
	if len(applications) > 0 {
		return "blocked_sandbox", nil
	}
	return "ignored", nil
}

func githubWebhookSignature(secret, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}
