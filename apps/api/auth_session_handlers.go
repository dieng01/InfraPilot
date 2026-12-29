package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/bcrypt"

	infrapilot_auth "github.com/infrapilot/infrapilot/internal/auth"
)

const (
	refreshCookieName = "infrapilot_refresh"
	accessTokenTTL    = 15 * time.Minute
	refreshTokenTTL   = 30 * 24 * time.Hour
	resetTokenTTL     = 15 * time.Minute
)

type passwordResetMailer interface {
	SendPasswordReset(context.Context, string, string) error
}

type smtpPasswordResetMailer struct {
	host     string
	port     string
	username string
	password string
	from     mail.Address
}

func newSMTPMailerFromEnv() (passwordResetMailer, error) {
	host := strings.TrimSpace(os.Getenv("SMTP_HOST"))
	username := os.Getenv("SMTP_USERNAME")
	password := os.Getenv("SMTP_PASSWORD")
	fromValue := strings.TrimSpace(os.Getenv("SMTP_FROM"))
	port := strings.TrimSpace(os.Getenv("SMTP_PORT"))
	if host == "" && username == "" && password == "" && fromValue == "" && port == "" {
		return nil, nil
	}
	if host == "" || fromValue == "" || (username == "") != (password == "") {
		return nil, errors.New("SMTP_HOST, SMTP_FROM, and matching SMTP_USERNAME/SMTP_PASSWORD are required")
	}
	if port == "" {
		port = "587"
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return nil, errors.New("SMTP_PORT must be an integer from 1 to 65535")
	}
	from, err := mail.ParseAddress(fromValue)
	if err != nil || from.Address == "" || strings.ContainsAny(from.Address, "\r\n") {
		return nil, errors.New("SMTP_FROM must be a valid email address")
	}
	return &smtpPasswordResetMailer{
		host: host, port: port, username: username, password: password, from: *from,
	}, nil
}

func (m *smtpPasswordResetMailer) SendPasswordReset(ctx context.Context, recipient, resetURL string) error {
	to, err := mail.ParseAddress(recipient)
	if err != nil || to.Address == "" || strings.ContainsAny(to.Address, "\r\n") {
		return errors.New("invalid password reset recipient address")
	}
	conn, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(m.host, m.port))
	if err != nil {
		return fmt.Errorf("connect to SMTP server: %w", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(15 * time.Second)); err != nil {
		return fmt.Errorf("set SMTP deadline: %w", err)
	}
	client, err := smtp.NewClient(conn, m.host)
	if err != nil {
		return fmt.Errorf("start SMTP client: %w", err)
	}
	defer client.Close()
	if ok, _ := client.Extension("STARTTLS"); !ok {
		return errors.New("SMTP server does not support required STARTTLS")
	}
	if err := client.StartTLS(&tls.Config{ServerName: m.host, MinVersion: tls.VersionTLS12}); err != nil {
		return fmt.Errorf("start SMTP TLS: %w", err)
	}
	if m.username != "" {
		if err := client.Auth(smtp.PlainAuth("", m.username, m.password, m.host)); err != nil {
			return fmt.Errorf("authenticate to SMTP server: %w", err)
		}
	}
	if err := client.Mail(m.from.Address); err != nil {
		return fmt.Errorf("set SMTP sender: %w", err)
	}
	if err := client.Rcpt(to.Address); err != nil {
		return fmt.Errorf("set SMTP recipient: %w", err)
	}
	writer, err := client.Data()
	if err != nil {
		return fmt.Errorf("start SMTP message: %w", err)
	}
	message := "From: " + m.from.String() + "\r\n" +
		"To: " + to.String() + "\r\n" +
		"Subject: InfraPilot password reset\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: text/plain; charset=UTF-8\r\n\r\n" +
		"Use this link to reset your InfraPilot password. It expires in 15 minutes:\r\n" +
		resetURL + "\r\n"
	if _, err := io.WriteString(writer, message); err != nil {
		_ = writer.Close()
		return fmt.Errorf("write SMTP message: %w", err)
	}
	if err := writer.Close(); err != nil {
		return fmt.Errorf("send SMTP message: %w", err)
	}
	if err := client.Quit(); err != nil {
		return fmt.Errorf("finish SMTP session: %w", err)
	}
	return nil
}

func (a *API) login(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		writeJSON(w, 405, map[string]any{"error": "method not allowed"})
		return
	}
	var input struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	var userID, passwordHash, organizationID, roleName string
	err := a.db.QueryRow(r.Context(), `SELECT u.id,u.password_hash,om.organization_id,r.name
		FROM users u JOIN organization_members om ON om.user_id=u.id
		JOIN roles r ON r.id=om.role_id
		WHERE lower(u.email)=lower($1) AND u.status='active' AND om.status='active'
		ORDER BY om.created_at LIMIT 1`, strings.TrimSpace(input.Email)).
		Scan(&userID, &passwordHash, &organizationID, &roleName)
	if err != nil || bcrypt.CompareHashAndPassword([]byte(passwordHash), []byte(input.Password)) != nil {
		writeJSON(w, 401, map[string]any{"error": "invalid email or password", "code": "INVALID_CREDENTIALS"})
		return
	}
	permissions, err := loadUserPermissions(r.Context(), a.db, userID, organizationID)
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": "could not load permissions"})
		return
	}
	sessionID := uuid.New()
	refreshToken, err := randomToken()
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": "could not create session"})
		return
	}
	expiresAt := time.Now().UTC().Add(refreshTokenTTL)
	accessToken, err := infrapilot_auth.SignForSession(a.secret, userID, organizationID, sessionID.String(),
		roleName, permissions, accessTokenTTL)
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": "could not create access token"})
		return
	}
	tx, err := a.db.Begin(r.Context())
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": "could not create session"})
		return
	}
	defer tx.Rollback(r.Context())
	if _, err := tx.Exec(r.Context(), `INSERT INTO auth_sessions
		(id,user_id,organization_id,expires_at,user_agent,ip_address)
		VALUES($1,$2,$3,$4,$5,$6)`, sessionID, userID, organizationID, expiresAt,
		truncate(r.UserAgent(), 512), clientIP(r.RemoteAddr)); err != nil {
		writeJSON(w, 500, map[string]any{"error": "could not persist session"})
		return
	}
	if _, err := tx.Exec(r.Context(), `INSERT INTO auth_refresh_tokens(id,session_id,token_hash,expires_at)
		VALUES($1,$2,$3,$4)`, uuid.New(), sessionID, tokenHash(refreshToken), expiresAt); err != nil {
		writeJSON(w, 500, map[string]any{"error": "could not persist refresh token"})
		return
	}
	if err := tx.Commit(r.Context()); err != nil {
		writeJSON(w, 500, map[string]any{"error": "could not create session"})
		return
	}
	a.setRefreshCookie(w, refreshToken, expiresAt)
	writeJSON(w, 200, map[string]any{
		"access_token": accessToken, "token_type": "Bearer", "expires_in": int(accessTokenTTL.Seconds()),
		"session_id": sessionID,
	})
}

func loadUserPermissions(ctx context.Context, queryer interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, userID, organizationID string) ([]string, error) {
	rows, err := queryer.Query(ctx, `SELECT p.code FROM permissions p
		JOIN role_permissions rp ON rp.permission_id=p.id
		JOIN organization_members om ON om.role_id=rp.role_id
		WHERE om.user_id=$1 AND om.organization_id=$2 AND om.status='active'`, userID, organizationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	permissions := make([]string, 0)
	for rows.Next() {
		var code string
		if err := rows.Scan(&code); err != nil {
			return nil, err
		}
		permissions = append(permissions, code)
	}
	return permissions, rows.Err()
}

func (a *API) refresh(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		writeJSON(w, 405, map[string]any{"error": "method not allowed"})
		return
	}
	cookie, err := r.Cookie(refreshCookieName)
	if err != nil || cookie.Value == "" {
		a.clearRefreshCookie(w)
		writeJSON(w, 401, map[string]any{"error": "refresh session is missing", "code": "UNAUTHORIZED"})
		return
	}
	tx, err := a.db.Begin(r.Context())
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": "could not refresh session"})
		return
	}
	defer tx.Rollback(r.Context())
	var tokenID, sessionID, userID, organizationID uuid.UUID
	var tokenExpiry, sessionExpiry time.Time
	var consumedAt, revokedAt sql.NullTime
	err = tx.QueryRow(r.Context(), `SELECT rt.id,rt.session_id,s.user_id,s.organization_id,
		rt.expires_at,rt.consumed_at,s.expires_at,s.revoked_at
		FROM auth_refresh_tokens rt JOIN auth_sessions s ON s.id=rt.session_id
		WHERE rt.token_hash=$1 FOR UPDATE OF rt,s`, tokenHash(cookie.Value)).
		Scan(&tokenID, &sessionID, &userID, &organizationID, &tokenExpiry, &consumedAt, &sessionExpiry, &revokedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		a.clearRefreshCookie(w)
		writeJSON(w, 401, map[string]any{"error": "refresh session is invalid", "code": "UNAUTHORIZED"})
		return
	}
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": "could not load refresh session"})
		return
	}
	if consumedAt.Valid {
		if _, err := tx.Exec(r.Context(), `UPDATE auth_sessions SET revoked_at=COALESCE(revoked_at,NOW()) WHERE id=$1`, sessionID); err != nil {
			writeJSON(w, 500, map[string]any{"error": "could not revoke reused session"})
			return
		}
		if err := tx.Commit(r.Context()); err != nil {
			writeJSON(w, 500, map[string]any{"error": "could not revoke reused session"})
			return
		}
		a.clearRefreshCookie(w)
		writeJSON(w, 401, map[string]any{"error": "refresh token reuse detected; session revoked", "code": "UNAUTHORIZED"})
		return
	}
	now := time.Now()
	if revokedAt.Valid || !tokenExpiry.After(now) || !sessionExpiry.After(now) {
		a.clearRefreshCookie(w)
		writeJSON(w, 401, map[string]any{"error": "refresh session has expired or been revoked", "code": "UNAUTHORIZED"})
		return
	}
	var roleName string
	err = tx.QueryRow(r.Context(), `SELECT r.name FROM users u
		JOIN organization_members om ON om.user_id=u.id
		JOIN roles r ON r.id=om.role_id
		WHERE u.id=$1 AND u.status='active' AND om.organization_id=$2 AND om.status='active'
		ORDER BY om.created_at LIMIT 1`, userID, organizationID).Scan(&roleName)
	if errors.Is(err, pgx.ErrNoRows) {
		_, _ = tx.Exec(r.Context(), `UPDATE auth_sessions SET revoked_at=NOW() WHERE id=$1`, sessionID)
		if err := tx.Commit(r.Context()); err != nil {
			writeJSON(w, 500, map[string]any{"error": "could not revoke inactive session"})
			return
		}
		a.clearRefreshCookie(w)
		writeJSON(w, 401, map[string]any{"error": "user access has been revoked", "code": "UNAUTHORIZED"})
		return
	}
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": "could not validate session membership"})
		return
	}
	permissions, err := loadUserPermissions(r.Context(), tx, userID.String(), organizationID.String())
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": "could not load permissions"})
		return
	}
	newRefreshToken, err := randomToken()
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": "could not rotate refresh token"})
		return
	}
	newTokenID := uuid.New()
	if _, err := tx.Exec(r.Context(), `INSERT INTO auth_refresh_tokens(id,session_id,token_hash,expires_at)
		VALUES($1,$2,$3,$4)`, newTokenID, sessionID, tokenHash(newRefreshToken), sessionExpiry); err != nil {
		writeJSON(w, 500, map[string]any{"error": "could not rotate refresh token"})
		return
	}
	if _, err := tx.Exec(r.Context(), `UPDATE auth_refresh_tokens
		SET consumed_at=NOW(),replaced_by=$2 WHERE id=$1`, tokenID, newTokenID); err != nil {
		writeJSON(w, 500, map[string]any{"error": "could not rotate refresh token"})
		return
	}
	if _, err := tx.Exec(r.Context(), `UPDATE auth_sessions SET last_seen_at=NOW() WHERE id=$1`, sessionID); err != nil {
		writeJSON(w, 500, map[string]any{"error": "could not update session"})
		return
	}
	accessToken, err := infrapilot_auth.SignForSession(a.secret, userID.String(), organizationID.String(),
		sessionID.String(), roleName, permissions, accessTokenTTL)
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": "could not create access token"})
		return
	}
	if err := tx.Commit(r.Context()); err != nil {
		writeJSON(w, 500, map[string]any{"error": "could not rotate refresh token"})
		return
	}
	a.setRefreshCookie(w, newRefreshToken, sessionExpiry)
	writeJSON(w, 200, map[string]any{
		"access_token": accessToken, "token_type": "Bearer", "expires_in": int(accessTokenTTL.Seconds()),
		"session_id": sessionID,
	})
}

func (a *API) logout(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		writeJSON(w, 405, map[string]any{"error": "method not allowed"})
		return
	}
	cookie, err := r.Cookie(refreshCookieName)
	if err == nil && cookie.Value != "" {
		if _, err := a.db.Exec(r.Context(), `UPDATE auth_sessions s
			SET revoked_at=COALESCE(s.revoked_at,NOW())
			FROM auth_refresh_tokens rt
			WHERE rt.token_hash=$1 AND rt.session_id=s.id`,
			tokenHash(cookie.Value)); err != nil {
			writeJSON(w, 500, map[string]any{"error": "could not revoke session"})
			return
		}
	}
	a.clearRefreshCookie(w)
	w.WriteHeader(204)
}

func (a *API) sessions(w http.ResponseWriter, r *http.Request) {
	if r.Method == "DELETE" {
		claims := claimsFrom(r)
		if _, err := a.db.Exec(r.Context(), `UPDATE auth_sessions SET revoked_at=COALESCE(revoked_at,NOW())
			WHERE user_id=$1 AND revoked_at IS NULL`, claims.UserID); err != nil {
			writeJSON(w, 500, map[string]any{"error": "could not revoke sessions"})
			return
		}
		a.clearRefreshCookie(w)
		w.WriteHeader(204)
		return
	}
	if r.Method != "GET" {
		writeJSON(w, 405, map[string]any{"error": "method not allowed"})
		return
	}
	claims := claimsFrom(r)
	rows, err := a.db.Query(r.Context(), `SELECT id,created_at,last_seen_at,expires_at,user_agent,
		COALESCE(host(ip_address),''),id=$2 AS current
		FROM auth_sessions WHERE user_id=$1 AND revoked_at IS NULL AND expires_at>NOW()
		ORDER BY last_seen_at DESC`, claims.UserID, claims.SessionID)
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": "could not list sessions"})
		return
	}
	defer rows.Close()
	data := make([]map[string]any, 0)
	for rows.Next() {
		var id uuid.UUID
		var createdAt, lastSeenAt, expiresAt time.Time
		var userAgent, ipAddress string
		var current bool
		if err := rows.Scan(&id, &createdAt, &lastSeenAt, &expiresAt, &userAgent, &ipAddress, &current); err != nil {
			writeJSON(w, 500, map[string]any{"error": "could not read sessions"})
			return
		}
		data = append(data, map[string]any{
			"id": id, "created_at": createdAt, "last_seen_at": lastSeenAt,
			"expires_at": expiresAt, "user_agent": userAgent, "ip_address": ipAddress, "current": current,
		})
	}
	if err := rows.Err(); err != nil {
		writeJSON(w, 500, map[string]any{"error": "could not read sessions"})
		return
	}
	writeJSON(w, 200, map[string]any{"data": data})
}

func (a *API) sessionRoute(w http.ResponseWriter, r *http.Request) {
	claims := claimsFrom(r)
	sessionID, err := uuid.Parse(strings.TrimPrefix(r.URL.Path, "/api/v1/auth/sessions/"))
	if err != nil || r.Method != "DELETE" {
		writeJSON(w, 404, map[string]any{"error": "session not found"})
		return
	}
	command, err := a.db.Exec(r.Context(), `UPDATE auth_sessions SET revoked_at=COALESCE(revoked_at,NOW())
		WHERE id=$1 AND user_id=$2 AND revoked_at IS NULL`, sessionID, claims.UserID)
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": "could not revoke session"})
		return
	}
	if command.RowsAffected() == 0 {
		writeJSON(w, 404, map[string]any{"error": "session not found"})
		return
	}
	if claims.SessionID == sessionID.String() {
		a.clearRefreshCookie(w)
	}
	w.WriteHeader(204)
}

func (a *API) requestPasswordReset(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		writeJSON(w, 405, map[string]any{"error": "method not allowed"})
		return
	}
	if a.mailer == nil {
		writeJSON(w, 503, map[string]any{"error": "password reset email is not configured"})
		return
	}
	baseURL, err := url.Parse(a.passwordResetBaseURL)
	if err != nil || (baseURL.Scheme != "https" && baseURL.Scheme != "http") || baseURL.Host == "" ||
		baseURL.User != nil || baseURL.RawQuery != "" || baseURL.Fragment != "" {
		writeJSON(w, 503, map[string]any{"error": "password reset link URL is not configured"})
		return
	}
	var input struct {
		Email string `json:"email"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	email := strings.TrimSpace(strings.ToLower(input.Email))
	if email == "" || len(email) > 255 {
		writeJSON(w, 400, map[string]any{"error": "valid email is required", "code": "VALIDATION_ERROR"})
		return
	}
	var userID, recipient string
	err = a.db.QueryRow(r.Context(), `SELECT id,email FROM users WHERE lower(email)=lower($1) AND status='active'`, email).
		Scan(&userID, &recipient)
	if errors.Is(err, pgx.ErrNoRows) {
		writeJSON(w, 202, map[string]string{"message": "If the account exists, password reset instructions will be sent."})
		return
	}
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": "could not process password reset request"})
		return
	}
	resetToken, err := randomToken()
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": "could not create password reset token"})
		return
	}
	tx, err := a.db.Begin(r.Context())
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": "could not create password reset token"})
		return
	}
	defer tx.Rollback(r.Context())
	if err := tx.QueryRow(r.Context(), `SELECT id FROM users WHERE id=$1 AND status='active' FOR UPDATE`, userID).
		Scan(&userID); errors.Is(err, pgx.ErrNoRows) {
		writeJSON(w, 202, map[string]string{"message": "If the account exists, password reset instructions will be sent."})
		return
	} else if err != nil {
		writeJSON(w, 500, map[string]any{"error": "could not lock password reset account"})
		return
	}
	var recentRequests int
	if err := tx.QueryRow(r.Context(), `SELECT COUNT(*) FROM password_reset_tokens
		WHERE user_id=$1 AND created_at>NOW()-INTERVAL '1 minute'`, userID).Scan(&recentRequests); err != nil {
		writeJSON(w, 500, map[string]any{"error": "could not check password reset limit"})
		return
	}
	if recentRequests >= 3 {
		if err := tx.Rollback(r.Context()); err != nil {
			writeJSON(w, 500, map[string]any{"error": "could not release password reset account lock"})
			return
		}
		writeJSON(w, 202, map[string]string{"message": "If the account exists, password reset instructions will be sent."})
		return
	}
	if _, err := tx.Exec(r.Context(), `UPDATE password_reset_tokens SET consumed_at=NOW()
		WHERE user_id=$1 AND consumed_at IS NULL`, userID); err != nil {
		writeJSON(w, 500, map[string]any{"error": "could not invalidate previous password reset tokens"})
		return
	}
	if _, err := tx.Exec(r.Context(), `INSERT INTO password_reset_tokens(id,user_id,token_hash,expires_at)
		VALUES($1,$2,$3,NOW()+$4::interval)`, uuid.New(), userID, tokenHash(resetToken), resetTokenTTL.String()); err != nil {
		writeJSON(w, 500, map[string]any{"error": "could not persist password reset token"})
		return
	}
	if err := tx.Commit(r.Context()); err != nil {
		writeJSON(w, 500, map[string]any{"error": "could not create password reset token"})
		return
	}
	baseURL.Fragment = "reset_token=" + url.QueryEscape(resetToken)
	if err := a.mailer.SendPasswordReset(r.Context(), recipient, baseURL.String()); err != nil {
		log.Printf("password reset email delivery failed for user %s: %v", userID, err)
	}
	writeJSON(w, 202, map[string]string{"message": "If the account exists, password reset instructions will be sent."})
}

func (a *API) confirmPasswordReset(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		writeJSON(w, 405, map[string]any{"error": "method not allowed"})
		return
	}
	var input struct {
		Token    string `json:"token"`
		Password string `json:"password"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	if len(input.Password) < 8 || len(input.Password) > 72 {
		writeJSON(w, 400, map[string]any{"error": "password must be between 8 and 72 bytes", "code": "VALIDATION_ERROR"})
		return
	}
	if len(input.Token) < 32 || len(input.Token) > 128 {
		writeJSON(w, 400, map[string]any{"error": "invalid or expired password reset token", "code": "INVALID_RESET_TOKEN"})
		return
	}
	passwordHash, err := bcrypt.GenerateFromPassword([]byte(input.Password), bcrypt.DefaultCost)
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": "could not hash password"})
		return
	}
	tx, err := a.db.Begin(r.Context())
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": "could not reset password"})
		return
	}
	defer tx.Rollback(r.Context())
	var resetID, userID uuid.UUID
	var expiresAt time.Time
	var consumedAt sql.NullTime
	err = tx.QueryRow(r.Context(), `SELECT id,user_id,expires_at,consumed_at FROM password_reset_tokens
		WHERE token_hash=$1 FOR UPDATE`, tokenHash(input.Token)).Scan(&resetID, &userID, &expiresAt, &consumedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		writeJSON(w, 400, map[string]any{"error": "invalid or expired password reset token", "code": "INVALID_RESET_TOKEN"})
		return
	}
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": "could not validate password reset token"})
		return
	}
	if consumedAt.Valid || !expiresAt.After(time.Now()) {
		writeJSON(w, 400, map[string]any{"error": "invalid or expired password reset token", "code": "INVALID_RESET_TOKEN"})
		return
	}
	if _, err := tx.Exec(r.Context(), `UPDATE users SET password_hash=$2 WHERE id=$1`, userID, string(passwordHash)); err != nil {
		writeJSON(w, 500, map[string]any{"error": "could not update password"})
		return
	}
	if _, err := tx.Exec(r.Context(), `UPDATE password_reset_tokens SET consumed_at=NOW() WHERE id=$1`, resetID); err != nil {
		writeJSON(w, 500, map[string]any{"error": "could not consume password reset token"})
		return
	}
	if _, err := tx.Exec(r.Context(), `UPDATE auth_sessions SET revoked_at=COALESCE(revoked_at,NOW())
		WHERE user_id=$1 AND revoked_at IS NULL`, userID); err != nil {
		writeJSON(w, 500, map[string]any{"error": "could not revoke existing sessions"})
		return
	}
	if err := tx.Commit(r.Context()); err != nil {
		writeJSON(w, 500, map[string]any{"error": "could not complete password reset"})
		return
	}
	a.clearRefreshCookie(w)
	writeJSON(w, 200, map[string]string{"message": "Password updated. Sign in with your new password."})
}

func randomToken() (string, error) {
	value := make([]byte, 32)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return hex.EncodeToString(value), nil
}

func tokenHash(value string) string {
	hash := sha256.Sum256([]byte(value))
	return hex.EncodeToString(hash[:])
}

func clientIP(remoteAddr string) any {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err == nil {
		if parsed := net.ParseIP(host); parsed != nil {
			return parsed.String()
		}
	}
	if parsed := net.ParseIP(remoteAddr); parsed != nil {
		return parsed.String()
	}
	return nil
}

func truncate(value string, maxLength int) string {
	if len(value) > maxLength {
		return value[:maxLength]
	}
	return value
}

func (a *API) setRefreshCookie(w http.ResponseWriter, token string, expiresAt time.Time) {
	maxAge := int(time.Until(expiresAt).Seconds())
	if maxAge < 0 {
		maxAge = 0
	}
	http.SetCookie(w, &http.Cookie{
		Name: refreshCookieName, Value: token, Path: "/api/v1/auth",
		Expires: expiresAt, MaxAge: maxAge, HttpOnly: true, Secure: a.cookieSecure,
		SameSite: http.SameSiteStrictMode,
	})
}

func (a *API) clearRefreshCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: refreshCookieName, Value: "", Path: "/api/v1/auth",
		Expires: time.Unix(1, 0), MaxAge: -1, HttpOnly: true, Secure: a.cookieSecure,
		SameSite: http.SameSiteStrictMode,
	})
}
