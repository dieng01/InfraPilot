package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"
)

type testResetMailer struct {
	recipient string
	resetURL  string
	sends     int
}

func (m *testResetMailer) SendPasswordReset(_ context.Context, recipient, resetURL string) error {
	m.recipient = recipient
	m.resetURL = resetURL
	m.sends++
	return nil
}

func TestAuthSessionLifecycleIntegration(t *testing.T) {
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set TEST_DATABASE_URL to run authentication session integration tests")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	db, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatalf("create integration database pool: %v", err)
	}
	if err := db.Ping(ctx); err != nil {
		db.Close()
		t.Fatalf("connect to integration database: %v", err)
	}
	t.Cleanup(func() { db.Close() })

	orgID, userID, roleID := uuid.New(), uuid.New(), uuid.New()
	email := uuid.NewString() + "@auth.integration.invalid"
	passwordHash, err := bcrypt.GenerateFromPassword([]byte("initial-password"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	slug := "auth-" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := db.Exec(ctx, `INSERT INTO organizations(id,name,slug) VALUES($1,'Auth Integration',$2)`, orgID, slug); err != nil {
		t.Fatalf("create organization fixture: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO users(id,email,password_hash) VALUES($1,$2,$3)`,
		userID, email, string(passwordHash)); err != nil {
		t.Fatalf("create user fixture: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO roles(id,organization_id,name,is_system) VALUES($1,$2,'Owner',TRUE)`, roleID, orgID); err != nil {
		t.Fatalf("create role fixture: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO role_permissions(role_id,permission_id)
		SELECT $1,id FROM permissions WHERE code='server.read'`, roleID); err != nil {
		t.Fatalf("create permissions fixture: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO organization_members(organization_id,user_id,role_id)
		VALUES($1,$2,$3)`, orgID, userID, roleID); err != nil {
		t.Fatalf("create membership fixture: %v", err)
	}
	t.Cleanup(func() {
		if _, err := db.Exec(context.Background(), `DELETE FROM organization_members WHERE organization_id=$1`, orgID); err != nil {
			t.Errorf("delete auth integration membership: %v", err)
		}
		if _, err := db.Exec(context.Background(), `DELETE FROM roles WHERE organization_id=$1`, orgID); err != nil {
			t.Errorf("delete auth integration role: %v", err)
		}
		if _, err := db.Exec(context.Background(), `DELETE FROM organizations WHERE id=$1`, orgID); err != nil {
			t.Errorf("delete auth integration organization: %v", err)
		}
		if _, err := db.Exec(context.Background(), `DELETE FROM users WHERE id=$1`, userID); err != nil {
			t.Errorf("delete auth integration user: %v", err)
		}
	})

	mailer := &testResetMailer{}
	api := &API{
		db: db, secret: "auth-integration-secret", mailer: mailer,
		passwordResetBaseURL: "https://dashboard.example.test/", cookieSecure: true,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/auth/login", api.login)
	mux.HandleFunc("/api/v1/auth/refresh", api.refresh)
	mux.HandleFunc("/api/v1/auth/logout", api.logout)
	mux.HandleFunc("/api/v1/auth/password-reset/request", api.requestPasswordReset)
	mux.HandleFunc("/api/v1/auth/password-reset/confirm", api.confirmPasswordReset)
	mux.Handle("/api/v1/auth/sessions", api.requireAuth(http.HandlerFunc(api.sessions)))
	mux.Handle("/api/v1/auth/sessions/", api.requireAuth(http.HandlerFunc(api.sessionRoute)))
	mux.Handle("/api/v1/protected", api.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})))

	request := func(method, path, accessToken, refreshToken, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if accessToken != "" {
			req.Header.Set("Authorization", "Bearer "+accessToken)
		}
		if refreshToken != "" {
			req.AddCookie(&http.Cookie{Name: refreshCookieName, Value: refreshToken})
		}
		req.Header.Set("User-Agent", "InfraPilot auth integration test")
		recorder := httptest.NewRecorder()
		mux.ServeHTTP(recorder, req)
		return recorder
	}
	login := func(password string) (string, string, string) {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"email": email, "password": password})
		response := request(http.MethodPost, "/api/v1/auth/login", "", "", string(body))
		if response.Code != http.StatusOK {
			t.Fatalf("login status = %d, want 200: %s", response.Code, response.Body)
		}
		var result struct {
			AccessToken string `json:"access_token"`
			SessionID   string `json:"session_id"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		cookies := response.Result().Cookies()
		if result.AccessToken == "" || result.SessionID == "" || len(cookies) == 0 {
			t.Fatal("login response omitted access token, session ID, or refresh cookie")
		}
		cookie := cookies[0]
		if cookie.Name != refreshCookieName || !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteStrictMode {
			t.Fatalf("refresh cookie attributes = %#v", cookie)
		}
		return result.AccessToken, result.SessionID, cookie.Value
	}

	accessA, _, refreshA := login("initial-password")
	protected := request(http.MethodGet, "/api/v1/protected", accessA, "", "")
	if protected.Code != http.StatusNoContent {
		t.Fatalf("active session request status = %d, want 204", protected.Code)
	}
	listed := request(http.MethodGet, "/api/v1/auth/sessions", accessA, "", "")
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), `"current":true`) {
		t.Fatalf("list sessions status/body = %d %s", listed.Code, listed.Body)
	}

	rotated := request(http.MethodPost, "/api/v1/auth/refresh", "", refreshA, "")
	if rotated.Code != http.StatusOK {
		t.Fatalf("refresh status = %d, want 200: %s", rotated.Code, rotated.Body)
	}
	var rotatedBody struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(rotated.Body.Bytes(), &rotatedBody); err != nil {
		t.Fatal(err)
	}
	rotatedCookies := rotated.Result().Cookies()
	if rotatedBody.AccessToken == "" || len(rotatedCookies) == 0 || rotatedCookies[0].Value == refreshA {
		t.Fatal("refresh did not rotate both access and refresh tokens")
	}
	reuse := request(http.MethodPost, "/api/v1/auth/refresh", "", refreshA, "")
	if reuse.Code != http.StatusUnauthorized {
		t.Fatalf("refresh token reuse status = %d, want 401: %s", reuse.Code, reuse.Body)
	}
	revoked := request(http.MethodGet, "/api/v1/protected", rotatedBody.AccessToken, "", "")
	if revoked.Code != http.StatusUnauthorized {
		t.Fatalf("reused refresh token did not revoke session: status %d", revoked.Code)
	}

	accessB, _, refreshB := login("initial-password")
	logout := request(http.MethodPost, "/api/v1/auth/logout", "", refreshB, "")
	if logout.Code != http.StatusNoContent {
		t.Fatalf("logout status = %d, want 204: %s", logout.Code, logout.Body)
	}
	if response := request(http.MethodGet, "/api/v1/protected", accessB, "", ""); response.Code != http.StatusUnauthorized {
		t.Fatalf("logout did not revoke access session: status %d", response.Code)
	}

	accessC, sessionC, _ := login("initial-password")
	revoke := request(http.MethodDelete, "/api/v1/auth/sessions/"+sessionC, accessC, "", "")
	if revoke.Code != http.StatusNoContent {
		t.Fatalf("revoke current session status = %d, want 204: %s", revoke.Code, revoke.Body)
	}
	if response := request(http.MethodGet, "/api/v1/protected", accessC, "", ""); response.Code != http.StatusUnauthorized {
		t.Fatalf("session revocation did not invalidate access token: status %d", response.Code)
	}

	resetRequest, _ := json.Marshal(map[string]string{"email": email})
	resetResponse := request(http.MethodPost, "/api/v1/auth/password-reset/request", "", "", string(resetRequest))
	if resetResponse.Code != http.StatusAccepted || mailer.sends != 1 || mailer.recipient != email {
		t.Fatalf("password reset request status=%d mails=%d recipient=%q body=%s",
			resetResponse.Code, mailer.sends, mailer.recipient, resetResponse.Body)
	}
	resetURL, err := url.Parse(mailer.resetURL)
	if err != nil {
		t.Fatal(err)
	}
	resetFragment, err := url.ParseQuery(resetURL.Fragment)
	if err != nil {
		t.Fatal(err)
	}
	resetToken := resetFragment.Get("reset_token")
	if resetToken == "" {
		t.Fatal("password reset URL omitted its fragment token")
	}
	accessD, _, _ := login("initial-password")
	resetBody, _ := json.Marshal(map[string]string{"token": resetToken, "password": "replacement-password"})
	confirmed := request(http.MethodPost, "/api/v1/auth/password-reset/confirm", "", "", string(resetBody))
	if confirmed.Code != http.StatusOK {
		t.Fatalf("confirm password reset status = %d, want 200: %s", confirmed.Code, confirmed.Body)
	}
	if response := request(http.MethodGet, "/api/v1/protected", accessD, "", ""); response.Code != http.StatusUnauthorized {
		t.Fatalf("password reset did not revoke existing session: status %d", response.Code)
	}
	if response := request(http.MethodPost, "/api/v1/auth/password-reset/confirm", "", "", string(resetBody)); response.Code != http.StatusBadRequest {
		t.Fatalf("reused password reset token status = %d, want 400", response.Code)
	}
	newAccess, _, _ := login("replacement-password")
	if response := request(http.MethodGet, "/api/v1/protected", newAccess, "", ""); response.Code != http.StatusNoContent {
		t.Fatalf("new password login status = %d, want 204 from protected request", response.Code)
	}
}
