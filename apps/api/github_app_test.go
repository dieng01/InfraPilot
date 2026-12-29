package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

func TestGitHubWebhookSignatureValidation(t *testing.T) {
	secret := []byte(strings.Repeat("s", 32))
	body := []byte(`{"action":"opened"}`)
	app := &githubApp{webhookSecret: secret}

	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(body)
	valid := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	tests := []struct {
		name      string
		signature string
		body      []byte
		want      bool
	}{
		{name: "valid", signature: valid, body: body, want: true},
		{name: "wrong body", signature: valid, body: []byte(`{"action":"closed"}`)},
		{name: "wrong secret", signature: "sha256=" + strings.Repeat("0", 64), body: body},
		{name: "malformed hex", signature: "sha256=xyz", body: body},
		{name: "missing algorithm", signature: strings.TrimPrefix(valid, "sha256="), body: body},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := app.verifyWebhookSignature(test.signature, test.body); got != test.want {
				t.Fatalf("signature valid = %t, want %t", got, test.want)
			}
		})
	}
}

func TestGitHubRepositoryAndBranchValidation(t *testing.T) {
	for _, repository := range []string{"owner/repo", "org_name/repo.name", "my-org/repo-1"} {
		if !validGitHubRepositoryName(repository) {
			t.Errorf("valid repository %q rejected", repository)
		}
	}
	for _, repository := range []string{"", "owner", "owner/repo/extra", "../repo", "owner/ repo", "owner/"} {
		if validGitHubRepositoryName(repository) {
			t.Errorf("invalid repository %q accepted", repository)
		}
	}
	for _, branch := range []string{"main", "release/2026.1", "feature/fix-issue_7"} {
		if !validGitHubBranch(branch) {
			t.Errorf("valid branch %q rejected", branch)
		}
	}
	for _, branch := range []string{"", "../main", "main..prod", "feature//test", "refs/heads/main", "feature name", "x.lock"} {
		if validGitHubBranch(branch) {
			t.Errorf("invalid branch %q accepted", branch)
		}
	}
}

func TestGitHubInstallationStateIsOpaqueAndHashed(t *testing.T) {
	first, firstHash, err := newGitHubState()
	if err != nil {
		t.Fatal(err)
	}
	second, secondHash, err := newGitHubState()
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != 64 || len(firstHash) != 64 || first == firstHash ||
		first == second || firstHash == secondHash || githubStateHash(first) != firstHash {
		t.Fatal("installation state is not unique, opaque, or correctly hashed")
	}
}

func TestGitHubAppAPIUsesAppAndInstallationTokens(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	const appID int64 = 12345
	const installationID int64 = 54321
	const repositoryID int64 = 98765
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/app/installations/54321":
			if r.Method != http.MethodGet || !validAppJWT(t, r.Header.Get("Authorization"), appID, &privateKey.PublicKey) {
				t.Errorf("installation request was not authenticated as the GitHub App")
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"id":54321,"account":{"login":"test-org","type":"Organization"},"suspended_at":null}`))
		case "/app/installations/54321/access_tokens":
			if r.Method != http.MethodPost || !validAppJWT(t, r.Header.Get("Authorization"), appID, &privateKey.PublicKey) {
				t.Errorf("installation token request was not authenticated as the GitHub App")
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"token":"installation-token","expires_at":"2099-01-01T00:00:00Z"}`))
		case "/repositories/98765":
			if r.Header.Get("Authorization") != "Bearer installation-token" {
				t.Errorf("repository lookup did not use an installation token")
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"id":98765,"full_name":"test-org/test-repo","default_branch":"main","private":true}`))
		case "/repos/test-org/test-repo/branches/main":
			if r.Header.Get("Authorization") != "Bearer installation-token" {
				t.Errorf("branch lookup did not use an installation token")
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"name":"main"}`))
		case "/installation/repositories":
			if r.Header.Get("Authorization") != "Bearer installation-token" {
				t.Errorf("repository listing did not use an installation token")
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"total_count":1,"repositories":[{"id":98765,"full_name":"test-org/test-repo","default_branch":"main","private":true}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	app := &githubApp{
		appID: appID, privateKey: privateKey, client: server.Client(), apiBaseURL: server.URL,
	}

	installation, err := app.verifyInstallation(context.Background(), installationID)
	if err != nil || installation.Account.Login != "test-org" {
		t.Fatalf("verify installation = %#v, %v", installation, err)
	}
	repository, err := app.verifyRepository(context.Background(), installationID, repositoryID)
	if err != nil || repository.FullName != "test-org/test-repo" {
		t.Fatalf("verify repository = %#v, %v", repository, err)
	}
	if err := app.verifyBranch(context.Background(), installationID, repository.FullName, "main"); err != nil {
		t.Fatalf("verify branch: %v", err)
	}
	repositories, err := app.repositories(context.Background(), installationID)
	if err != nil || len(repositories) != 1 || repositories[0].ID != repositoryID {
		t.Fatalf("list repositories = %#v, %v", repositories, err)
	}
}

func validAppJWT(t *testing.T, authorization string, appID int64, key *rsa.PublicKey) bool {
	t.Helper()
	if !strings.HasPrefix(authorization, "Bearer ") {
		return false
	}
	token, err := jwt.Parse(strings.TrimPrefix(authorization, "Bearer "), func(token *jwt.Token) (any, error) {
		if token.Method != jwt.SigningMethodRS256 {
			return nil, jwt.ErrSignatureInvalid
		}
		return key, nil
	})
	if err != nil || !token.Valid {
		return false
	}
	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return false
	}
	issuer, ok := claims["iss"].(float64)
	return ok && int64(issuer) == appID
}

func TestGitHubAppConfigurationFailsClosedOnPartialOrMalformedCredentials(t *testing.T) {
	t.Setenv("GITHUB_APP_ID", "")
	t.Setenv("GITHUB_APP_SLUG", "")
	t.Setenv("GITHUB_APP_PRIVATE_KEY_FILE", "")
	t.Setenv("GITHUB_APP_WEBHOOK_SECRET", "")
	if app, err := newGitHubAppFromEnv(); err != nil || app != nil {
		t.Fatalf("empty configuration = (%v, %v), want (nil, nil)", app, err)
	}

	t.Setenv("GITHUB_APP_ID", "12")
	if _, err := newGitHubAppFromEnv(); err == nil {
		t.Fatal("partial GitHub App configuration was accepted")
	}

	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := t.TempDir() + string(os.PathSeparator) + "github-app.pem"
	keyPEM := pem.EncodeToMemory(&pem.Block{
		Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(privateKey),
	})
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GITHUB_APP_SLUG", "infrapilot")
	t.Setenv("GITHUB_APP_PRIVATE_KEY_FILE", keyPath)
	t.Setenv("GITHUB_APP_WEBHOOK_SECRET", strings.Repeat("s", 32))
	app, err := newGitHubAppFromEnv()
	if err != nil || app == nil || app.appID != 12 {
		t.Fatalf("valid configuration = (%v, %v)", app, err)
	}
}
