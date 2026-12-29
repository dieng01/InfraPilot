package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	githubAPIBaseURL     = "https://api.github.com"
	githubRequestTimeout = 10 * time.Second
	githubResponseLimit  = 2 << 20
	githubWebhookLimit   = 1 << 20
)

type githubApp struct {
	appID         int64
	slug          string
	privateKey    *rsa.PrivateKey
	webhookSecret []byte
	client        *http.Client
	apiBaseURL    string
}

func newGitHubAppFromEnv() (*githubApp, error) {
	appIDValue := strings.TrimSpace(os.Getenv("GITHUB_APP_ID"))
	slug := strings.TrimSpace(os.Getenv("GITHUB_APP_SLUG"))
	privateKeyPath := strings.TrimSpace(os.Getenv("GITHUB_APP_PRIVATE_KEY_FILE"))
	webhookSecret := os.Getenv("GITHUB_APP_WEBHOOK_SECRET")
	if appIDValue == "" && slug == "" && privateKeyPath == "" && webhookSecret == "" {
		return nil, nil
	}
	if appIDValue == "" || slug == "" || privateKeyPath == "" || len(webhookSecret) < 32 {
		return nil, errors.New("GITHUB_APP_ID, GITHUB_APP_SLUG, GITHUB_APP_PRIVATE_KEY_FILE and a 32-byte GITHUB_APP_WEBHOOK_SECRET are required together")
	}
	appID, err := strconv.ParseInt(appIDValue, 10, 64)
	if err != nil || appID < 1 {
		return nil, errors.New("GITHUB_APP_ID must be a positive integer")
	}
	privateKeyPEM, err := os.ReadFile(privateKeyPath)
	if err != nil {
		return nil, fmt.Errorf("read GitHub App private key: %w", err)
	}
	privateKeyInfo, err := os.Stat(privateKeyPath)
	if err != nil {
		return nil, fmt.Errorf("inspect GitHub App private key: %w", err)
	}
	if runtime.GOOS != "windows" && privateKeyInfo.Mode().Perm()&0077 != 0 {
		return nil, errors.New("GitHub App private key file must be readable only by its owner")
	}
	privateKey, err := parseGitHubPrivateKey(privateKeyPEM)
	if err != nil {
		return nil, err
	}
	if strings.ContainsAny(slug, "/?#") {
		return nil, errors.New("GITHUB_APP_SLUG is invalid")
	}
	return &githubApp{
		appID:         appID,
		slug:          slug,
		privateKey:    privateKey,
		webhookSecret: []byte(webhookSecret),
		client:        &http.Client{Timeout: githubRequestTimeout},
		apiBaseURL:    githubAPIBaseURL,
	}, nil
}

func parseGitHubPrivateKey(value []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(value)
	if block == nil {
		return nil, errors.New("GitHub App private key is not valid PEM")
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		if key.N.BitLen() < 2048 {
			return nil, errors.New("GitHub App RSA private key must be at least 2048 bits")
		}
		return key, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("GitHub App private key must be an RSA PKCS#1 or PKCS#8 key")
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("GitHub App private key must use RSA")
	}
	if key.N.BitLen() < 2048 {
		return nil, errors.New("GitHub App RSA private key must be at least 2048 bits")
	}
	return key, nil
}

func (g *githubApp) installationURL() string {
	return "https://github.com/apps/" + url.PathEscape(g.slug) + "/installations/new"
}

func (g *githubApp) verifyWebhookSignature(signature string, body []byte) bool {
	if g == nil || len(g.webhookSecret) < 32 || !strings.HasPrefix(signature, "sha256=") {
		return false
	}
	provided, err := hex.DecodeString(strings.TrimPrefix(signature, "sha256="))
	if err != nil || len(provided) != sha256.Size {
		return false
	}
	mac := hmac.New(sha256.New, g.webhookSecret)
	_, _ = mac.Write(body)
	return hmac.Equal(provided, mac.Sum(nil))
}

func (g *githubApp) appToken() (string, error) {
	now := time.Now()
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iat": now.Add(-time.Minute).Unix(),
		"exp": now.Add(8 * time.Minute).Unix(),
		"iss": g.appID,
	})
	return token.SignedString(g.privateKey)
}

func (g *githubApp) installationToken(ctx context.Context, installationID int64) (string, error) {
	if installationID < 1 {
		return "", errors.New("invalid GitHub installation ID")
	}
	appToken, err := g.appToken()
	if err != nil {
		return "", fmt.Errorf("sign GitHub App request: %w", err)
	}
	body, err := g.request(ctx, http.MethodPost,
		fmt.Sprintf("/app/installations/%d/access_tokens", installationID), appToken, nil)
	if err != nil {
		return "", fmt.Errorf("create GitHub installation token: %w", err)
	}
	var response struct {
		Token     string    `json:"token"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	if err := json.Unmarshal(body, &response); err != nil ||
		response.Token == "" || !response.ExpiresAt.After(time.Now()) {
		return "", errors.New("GitHub returned an invalid installation token")
	}
	return response.Token, nil
}

type githubInstallation struct {
	ID      int64 `json:"id"`
	Account struct {
		Login string `json:"login"`
		Type  string `json:"type"`
	} `json:"account"`
	SuspendedAt *time.Time `json:"suspended_at"`
}

func (g *githubApp) verifyInstallation(ctx context.Context, installationID int64) (githubInstallation, error) {
	if installationID < 1 {
		return githubInstallation{}, errors.New("invalid GitHub installation ID")
	}
	appToken, err := g.appToken()
	if err != nil {
		return githubInstallation{}, fmt.Errorf("sign GitHub App request: %w", err)
	}
	body, err := g.request(ctx, http.MethodGet,
		fmt.Sprintf("/app/installations/%d", installationID), appToken, nil)
	if err != nil {
		return githubInstallation{}, fmt.Errorf("verify GitHub installation: %w", err)
	}
	var result githubInstallation
	if err := json.Unmarshal(body, &result); err != nil ||
		result.ID != installationID || result.Account.Login == "" ||
		(result.Account.Type != "User" && result.Account.Type != "Organization") ||
		result.SuspendedAt != nil {
		return githubInstallation{}, errors.New("GitHub installation is invalid or suspended")
	}
	return result, nil
}

type githubRepository struct {
	ID            int64  `json:"id"`
	FullName      string `json:"full_name"`
	DefaultBranch string `json:"default_branch"`
	Private       bool   `json:"private"`
}

func (g *githubApp) repositories(ctx context.Context, installationID int64) ([]githubRepository, error) {
	token, err := g.installationToken(ctx, installationID)
	if err != nil {
		return nil, err
	}
	result := make([]githubRepository, 0)
	for page := 1; page <= 10; page++ {
		path := fmt.Sprintf("/installation/repositories?per_page=100&page=%d", page)
		body, err := g.request(ctx, http.MethodGet, path, token, nil)
		if err != nil {
			return nil, fmt.Errorf("list GitHub installation repositories: %w", err)
		}
		var response struct {
			TotalCount   int                `json:"total_count"`
			Repositories []githubRepository `json:"repositories"`
		}
		if err := json.Unmarshal(body, &response); err != nil {
			return nil, errors.New("GitHub returned an invalid repository list")
		}
		for _, repository := range response.Repositories {
			if repository.ID < 1 || !validGitHubRepositoryName(repository.FullName) ||
				strings.TrimSpace(repository.DefaultBranch) == "" {
				return nil, errors.New("GitHub returned an invalid repository")
			}
			result = append(result, repository)
		}
		if len(result) >= response.TotalCount || len(response.Repositories) < 100 {
			return result, nil
		}
	}
	return nil, errors.New("GitHub installation exceeds the 1000 repository connection limit")
}

func (g *githubApp) verifyRepository(ctx context.Context, installationID, repositoryID int64) (githubRepository, error) {
	if repositoryID < 1 {
		return githubRepository{}, errors.New("invalid GitHub repository ID")
	}
	token, err := g.installationToken(ctx, installationID)
	if err != nil {
		return githubRepository{}, err
	}
	body, err := g.request(ctx, http.MethodGet,
		fmt.Sprintf("/repositories/%d", repositoryID), token, nil)
	if err != nil {
		return githubRepository{}, fmt.Errorf("verify repository access through GitHub App installation: %w", err)
	}
	var repository githubRepository
	if err := json.Unmarshal(body, &repository); err != nil ||
		repository.ID != repositoryID || !validGitHubRepositoryName(repository.FullName) ||
		strings.TrimSpace(repository.DefaultBranch) == "" {
		return githubRepository{}, errors.New("GitHub returned an invalid repository")
	}
	return repository, nil
}

func (g *githubApp) verifyBranch(ctx context.Context, installationID int64, fullName, branch string) error {
	if !validGitHubRepositoryName(fullName) || !validGitHubBranch(branch) {
		return errors.New("invalid GitHub repository or branch")
	}
	token, err := g.installationToken(ctx, installationID)
	if err != nil {
		return err
	}
	parts := strings.Split(fullName, "/")
	path := "/repos/" + url.PathEscape(parts[0]) + "/" + url.PathEscape(parts[1]) +
		"/branches/" + url.PathEscape(branch)
	if _, err := g.request(ctx, http.MethodGet, path, token, nil); err != nil {
		return fmt.Errorf("verify branch access through GitHub App installation: %w", err)
	}
	return nil
}

func (g *githubApp) request(ctx context.Context, method, path, token string, body any) ([]byte, error) {
	if g == nil || g.client == nil || !strings.HasPrefix(g.apiBaseURL, "https://") {
		return nil, errors.New("GitHub App is not configured")
	}
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("encode GitHub API request: %w", err)
		}
		reader = bytes.NewReader(encoded)
	}
	request, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(g.apiBaseURL, "/")+path, reader)
	if err != nil {
		return nil, fmt.Errorf("create GitHub API request: %w", err)
	}
	request.Header.Set("Accept", "application/vnd.github+json")
	request.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	request.Header.Set("User-Agent", "InfraPilot")
	if reader != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := g.client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("request GitHub API: %w", err)
	}
	defer response.Body.Close()
	responseBody, err := io.ReadAll(io.LimitReader(response.Body, githubResponseLimit+1))
	if err != nil {
		return nil, fmt.Errorf("read GitHub API response: %w", err)
	}
	if len(responseBody) > githubResponseLimit {
		return nil, errors.New("GitHub API response exceeds 2 MiB limit")
	}
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		return nil, fmt.Errorf("GitHub API returned HTTP %d", response.StatusCode)
	}
	return responseBody, nil
}

func validGitHubRepositoryName(value string) bool {
	parts := strings.Split(value, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" || len(value) > 255 {
		return false
	}
	for _, part := range parts {
		for _, char := range part {
			if !(char >= 'a' && char <= 'z') && !(char >= 'A' && char <= 'Z') &&
				!(char >= '0' && char <= '9') && char != '-' && char != '_' && char != '.' {
				return false
			}
		}
	}
	return !strings.HasPrefix(parts[0], ".") && !strings.HasPrefix(parts[1], ".")
}

func validGitHubBranch(value string) bool {
	if value == "" || len(value) > 255 || strings.HasPrefix(value, "/") ||
		strings.HasPrefix(value, "refs/") || strings.HasSuffix(value, "/") || strings.HasSuffix(value, ".") ||
		strings.Contains(value, "..") || strings.Contains(value, "//") ||
		strings.Contains(value, "@{") {
		return false
	}
	for _, part := range strings.Split(value, "/") {
		if part == "" || strings.HasPrefix(part, ".") || strings.HasSuffix(part, ".lock") {
			return false
		}
	}
	for _, char := range value {
		if char <= 0x20 || strings.ContainsRune("~^:?*[\\", char) {
			return false
		}
	}
	return true
}

func newGitHubState() (string, string, error) {
	value := make([]byte, 32)
	if _, err := rand.Read(value); err != nil {
		return "", "", fmt.Errorf("generate GitHub installation state: %w", err)
	}
	state := hex.EncodeToString(value)
	hash := sha256.Sum256([]byte(state))
	return state, hex.EncodeToString(hash[:]), nil
}

func githubStateHash(state string) string {
	hash := sha256.Sum256([]byte(state))
	return hex.EncodeToString(hash[:])
}
