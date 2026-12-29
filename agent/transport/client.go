package transport

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/infrapilot/infrapilot/agent/collector"
	"github.com/infrapilot/infrapilot/agent/config"
	"github.com/infrapilot/infrapilot/agent/telemetry"
	"github.com/infrapilot/infrapilot/internal/logredact"
)

const apiPrefix = "/api/v1/agent/v1"

type Client struct {
	baseURL          string
	httpClient       *http.Client
	serverID         string
	certificateFile  string
	privateKeyFile   string
	credentialBundle string
	certificateRoots *x509.CertPool
}

type registrationResponse struct {
	ServerID             string    `json:"server_id"`
	CertificatePEM       string    `json:"certificate_pem"`
	CertificateExpiry    time.Time `json:"certificate_expires_at"`
	CredentialGeneration int64     `json:"credential_generation"`
}

type Job struct {
	ID         string          `json:"id"`
	Type       string          `json:"type"`
	Payload    json.RawMessage `json:"payload"`
	LeaseToken string          `json:"lease_token"`
}

type jobResponse struct {
	Job *Job `json:"job"`
}

func New(ctx context.Context, cfg config.Config, inventory collector.Inventory) (*Client, error) {
	rootPEM, err := os.ReadFile(cfg.ServerCAFile)
	if err != nil {
		return nil, fmt.Errorf("read control-plane CA: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(rootPEM) {
		return nil, errors.New("server_ca_file contains no valid certificates")
	}
	baseURL, err := normalizeServerURL(cfg.ServerURL)
	if err != nil {
		return nil, err
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}
	credentialBundle := cfg.CertificateFile + ".bundle"

	bundleExists, err := fileExists(credentialBundle)
	if err != nil {
		return nil, fmt.Errorf("inspect agent credential bundle: %w", err)
	}
	certExists, err := fileExists(cfg.CertificateFile)
	if err != nil {
		return nil, fmt.Errorf("inspect agent certificate: %w", err)
	}
	keyExists, err := fileExists(cfg.PrivateKeyFile)
	if err != nil {
		return nil, fmt.Errorf("inspect agent private key: %w", err)
	}
	if !bundleExists && certExists != keyExists {
		return nil, errors.New("agent certificate and private key must both exist or both be absent")
	}
	if cfg.RegistrationToken != "" && cfg.ReenrollmentToken != "" {
		return nil, errors.New("registration_token and reenrollment token cannot be used together")
	}
	var serverID string
	if bundleExists {
		if runtime.GOOS != "windows" {
			info, err := os.Stat(credentialBundle)
			if err != nil {
				return nil, fmt.Errorf("inspect agent credential bundle permissions: %w", err)
			}
			if info.Mode().Perm()&0077 != 0 {
				return nil, errors.New("agent credential bundle permissions must be 0600")
			}
		}
		certificate, err := tls.LoadX509KeyPair(credentialBundle, credentialBundle)
		if err != nil {
			return nil, fmt.Errorf("load agent credential bundle: %w", err)
		}
		serverID, err = validateAgentCertificate(certificate, roots)
		if err != nil {
			return nil, err
		}
		if cfg.ReenrollmentToken != "" {
			serverID, err = register(ctx, newHTTPClient(tlsConfig), baseURL, cfg, inventory, roots, cfg.ReenrollmentToken, serverID)
			if err != nil {
				return nil, fmt.Errorf("re-enroll agent: %w", err)
			}
		}
	} else if !certExists {
		registrationToken := cfg.RegistrationToken
		if cfg.ReenrollmentToken != "" {
			registrationToken = cfg.ReenrollmentToken
		}
		if registrationToken == "" {
			return nil, errors.New("registration_token is required for first-time registration")
		}
		serverID, err = register(ctx, newHTTPClient(tlsConfig), baseURL, cfg, inventory, roots, registrationToken, "")
		if err != nil {
			return nil, err
		}
	} else {
		if runtime.GOOS != "windows" {
			info, err := os.Stat(cfg.PrivateKeyFile)
			if err != nil {
				return nil, fmt.Errorf("inspect agent private key permissions: %w", err)
			}
			if info.Mode().Perm()&0077 != 0 {
				return nil, errors.New("agent private key permissions must be 0600")
			}
		}
		certificate, err := tls.LoadX509KeyPair(cfg.CertificateFile, cfg.PrivateKeyFile)
		if err != nil {
			return nil, fmt.Errorf("load agent mTLS identity: %w", err)
		}
		serverID, err = validateAgentCertificate(certificate, roots)
		if err != nil {
			return nil, err
		}
		certificatePEM, err := os.ReadFile(cfg.CertificateFile)
		if err != nil {
			return nil, fmt.Errorf("read agent certificate: %w", err)
		}
		privateKeyPEM, err := os.ReadFile(cfg.PrivateKeyFile)
		if err != nil {
			return nil, fmt.Errorf("read agent private key: %w", err)
		}
		if err := writeCredentialBundle(credentialBundle, certificatePEM, privateKeyPEM); err != nil {
			return nil, fmt.Errorf("persist agent credential bundle: %w", err)
		}
		if cfg.ReenrollmentToken != "" {
			serverID, err = register(ctx, newHTTPClient(tlsConfig), baseURL, cfg, inventory, roots, cfg.ReenrollmentToken, serverID)
			if err != nil {
				return nil, fmt.Errorf("re-enroll agent: %w", err)
			}
		}
	}
	tlsConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		certificate, err := tls.LoadX509KeyPair(credentialBundle, credentialBundle)
		if err != nil {
			return nil, fmt.Errorf("load current agent credential: %w", err)
		}
		if len(certificate.Certificate) == 0 {
			return nil, errors.New("agent certificate chain is empty")
		}
		leaf, err := x509.ParseCertificate(certificate.Certificate[0])
		if err != nil {
			return nil, fmt.Errorf("parse current agent certificate: %w", err)
		}
		certificate.Leaf = leaf
		return &certificate, nil
	}
	httpClient := newHTTPClient(tlsConfig)
	return &Client{
		baseURL:          baseURL,
		httpClient:       httpClient,
		serverID:         serverID,
		certificateFile:  cfg.CertificateFile,
		privateKeyFile:   cfg.PrivateKeyFile,
		credentialBundle: credentialBundle,
		certificateRoots: roots,
	}, nil
}

func normalizeServerURL(raw string) (string, error) {
	parsed, err := url.Parse(strings.TrimRight(raw, "/"))
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil ||
		parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", errors.New("server_url must be an HTTPS URL without user info")
	}
	if parsed.Path != "" && parsed.Path != "/" {
		return "", errors.New("server_url must not include a path")
	}
	return strings.TrimRight(parsed.String(), "/"), nil
}

func validateAgentCertificate(certificate tls.Certificate, roots *x509.CertPool) (string, error) {
	if len(certificate.Certificate) == 0 {
		return "", errors.New("agent certificate chain is empty")
	}
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		return "", fmt.Errorf("parse agent certificate: %w", err)
	}
	serverID := leaf.Subject.CommonName
	if _, err := uuid.Parse(serverID); err != nil {
		return "", errors.New("agent certificate has an invalid server identity")
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return "", fmt.Errorf("verify agent certificate: %w", err)
	}
	return serverID, nil
}

func newHTTPClient(tlsConfig *tls.Config) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: tlsConfig,
			Proxy:           http.ProxyFromEnvironment,
		},
		Timeout: 45 * time.Second,
	}
}

func register(ctx context.Context, httpClient *http.Client, baseURL string, cfg config.Config, inventory collector.Inventory, roots *x509.CertPool, registrationToken, expectedServerID string) (string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", fmt.Errorf("generate agent key: %w", err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: inventory.Hostname},
	}, key)
	if err != nil {
		return "", fmt.Errorf("create agent CSR: %w", err)
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	input := map[string]string{
		"registration_token": registrationToken,
		"name":               cfg.ServerName,
		"hostname":           inventory.Hostname,
		"os_name":            inventory.OS,
		"os_version":         inventory.OSVersion,
		"architecture":       inventory.Architecture,
		"agent_version":      inventory.AgentVersion,
		"csr_pem":            string(csrPEM),
	}
	if input["name"] == "" {
		input["name"] = inventory.Hostname
	}
	var response registrationResponse
	if err := sendJSON(ctx, httpClient, baseURL+apiPrefix+"/register", http.MethodPost, input, &response); err != nil {
		return "", fmt.Errorf("register agent: %w", err)
	}
	serverID, err := uuid.Parse(response.ServerID)
	if err != nil {
		return "", errors.New("control plane returned invalid server identity")
	}
	if expectedServerID != "" && expectedServerID != serverID.String() {
		return "", errors.New("control plane returned a different server identity during re-enrollment")
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", fmt.Errorf("encode agent private key: %w", err)
	}
	privateKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if _, err := tls.X509KeyPair([]byte(response.CertificatePEM), privateKeyPEM); err != nil {
		return "", fmt.Errorf("control plane returned a certificate for another key: %w", err)
	}
	block, _ := pem.Decode([]byte(response.CertificatePEM))
	issuedCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || issuedCert.Subject.CommonName != serverID.String() {
		return "", errors.New("control plane returned a certificate with mismatched server identity")
	}
	if _, err := issuedCert.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return "", fmt.Errorf("verify issued agent certificate: %w", err)
	}
	if err := writeCredentialBundle(cfg.CertificateFile+".bundle", []byte(response.CertificatePEM), privateKeyPEM); err != nil {
		return "", fmt.Errorf("persist agent credential bundle: %w", err)
	}
	if err := writeSecure(cfg.PrivateKeyFile, privateKeyPEM, 0600); err != nil {
		return "", fmt.Errorf("persist agent private key: %w", err)
	}
	if err := writeSecure(cfg.CertificateFile, []byte(response.CertificatePEM), 0644); err != nil {
		return "", fmt.Errorf("persist agent certificate: %w", err)
	}
	return serverID.String(), nil
}

func (c *Client) ServerID() string {
	return c.serverID
}

func (c *Client) Renew(ctx context.Context) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate renewed agent key: %w", err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: c.serverID},
	}, key)
	if err != nil {
		return fmt.Errorf("create renewed agent CSR: %w", err)
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	var response registrationResponse
	if err := sendJSON(ctx, c.httpClient, c.baseURL+apiPrefix+"/credentials/renew", http.MethodPost,
		map[string]string{"csr_pem": string(csrPEM)}, &response); err != nil {
		return fmt.Errorf("request agent certificate renewal: %w", err)
	}
	if response.ServerID != "" && response.ServerID != c.serverID {
		return errors.New("control plane returned a certificate for another server identity")
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return fmt.Errorf("encode renewed agent private key: %w", err)
	}
	privateKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if _, err := tls.X509KeyPair([]byte(response.CertificatePEM), privateKeyPEM); err != nil {
		return fmt.Errorf("control plane returned a renewed certificate for another key: %w", err)
	}
	block, _ := pem.Decode([]byte(response.CertificatePEM))
	if block == nil {
		return errors.New("control plane returned an invalid renewed certificate")
	}
	issuedCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || issuedCert.Subject.CommonName != c.serverID {
		return errors.New("control plane returned a renewed certificate with mismatched server identity")
	}
	if _, err := issuedCert.Verify(x509.VerifyOptions{Roots: c.certificateRoots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return fmt.Errorf("verify renewed agent certificate: %w", err)
	}
	if response.CredentialGeneration < 1 || response.CertificateExpiry.IsZero() ||
		!issuedCert.NotAfter.Equal(response.CertificateExpiry) {
		return errors.New("control plane returned inconsistent renewed certificate expiry")
	}
	if err := writeSecure(c.privateKeyFile, privateKeyPEM, 0600); err != nil {
		return fmt.Errorf("persist renewed agent private key: %w", err)
	}
	if err := writeSecure(c.certificateFile, []byte(response.CertificatePEM), 0644); err != nil {
		return fmt.Errorf("persist renewed agent certificate: %w", err)
	}
	if err := writeCredentialBundle(c.credentialBundle, []byte(response.CertificatePEM), privateKeyPEM); err != nil {
		return fmt.Errorf("persist renewed agent credential bundle: %w", err)
	}
	if transport, ok := c.httpClient.Transport.(*http.Transport); ok {
		transport.CloseIdleConnections()
	}
	return nil
}

func (c *Client) NeedsRenewal(now time.Time) (bool, error) {
	certificate, err := tls.LoadX509KeyPair(c.credentialBundle, c.credentialBundle)
	if err != nil {
		return false, fmt.Errorf("load current agent credential: %w", err)
	}
	if len(certificate.Certificate) == 0 {
		return false, errors.New("agent certificate chain is empty")
	}
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		return false, fmt.Errorf("parse current agent certificate: %w", err)
	}
	return !now.Before(leaf.NotAfter.Add(-30 * 24 * time.Hour)), nil
}

func (c *Client) Heartbeat(ctx context.Context, inventory collector.Inventory) error {
	return c.post(ctx, "/heartbeat", map[string]string{"agent_version": inventory.AgentVersion})
}

func (c *Client) SubmitMetrics(ctx context.Context, metrics collector.Metrics) error {
	return c.post(ctx, "/metrics", metrics)
}

func (c *Client) SubmitLogs(ctx context.Context, entries []telemetry.Entry) error {
	if len(entries) == 0 || len(entries) > telemetry.MaxLogBatchEntries {
		return errors.New("agent log batch must contain 1 to 50 entries")
	}
	sanitized := make([]telemetry.Entry, 0, len(entries))
	for _, entry := range entries {
		entry.Source = normalizeLogSource(entry.Source)
		if entry.Source != "docker" {
			entry.ContainerID = ""
		}
		entry.Message = logredact.String(entry.Message)
		if entry.Timestamp.IsZero() || len(entry.Message) == 0 || len(entry.Message) > telemetry.MaxLogMessageBytes {
			return errors.New("agent log entry has an invalid timestamp or message size")
		}
		sanitized = append(sanitized, entry)
	}
	body, err := json.Marshal(struct {
		Entries []telemetry.Entry `json:"entries"`
	}{Entries: sanitized})
	if err != nil {
		return fmt.Errorf("encode agent log batch: %w", err)
	}
	if len(body) > telemetry.MaxLogBatchBytes {
		return errors.New("agent log batch exceeds the transport size limit")
	}
	return sendJSON(ctx, c.httpClient, c.baseURL+apiPrefix+"/logs/batch", http.MethodPost,
		struct {
			Entries []telemetry.Entry `json:"entries"`
		}{Entries: sanitized}, nil)
}

func normalizeLogSource(source string) string {
	switch source {
	case "systemd", "docker":
		return source
	default:
		return "agent"
	}
}

func (c *Client) Poll(ctx context.Context) (*Job, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+apiPrefix+"/jobs/poll", nil)
	if err != nil {
		return nil, err
	}
	response, err := c.httpClient.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNoContent {
		return nil, nil
	}
	if response.StatusCode != http.StatusOK {
		return nil, responseError(response)
	}
	var result jobResponse
	if err := json.NewDecoder(io.LimitReader(response.Body, 256*1024)).Decode(&result); err != nil {
		return nil, fmt.Errorf("decode polled job: %w", err)
	}
	return result.Job, nil
}

func (c *Client) Acknowledge(ctx context.Context, jobID, leaseToken string) error {
	return c.post(ctx, "/jobs/"+url.PathEscape(jobID)+"/ack", map[string]string{"lease_token": leaseToken})
}

func (c *Client) Complete(ctx context.Context, jobID, leaseToken string, result json.RawMessage, jobErr error) error {
	input := struct {
		Status     string          `json:"status"`
		Result     json.RawMessage `json:"result,omitempty"`
		Error      string          `json:"error,omitempty"`
		LeaseToken string          `json:"lease_token"`
	}{Status: "succeeded", Result: result, LeaseToken: leaseToken}
	if jobErr != nil {
		input.Status = "failed"
		input.Error = jobErr.Error()
	}
	return c.post(ctx, "/jobs/"+url.PathEscape(jobID)+"/result", input)
}

func (c *Client) post(ctx context.Context, path string, input any) error {
	return sendJSON(ctx, c.httpClient, c.baseURL+apiPrefix+path, http.MethodPost, input, nil)
}

func sendJSON(ctx context.Context, httpClient *http.Client, endpoint, method string, input, output any) error {
	body, err := json.Marshal(input)
	if err != nil {
		return fmt.Errorf("encode request: %w", err)
	}
	request, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := httpClient.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return responseError(response)
	}
	if output == nil || response.StatusCode == http.StatusNoContent {
		return nil
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 256*1024)).Decode(output); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}
	return nil
}

func responseError(response *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
	return fmt.Errorf("control plane returned %s: %s", response.Status, strings.TrimSpace(string(body)))
}

func fileExists(path string) (bool, error) {
	_, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

func writeSecure(path string, contents []byte, mode os.FileMode) error {
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	file, err := os.CreateTemp(directory, ".agent-credential-*")
	if err != nil {
		return err
	}
	tempPath := file.Name()
	defer os.Remove(tempPath)
	if err := file.Chmod(mode); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := file.Write(contents); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(tempPath, path); err != nil {
		return err
	}
	return nil
}

func writeCredentialBundle(path string, certificatePEM, privateKeyPEM []byte) error {
	contents := make([]byte, 0, len(certificatePEM)+len(privateKeyPEM))
	contents = append(contents, certificatePEM...)
	contents = append(contents, privateKeyPEM...)
	return writeSecure(path, contents, 0600)
}
