package monitor

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	Type           string
	Target         string
	Timeout        time.Duration
	ExpectedStatus int
	ExpectedValue  string
	Retries        int
}

type Result struct {
	Status         string
	LatencyMS      int
	ResponseStatus int
	Error          string
}

func ValidateConfig(config Config) error {
	if config.Timeout < time.Second || config.Timeout > 30*time.Second {
		return errors.New("timeout must be between 1 and 30 seconds")
	}
	if config.Retries < 0 || config.Retries > 5 {
		return errors.New("retries must be between 0 and 5")
	}
	switch config.Type {
	case "http":
		parsed, err := url.Parse(config.Target)
		if err != nil || parsed == nil || parsed.Hostname() == "" ||
			(parsed.Scheme != "http" && parsed.Scheme != "https") ||
			parsed.User != nil || parsed.Fragment != "" || len(config.Target) > 2048 {
			return errors.New("HTTP target must be an http or https URL without credentials or fragment")
		}
		if address := net.ParseIP(parsed.Hostname()); address != nil && !isPublicAddress(address) {
			return errors.New("HTTP target must resolve to a public address")
		}
		if parsed.Port() != "" {
			port, err := strconv.Atoi(parsed.Port())
			if err != nil || port < 1 || port > 65535 {
				return errors.New("HTTP target has an invalid port")
			}
		}
		if config.ExpectedStatus != 0 && (config.ExpectedStatus < 100 || config.ExpectedStatus > 599) {
			return errors.New("expected status must be between 100 and 599")
		}
		if config.ExpectedValue != "" {
			return errors.New("expected value is only supported for DNS monitors")
		}
	case "tcp":
		host, portText, err := net.SplitHostPort(config.Target)
		port, portErr := strconv.Atoi(portText)
		if err != nil || host == "" || portErr != nil || port < 1 || port > 65535 ||
			config.ExpectedStatus != 0 || config.ExpectedValue != "" {
			return errors.New("TCP target must be host:port with no HTTP or DNS expectations")
		}
		if address := net.ParseIP(host); address != nil && !isPublicAddress(address) {
			return errors.New("TCP target must resolve to a public address")
		}
	case "dns":
		if !validHostname(config.Target) || net.ParseIP(config.Target) != nil ||
			config.ExpectedStatus != 0 || len(config.ExpectedValue) > 255 ||
			(config.ExpectedValue != "" && net.ParseIP(config.ExpectedValue) == nil) {
			return errors.New("DNS target must be a hostname with an optional expected address")
		}
	default:
		return errors.New("monitor type must be http, tcp, or dns")
	}
	return nil
}

func ValidatePublicTarget(ctx context.Context, config Config) error {
	if err := ValidateConfig(config); err != nil {
		return err
	}
	switch config.Type {
	case "http":
		parsed, _ := url.Parse(config.Target)
		_, err := resolvePublic(ctx, parsed.Hostname())
		return err
	case "tcp":
		host, _, _ := net.SplitHostPort(config.Target)
		_, err := resolvePublic(ctx, host)
		return err
	default:
		return nil
	}
}

func Check(ctx context.Context, config Config) Result {
	result := Result{Status: "down"}
	if err := ValidateConfig(config); err != nil {
		result.Error = err.Error()
		return result
	}
	started := time.Now()
	var err error
	for attempt := 0; attempt <= config.Retries; attempt++ {
		attemptCtx, cancel := context.WithTimeout(ctx, config.Timeout)
		result.ResponseStatus = 0
		switch config.Type {
		case "http":
			result.ResponseStatus, err = checkHTTP(attemptCtx, config)
		case "tcp":
			err = checkTCP(attemptCtx, config.Target)
		case "dns":
			err = checkDNS(attemptCtx, config.Target, config.ExpectedValue)
		}
		cancel()
		if err == nil {
			result.Status = "up"
			result.Error = ""
			break
		}
		result.Error = boundedError(err.Error(), 512)
		if attempt < config.Retries {
			timer := time.NewTimer(time.Duration(attempt+1) * 100 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				result.Error = boundedError(ctx.Err().Error(), 512)
				result.LatencyMS = int(time.Since(started).Milliseconds())
				return result
			case <-timer.C:
			}
		}
	}
	result.LatencyMS = int(time.Since(started).Milliseconds())
	if result.LatencyMS < 0 {
		result.LatencyMS = 0
	}
	return result
}

func checkHTTP(ctx context.Context, config Config) (int, error) {
	parsed, _ := url.Parse(config.Target)
	host := parsed.Hostname()
	port := parsed.Port()
	if port == "" {
		if parsed.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	addresses, err := resolvePublic(ctx, host)
	if err != nil {
		return 0, err
	}
	dialer := &net.Dialer{Timeout: config.Timeout}
	transport := &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
		DialContext: func(dialCtx context.Context, network, _ string) (net.Conn, error) {
			var lastErr error
			for _, address := range addresses {
				connection, dialErr := dialer.DialContext(dialCtx, network, net.JoinHostPort(address.String(), port))
				if dialErr == nil {
					return connection, nil
				}
				lastErr = dialErr
			}
			return nil, lastErr
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		Timeout:   config.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, config.Target, nil)
	if err != nil {
		return 0, errors.New("could not create HTTP probe request")
	}
	response, err := client.Do(request)
	if err != nil {
		return 0, fmt.Errorf("HTTP probe failed: %w", err)
	}
	defer response.Body.Close()
	if config.ExpectedStatus != 0 && response.StatusCode != config.ExpectedStatus {
		return response.StatusCode, fmt.Errorf("unexpected HTTP status %d", response.StatusCode)
	}
	if config.ExpectedStatus == 0 && (response.StatusCode < 200 || response.StatusCode >= 400) {
		return response.StatusCode, fmt.Errorf("unexpected HTTP status %d", response.StatusCode)
	}
	return response.StatusCode, nil
}

func checkTCP(ctx context.Context, target string) error {
	host, port, _ := net.SplitHostPort(target)
	addresses, err := resolvePublic(ctx, host)
	if err != nil {
		return err
	}
	dialer := &net.Dialer{}
	var lastErr error
	for _, address := range addresses {
		connection, dialErr := dialer.DialContext(ctx, "tcp", net.JoinHostPort(address.String(), port))
		if dialErr == nil {
			return connection.Close()
		}
		lastErr = dialErr
	}
	return fmt.Errorf("TCP probe failed: %w", lastErr)
}

func checkDNS(ctx context.Context, host, expected string) error {
	addresses, err := net.DefaultResolver.LookupHost(ctx, host)
	if err != nil {
		return fmt.Errorf("DNS lookup failed: %w", err)
	}
	if len(addresses) == 0 {
		return errors.New("DNS lookup returned no addresses")
	}
	if expected != "" {
		for _, address := range addresses {
			if address == expected {
				return nil
			}
		}
		return errors.New("DNS lookup did not contain the expected address")
	}
	return nil
}

func resolvePublic(ctx context.Context, host string) ([]net.IP, error) {
	if address := net.ParseIP(host); address != nil {
		if !isPublicAddress(address) {
			return nil, errors.New("probe target resolves to a prohibited address")
		}
		return []net.IP{address}, nil
	}
	addresses, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("target DNS lookup failed: %w", err)
	}
	if len(addresses) == 0 {
		return nil, errors.New("target DNS lookup returned no addresses")
	}
	validated := make([]net.IP, 0, len(addresses))
	for _, address := range addresses {
		if !isPublicAddress(address.IP) {
			return nil, errors.New("probe target resolves to a prohibited address")
		}
		validated = append(validated, address.IP)
	}
	return validated, nil
}

func isPublicAddress(address net.IP) bool {
	if address == nil {
		return false
	}
	address = address.To16()
	if address == nil || !address.IsGlobalUnicast() || address.IsPrivate() ||
		address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsLinkLocalMulticast() ||
		address.IsMulticast() || address.IsUnspecified() {
		return false
	}
	if v4 := address.To4(); v4 != nil {
		for _, cidr := range []string{
			"100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24",
			"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
			"240.0.0.0/4",
		} {
			_, network, _ := net.ParseCIDR(cidr)
			if network.Contains(v4) {
				return false
			}
		}
	}
	return true
}

func validHostname(host string) bool {
	if len(host) == 0 || len(host) > 253 || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			if (char < 'a' || char > 'z') && (char < 'A' || char > 'Z') &&
				(char < '0' || char > '9') && char != '-' {
				return false
			}
		}
	}
	return true
}

func boundedError(value string, limit int) string {
	value = strings.TrimSpace(value)
	if len(value) > limit {
		value = value[:limit]
	}
	return value
}
