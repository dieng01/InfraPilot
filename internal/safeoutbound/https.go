package safeoutbound

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func ValidateHTTPSURL(raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil || parsed == nil || parsed.Scheme != "https" || parsed.Hostname() == "" ||
		parsed.User != nil || parsed.Fragment != "" || len(raw) > 2048 {
		return errors.New("notification endpoint must be an HTTPS URL without credentials or fragment")
	}
	if parsed.Port() != "" && parsed.Port() != "443" {
		return errors.New("notification endpoint must use port 443")
	}
	if ip := net.ParseIP(parsed.Hostname()); ip != nil && !publicIP(ip) {
		return errors.New("notification endpoint must resolve to a public address")
	}
	if strings.ContainsAny(parsed.Hostname(), " \t\r\n") {
		return errors.New("notification endpoint hostname is invalid")
	}
	return nil
}

func NewHTTPSClient(ctx context.Context, raw string, timeout time.Duration) (*http.Client, error) {
	if err := ValidateHTTPSURL(raw); err != nil {
		return nil, err
	}
	parsed, _ := url.Parse(raw)
	host := parsed.Hostname()
	addresses, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, errors.New("notification endpoint DNS lookup failed")
	}
	if len(addresses) == 0 {
		return nil, errors.New("notification endpoint has no addresses")
	}
	validated := make([]net.IP, 0, len(addresses))
	for _, address := range addresses {
		if !publicIP(address.IP) {
			return nil, errors.New("notification endpoint resolves to a prohibited address")
		}
		validated = append(validated, address.IP)
	}
	dialer := &net.Dialer{Timeout: timeout}
	transport := &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
		DialContext: func(dialCtx context.Context, network, _ string) (net.Conn, error) {
			var lastErr error
			for _, address := range validated {
				connection, dialErr := dialer.DialContext(dialCtx, network,
					net.JoinHostPort(address.String(), strconv.Itoa(443)))
				if dialErr == nil {
					return connection, nil
				}
				lastErr = dialErr
			}
			return nil, lastErr
		},
	}
	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

func publicIP(address net.IP) bool {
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
