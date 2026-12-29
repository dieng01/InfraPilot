package caddy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	domainname "github.com/infrapilot/infrapilot/internal/domain"
)

const (
	defaultAdminURL = "http://127.0.0.1:2019"
	serverPath      = "/config/apps/http/servers/srv0"
	maxResponseSize = 1 << 20
)

type Manager struct {
	baseURL string
	client  *http.Client
}

type route struct {
	ID       string         `json:"@id"`
	Match    []routeMatch   `json:"match"`
	Handle   []routeHandler `json:"handle"`
	Terminal bool           `json:"terminal"`
}

type routeMatch struct {
	Host []string `json:"host"`
}

type routeHandler struct {
	Handler   string     `json:"handler"`
	Upstreams []upstream `json:"upstreams,omitempty"`
}

type upstream struct {
	Dial string `json:"dial"`
}

func NewManager() *Manager {
	return &Manager{
		baseURL: defaultAdminURL,
		client: &http.Client{
			Timeout:   5 * time.Second,
			Transport: &http.Transport{Proxy: nil},
		},
	}
}

func newManager(baseURL string, client *http.Client) *Manager {
	return &Manager{baseURL: strings.TrimRight(baseURL, "/"), client: client}
}

func (m *Manager) Apply(ctx context.Context, routeID, hostname string, hostPort uint16) error {
	id, err := uuid.Parse(routeID)
	if err != nil || id.String() != routeID {
		return errors.New("invalid domain route ID")
	}
	host, err := domainname.NormalizeHostname(hostname)
	if err != nil {
		return err
	}
	if hostPort == 0 {
		return errors.New("deployment host port is required")
	}
	if err := m.requireHTTPSServer(ctx); err != nil {
		return err
	}
	routes, err := m.routes(ctx)
	if err != nil {
		return err
	}
	want := makeRoute(routeID, host, hostPort)
	for _, existing := range routes {
		var metadata struct {
			ID string `json:"@id"`
		}
		if err := json.Unmarshal(existing, &metadata); err != nil {
			return fmt.Errorf("decode Caddy route metadata: %w", err)
		}
		if metadata.ID == routeID {
			if sameRoute(existing, want) {
				return nil
			}
			return errors.New("Caddy route ID already exists with different configuration")
		}
	}
	return m.requestJSON(ctx, http.MethodPut, serverPath+"/routes/0", want, http.StatusOK)
}

func (m *Manager) Remove(ctx context.Context, routeID string) error {
	id, err := uuid.Parse(routeID)
	if err != nil || id.String() != routeID {
		return errors.New("invalid domain route ID")
	}
	routes, err := m.routes(ctx)
	if err != nil {
		return err
	}
	for _, existing := range routes {
		var metadata struct {
			ID string `json:"@id"`
		}
		if err := json.Unmarshal(existing, &metadata); err != nil {
			return fmt.Errorf("decode Caddy route metadata: %w", err)
		}
		if metadata.ID == routeID {
			return m.requestJSON(ctx, http.MethodDelete, "/id/"+url.PathEscape(routeID), nil, http.StatusOK, http.StatusNoContent)
		}
	}
	return nil
}

func (m *Manager) requireHTTPSServer(ctx context.Context) error {
	var listeners []string
	body, err := m.get(ctx, serverPath+"/listen")
	if err != nil {
		return fmt.Errorf("Caddy server srv0 must be configured with HTTP and HTTPS listeners: %w", err)
	}
	if err := json.Unmarshal(body, &listeners); err != nil {
		return fmt.Errorf("decode Caddy listeners: %w", err)
	}
	httpListener, httpsListener := false, false
	for _, listener := range listeners {
		if isPublicListener(listener, "80") {
			httpListener = true
		}
		if isPublicListener(listener, "443") {
			httpsListener = true
		}
	}
	if !httpListener || !httpsListener {
		return errors.New("Caddy server srv0 must listen on both ports 80 and 443")
	}
	return nil
}

func isPublicListener(listener, expectedPort string) bool {
	host, port, err := net.SplitHostPort(listener)
	if err != nil || port != expectedPort {
		return false
	}
	if host == "" {
		return true
	}
	address := net.ParseIP(host)
	return address != nil && address.IsUnspecified()
}

func (m *Manager) routes(ctx context.Context) ([]json.RawMessage, error) {
	body, err := m.get(ctx, serverPath+"/routes")
	if err != nil {
		return nil, fmt.Errorf("read Caddy routes: %w", err)
	}
	var routes []json.RawMessage
	if err := json.Unmarshal(body, &routes); err != nil {
		return nil, fmt.Errorf("decode Caddy routes: %w", err)
	}
	return routes, nil
}

func (m *Manager) get(ctx context.Context, path string) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, m.baseURL+path, nil)
	if err != nil {
		return nil, err
	}
	return m.do(request, http.StatusOK)
}

func (m *Manager) requestJSON(ctx context.Context, method, path string, body any, statuses ...int) error {
	var encoded []byte
	var err error
	if body != nil {
		encoded, err = json.Marshal(body)
		if err != nil {
			return err
		}
	}
	request, err := http.NewRequestWithContext(ctx, method, m.baseURL+path, bytes.NewReader(encoded))
	if err != nil {
		return err
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	_, err = m.do(request, statuses...)
	return err
}

func (m *Manager) do(request *http.Request, statuses ...int) ([]byte, error) {
	response, err := m.client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("Caddy Admin API request failed: %w", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, maxResponseSize+1))
	if err != nil {
		return nil, fmt.Errorf("read Caddy Admin API response: %w", err)
	}
	if len(body) > maxResponseSize {
		return nil, errors.New("Caddy Admin API response exceeds 1 MiB")
	}
	for _, status := range statuses {
		if response.StatusCode == status {
			return body, nil
		}
	}
	return nil, fmt.Errorf("Caddy Admin API returned HTTP %d", response.StatusCode)
}

func makeRoute(routeID, hostname string, port uint16) route {
	return route{
		ID:    routeID,
		Match: []routeMatch{{Host: []string{hostname}}},
		Handle: []routeHandler{{
			Handler:   "reverse_proxy",
			Upstreams: []upstream{{Dial: "127.0.0.1:" + strconv.Itoa(int(port))}},
		}},
		Terminal: true,
	}
}

func sameRoute(existing json.RawMessage, expected route) bool {
	var existingObject, expectedObject map[string]any
	if json.Unmarshal(existing, &existingObject) != nil {
		return false
	}
	encoded, err := json.Marshal(expected)
	if err != nil || json.Unmarshal(encoded, &expectedObject) != nil {
		return false
	}
	return reflect.DeepEqual(existingObject, expectedObject)
}
