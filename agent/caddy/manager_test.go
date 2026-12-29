package caddy

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
)

func TestApplyCreatesIdempotentLoopbackRoute(t *testing.T) {
	var routes []route
	var writes int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == serverPath+"/listen":
			_ = json.NewEncoder(w).Encode([]string{":80", ":443"})
		case r.Method == http.MethodGet && r.URL.Path == serverPath+"/routes":
			_ = json.NewEncoder(w).Encode(routes)
		case r.Method == http.MethodPut && r.URL.Path == serverPath+"/routes/0":
			var value route
			if err := json.NewDecoder(r.Body).Decode(&value); err != nil {
				t.Error(err)
			}
			routes = append(routes, value)
			writes++
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	manager := newManager(server.URL, server.Client())
	const routeID = "8b5a4f76-f73b-48ce-8ca0-ef142e4253ae"
	for range 2 {
		if err := manager.Apply(context.Background(), routeID, "app.example.com", 8123); err != nil {
			t.Fatal(err)
		}
	}
	if writes != 1 || len(routes) != 1 {
		t.Fatalf("route writes=%d, routes=%d; want one idempotent route", writes, len(routes))
	}
	if routes[0].Match[0].Host[0] != "app.example.com" ||
		routes[0].Handle[0].Upstreams[0].Dial != "127.0.0.1:"+strconv.Itoa(8123) {
		t.Fatalf("unexpected route: %+v", routes[0])
	}
}

func TestApplyRejectsMissingHTTPSListener(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]string{":80"})
	}))
	defer server.Close()
	manager := newManager(server.URL, server.Client())
	err := manager.Apply(context.Background(), "8b5a4f76-f73b-48ce-8ca0-ef142e4253ae", "app.example.com", 8123)
	if err == nil {
		t.Fatal("expected missing HTTPS listener to fail")
	}
}

func TestApplyRejectsLoopbackOnlyListeners(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode([]string{"127.0.0.1:80", "127.0.0.1:443"})
	}))
	defer server.Close()
	manager := newManager(server.URL, server.Client())
	err := manager.Apply(context.Background(), "8b5a4f76-f73b-48ce-8ca0-ef142e4253ae", "app.example.com", 8123)
	if err == nil {
		t.Fatal("expected loopback-only Caddy listeners to fail")
	}
}

func TestApplyRejectsInvalidInputBeforeAdminRequest(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
	}))
	defer server.Close()
	manager := newManager(server.URL, server.Client())
	if err := manager.Apply(context.Background(), "bad-id", "app.example.com", 8123); err == nil {
		t.Fatal("expected invalid route ID to fail")
	}
	if err := manager.Apply(context.Background(), "8b5a4f76-f73b-48ce-8ca0-ef142e4253ae", "app.example.com", 0); err == nil {
		t.Fatal("expected zero host port to fail")
	}
	if requests != 0 {
		t.Fatalf("made %d Caddy requests for invalid input", requests)
	}
}

func TestApplyFailsClosedOnRouteIDCollision(t *testing.T) {
	const routeID = "8b5a4f76-f73b-48ce-8ca0-ef142e4253ae"
	existing := map[string]any{
		"@id":   routeID,
		"match": []any{map[string]any{"host": []any{"app.example.com"}}},
		"handle": []any{map[string]any{
			"handler":   "reverse_proxy",
			"upstreams": []any{map[string]any{"dial": "127.0.0.1:8123"}},
		}},
		"terminal": true,
		"headers":  map[string]any{"request": map[string]any{"set": map[string]any{"X-Test": []any{"unexpected"}}}},
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == serverPath+"/listen":
			_ = json.NewEncoder(w).Encode([]string{":80", ":443"})
		case r.Method == http.MethodGet && r.URL.Path == serverPath+"/routes":
			_ = json.NewEncoder(w).Encode([]any{existing})
		default:
			t.Errorf("unexpected Caddy Admin API request %s %s", r.Method, r.URL.String())
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	manager := newManager(server.URL, server.Client())
	if err := manager.Apply(context.Background(), routeID, "app.example.com", 8123); err == nil {
		t.Fatal("expected conflicting Caddy route to fail closed")
	}
}

func TestRemoveDeletesOnlyMatchingRoute(t *testing.T) {
	const routeID = "8b5a4f76-f73b-48ce-8ca0-ef142e4253ae"
	deleted := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == serverPath+"/routes":
			_ = json.NewEncoder(w).Encode([]route{{ID: routeID}})
		case r.Method == http.MethodDelete && r.URL.Path == "/id/"+routeID:
			deleted = true
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected Caddy Admin API request %s %s", r.Method, r.URL.String())
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	manager := newManager(server.URL, server.Client())
	if err := manager.Remove(context.Background(), routeID); err != nil {
		t.Fatal(err)
	}
	if !deleted {
		t.Fatal("expected route ID to be deleted")
	}
}
