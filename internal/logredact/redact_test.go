package logredact

import (
	"strings"
	"testing"
)

func TestStringRedactsCommonCredentialForms(t *testing.T) {
	input := `{"password":"pa\"ss","state":"ready"} Authorization: Bearer eyJhbGci.secret ` +
		`https://user:p%40ss@example.invalid/path ` +
		"-----BEGIN RSA PRIVATE KEY-----\nprivate-material\n-----END RSA PRIVATE KEY-----"
	redacted := String(input)
	for _, secret := range []string{`pa\"ss`, "eyJhbGci.secret", "user:p%40ss", "private-material"} {
		if strings.Contains(redacted, secret) {
			t.Errorf("redacted text contains sensitive substring %q: %s", secret, redacted)
		}
	}
	if !strings.Contains(redacted, `"state":"ready"`) || !strings.Contains(redacted, Redacted) {
		t.Fatalf("redaction removed safe fields or omitted marker: %s", redacted)
	}
}

func TestJSONValueRedactsNestedSensitiveKeysAndValues(t *testing.T) {
	input := map[string]any{
		"refresh_token": "refresh-secret",
		"metadata": map[string]any{
			"database_password": "db-secret",
			"status":            "ready",
		},
	}
	redacted := JSONValue(input).(map[string]any)
	metadata := redacted["metadata"].(map[string]any)
	if redacted["refresh_token"] != Redacted || metadata["database_password"] != Redacted {
		t.Fatalf("sensitive values were not redacted: %#v", redacted)
	}
	if metadata["status"] != "ready" {
		t.Fatalf("safe value was changed: %#v", metadata)
	}
}
