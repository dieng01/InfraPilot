package safeoutbound

import "testing"

func TestValidateHTTPSURL(t *testing.T) {
	tests := []struct {
		name string
		url  string
		ok   bool
	}{
		{name: "public HTTPS endpoint", url: "https://hooks.example.com/path", ok: true},
		{name: "HTTP endpoint", url: "http://hooks.example.com/path"},
		{name: "embedded credentials", url: "https://user:token@hooks.example.com/path"},
		{name: "nonstandard port", url: "https://hooks.example.com:8443/path"},
		{name: "private IP", url: "https://127.0.0.1/hook"},
		{name: "metadata IP", url: "https://169.254.169.254/latest"},
		{name: "fragment", url: "https://hooks.example.com/path#token"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := ValidateHTTPSURL(test.url)
			if (err == nil) != test.ok {
				t.Fatalf("ValidateHTTPSURL() error = %v, want success %t", err, test.ok)
			}
		})
	}
}
