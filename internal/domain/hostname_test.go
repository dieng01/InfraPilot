package domain

import "testing"

func TestNormalizeHostname(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    string
		wantErr bool
	}{
		{name: "lowercase and trailing dot", input: "App.Example.COM.", want: "app.example.com"},
		{name: "single label", input: "localhost", wantErr: true},
		{name: "wildcard", input: "*.example.com", wantErr: true},
		{name: "ip address", input: "192.0.2.1", wantErr: true},
		{name: "reserved suffix", input: "app.example", wantErr: true},
		{name: "invalid label", input: "bad_label.example.com", wantErr: true},
		{name: "whitespace", input: " app.example.com", wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := NormalizeHostname(test.input)
			if (err != nil) != test.wantErr {
				t.Fatalf("NormalizeHostname(%q) error = %v", test.input, err)
			}
			if err == nil && got != test.want {
				t.Fatalf("NormalizeHostname(%q) = %q, want %q", test.input, got, test.want)
			}
		})
	}
}
