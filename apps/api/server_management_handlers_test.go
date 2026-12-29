package main

import "testing"

func TestParseMetricsLimit(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    int
		wantErr bool
	}{
		{name: "default", want: 120},
		{name: "minimum", input: "1", want: 1},
		{name: "maximum", input: "500", want: 500},
		{name: "zero", input: "0", wantErr: true},
		{name: "over maximum", input: "501", wantErr: true},
		{name: "negative", input: "-1", wantErr: true},
		{name: "not a number", input: "many", wantErr: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := parseMetricsLimit(test.input)
			if (err != nil) != test.wantErr {
				t.Fatalf("parseMetricsLimit(%q) error = %v, wantErr %t", test.input, err, test.wantErr)
			}
			if err == nil && got != test.want {
				t.Fatalf("parseMetricsLimit(%q) = %d, want %d", test.input, got, test.want)
			}
		})
	}
}
