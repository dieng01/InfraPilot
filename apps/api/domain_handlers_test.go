package main

import "testing"

func TestContainsDomainChallengeRequiresExactTXTValue(t *testing.T) {
	tests := []struct {
		name    string
		records []string
		want    bool
	}{
		{name: "exact value", records: []string{"infrapilot-domain-verification=token"}, want: true},
		{name: "unrelated record", records: []string{"other=value"}, want: false},
		{name: "prefix is not enough", records: []string{"infrapilot-domain-verification=token-extra"}, want: false},
		{name: "trimmed DNS value", records: []string{" infrapilot-domain-verification=token "}, want: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := containsDomainChallenge(test.records, "token"); got != test.want {
				t.Fatalf("containsDomainChallenge() = %v, want %v", got, test.want)
			}
		})
	}
}
