package workflow

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestDecodeAcceptsAllowlistedStep(t *testing.T) {
	definition, err := Decode(json.RawMessage(`{"steps":[{"key":"wait","type":"workflow.delay","config":{"seconds":2}}]}`))
	if err != nil {
		t.Fatalf("Decode() error = %v", err)
	}
	if len(definition.Steps) != 1 || definition.Steps[0].Key != "wait" {
		t.Fatalf("Decode() = %#v", definition)
	}
}

func TestDecodeRejectsUnsupportedAndMalformedSteps(t *testing.T) {
	cases := map[string]string{
		"unsupported step":     `{"steps":[{"key":"run","type":"shell","config":{"command":"id"}}]}`,
		"unknown config field": `{"steps":[{"key":"wait","type":"workflow.delay","config":{"seconds":2,"command":"id"}}]}`,
		"duplicate key":        `{"steps":[{"key":"same","type":"workflow.delay","config":{"seconds":1}},{"key":"same","type":"workflow.delay","config":{"seconds":2}}]}`,
		"trailing JSON":        `{"steps":[{"key":"wait","type":"workflow.delay","config":{"seconds":2}}]} {}`,
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Decode(json.RawMessage(input))
			if err == nil {
				t.Fatal("Decode() succeeded for invalid workflow")
			}
			if name == "unsupported step" && !strings.Contains(err.Error(), "unsupported step type") {
				t.Fatalf("Decode() error = %v, want unsupported-step error", err)
			}
		})
	}
}

func TestValidateEnforcesWorkflowStepLimit(t *testing.T) {
	definition := Definition{Steps: make([]Step, 21)}
	for index := range definition.Steps {
		definition.Steps[index] = Step{
			Key:    "step-" + string(rune('a'+index)),
			Type:   "workflow.delay",
			Config: json.RawMessage(`{"seconds":1}`),
		}
	}
	if err := Validate(definition); err == nil || !strings.Contains(err.Error(), "between 1 and 20") {
		t.Fatalf("Validate() error = %v, want step-count error", err)
	}
}
