package llm

import "testing"

func TestLoadsArgumentsValidatesObjectShape(t *testing.T) {
	tests := []struct {
		name      string
		input     string
		wantError bool
		wantKey   string
	}{
		{"empty", "", false, ""},
		{"object", `{"target":"example.com","port":443}`, false, "target"},
		{"invalid json", `{"target":`, true, ""},
		{"array rejected", `["example.com"]`, true, ""},
		{"scalar rejected", `42`, true, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			args, parseErr := LoadsArguments(tt.input)
			if (parseErr != "") != tt.wantError {
				t.Fatalf("LoadsArguments() error = %q, want error=%v", parseErr, tt.wantError)
			}
			if tt.wantKey != "" && args[tt.wantKey] == nil {
				t.Fatalf("parsed arguments %#v do not contain %q", args, tt.wantKey)
			}
		})
	}
}

func TestParseFallbackToolCallsExtractsCallAndKeepsSurroundingText(t *testing.T) {
	input := "Plan first.\n```json\n{\"tool\":\"dns_lookup\",\"args\":{\"domain\":\"example.com\"}}\n```\nContinue after."
	text, calls := ParseFallbackToolCalls(input)
	if text != "Plan first.\n\nContinue after." {
		t.Fatalf("remaining text = %q", text)
	}
	if len(calls) != 1 {
		t.Fatalf("got %d tool calls, want one", len(calls))
	}
	if calls[0].Name != "dns_lookup" || calls[0].Arguments["domain"] != "example.com" {
		t.Fatalf("unexpected fallback call: %#v", calls[0])
	}
}

func TestParseFallbackToolCallsLeavesUnrecognizedTextAlone(t *testing.T) {
	input := "```text\nnot a tool call\n```"
	text, calls := ParseFallbackToolCalls(input)
	if text != input || len(calls) != 0 {
		t.Fatalf("unexpected parse: text=%q calls=%#v", text, calls)
	}
}
