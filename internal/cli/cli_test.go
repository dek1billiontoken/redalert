package cli

import (
	"reflect"
	"testing"
)

func TestBuildParserRunFlagsAndObjective(t *testing.T) {
	opts, err := BuildParser([]string{
		"run", "inspect", "the", "authorized", "lab",
		"--scope", "example.com,192.0.2.1",
		"--scope", "*.lab.local",
		"--authorized",
		"--max-steps", "12",
		"--temperature", "0.4",
		"--quiet",
	})
	if err != nil {
		t.Fatal(err)
	}
	if opts.Objective != "inspect the authorized lab" {
		t.Fatalf("objective = %q", opts.Objective)
	}
	if !reflect.DeepEqual(opts.Scope, []string{"example.com,192.0.2.1", "*.lab.local"}) {
		t.Fatalf("scope = %#v", opts.Scope)
	}
	if !opts.Authorized || !opts.Quiet || opts.MaxSteps != 12 || !opts.TempSet || opts.Temperature != 0.4 {
		t.Fatalf("parsed options incorrect: %#v", opts)
	}
}

func TestBuildParserRequiresRunObjective(t *testing.T) {
	if _, err := BuildParser([]string{"run", "--quiet"}); err == nil {
		t.Fatal("expected missing objective to be rejected")
	}
}

func TestBuildParserSubcommandHelpReturnsSuccessSentinel(t *testing.T) {
	_, err := BuildParser([]string{"run", "--help"})
	if err != errHelpPrinted {
		t.Fatalf("help error = %v, want help sentinel", err)
	}
}
