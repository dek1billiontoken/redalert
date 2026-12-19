package agent

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/redalert/redalert/internal/config"
	"github.com/redalert/redalert/internal/events"
	"github.com/redalert/redalert/internal/llm"
	"github.com/redalert/redalert/internal/scope"
	"github.com/redalert/redalert/internal/store"
)

type scriptedClient struct {
	responses []*llm.Response
	calls     int
}

func (c *scriptedClient) Chat(context.Context, []llm.ChatMessage, []map[string]any, func(string)) (*llm.Response, error) {
	if c.calls >= len(c.responses) {
		return nil, context.DeadlineExceeded
	}
	response := c.responses[c.calls]
	c.calls++
	return response, nil
}

func (*scriptedClient) Close() error { return nil }

func TestSendPersistsFinalResponseAndUsage(t *testing.T) {
	root := t.TempDir()
	cfg := config.Default()
	cfg.Home = root
	st, err := store.Open(filepath.Join(root, "sessions.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	session, err := st.CreateSession("test", cfg.Model, scope.New(nil, false).ToMap(), filepath.Join(root, "workspace"))
	if err != nil {
		t.Fatal(err)
	}
	client := &scriptedClient{responses: []*llm.Response{{
		Content: "Completed the review.",
		Usage:   map[string]int{"prompt_tokens": 8, "completion_tokens": 4, "total_tokens": 12},
	}}}
	var emitted []events.Event
	orch := New(cfg, client, scope.New(nil, false), st, session["id"].(string), filepath.Join(root, "workspace"), func(ev events.Event) {
		emitted = append(emitted, ev)
	})

	got, err := orch.Send("Review the local repository")
	if err != nil {
		t.Fatal(err)
	}
	if got != "Completed the review." {
		t.Fatalf("Send() = %q", got)
	}
	stats := orch.StatsSnapshot()
	if stats.Steps != 1 || stats.PromptTokens != 8 || stats.CompletionTokens != 4 || stats.TotalTokens != 12 {
		t.Fatalf("unexpected stats: %#v", stats)
	}
	messages, err := st.GetMessages(session["id"].(string), "orchestrator")
	if err != nil {
		t.Fatal(err)
	}
	if len(messages) != 2 || messages[0]["role"] != "user" || messages[1]["content"] != "Completed the review." {
		t.Fatalf("unexpected persisted conversation: %#v", messages)
	}
	foundDone := false
	for _, ev := range emitted {
		if ev.Kind == "done" {
			foundDone = true
		}
	}
	if !foundDone {
		t.Fatal("orchestrator did not emit a done event")
	}
}
