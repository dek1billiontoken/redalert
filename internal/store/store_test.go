package store_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/redalert/redalert/internal/report"
	"github.com/redalert/redalert/internal/store"
)

func TestSessionFindingAndReportRoundTrip(t *testing.T) {
	root := os.Getenv("REDALERT_TEST_TMP")
	if root == "" {
		root = t.TempDir()
	}
	dir := filepath.Join(root, t.Name())
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)

	st, err := store.Open(filepath.Join(dir, "sessions.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	session, err := st.CreateSession("integration test", "test-model", map[string]any{
		"entries": []string{"example.com"}, "authorized": true,
	}, filepath.Join(dir, "workspace", "session"))
	if err != nil {
		t.Fatal(err)
	}
	id := session["id"].(string)

	first, err := st.AddFinding(id, store.FindingFields{
		Severity: "high", Title: "Exposed endpoint", Category: "web",
		Target: "https://example.com", Description: "Endpoint is exposed.",
		Evidence: "HTTP 200", Remediation: "Restrict access.",
	})
	if err != nil {
		t.Fatal(err)
	}
	second, err := st.AddFinding(id, store.FindingFields{
		Severity: "medium", Title: "exposed endpoint", Category: "web",
		Target: "https://example.com", Description: "Updated.",
	})
	if err != nil {
		t.Fatal(err)
	}
	if store.ToInt(first["id"]) != store.ToInt(second["id"]) {
		t.Fatal("duplicate finding was not updated in place")
	}
	counts, err := st.FindingCounts(id)
	if err != nil || counts["medium"] != 1 {
		t.Fatalf("finding counts = %#v, err=%v", counts, err)
	}

	if err := st.AddEvent(id, "tool_call", "", map[string]any{"name": "http_request"}); err != nil {
		t.Fatal(err)
	}
	markdown, err := report.RenderMarkdown(st, id)
	if err != nil {
		t.Fatal(err)
	}
	if markdown == "" {
		t.Fatal("markdown report is empty")
	}
	mdPath, jsonPath, err := report.ExportReport(st, id, filepath.Join(dir, "reports"), false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(mdPath); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatal(err)
	}
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("exported JSON is invalid: %v", err)
	}
}
