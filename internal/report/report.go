// Package report renders engagement reports as Markdown and exports Markdown + JSON.
package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/redalert/redalert/internal/store"
)

// SeverityOrder is the reporting order for severities.
var SeverityOrder = []string{"critical", "high", "medium", "low", "info"}

// SeverityLabel maps severity keys to display labels.
var SeverityLabel = map[string]string{
	"critical": "Critical",
	"high":     "High",
	"medium":   "Medium",
	"low":      "Low",
	"info":     "Info",
}

func safeName(session map[string]any) string {
	raw, _ := session["title"].(string)
	if raw == "" {
		raw = "engagement"
	}
	var b strings.Builder
	for _, r := range strings.ToLower(raw) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	keep := []rune(b.String())
	if len(keep) > 40 {
		keep = keep[:40]
	}
	keep = []rune(strings.Trim(string(keep), "-"))
	kept := string(keep)
	if kept == "" {
		kept = "engagement"
	}
	id, _ := session["id"].(string)
	return "redalert-report-" + id + "-" + kept
}

func str(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}

func truthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return x != ""
	}
	return true
}

func entriesOf(scope map[string]any) []string {
	out := []string{}
	if scope == nil {
		return out
	}
	switch entries := scope["entries"].(type) {
	case []string:
		out = append(out, entries...)
	case []any:
		for _, item := range entries {
			if item != nil {
				out = append(out, fmt.Sprint(item))
			}
		}
	}
	return out
}

func clipRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}

// RenderMarkdown renders the full engagement report in Markdown.
func RenderMarkdown(st *store.Store, sessionID string) (string, error) {
	session, err := st.GetSession(sessionID)
	if err != nil {
		return "", err
	}
	if session == nil {
		return "", fmt.Errorf("Session '%s' not found", sessionID)
	}
	findings, err := st.ListFindings(sessionID)
	if err != nil {
		return "", err
	}
	notesList, err := st.ListNotes(sessionID)
	if err != nil {
		return "", err
	}
	notes := store.NotesMap(notesList)
	events, err := st.GetEvents(sessionID, 0)
	if err != nil {
		return "", err
	}
	counts := map[string]int{}
	for _, sev := range SeverityOrder {
		counts[sev] = 0
	}
	for _, f := range findings {
		counts[str(f["severity"])]++
	}

	generated := time.Now().UTC().Format("2006-01-02 15:04 UTC")
	scope, _ := session["scope"].(map[string]any)
	entries := entriesOf(scope)
	authorized := "NO — not confirmed"
	if truthy(scope["authorized"]) {
		authorized = "yes (confirmed by user)"
	}

	lines := []string{}
	add := func(s string) { lines = append(lines, s) }

	title := str(session["title"])
	if title == "" {
		title = sessionID
	}
	add("# RedAlert Engagement Report — " + title)
	add("")
	add("- **Session:** `" + sessionID + "`")
	add("- **Generated:** " + generated)
	model := str(session["model"])
	if model == "" {
		model = "n/a"
	}
	add("- **Model:** " + model)
	add("- **Created:** " + str(session["created_at"]))
	add("- **Workspace:** `" + str(session["workspace"]) + "`")
	add("- **Authorization confirmed:** " + authorized)
	add("")

	add("## Scope")
	add("")
	if len(entries) > 0 {
		for _, entry := range entries {
			add("- `" + entry + "`")
		}
	} else {
		add("_No scope entries recorded._")
	}
	add("")

	add("## Executive summary")
	add("")
	summary := notes["executive_summary"]
	if summary == "" {
		summary = notes["summary"]
	}
	if summary != "" {
		add(strings.TrimSpace(summary))
	} else {
		parts := make([]string, 0, len(SeverityOrder))
		for _, s := range SeverityOrder {
			parts = append(parts, fmt.Sprintf("%d %s", counts[s], s))
		}
		add(fmt.Sprintf("The assessment recorded **%d** finding(s): %s.", len(findings), strings.Join(parts, ", ")))
	}
	add("")
	add("| Severity | Count |")
	add("|---|---:|")
	for _, severity := range SeverityOrder {
		add(fmt.Sprintf("| %s | %d |", SeverityLabel[severity], counts[severity]))
	}
	add(fmt.Sprintf("| **Total** | **%d** |", len(findings)))
	add("")

	add("## Findings")
	add("")
	if len(findings) == 0 {
		add("_No findings were recorded during this engagement._")
		add("")
	}
	for _, finding := range findings {
		sev := str(finding["severity"])
		sevLabel, known := SeverityLabel[sev]
		headingLabel := sevLabel
		if !known {
			headingLabel = strings.ToUpper(sev)
			sevLabel = sev
		}
		add(fmt.Sprintf("### [%s] %s", headingLabel, str(finding["title"])))
		add("")
		add(fmt.Sprintf("- **ID:** #%v", finding["id"]))
		add("- **Severity:** " + sevLabel)
		category := str(finding["category"])
		if category == "" {
			category = "general"
		}
		add("- **Category:** " + category)
		target := str(finding["target"])
		if target == "" {
			target = "n/a"
		}
		add("- **Target:** `" + target + "`")
		if truthy(finding["cvss"]) {
			add(fmt.Sprintf("- **CVSS:** %v", finding["cvss"]))
		}
		add(fmt.Sprintf("- **Recorded:** %s (updated %s)", str(finding["created_at"]), str(finding["updated_at"])))
		add("")
		add("**Description**")
		add("")
		description := strings.TrimSpace(str(finding["description"]))
		if description == "" {
			description = "_Not provided._"
		}
		add(description)
		add("")
		add("**Evidence**")
		add("")
		evidence := strings.TrimSpace(str(finding["evidence"]))
		if evidence != "" {
			add("```text")
			add(clipRunes(evidence, 6000))
			add("```")
		} else {
			add("_No evidence recorded._")
		}
		add("")
		add("**Remediation**")
		add("")
		remediation := strings.TrimSpace(str(finding["remediation"]))
		if remediation == "" {
			remediation = "_Not provided._"
		}
		add(remediation)
		add("")
	}

	if nextSteps := notes["next_steps"]; nextSteps != "" {
		add("## Recommended next steps")
		add("")
		add(strings.TrimSpace(nextSteps))
		add("")
	}

	if attackSurface := notes["attack_surface"]; attackSurface != "" {
		add("## Attack surface notes")
		add("")
		add(clipRunes(strings.TrimSpace(attackSurface), 8000))
		add("")
	}

	add("## Tool activity timeline")
	add("")
	toolEvents := []map[string]any{}
	for _, event := range events {
		kind := str(event["kind"])
		if kind == "tool_call" || kind == "tool_result" {
			toolEvents = append(toolEvents, event)
		}
	}
	if len(toolEvents) > 0 {
		callCount := 0
		for _, e := range toolEvents {
			if str(e["kind"]) == "tool_call" {
				callCount++
			}
		}
		add(fmt.Sprintf("%d tool call(s) executed during the engagement.", callCount))
		add("")
		add("| Time | Agent | Tool / result |")
		add("|---|---|---|")
		tail := toolEvents
		if len(tail) > 200 {
			tail = tail[len(tail)-200:]
		}
		for _, event := range tail {
			data, _ := event["data"].(map[string]any)
			if data == nil {
				data = map[string]any{}
			}
			agent := str(data["agent"])
			var detail string
			if str(event["kind"]) == "tool_call" {
				name := data["name"]
				if name == nil || name == "" {
					name = event["text"]
				}
				detail = fmt.Sprintf("call `%v`", name)
			} else {
				status := "ok"
				if ok, exists := data["ok"]; !exists {
					status = "ok"
				} else if !truthy(ok) {
					status = "FAILED"
				}
				detail = status + " — " + clipRunes(str(data["summary"]), 120)
			}
			add(fmt.Sprintf("| %s | %s | %s |", str(event["created_at"]), agent, detail))
		}
		add("")
	} else {
		add("_No tool calls were recorded._")
		add("")
	}

	add("---")
	add("")
	add("_Generated by RedAlert — an open-source agentic offensive-security framework. Findings should be manually validated before remediation or disclosure._")
	add("")
	return strings.Join(lines, "\n"), nil
}

// RenderJSON builds the JSON report payload.
func RenderJSON(st *store.Store, sessionID string) (map[string]any, error) {
	session, err := st.GetSession(sessionID)
	if err != nil {
		return nil, err
	}
	if session == nil {
		return nil, fmt.Errorf("Session '%s' not found", sessionID)
	}
	notesList, err := st.ListNotes(sessionID)
	if err != nil {
		return nil, err
	}
	notes := map[string]string{}
	for _, n := range notesList {
		notes[n.Key] = n.Value
	}
	findings, err := st.ListFindings(sessionID)
	if err != nil {
		return nil, err
	}
	if findings == nil {
		findings = []map[string]any{}
	}
	events, err := st.GetEvents(sessionID, 0)
	if err != nil {
		return nil, err
	}
	toolEvents := []map[string]any{}
	for _, event := range events {
		kind := str(event["kind"])
		if kind == "tool_call" || kind == "tool_result" || kind == "finding" {
			toolEvents = append(toolEvents, event)
		}
	}
	return map[string]any{
		"generated_at": time.Now().UTC().Format("2006-01-02T15:04:05+00:00"),
		"tool":         "redalert",
		"session":      session,
		"findings":     findings,
		"notes":        notes,
		"tool_events":  toolEvents,
	}, nil
}

// ExportReport writes the Markdown and JSON reports and returns their paths.
func ExportReport(st *store.Store, sessionID, outDir string, timestamp bool) (string, string, error) {
	session, err := st.GetSession(sessionID)
	if err != nil {
		return "", "", err
	}
	if session == nil {
		return "", "", fmt.Errorf("Session '%s' not found", sessionID)
	}
	directory := outDir
	if directory == "" {
		ws := str(session["workspace"])
		if ws == "" {
			ws = "."
		}
		directory = filepath.Join(filepath.Dir(ws), "reports")
	}
	if err := os.MkdirAll(directory, 0o755); err != nil {
		return "", "", err
	}
	stem := safeName(session)
	if timestamp {
		stem += "-" + time.Now().Format("20060102-150405")
	}
	mdPath := filepath.Join(directory, stem+".md")
	jsonPath := filepath.Join(directory, stem+".json")
	md, err := RenderMarkdown(st, sessionID)
	if err != nil {
		return "", "", err
	}
	payload, err := RenderJSON(st, sessionID)
	if err != nil {
		return "", "", err
	}
	if err := os.WriteFile(mdPath, []byte(md), 0o644); err != nil {
		return "", "", err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(payload); err != nil {
		return "", "", err
	}
	raw := bytes.TrimRight(buf.Bytes(), "\n")
	if err := os.WriteFile(jsonPath, raw, 0o644); err != nil {
		return "", "", err
	}
	return mdPath, jsonPath, nil
}
