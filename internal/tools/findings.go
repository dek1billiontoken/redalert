package tools

import (
	"fmt"
	"strings"

	"github.com/redalert/redalert/internal/store"
)

var severities = map[string]bool{"critical": true, "high": true, "medium": true, "low": true, "info": true}

func findingSpecs() []*ToolSpec {
	saveFinding := NewSpec(
		"save_finding",
		`Record a confirmed or suspected security finding in the engagement report. Call this for every credible finding with concrete evidence (request/response, command output, file/line). Duplicate titles for the same target are updated. Returns the finding id.`,
		"report",
		func(ctx *ToolContext, args map[string]any) (ToolResult, error) {
			title := argString(args, "title", "")
			severity := strings.ToLower(strings.TrimSpace(argString(args, "severity", "")))
			target := argString(args, "target", "")
			description := argString(args, "description", "")
			evidence := argString(args, "evidence", "")
			remediation := argString(args, "remediation", "")
			category := argString(args, "category", "general")
			cvss := argString(args, "cvss", "")
			if !severities[severity] {
				return ToolResult{OK: false, Content: fmt.Sprintf("Invalid severity %s; use one of critical, high, medium, low, info.", pyRepr(severity)), Data: map[string]any{}}, nil
			}
			finding := ctx.RecordFinding(store.FindingFields{
				Severity: severity, Title: strings.TrimSpace(title), Category: category, Target: target,
				Description: description, Evidence: evidence, Remediation: remediation, CVSS: cvss,
			})
			id := store.ToInt(finding["id"])
			return ToolResult{
				OK:      true,
				Content: fmt.Sprintf("Finding #%d saved: [%s] %s (target %s)", id, strings.ToUpper(severity), fmt.Sprint(finding["title"]), target),
				Summary: fmt.Sprintf("finding #%d saved", id),
				Data:    map[string]any{"finding": finding},
			}, nil
		},
		Prop{Name: "title", Type: "string", Desc: "Short specific title, e.g. 'Reflected XSS in /search q parameter'", Required: true},
		Prop{Name: "severity", Type: "string", Required: true, Enum: []string{"critical", "high", "medium", "low", "info"}},
		Prop{Name: "target", Type: "string", Desc: "Host / URL / file the finding applies to", Required: true},
		Prop{Name: "description", Type: "string", Desc: "What the issue is, root cause, why it matters", Required: true},
		Prop{Name: "evidence", Type: "string", Desc: "Reproduction steps, requests/responses, payloads, tool output excerpts"},
		Prop{Name: "remediation", Type: "string", Desc: "Concrete fix guidance"},
		Prop{Name: "category", Type: "string", Desc: "e.g. injection, auth, misconfiguration, info-disclosure, xss, ssrf, rce", Default: "general"},
		Prop{Name: "cvss", Type: "string", Desc: "Optional CVSS vector or score"},
	)

	listFindings := NewSpec(
		"list_findings",
		"List all findings recorded so far in this session with their ids, severities, titles and targets.",
		"report",
		func(ctx *ToolContext, args map[string]any) (ToolResult, error) {
			findings := []map[string]any{}
			if ctx.Store != nil {
				findings, _ = ctx.Store.ListFindings(ctx.SessionID)
			}
			if len(findings) == 0 {
				return ToolResult{OK: true, Content: "No findings recorded yet.", Data: map[string]any{}}, nil
			}
			lines := []string{fmt.Sprintf("%d finding(s):", len(findings))}
			for _, f := range findings {
				lines = append(lines, fmt.Sprintf("  #%d [%-8s] %s — %s", store.ToInt(f["id"]), strings.ToUpper(fmt.Sprint(f["severity"])), fmt.Sprint(f["title"]), fmt.Sprint(f["target"])))
			}
			return ToolResult{OK: true, Content: strings.Join(lines, "\n"), Data: map[string]any{}}, nil
		},
	)

	noteSet := NewSpec(
		"note_set",
		"Store a note on the engagement (key/value). Use keys such as 'executive_summary', 'next_steps', 'attack_surface', or 'technique:<name>' so later turns and the final report can reuse them.",
		"local",
		func(ctx *ToolContext, args map[string]any) (ToolResult, error) {
			key := argString(args, "key", "")
			value := argString(args, "value", "")
			ctx.AddNote(key, value)
			return ToolResult{OK: true, Content: fmt.Sprintf("Note '%s' saved (%d chars).", key, len([]rune(value))), Data: map[string]any{}}, nil
		},
		Prop{Name: "key", Required: true},
		Prop{Name: "value", Required: true},
	)

	noteGet := NewSpec(
		"note_get",
		"Read a note previously stored with note_set.",
		"local",
		func(ctx *ToolContext, args map[string]any) (ToolResult, error) {
			key := argString(args, "key", "")
			value, ok := ctx.GetNote(key)
			if !ok {
				return ToolResult{OK: false, Content: fmt.Sprintf("No note named '%s'.", key), Data: map[string]any{}}, nil
			}
			return ToolResult{OK: true, Content: value, Data: map[string]any{}}, nil
		},
		Prop{Name: "key", Required: true},
	)

	noteList := NewSpec(
		"note_list",
		"List the keys of all notes stored on this engagement.",
		"local",
		func(ctx *ToolContext, args map[string]any) (ToolResult, error) {
			notes := []store.KV{}
			if ctx.Store != nil {
				notes, _ = ctx.Store.ListNotes(ctx.SessionID)
			}
			if len(notes) == 0 {
				return ToolResult{OK: true, Content: "No notes stored.", Data: map[string]any{}}, nil
			}
			lines := []string{"Stored notes:"}
			for _, n := range notes {
				lines = append(lines, fmt.Sprintf("  %s (%d chars)", n.Key, len([]rune(n.Value))))
			}
			return ToolResult{OK: true, Content: strings.Join(lines, "\n"), Data: map[string]any{}}, nil
		},
	)

	finish := NewSpec(
		"finish",
		"Signal that your work on the current task is complete. Provide a concise final summary of what you did, what you found (with finding ids), and what remains. Call this as your last action.",
		"orchestration",
		func(ctx *ToolContext, args map[string]any) (ToolResult, error) {
			summary := argString(args, "summary", "")
			return ToolResult{OK: true, Content: "Turn complete.", Summary: "finished", Data: map[string]any{"finish": true, "summary": summary}}, nil
		},
		Prop{Name: "summary", Desc: "Final summary for the caller/user", Required: true},
	)

	return []*ToolSpec{saveFinding, listFindings, noteSet, noteGet, noteList, finish}
}
