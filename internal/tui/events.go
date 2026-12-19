package tui

import (
	"fmt"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"

	"github.com/redalert/redalert/internal/events"
)

func sevColor(sev string) string {
	switch sev {
	case "critical":
		return "#ff4d4d"
	case "high":
		return "#ff7b72"
	case "medium":
		return "#ffcc66"
	case "low":
		return "#6cb6ff"
	case "info":
		return "#8b93a1"
	}
	return "#ffffff"
}

func (a *App) emit(ev events.Event) {
	if a.program != nil {
		a.program.Send(tuiEventMsg{ev: ev})
	}
}

// write appends a rendered line to the transcript.
func (a *App) write(line string) {
	a.transcript = append(a.transcript, line)
	if !a.replaying {
		a.rebuildTranscript()
	}
}

func (a *App) notice(text string) {
	a.write(italicFg(colDim).Render("  · " + text))
}

func (a *App) noticeStyled(text, color string) {
	a.write(italicFg(color).Render("  · " + text))
}

func (a *App) addActivity(line, color string) {
	entry := fg(color).Render(time.Now().Format("15:04:05") + " " + line)
	a.activity = append(a.activity, entry)
	if len(a.activity) > 300 {
		a.activity = a.activity[len(a.activity)-300:]
	}
	if !a.replaying {
		a.rebuildActivity()
	}
}

func (a *App) handleEvent(ev events.Event) {
	data := ev.Data
	if data == nil {
		data = map[string]any{}
	}
	if a.replaying {
		switch ev.Kind {
		case "usage":
			a.orch.Stats.AddUsage(map[string]int{
				"prompt_tokens":     intVal(data["prompt_tokens"]),
				"completion_tokens": intVal(data["completion_tokens"]),
				"total_tokens":      intVal(data["total_tokens"]),
			})
		case "tool_call":
			a.orch.Stats.ToolCalls++
		}
	}
	switch ev.Kind {
	case "text":
		a.handleText(ev.Text, data)
	case "tool_call":
		a.flushStream(true)
		a.handleToolCall(data)
	case "tool_result":
		a.handleToolResult(data)
	case "finding":
		finding := asMap(data["finding"])
		a.addFindingRow(finding)
		sev := strVal(finding["severity"])
		if sev == "" {
			sev = "info"
		}
		label := sevStyleFor(sev, "bold").Render("  ★ FINDING ")
		body := lipgloss.NewStyle().Bold(true).Render(fmt.Sprintf("#%s [%s] %s", strVal(finding["id"]), strings.ToUpper(sev), strVal(finding["title"])))
		a.write(label + body)
		a.addActivity(fmt.Sprintf("★ finding #%s [%s]", strVal(finding["id"]), strings.ToUpper(sev)), sevColor(sev))
	case "status":
		a.handleStatus(data)
	case "error":
		text := ev.Text
		if text == "" {
			text = strVal(data["message"])
		}
		a.write(boldFg(colRed).Render("  ! " + text))
	case "cancelled":
		a.flushStream(true)
		a.write(fg(colYellow).Render("  ■ Cancelled."))
	case "done":
		a.flushStream(true)
	case "usage", "reasoning":
		// no transcript output
	}
}

func (a *App) handleText(text string, data map[string]any) {
	agent := strVal(data["agent"])
	if agent == "" {
		agent = "orchestrator"
	}
	if boolVal(data["delta"]) {
		if agent != a.streamAgent {
			a.flushStream(true)
			a.streamAgent = agent
		}
		a.streamBuf += text
		a.streamedSinceFinal = true
		for {
			idx := strings.Index(a.streamBuf, "\n")
			if idx < 0 {
				break
			}
			line := a.streamBuf[:idx]
			a.streamBuf = a.streamBuf[idx+1:]
			a.writeStreamLine(line)
		}
		return
	}
	a.flushStream(true)
	a.streamAgent = agent
	if text != "" && !a.streamedSinceFinal {
		for _, line := range splitLines(text) {
			a.writeStreamLine(line)
		}
	}
	a.streamedSinceFinal = false
	a.write("")
}

func (a *App) writeStreamLine(line string) {
	agent := a.streamAgent
	if agent != "" && agent != "orchestrator" {
		prefix := fg(agentColor(agent)).Render("  │ ")
		a.write(prefix + fg(colText).Render(line))
		return
	}
	if line == "" {
		a.write("")
		return
	}
	a.write(fg(colBright).Render(line))
}

func (a *App) flushStream(force bool) {
	if strings.TrimSpace(a.streamBuf) != "" || (force && a.streamBuf != "") {
		a.writeStreamLine(a.streamBuf)
	}
	a.streamBuf = ""
}

func (a *App) handleStatus(data map[string]any) {
	state := strVal(data["state"])
	agent := strVal(data["agent"])
	if agent == "" {
		agent = "orchestrator"
	}
	switch state {
	case "subagent":
		a.flushStream(true)
		color := agentColor(agent)
		task := cutRunes(strVal(data["detail"]), 140)
		a.write(boldFg(color).Render("  ┌─ "+agent+" ") + fg(colDim).Render(task))
		a.addActivity("▶ delegate → "+agent, color)
	case "running":
		detail := strVal(data["detail"])
		if strings.HasPrefix(detail, "open port") {
			a.write(fg(colDim).Render("    · " + detail))
		}
	case "idle":
		a.flushStream(true)
	}
}

func (a *App) handleToolCall(data map[string]any) {
	agent := strVal(data["agent"])
	if agent == "" {
		agent = "orchestrator"
	}
	args := asMap(data["args"])
	compact := formatTUIArgs(args)
	prefix := ""
	if agent != "orchestrator" {
		prefix = "[" + agent + "] "
	}
	name := strVal(data["name"])
	a.write(fg(colYellow).Render("  ⚙ ") + fg(colDim).Render(fmt.Sprintf("%s%s(%s)", prefix, name, compact)))
	a.addActivity(fmt.Sprintf("⚙ %s%s", prefix, name), colYellow)
}

func (a *App) handleToolResult(data map[string]any) {
	ok := true
	if v, exists := data["ok"]; exists {
		ok = boolVal(v)
	}
	agent := strVal(data["agent"])
	if agent == "" {
		agent = "orchestrator"
	}
	prefix := ""
	if agent != "orchestrator" {
		prefix = "[" + agent + "] "
	}
	symbol := "  ✓ "
	color := colGreen
	if !ok {
		symbol = "  ✗ "
		color = colError
	}
	elapsed := data["elapsed"]
	if elapsed == nil {
		elapsed = 0
	}
	summary := cutRunes(strVal(data["summary"]), 160)
	name := strVal(data["name"])
	a.write(fg(color).Render(symbol) + fg(colDim).Render(fmt.Sprintf("%s%s · %s (%ss)", prefix, name, summary, strVal(elapsed))))
	aSymbol := "✓"
	if !ok {
		aSymbol = "✗"
	}
	a.addActivity(fmt.Sprintf("%s %s%s %s", aSymbol, prefix, name, cutRunes(summary, 60)), color)
}

func (a *App) addFindingRow(finding map[string]any) {
	if finding == nil {
		return
	}
	id := strVal(finding["id"])
	if id == "" || id == "0" {
		return
	}
	if _, ok := a.findingsCache[id]; !ok {
		a.findingOrder = append(a.findingOrder, id)
	}
	a.findingsCache[id] = finding
	if a.findingsIndex >= len(a.findingOrder) {
		a.findingsIndex = len(a.findingOrder) - 1
	}
	if a.findingsIndex < 0 {
		a.findingsIndex = 0
	}
}

func (a *App) showSelectedFinding() {
	if len(a.findingOrder) == 0 || a.findingsIndex < 0 || a.findingsIndex >= len(a.findingOrder) {
		return
	}
	id := a.findingOrder[a.findingsIndex]
	finding := a.findingsCache[id]
	if finding == nil {
		if n := intVal(id); n > 0 {
			if f, err := a.store.GetFinding(n); err == nil {
				finding = f
			}
		}
	}
	if finding == nil {
		return
	}
	a.flushStream(true)
	sev := strVal(finding["severity"])
	if sev == "" {
		sev = "info"
	}
	a.write(sevStyleFor(sev, "bold").Render(fmt.Sprintf("  ── Finding #%s [%s] %s", strVal(finding["id"]), strings.ToUpper(sev), strVal(finding["title"]))))
	a.write(fg(colDim).Render(fmt.Sprintf("     target: %s  ·  category: %s", strVal(finding["target"]), strVal(finding["category"]))))
	for _, field := range []struct{ label, key string }{
		{"description", "description"},
		{"evidence", "evidence"},
		{"remediation", "remediation"},
	} {
		value := strings.TrimSpace(strVal(finding[field.key]))
		if value == "" {
			continue
		}
		a.write(boldFg("#9aa4b2").Render("     " + field.label + ":"))
		for i, line := range splitLines(value) {
			if i >= 25 {
				break
			}
			a.write(fg("#c9d1d9").Render("       " + cutRunes(line, 200)))
		}
	}
	a.write("")
}
