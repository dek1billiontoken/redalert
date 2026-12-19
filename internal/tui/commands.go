package tui

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/redalert/redalert/internal/report"
	"github.com/redalert/redalert/internal/scope"
	"github.com/redalert/redalert/internal/tools"
)

// splitMax splits s on whitespace into at most n parts (like Python str.split(maxsplit=n-1)).
func splitMax(s string, n int) []string {
	var out []string
	i := 0
	for i < len(s) {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r') {
			i++
		}
		if i >= len(s) {
			break
		}
		if len(out) == n-1 {
			out = append(out, s[i:])
			return out
		}
		start := i
		for i < len(s) && s[i] != ' ' && s[i] != '\t' && s[i] != '\n' && s[i] != '\r' {
			i++
		}
		out = append(out, s[start:i])
	}
	return out
}

func (a *App) cancelRun() {
	if a.busy {
		a.orch.Cancel()
		a.noticeStyled("Cancelling…", colYellow)
	}
}

func (a *App) clearTranscript() {
	a.transcript = nil
	a.rebuildTranscript()
}

func (a *App) exportAndPreview(outDir string) {
	id := a.sessionID()
	markdown, err := report.RenderMarkdown(a.store, id)
	if err != nil {
		a.noticeStyled("Report export failed: "+err.Error(), colError)
		return
	}
	dir := outDir
	if dir != "" {
		dir = expandUserPath(dir)
	} else {
		dir = a.cfg.ReportsDir()
	}
	mdPath, jsonPath, err := report.ExportReport(a.store, id, dir, true)
	if err != nil {
		a.noticeStyled("Report export failed: "+err.Error(), colError)
		return
	}
	a.noticeStyled(fmt.Sprintf("Report exported: %s (+ JSON)", mdPath), colGreen)
	a.openReportModal(markdown, mdPath, jsonPath)
}

// handleCommand executes a slash command entered in the input.
func (a *App) handleCommand(raw string) tea.Cmd {
	parts := splitMax(raw, 3)
	if len(parts) == 0 {
		return nil
	}
	command := strings.ToLower(parts[0])
	args := parts[1:]

	switch command {
	case "/help", "/h", "/?":
		return a.openHelp()

	case "/scope":
		if len(args) == 0 {
			if a.busy {
				a.notice("Finish or cancel the running turn before changing scope (Ctrl+X).")
				return nil
			}
			return a.openScopeModal()
		}
		sub := strings.ToLower(args[0])
		if len(parts) >= 3 && (sub == "add" || sub == "remove" || sub == "rm") {
			target := strings.TrimSpace(parts[2])
			sc := scope.FromMap(a.orch.Scope.ToMap())
			if sub == "add" {
				sc.Add(target)
				a.noticeStyled(fmt.Sprintf("Scope entry added: %s — press F3 to review/confirm authorization.", target), colOrange)
			} else {
				removed := sc.Remove(target)
				if removed {
					a.notice("Removed " + target)
				} else {
					a.notice("Not in scope: " + target)
				}
			}
			a.orch.UpdateScope(sc)
			if s, err := a.store.GetSession(a.sessionID()); err == nil && s != nil {
				a.session = s
			}
			return nil
		}
		a.notice("Usage: /scope  |  /scope add <target>  |  /scope remove <target>")
		return nil

	case "/model", "/config":
		if a.busy {
			a.notice("Finish or cancel the running turn before changing model settings (Ctrl+X).")
			return nil
		}
		return a.openConfigModal()

	case "/new":
		a.newSession()
		return nil

	case "/sessions":
		if a.busy {
			a.notice("Finish or cancel the running turn before switching sessions (Ctrl+X).")
			return nil
		}
		return a.openSessionsModal()

	case "/load":
		if len(args) == 0 {
			a.notice("Usage: /load <session-id>")
			return nil
		}
		id := args[0]
		session, err := a.store.GetSession(id)
		if err != nil || session == nil {
			a.notice(fmt.Sprintf("Session '%s' not found.", id))
			return nil
		}
		a.switchSession(session)
		return nil

	case "/report":
		outDir := ""
		if len(parts) >= 2 {
			outDir = strings.TrimSpace(strings.Join(args, " "))
		}
		a.exportAndPreview(outDir)
		return nil

	case "/findings":
		a.listFindings()
		return nil

	case "/tools":
		a.listTools()
		return nil

	case "/c2":
		a.showC2()
		return nil

	case "/cancel":
		a.cancelRun()
		return nil

	case "/clear":
		a.clearTranscript()
		return nil

	case "/quit", "/exit", "/q":
		if a.busy {
			a.orch.Cancel()
		}
		return tea.Quit
	}

	a.notice(fmt.Sprintf("Unknown command %s. Press F1 or type /help.", command))
	return nil
}

func (a *App) listFindings() {
	findings, _ := a.store.ListFindings(a.sessionID())
	if len(findings) == 0 {
		a.notice("No findings recorded yet.")
		return
	}
	a.write(boldFg(colPink).Render(fmt.Sprintf("  Findings (%d):", len(findings))))
	for _, f := range findings {
		sev := strings.ToLower(strVal(f["severity"]))
		if sev == "" {
			sev = "info"
		}
		a.write(dim().Render(fmt.Sprintf("  #%s ", strVal(f["id"]))) +
			sevStyleFor(sev, "normal").Render(fmt.Sprintf("[%s] ", strings.ToUpper(sev))) +
			fg(colText).Render(fmt.Sprintf("%s — %s", strVal(f["title"]), strVal(f["target"]))))
	}
	a.write("")
}

func (a *App) listTools() {
	catalog := tools.ToolCatalog()
	sort.Slice(catalog, func(i, j int) bool { return catalog[i].Name < catalog[j].Name })
	for _, entry := range catalog {
		name := padRight(cutRunes(entry.Name, 24), 24)
		desc := entry.Description
		if runeLen(desc) > 90 {
			desc = cutRunes(desc, 90)
		}
		a.write(boldFg(colYellow).Render("  "+name) + dim().Render(fmt.Sprintf("[%s] %s", entry.Category, desc)))
	}
	a.write("")
}

func (a *App) showC2() {
	server := tools.GetC2Server(a.sessionID())
	if server == nil || !server.Running() {
		a.notice("C2 listener is not running. Ask the agent to start it (c2_start) or generate a payload (c2_generate_payload).")
		return
	}
	status := server.Status()
	taskCounts := map[string]int{}
	switch tc := status["task_counts"].(type) {
	case map[string]int:
		taskCounts = tc
	case map[string]any:
		for k, v := range tc {
			taskCounts[k] = intVal(v)
		}
	}
	a.write(boldFg(colYellow).Render(fmt.Sprintf("  C2 %s · %d agent(s) · tasks %s",
		strVal(status["bind_url"]), intVal(status["agent_count"]), pyMapRepr(taskCounts))))

	agents := status["agents"]
	var agentList []map[string]any
	switch list := agents.(type) {
	case []map[string]any:
		agentList = list
	case []any:
		for _, item := range list {
			if m, ok := item.(map[string]any); ok {
				agentList = append(agentList, m)
			}
		}
	}
	for _, agent := range agentList {
		online := "○"
		if boolVal(agent["online"]) {
			online = "●"
		}
		head := boldFg(colBright).Render(fmt.Sprintf("  %s %s ", online, strVal(agent["id"])))
		body := fg("#9aa4b2").Render(fmt.Sprintf("%s \\ %s · %s · %s",
			strVal(agent["hostname"]), strVal(agent["username"]), strVal(agent["os"]), strVal(agent["remote_addr"])))
		a.write(head + body)
	}
	lootDir := strVal(status["loot_dir"])
	if lootDir != "" {
		if entries, err := os.ReadDir(lootDir); err == nil {
			var files []os.DirEntry
			for _, e := range entries {
				if !e.IsDir() {
					files = append(files, e)
				}
			}
			sort.Slice(files, func(i, j int) bool { return files[i].Name() < files[j].Name() })
			if len(files) > 10 {
				files = files[len(files)-10:]
			}
			for _, f := range files {
				size := int64(0)
				if info, err := f.Info(); err == nil {
					size = info.Size()
				}
				a.write(dim().Render(fmt.Sprintf("    loot %s (%s bytes)", f.Name(), commaInt(int(size)))))
			}
		}
	}
	a.write("")
}

// pathDir returns the parent directory (used for report paths).
func pathDir(p string) string { return filepath.Dir(p) }
