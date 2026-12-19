package tui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/textarea"
	"github.com/charmbracelet/bubbles/textinput"
	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/redalert/redalert/internal/config"
	"github.com/redalert/redalert/internal/llm"
	"github.com/redalert/redalert/internal/scope"
)

const helpText = `RedAlert — Help

HOW TO USE
1. Press F4 to pick a model/provider (Ollama is free and local; any OpenAI-compatible endpoint works).
2. Press F3 to enter the targets you are authorized to test and confirm authorization.
3. Type an objective in plain language at the bottom, for example:
   - Recon 10.0.0.5 and find exposed services
   - Test http://lab.local for XSS and SQL injection
   - Review the last 20 commits in ./repo for security patches and write a PoC
4. Follow progress in the transcript; findings appear in the right-hand panel.
5. Press F5 to preview and export the report (Markdown + JSON).

KEY BINDINGS
  F1       This help
  F2       New session
  F3       Edit authorization scope
  F4       Model / provider settings
  F5       Preview & export report
  F6       Load a saved session
  Tab      Focus findings (↑/↓ select, Enter details, Esc back)
  Ctrl+X   Cancel the running turn
  Ctrl+L   Clear the transcript view
  Ctrl+Q   Quit

SLASH COMMANDS
  /help                            Show this help
  /scope                           Open scope editor
  /scope add <host|cidr|url>       Add a target to scope
  /scope remove <entry>            Remove a target from scope
  /model or /config                Open model settings
  /new                             Start a new session
  /sessions                        Load a saved session
  /load <session-id>               Load a session by id
  /report [output-dir]             Export Markdown + JSON report and preview it
  /findings                        List recorded findings
  /tools                           List available tools
  /c2                              Show the C2 listener, agents and recent loot
  /cancel                          Cancel the running turn
  /clear                           Clear the transcript view
  /quit                            Quit

SPECIALISTS (delegated by the orchestrator)
  recon    DNS, ports/services, TLS, headers, crawling, scanners
  web      Deep web-app testing: content discovery, injection, auth, nuclei/sqlmap
  exploit  Builds and verifies a minimal PoC and records evidence
  patch    Git patch-diffing to find fixed vulnerabilities and derive PoCs
  analyst  QA of findings, executive summary, next steps

SAFETY
RedAlert is for authorized testing only. Active tools refuse targets outside the
confirmed scope. Keep proof-of-concept actions minimal and non-destructive.
`

type modalKind int

const (
	modalNone modalKind = iota
	modalHelp
	modalScope
	modalConfig
	modalSessions
	modalReport
)

const (
	fieldBaseURL = iota
	fieldAPIKey
	fieldModel
	fieldTemperature
	fieldMaxSteps
)

type modalState struct {
	kind     modalKind
	scope    *scopeModal
	config   *configModal
	sessions *sessionsModal
	report   *reportModal
	help     *helpModal
}

type scopeModal struct {
	ta         textarea.Model
	authorized bool
	focus      int
	cw         int
}

type configModal struct {
	id          int
	cfg         *config.Config
	providerIdx int
	fields      [5]textinput.Model
	stream      bool
	focus       int
	status      string
	statusKind  int
	testing     bool
	cw          int
}

type sessionsModal struct {
	sessions []map[string]any
	index    int
	listH    int
	cw       int
}

type reportModal struct {
	vp       viewport.Model
	markdown string
	mdPath   string
	jsonPath string
	cw       int
}

type helpModal struct {
	vp viewport.Model
	cw int
}

func providerIndex(provider string) int {
	for i, key := range config.ProviderOrder {
		if key == provider {
			return i
		}
	}
	for i, key := range config.ProviderOrder {
		if key == "custom" {
			return i
		}
	}
	return 0
}

func newConfigModal(cfg *config.Config, id int) *configModal {
	m := &configModal{id: id, cfg: cfg, providerIdx: providerIndex(cfg.Provider), stream: cfg.Stream, focus: 0}
	values := []string{cfg.BaseURL, cfg.APIKey, cfg.Model, strconv.FormatFloat(cfg.Temperature, 'g', -1, 64), strconv.Itoa(cfg.MaxSteps)}
	placeholders := []string{"http://localhost:11434/v1", "sk-...", "qwen3-coder", "0.2", "25"}
	limits := []int{512, 512, 128, 8, 6}
	for i := range m.fields {
		ti := textinput.New()
		ti.Prompt = ""
		ti.Placeholder = placeholders[i]
		ti.CharLimit = limits[i]
		ti.Width = 24
		ti.PromptStyle = lipgloss.NewStyle()
		ti.TextStyle = fg(colBright)
		ti.PlaceholderStyle = fg("#5c6370")
		if i == fieldAPIKey {
			ti.EchoMode = textinput.EchoPassword
			ti.EchoCharacter = '•'
		}
		ti.SetValue(values[i])
		m.fields[i] = ti
	}
	return m
}

func newScopeModal(sc *scope.Scope) *scopeModal {
	ta := textarea.New()
	ta.Prompt = ""
	ta.Placeholder = "10.0.0.5\n*.lab.local\nhttps://example.com"
	ta.ShowLineNumbers = false
	ta.CharLimit = 0
	ta.SetHeight(7)
	ta.SetWidth(60)
	focused, blurred := textarea.DefaultStyles()
	focused.Base = lipgloss.NewStyle().Foreground(lipgloss.Color(colBright))
	blurred.Base = lipgloss.NewStyle().Foreground(lipgloss.Color(colBright))
	focused.Text = lipgloss.NewStyle().Foreground(lipgloss.Color(colBright))
	blurred.Text = lipgloss.NewStyle().Foreground(lipgloss.Color(colBright))
	focused.Placeholder = fg("#5c6370")
	blurred.Placeholder = fg("#5c6370")
	focused.CursorLine = lipgloss.NewStyle()
	blurred.CursorLine = lipgloss.NewStyle()
	focused.EndOfBuffer = fg("#5c6370")
	blurred.EndOfBuffer = fg("#5c6370")
	ta.FocusedStyle = focused
	ta.BlurredStyle = blurred
	ta.SetValue(strings.Join(sc.Entries, "\n"))
	return &scopeModal{ta: ta, authorized: sc.Authorized, focus: 0}
}

// ------------------------------------------------------------------ opening

func (a *App) openHelp() tea.Cmd {
	a.input.Blur()
	a.modal = &modalState{kind: modalHelp, help: &helpModal{vp: viewport.New(0, 0)}}
	a.layoutModal()
	return nil
}

func (a *App) openScopeModal() tea.Cmd {
	a.input.Blur()
	m := newScopeModal(a.orch.Scope)
	a.modal = &modalState{kind: modalScope, scope: m}
	a.layoutModal()
	return m.ta.Focus()
}

func (a *App) openConfigModal() tea.Cmd {
	a.input.Blur()
	a.modalID++
	m := newConfigModal(a.cfg, a.modalID)
	a.modal = &modalState{kind: modalConfig, config: m}
	a.layoutModal()
	return nil
}

func (a *App) openSessionsModal() tea.Cmd {
	a.input.Blur()
	sessions, _ := a.store.ListSessions(100)
	m := &sessionsModal{sessions: sessions, index: 0, listH: 6}
	for i, s := range sessions {
		if strVal(s["id"]) == a.sessionID() {
			m.index = i
			break
		}
	}
	a.modal = &modalState{kind: modalSessions, sessions: m}
	a.layoutModal()
	return nil
}

func (a *App) openReportModal(markdown, mdPath, jsonPath string) tea.Cmd {
	a.input.Blur()
	a.modal = &modalState{kind: modalReport, report: &reportModal{
		vp:       viewport.New(0, 0),
		markdown: markdown,
		mdPath:   mdPath,
		jsonPath: jsonPath,
	}}
	a.layoutModal()
	a.modal.report.vp.GotoTop()
	return nil
}

func (a *App) closeModal() tea.Cmd {
	a.modal = nil
	if !a.findingsFocused {
		return a.input.Focus()
	}
	return nil
}

// ------------------------------------------------------------------ layout

func (a *App) layoutModal() {
	if a.modal == nil || !a.ready {
		return
	}
	switch a.modal.kind {
	case modalHelp:
		m := a.modal.help
		dw := clampInt(a.width-6, 34, 88)
		cw := dw - 4
		vh := clampInt(a.height-10, 3, a.height*7/10)
		m.cw = cw
		m.vp.Width = cw
		m.vp.Height = vh
		m.vp.SetContent(wrapBlock(helpText, cw))
	case modalReport:
		m := a.modal.report
		dw := clampInt(a.width-6, 34, 90)
		cw := dw - 4
		m.cw = cw
		pathLines := m.pathLines(cw)
		maxVH := a.height * 7 / 10
		if maxVH < 3 {
			maxVH = 3
		}
		vh := clampInt(a.height-10-len(pathLines), 3, maxVH)
		m.vp.Width = cw
		m.vp.Height = vh
		m.vp.SetContent(wrapBlock(m.markdown, cw))
		m.vp.GotoTop()
	case modalScope:
		m := a.modal.scope
		dw := clampInt(a.width-6, 38, 86)
		cw := dw - 4
		m.cw = cw
		m.ta.SetWidth(cw)
		m.ta.SetHeight(clampInt(a.height-18, 3, 8))
	case modalConfig:
		m := a.modal.config
		dw := clampInt(a.width-6, 46, 88)
		cw := dw - 4
		m.cw = cw
		w := cw - 13
		if w < 4 {
			w = 4
		}
		for _, i := range []int{fieldBaseURL, fieldAPIKey, fieldModel} {
			m.fields[i].Width = w
		}
		m.fields[fieldTemperature].Width = 5
		m.fields[fieldMaxSteps].Width = 4
	case modalSessions:
		m := a.modal.sessions
		dw := clampInt(a.width-6, 40, 92)
		m.cw = dw - 4
		m.listH = clampInt(a.height-12, 3, 14)
	}
}

// ------------------------------------------------------------------ rendering

func (a *App) renderModal() string {
	if a.modal == nil {
		return ""
	}
	switch a.modal.kind {
	case modalHelp:
		return a.renderHelpModal()
	case modalScope:
		return a.renderScopeModal()
	case modalConfig:
		return a.renderConfigModal()
	case modalSessions:
		return a.renderSessionsModal()
	case modalReport:
		return a.renderReportModal()
	}
	return ""
}

func (a *App) dialogBox(content string, dw int) string {
	box := lipgloss.NewStyle().
		Width(dw).
		Padding(1, 2).
		Border(lipgloss.RoundedBorder()).
		BorderForeground(lipgloss.Color(colFocus)).
		Background(lipgloss.Color(colDialogBg)).
		Render(content)
	return lipgloss.Place(a.width, a.height, lipgloss.Center, lipgloss.Center, box)
}

func dialogTitle(text string) string {
	return boldFg(colPink).Render(text)
}

func formLabel(text string, width int, focused bool) string {
	color := colMuted
	if focused {
		color = colOrange
	}
	return lipgloss.NewStyle().Width(width).Foreground(lipgloss.Color(color)).Bold(focused).Render(text)
}

func inputBox(view string, width int, focused bool) string {
	bg := colFieldBg
	if focused {
		bg = colInputBg
	}
	return lipgloss.NewStyle().Width(width).Background(lipgloss.Color(bg)).Render(view)
}

type buttonLabel struct {
	text    string
	focused bool
}

func renderButtonRow(buttons []buttonLabel) string {
	parts := make([]string, 0, len(buttons))
	for _, b := range buttons {
		style := lipgloss.NewStyle().Background(lipgloss.Color("#1c2330")).Foreground(lipgloss.Color(colText)).Padding(0, 1)
		if b.focused {
			style = lipgloss.NewStyle().Background(lipgloss.Color(colFocus)).Foreground(lipgloss.Color("#ffffff")).Bold(true).Padding(0, 1)
		}
		parts = append(parts, style.Render("[ "+b.text+" ]"))
	}
	return strings.Join(parts, "  ")
}

func (a *App) renderHelpModal() string {
	m := a.modal.help
	dw := clampInt(a.width-6, 34, 88)
	content := strings.Join([]string{
		dialogTitle("HELP"),
		"",
		m.vp.View(),
		"",
		fg(colDim).Render("↑/↓ PgUp/PgDn scroll · Esc close"),
	}, "\n")
	return a.dialogBox(content, dw)
}

func (m *reportModal) pathLines(cw int) []string {
	if m.mdPath == "" && m.jsonPath == "" {
		return nil
	}
	var out []string
	if m.mdPath != "" {
		line := boldFg(colGreen).Render("Markdown:") + " " + fg(colMuted).Render(m.mdPath)
		out = append(out, strings.Split(wrapBlock(line, cw), "\n")...)
	}
	if m.jsonPath != "" {
		line := boldFg(colGreen).Render("JSON:") + " " + fg(colMuted).Render(m.jsonPath)
		out = append(out, strings.Split(wrapBlock(line, cw), "\n")...)
	}
	return out
}

func (a *App) renderReportModal() string {
	m := a.modal.report
	dw := clampInt(a.width-6, 34, 90)
	parts := []string{dialogTitle("ENGAGEMENT REPORT"), "", m.vp.View()}
	if paths := m.pathLines(m.cw); len(paths) > 0 {
		parts = append(parts, strings.Join(paths, "\n"))
	}
	parts = append(parts, "", fg(colDim).Render("↑/↓ PgUp/PgDn scroll · Esc close"))
	return a.dialogBox(strings.Join(parts, "\n"), dw)
}

func (a *App) renderScopeModal() string {
	m := a.modal.scope
	dw := clampInt(a.width-6, 38, 86)
	hint := fg(colDim).Render(wrapBlock("One target per line: host, domain, *.wildcard.domain, CIDR or URL.\nOnly hosts matching these entries can be touched by active tools.", m.cw))
	label := formLabel("Authorized targets", m.cw, m.focus == 0)
	checkbox := "[ ]"
	if m.authorized {
		checkbox = "[x]"
	}
	checkStyle := fg(colBright)
	if m.focus == 1 {
		checkStyle = boldFg(colYellow)
	}
	checkLine := checkStyle.Render(checkbox) + italicFg(colDim).Render(" I confirm I am authorized to test these targets")
	buttons := renderButtonRow([]buttonLabel{
		{text: "Save scope", focused: m.focus == 2},
		{text: "Cancel", focused: m.focus == 3},
	})
	shortcut := fg(colDim).Render("Tab cycle focus · Space toggle authorization · Ctrl+S save · Esc cancel")
	content := strings.Join([]string{
		dialogTitle("AUTHORIZATION SCOPE"),
		hint,
		"",
		label,
		m.ta.View(),
		"",
		clipANSI(checkLine, m.cw),
		"",
		buttons,
		shortcut,
	}, "\n")
	return a.dialogBox(content, dw)
}

func (a *App) renderConfigModal() string {
	m := a.modal.config
	dw := clampInt(a.width-6, 46, 88)
	cw := m.cw
	provider := ""
	if m.providerIdx >= 0 && m.providerIdx < len(config.ProviderOrder) {
		provider = config.Providers[config.ProviderOrder[m.providerIdx]].Label
	}
	providerCell := "‹ " + provider + " ›"
	providerStyle := fg(colBright)
	if m.focus == 0 {
		providerStyle = boldFg(colYellow)
	}
	rows := []string{
		formLabel("Provider", 12, m.focus == 0) + clipANSI(providerStyle.Render(providerCell), cw-12),
		formLabel("Base URL", 12, m.focus == 1) + inputBox(m.fields[fieldBaseURL].View(), cw-12, m.focus == 1),
		formLabel("API key", 12, m.focus == 2) + inputBox(m.fields[fieldAPIKey].View(), cw-12, m.focus == 2),
		formLabel("Model", 12, m.focus == 3) + inputBox(m.fields[fieldModel].View(), cw-12, m.focus == 3),
	}
	check := "[ ]"
	if m.stream {
		check = "[x]"
	}
	checkStyle := fg(colBright)
	if m.focus == 6 {
		checkStyle = boldFg(colYellow)
	}
	paramRow := formLabel("Temp", 6, m.focus == 4) +
		inputBox(m.fields[fieldTemperature].View(), 6, m.focus == 4) + "  " +
		formLabel("Max steps", 10, m.focus == 5) +
		inputBox(m.fields[fieldMaxSteps].View(), 5, m.focus == 5) + "  " +
		formLabel("Stream", 7, m.focus == 6) + checkStyle.Render(check)
	rows = append(rows, clipANSI(paramRow, cw))

	statusLines := []string{""}
	if m.status != "" {
		color := colMuted
		switch m.statusKind {
		case 1:
			color = colError
		case 2:
			color = colGreen
		case 3:
			color = colYellow
		}
		statusLines = nil
		for _, line := range strings.Split(wrapBlock(m.status, cw), "\n") {
			statusLines = append(statusLines, fg(color).Render(line))
		}
	}
	buttons := renderButtonRow([]buttonLabel{
		{text: "Test", focused: m.focus == 7},
		{text: "Save", focused: m.focus == 8},
		{text: "Cancel", focused: m.focus == 9},
	})
	hint := fg(colDim).Render(wrapBlock("Ollama / LM Studio run locally for free. Cloud providers need an API key. Any OpenAI-compatible /chat/completions endpoint can be used via Custom.", cw))
	content := []string{
		dialogTitle("MODEL & PROVIDER"),
		hint,
		"",
	}
	content = append(content, rows...)
	content = append(content, "")
	content = append(content, statusLines...)
	content = append(content, buttons)
	content = append(content, fg(colDim).Render("Tab next · ←/→ provider · Ctrl+T test · Ctrl+S save · Esc cancel"))
	return a.dialogBox(strings.Join(content, "\n"), dw)
}

func (a *App) renderSessionsModal() string {
	m := a.modal.sessions
	dw := clampInt(a.width-6, 40, 92)
	rows := make([]string, 0, m.listH)
	if len(m.sessions) == 0 {
		rows = append(rows, italicFg(colDim).Render("No saved sessions yet."))
	} else {
		start := 0
		if m.index >= m.listH {
			start = m.index - m.listH + 1
		}
		for i := 0; i < m.listH; i++ {
			idx := start + i
			if idx >= len(m.sessions) {
				rows = append(rows, "")
				continue
			}
			s := m.sessions[idx]
			count := 0
			if counts, ok := s["finding_counts"].(map[string]int); ok {
				for _, n := range counts {
					count += n
				}
			}
			title := strVal(s["title"])
			if title == "" {
				title = "(untitled)"
			}
			title = cutRunes(title, 44)
			updated := strVal(s["updated_at"])
			if len(updated) > 16 {
				updated = updated[:16]
			}
			row := boldFg(colBright).Render(strVal(s["id"])) +
				fg(colText).Render("  "+title) +
				fg(colDim).Render(fmt.Sprintf(" · %d finding(s) · %s", count, updated))
			row = clipANSI(row, m.cw)
			if idx == m.index {
				row = lipgloss.NewStyle().Width(m.cw).Background(lipgloss.Color(colSelectBg)).Render(row)
			}
			rows = append(rows, row)
		}
	}
	content := strings.Join([]string{
		dialogTitle("SAVED SESSIONS"),
		fg(colDim).Render("Select a session and press Enter to load it."),
		"",
		strings.Join(rows, "\n"),
		"",
		fg(colDim).Render("↑/↓ select · Enter load · Esc cancel"),
	}, "\n")
	return a.dialogBox(content, dw)
}

// ------------------------------------------------------------------ key handling

func (a *App) handleModalKey(msg tea.KeyMsg) tea.Cmd {
	if a.modal == nil {
		return nil
	}
	switch a.modal.kind {
	case modalHelp:
		return a.handleHelpKey(msg)
	case modalScope:
		return a.handleScopeKey(msg)
	case modalConfig:
		return a.handleConfigKey(msg)
	case modalSessions:
		return a.handleSessionsKey(msg)
	case modalReport:
		return a.handleReportKey(msg)
	}
	return nil
}

func (a *App) handleHelpKey(msg tea.KeyMsg) tea.Cmd {
	switch msg.String() {
	case "esc", "enter", "q":
		return a.closeModal()
	}
	var cmd tea.Cmd
	a.modal.help.vp, cmd = a.modal.help.vp.Update(msg)
	return cmd
}

func (a *App) handleReportKey(msg tea.KeyMsg) tea.Cmd {
	switch msg.String() {
	case "esc", "q":
		return a.closeModal()
	}
	var cmd tea.Cmd
	a.modal.report.vp, cmd = a.modal.report.vp.Update(msg)
	return cmd
}

func (m *scopeModal) setFocus(focus int) tea.Cmd {
	m.focus = focus
	if focus == 0 {
		return m.ta.Focus()
	}
	m.ta.Blur()
	return nil
}

func (a *App) handleScopeKey(msg tea.KeyMsg) tea.Cmd {
	m := a.modal.scope
	switch msg.String() {
	case "esc":
		return a.closeModal()
	case "ctrl+s":
		return a.saveScopeModal()
	case "tab":
		return m.setFocus((m.focus + 1) % 4)
	case "shift+tab":
		return m.setFocus((m.focus + 3) % 4)
	case "enter":
		switch m.focus {
		case 0:
			// fall through to the textarea (inserts a newline)
		case 1:
			m.authorized = !m.authorized
			return nil
		case 2:
			return a.saveScopeModal()
		case 3:
			return a.closeModal()
		default:
			return nil
		}
	case " ":
		if m.focus == 1 {
			m.authorized = !m.authorized
			return nil
		}
	}
	if m.focus == 0 {
		ta, cmd := m.ta.Update(msg)
		m.ta = ta
		return cmd
	}
	return nil
}

func parseScopeEntries(raw string) []string {
	raw = strings.ReplaceAll(raw, ",", "\n")
	var out []string
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}

func (a *App) saveScopeModal() tea.Cmd {
	if a.modal == nil || a.modal.scope == nil {
		return nil
	}
	m := a.modal.scope
	entries := parseScopeEntries(m.ta.Value())
	authorized := m.authorized
	cmd := a.closeModal()
	newScope := scope.New(entries, authorized)
	a.orch.UpdateScope(newScope)
	if session, err := a.store.GetSession(a.sessionID()); err == nil && session != nil {
		a.session = session
	}
	switch {
	case len(newScope.Entries) == 0:
		a.notice("Scope is empty — active tools will refuse until you add targets.")
	case !newScope.Authorized:
		a.notice("Scope saved but NOT authorized — active tools will refuse until you confirm authorization on F3.")
	default:
		a.noticeStyled("Scope updated and authorized: "+strings.Join(newScope.Entries, ", "), colGreen)
	}
	return cmd
}

func (m *configModal) moveFocus(delta int) tea.Cmd {
	m.focus = (m.focus + delta + 10) % 10
	var cmds []tea.Cmd
	for i := range m.fields {
		if m.focus == i+1 {
			cmds = append(cmds, m.fields[i].Focus())
		} else {
			m.fields[i].Blur()
		}
	}
	return tea.Batch(cmds...)
}

func (m *configModal) cycleProvider(delta int) {
	n := len(config.ProviderOrder)
	if n == 0 {
		return
	}
	m.providerIdx = (m.providerIdx + delta + n) % n
	key := config.ProviderOrder[m.providerIdx]
	preset := config.Providers[key]
	m.fields[fieldBaseURL].SetValue(preset.BaseURL)
	m.fields[fieldModel].SetValue(preset.Model)
	apiKey := ""
	if key == "custom" {
		apiKey = m.fields[fieldAPIKey].Value()
	} else if preset.EnvKey != "" {
		apiKey = os.Getenv(preset.EnvKey)
	}
	m.fields[fieldAPIKey].SetValue(apiKey)
	m.status = ""
	m.statusKind = 0
	m.testing = false
}

func (a *App) handleConfigKey(msg tea.KeyMsg) tea.Cmd {
	m := a.modal.config
	switch msg.String() {
	case "esc":
		return a.closeModal()
	case "ctrl+s":
		return a.saveConfigModal()
	case "ctrl+t":
		return a.testConfigModal()
	case "tab":
		return m.moveFocus(1)
	case "shift+tab":
		return m.moveFocus(9)
	}
	if m.focus == 0 {
		switch msg.String() {
		case "left", "h":
			m.cycleProvider(-1)
		case "right", "l":
			m.cycleProvider(1)
		}
		return nil
	}
	if m.focus == 6 {
		switch msg.String() {
		case " ", "enter", "left", "right", "h", "l":
			m.stream = !m.stream
		}
		return nil
	}
	if m.focus >= 7 {
		if msg.String() == "enter" {
			switch m.focus {
			case 7:
				return a.testConfigModal()
			case 8:
				return a.saveConfigModal()
			case 9:
				return a.closeModal()
			}
		}
		return nil
	}
	idx := m.focus - 1
	var cmd tea.Cmd
	m.fields[idx], cmd = m.fields[idx].Update(msg)
	return cmd
}

func (m *configModal) collect() (*config.Config, string) {
	provider := config.ProviderOrder[m.providerIdx]
	baseURL := strings.TrimSpace(m.fields[fieldBaseURL].Value())
	apiKey := strings.TrimSpace(m.fields[fieldAPIKey].Value())
	model := strings.TrimSpace(m.fields[fieldModel].Value())
	if baseURL == "" {
		return nil, "Base URL is required."
	}
	if model == "" {
		return nil, "Model is required."
	}
	tempRaw := strings.TrimSpace(m.fields[fieldTemperature].Value())
	if tempRaw == "" {
		tempRaw = "0.2"
	}
	maxRaw := strings.TrimSpace(m.fields[fieldMaxSteps].Value())
	if maxRaw == "" {
		maxRaw = "25"
	}
	temperature, errTemp := strconv.ParseFloat(tempRaw, 64)
	maxSteps, errSteps := strconv.Atoi(maxRaw)
	if errTemp != nil || errSteps != nil {
		return nil, "Temperature must be a number and max steps an integer."
	}
	temperature = mathClamp(temperature, 0, 1.5)
	maxSteps = clampInt(maxSteps, 3, 100)
	newCfg := *m.cfg
	if _, ok := config.Providers[provider]; ok {
		newCfg.Provider = provider
	} else {
		newCfg.Provider = "custom"
	}
	newCfg.BaseURL = strings.TrimRight(baseURL, "/")
	newCfg.APIKey = apiKey
	newCfg.Model = model
	newCfg.Temperature = temperature
	newCfg.MaxSteps = maxSteps
	newCfg.Stream = m.stream
	return &newCfg, ""
}

func mathClamp(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func (a *App) saveConfigModal() tea.Cmd {
	if a.modal == nil || a.modal.config == nil {
		return nil
	}
	m := a.modal.config
	newCfg, errMsg := m.collect()
	if newCfg == nil {
		m.status = errMsg
		m.statusKind = 1
		return nil
	}
	cmd := a.closeModal()
	a.applyConfig(newCfg)
	return cmd
}

func (a *App) applyConfig(newCfg *config.Config) {
	oldClient := a.client
	a.cfg = newCfg
	if _, err := newCfg.Save(); err != nil {
		a.noticeStyled(fmt.Sprintf("Could not save config to %s: %s", newCfg.ConfigPath(), err), colOrange)
	}
	newClient := llm.New(newCfg)
	if oldClient != nil {
		_ = oldClient.Close()
	}
	a.client = newClient
	a.orch.ApplyConfig(newCfg, newClient)
	_ = a.store.UpdateSession(a.sessionID(), map[string]any{"model": newCfg.Model})
	a.session["model"] = newCfg.Model
	a.noticeStyled(fmt.Sprintf("Model set to %s (%s) at %s", newCfg.Model, newCfg.Provider, newCfg.BaseURL), colGreen)
}

func (a *App) testConfigModal() tea.Cmd {
	if a.modal == nil || a.modal.config == nil {
		return nil
	}
	m := a.modal.config
	newCfg, errMsg := m.collect()
	if newCfg == nil {
		m.status = errMsg
		m.statusKind = 1
		return nil
	}
	m.testing = true
	m.status = "Testing connection…"
	m.statusKind = 0
	modalID := m.id
	go func() {
		client := llm.New(newCfg)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		models, err := client.Ping(ctx)
		cancel()
		_ = client.Close()
		if a.program != nil {
			a.program.Send(pingResultMsg{modalID: modalID, models: models, err: err})
		}
	}()
	return nil
}

func (a *App) applyPing(msg pingResultMsg) {
	if a.modal == nil || a.modal.config == nil || a.modal.config.id != msg.modalID {
		return
	}
	m := a.modal.config
	m.testing = false
	if msg.err != nil {
		var llmErr *llm.LLMError
		if errors.As(msg.err, &llmErr) {
			m.status = llmErr.Error()
		} else {
			m.status = fmt.Sprintf("Connection failed: %T: %s", msg.err, msg.err.Error())
		}
		m.statusKind = 1
		return
	}
	if len(msg.models) > 0 {
		model := strings.TrimSpace(m.fields[fieldModel].Value())
		present := false
		for _, name := range msg.models {
			if name == model {
				present = true
				break
			}
		}
		hint := ""
		if !present {
			hint = fmt.Sprintf(" — model '%s' not listed", model)
		}
		preview := strings.Join(msg.models[:minInt(6, len(msg.models))], ", ")
		if len(msg.models) > 6 {
			preview += "…"
		}
		m.status = fmt.Sprintf("Connected: %d model(s) available%s\n%s", len(msg.models), hint, preview)
		m.statusKind = 2
		return
	}
	m.status = "Connected, but the endpoint listed no models."
	m.statusKind = 3
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func (a *App) handleSessionsKey(msg tea.KeyMsg) tea.Cmd {
	m := a.modal.sessions
	switch msg.String() {
	case "esc":
		return a.closeModal()
	case "up", "k":
		if m.index > 0 {
			m.index--
		}
	case "down", "j":
		if m.index < len(m.sessions)-1 {
			m.index++
		}
	case "home", "g":
		m.index = 0
	case "end", "G":
		if len(m.sessions) > 0 {
			m.index = len(m.sessions) - 1
		}
	case "pgup":
		m.index -= m.listH
		if m.index < 0 {
			m.index = 0
		}
	case "pgdown":
		m.index += m.listH
		if m.index >= len(m.sessions) {
			m.index = len(m.sessions) - 1
		}
		if m.index < 0 {
			m.index = 0
		}
	case "enter":
		if len(m.sessions) == 0 {
			return nil
		}
		id := strVal(m.sessions[m.index]["id"])
		cmd := a.closeModal()
		session, err := a.store.GetSession(id)
		if err == nil && session != nil {
			a.switchSession(session)
		}
		return cmd
	}
	return nil
}
