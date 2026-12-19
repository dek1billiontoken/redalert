package tui

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/charmbracelet/bubbles/cursor"
	"github.com/charmbracelet/bubbles/textinput"
	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"

	"github.com/redalert/redalert/internal/agent"
	"github.com/redalert/redalert/internal/config"
	"github.com/redalert/redalert/internal/events"
	"github.com/redalert/redalert/internal/llm"
	"github.com/redalert/redalert/internal/scope"
	"github.com/redalert/redalert/internal/store"
	"github.com/redalert/redalert/internal/tools"
)

// tuiEventMsg wraps an orchestrator event so it can travel through the Bubble Tea update loop.
type tuiEventMsg struct{ ev events.Event }

type turnDoneMsg struct{ err error }

type pingResultMsg struct {
	modalID int
	models  []string
	err     error
}

type tickMsg time.Time

// App is the Bubble Tea model backing the RedAlert TUI.
type App struct {
	cfg     *config.Config
	store   *store.Store
	client  *llm.Client
	orch    *agent.Orchestrator
	session map[string]any
	program *tea.Program

	width  int
	height int
	ready  bool

	needsSetup bool
	busy       bool
	runStarted time.Time

	transcript   []string
	activity     []string
	transcriptVP viewport.Model
	activityVP   viewport.Model
	input        textinput.Model

	findingsCache   map[string]map[string]any
	findingOrder    []string
	findingsIndex   int
	findingsFocused bool

	streamBuf          string
	streamAgent        string
	streamedSinceFinal bool

	modal   *modalState
	modalID int

	replaying bool
	turnWG    sync.WaitGroup
}

// NewApp opens the store and builds the initial session/orchestrator.
func NewApp(cfg *config.Config, sessionID string) (*App, error) {
	st, err := store.Open(cfg.DBPath())
	if err != nil {
		return nil, err
	}
	client := llm.New(cfg)
	a := &App{
		cfg:           cfg,
		store:         st,
		client:        client,
		findingsCache: map[string]map[string]any{},
		streamAgent:   "orchestrator",
		needsSetup:    cfg.NeedsSetup(),
	}
	var session map[string]any
	if sessionID != "" {
		if s, err := st.GetSession(sessionID); err == nil {
			session = s
		}
	}
	if session == nil {
		session, err = a.createSession(scope.New(nil, false))
		if err != nil {
			_ = st.Close()
			_ = client.Close()
			return nil, err
		}
	}
	// Input widget.
	ti := textinput.New()
	ti.Prompt = ""
	ti.Placeholder = "Type an objective (e.g. 'Recon 10.0.0.5 and find exposed services') or /help"
	ti.CharLimit = 4096
	ti.PromptStyle = lipgloss.NewStyle()
	ti.TextStyle = fg(colBright)
	ti.PlaceholderStyle = fg("#5c6370")
	ti.Cursor.Style = fg(colBright)
	ti.Cursor.SetMode(cursor.CursorBlink)
	a.input = ti
	a.transcriptVP = viewport.New(0, 0)
	a.activityVP = viewport.New(0, 0)

	a.attachSession(session)
	a.resetViews()
	a.renderWelcome()
	a.replaySession()
	return a, nil
}

func (a *App) emitEvent(ev events.Event) {
	a.emit(ev)
}

func (a *App) createSession(sc *scope.Scope) (map[string]any, error) {
	session, err := a.store.CreateSession("", a.cfg.Model, sc.ToMap(), "")
	if err != nil {
		return nil, err
	}
	id := strVal(session["id"])
	workspace := filepath.Join(a.cfg.WorkspaceDir(), id)
	_ = os.MkdirAll(workspace, 0o755)
	_ = a.store.UpdateSession(id, map[string]any{"workspace": workspace})
	if s, err := a.store.GetSession(id); err == nil && s != nil {
		return s, nil
	}
	return session, nil
}

func (a *App) sessionID() string { return strVal(a.session["id"]) }

func (a *App) workspaceFor(session map[string]any) string {
	ws := strVal(session["workspace"])
	if ws == "" {
		ws = filepath.Join(a.cfg.WorkspaceDir(), strVal(session["id"]))
	}
	_ = os.MkdirAll(ws, 0o755)
	return ws
}

// attachSession points the app + orchestrator at a session.
func (a *App) attachSession(session map[string]any) {
	a.session = session
	sc := scope.FromMap(asMap(session["scope"]))
	a.orch = agent.New(a.cfg, a.client, sc, a.store, strVal(session["id"]), a.workspaceFor(session), a.emitEvent)
}

func (a *App) resetViews() {
	a.transcript = nil
	a.activity = nil
	a.findingsCache = map[string]map[string]any{}
	a.findingOrder = nil
	a.findingsIndex = 0
	a.streamBuf = ""
	a.streamAgent = "orchestrator"
	a.streamedSinceFinal = false
}

func (a *App) renderWelcome() {
	a.write(boldFg(colRed).Render("  RedAlert") + dim().Render("  ·  agentic offensive-security framework"))
	a.notice("F3 set authorized scope  ·  F4 choose model  ·  F1 help  ·  type an objective to begin")
	a.write("")
}

func (a *App) replaySession() {
	a.replaying = true
	id := a.sessionID()
	eventRows, _ := a.store.GetEvents(id, 0)
	for _, row := range eventRows {
		kind := strVal(row["kind"])
		text := strVal(row["text"])
		data := asMap(row["data"])
		a.handleEvent(events.New(kind, text, data))
	}
	findings, _ := a.store.ListFindings(id)
	for _, f := range findings {
		a.addFindingRow(f)
	}
	a.replaying = false
	a.rebuildTranscript()
	if len(eventRows) > 0 {
		a.write("")
		a.notice(fmt.Sprintf("Resumed session %s — %d finding(s) loaded.", id, len(findings)))
		a.write("")
	}
}

func (a *App) switchSession(session map[string]any) {
	if a.busy {
		a.notice("Cannot switch sessions while a turn is running (Ctrl+X to cancel).")
		return
	}
	a.attachSession(session)
	a.resetViews()
	a.renderWelcome()
	a.replaySession()
	a.rebuildActivity()
	if !a.findingsFocused {
		a.input.Focus()
	}
}

func (a *App) newSession() {
	if a.busy {
		a.notice("Finish or cancel the running turn before starting a new session (Ctrl+X).")
		return
	}
	session, err := a.createSession(scope.New(nil, false))
	if err != nil {
		a.noticeStyled("Could not create session: "+err.Error(), colError)
		return
	}
	a.switchSession(session)
	a.notice(fmt.Sprintf("New session %s started. Set the authorized scope with F3.", strVal(session["id"])))
	a.input.Focus()
}

func (a *App) setBusy(busy bool) {
	a.busy = busy
	if busy {
		a.runStarted = time.Now()
	} else {
		a.runStarted = time.Time{}
		a.input.Focus()
	}
}

// cleanup releases background resources when the TUI exits.
func (a *App) cleanup() {
	if a.orch != nil {
		a.orch.Cancel()
	}
	done := make(chan struct{})
	go func() {
		a.turnWG.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
	}
	tools.StopAllC2()
	if a.client != nil {
		_ = a.client.Close()
	}
	if a.store != nil {
		_ = a.store.Close()
	}
}

// Run starts the interactive TUI and blocks until the user quits.
func Run(cfg *config.Config, sessionID string) error {
	app, err := NewApp(cfg, sessionID)
	if err != nil {
		return err
	}
	p := tea.NewProgram(app, tea.WithAltScreen())
	app.program = p
	_, runErr := p.Run()
	app.cleanup()
	return runErr
}

// ------------------------------------------------------------------ bubbletea plumbing

func tickCmd() tea.Cmd {
	return tea.Tick(time.Second, func(t time.Time) tea.Msg { return tickMsg(t) })
}

// Init implements tea.Model.
func (a *App) Init() tea.Cmd {
	return tea.Batch(textinput.Blink, tickCmd())
}

// Update implements tea.Model.
func (a *App) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	var cmds []tea.Cmd
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		a.width = msg.Width
		a.height = msg.Height
		if a.width > 0 && a.height > 0 {
			first := !a.ready
			a.ready = true
			a.applyLayout()
			a.rebuildTranscript()
			a.rebuildActivity()
			if first {
				a.input.Focus()
				if a.needsSetup {
					a.needsSetup = false
					cmds = append(cmds, a.openConfigModal())
				}
			}
			if a.modal != nil {
				a.layoutModal()
			}
		}
		return a, tea.Batch(cmds...)

	case tuiEventMsg:
		a.handleEvent(msg.ev)
		return a, nil

	case pingResultMsg:
		a.applyPing(msg)
		return a, nil

	case turnDoneMsg:
		if msg.err != nil && !llm.IsCancelled(msg.err) {
			var llmErr *llm.LLMError
			if errors.As(msg.err, &llmErr) {
				a.write(boldFg(colRed).Render("  ! " + llmErr.Error()))
			} else {
				a.write(boldFg(colRed).Render("  ! Unexpected error: " + msg.err.Error()))
			}
			a.write("")
		}
		a.flushStream(true)
		a.setBusy(false)
		return a, nil

	case tickMsg:
		if a.busy {
			return a, tickCmd()
		}
		return a, nil

	case tea.KeyMsg:
		if a.modal != nil {
			return a, a.handleModalKey(msg)
		}
		return a, a.handleKey(msg)
	}

	if a.modal != nil {
		// Forward non-key messages (e.g. cursor blink) to modal inputs.
		switch a.modal.kind {
		case modalScope:
			if a.modal.scope.focus == 0 {
				var cmd tea.Cmd
				a.modal.scope.ta, cmd = a.modal.scope.ta.Update(msg)
				cmds = append(cmds, cmd)
			}
		case modalConfig:
			if a.modal.config.focus >= 1 && a.modal.config.focus <= 5 {
				var cmd tea.Cmd
				a.modal.config.fields[a.modal.config.focus-1], cmd = a.modal.config.fields[a.modal.config.focus-1].Update(msg)
				cmds = append(cmds, cmd)
			}
		}
		return a, tea.Batch(cmds...)
	}
	if !a.busy {
		var cmd tea.Cmd
		a.input, cmd = a.input.Update(msg)
		cmds = append(cmds, cmd)
	}
	return a, tea.Batch(cmds...)
}

// ------------------------------------------------------------------ key handling

func (a *App) handleKey(msg tea.KeyMsg) tea.Cmd {
	key := msg.String()

	switch key {
	case "ctrl+c", "ctrl+q":
		if a.busy {
			a.orch.Cancel()
		}
		return tea.Quit
	case "f1":
		return a.openHelp()
	case "f2":
		a.newSession()
		return nil
	case "f3":
		if a.busy {
			a.notice("Finish or cancel the running turn before changing scope (Ctrl+X).")
			return nil
		}
		return a.openScopeModal()
	case "f4":
		if a.busy {
			a.notice("Finish or cancel the running turn before changing model settings (Ctrl+X).")
			return nil
		}
		return a.openConfigModal()
	case "f5":
		a.exportAndPreview("")
		return nil
	case "f6":
		if a.busy {
			a.notice("Finish or cancel the running turn before switching sessions (Ctrl+X).")
			return nil
		}
		return a.openSessionsModal()
	case "ctrl+x":
		a.cancelRun()
		return nil
	case "ctrl+l":
		a.transcript = nil
		a.rebuildTranscript()
		return nil
	case "tab":
		if a.findingsFocused {
			a.findingsFocused = false
			a.input.Focus()
		} else {
			a.findingsFocused = true
			a.input.Blur()
		}
		return nil
	}

	if a.findingsFocused {
		switch key {
		case "up", "k":
			if a.findingsIndex > 0 {
				a.findingsIndex--
			}
		case "down", "j":
			if a.findingsIndex < len(a.findingOrder)-1 {
				a.findingsIndex++
			}
		case "home", "g":
			a.findingsIndex = 0
		case "end", "G":
			if len(a.findingOrder) > 0 {
				a.findingsIndex = len(a.findingOrder) - 1
			}
		case "enter":
			a.showSelectedFinding()
		case "esc":
			a.findingsFocused = false
			a.input.Focus()
		}
		return nil
	}

	if key == "enter" {
		raw := strings.TrimSpace(a.input.Value())
		if raw == "" {
			return nil
		}
		if a.busy && !strings.HasPrefix(raw, "/") {
			a.notice("A turn is already running — press Ctrl+X to cancel first.")
			return nil
		}
		a.input.SetValue("")
		if strings.HasPrefix(raw, "/") {
			return a.handleCommand(raw)
		}
		if a.busy {
			a.input.SetValue(raw)
			return nil
		}
		a.submitTurn(raw)
		return nil
	}

	if a.busy {
		return nil
	}
	var cmd tea.Cmd
	a.input, cmd = a.input.Update(msg)
	return cmd
}

func (a *App) submitTurn(raw string) {
	a.write(boldFg(colRed).Render("❯ ") + lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#f0f3f6")).Render(raw))
	sc := a.orch.Scope
	if sc == nil || len(sc.Entries) == 0 || !sc.Authorized {
		a.write(italicFg(colOrange).Render("  · ⚠ No authorized scope yet — active tools will refuse until you set one (F3)."))
	}
	_ = a.store.SetTitleFromText(a.sessionID(), raw, 64)
	if strVal(a.session["title"]) == "" {
		if s, err := a.store.GetSession(a.sessionID()); err == nil && s != nil {
			a.session = s
		}
	}
	a.startTurn(raw)
}

func (a *App) startTurn(text string) {
	a.flushStream(true)
	a.streamedSinceFinal = false
	a.setBusy(true)
	a.turnWG.Add(1)
	go func() {
		defer a.turnWG.Done()
		_, err := a.orch.Send(text)
		if a.program != nil {
			a.program.Send(turnDoneMsg{err: err})
		}
	}()
}

// ------------------------------------------------------------------ layout

func (a *App) leftWidth() int {
	if a.width <= 0 {
		return 40
	}
	_, left := a.columnWidths()
	return left
}

func (a *App) columnWidths() (right, left int) {
	right = clampInt(a.width*32/100, 28, 46)
	if right > a.width-20 {
		right = a.width - 20
	}
	if right < 0 {
		right = 0
	}
	left = a.width - right
	if right > 0 {
		left--
	}
	if left < 1 {
		left = 1
	}
	return right, left
}

func (a *App) bodyHeight() int {
	h := a.height - 2
	if h < 1 {
		h = 1
	}
	return h
}

func (a *App) applyLayout() {
	if a.width <= 0 || a.height <= 0 {
		return
	}
	_, left := a.columnWidths()
	vh := a.bodyHeight() - 1
	if vh < 1 {
		vh = 1
	}
	a.transcriptVP.Width = left
	a.transcriptVP.Height = vh
	iw := left - 3
	if iw < 4 {
		iw = 4
	}
	a.input.Width = iw
	_, a.activityVP.Width = a.columnWidths()
}

func (a *App) rebuildTranscript() {
	w := a.leftWidth() - 1
	if w < 4 {
		w = 4
	}
	var lines []string
	for _, raw := range a.transcript {
		if raw == "" {
			lines = append(lines, "")
			continue
		}
		wrapped := ansi.Wrap(raw, w, "")
		lines = append(lines, strings.Split(wrapped, "\n")...)
	}
	a.transcriptVP.SetContent(strings.Join(lines, "\n"))
	a.transcriptVP.GotoBottom()
}

func (a *App) rebuildActivity() {
	lines := make([]string, 0, len(a.activity))
	for _, l := range a.activity {
		lines = append(lines, ansi.Wrap(l, maxInt(4, a.activityVP.Width), ""))
	}
	a.activityVP.SetContent(strings.Join(lines, "\n"))
	a.activityVP.GotoBottom()
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// ------------------------------------------------------------------ view

const resetANSI = "\x1b[0m"

func padANSIRight(s string, w int) string {
	if w <= 0 {
		return ""
	}
	width := ansi.StringWidth(s)
	if width >= w {
		return s
	}
	pad := strings.Repeat(" ", w-width)
	if strings.Contains(s, "\x1b[") {
		return s + resetANSI + pad
	}
	return s + pad
}

func fitANSICell(s string, w int) string {
	if w <= 0 {
		return ""
	}
	if ansi.StringWidth(s) > w {
		return ansi.Truncate(s, w, "…")
	}
	return s
}

func (a *App) scopeLabel() string {
	sc := a.orch.Scope
	if sc == nil || len(sc.Entries) == 0 {
		return fg(colOrange).Render("scope: not set — press F3")
	}
	if !sc.Authorized {
		return fg(colOrange).Render("scope: " + strings.Join(sc.Entries, ", ") + " — NOT authorized (F3)")
	}
	text := strings.Join(sc.Entries, ", ")
	if runeLen(text) > 56 {
		text = cutRunes(text, 53) + "…"
	}
	return fg(colGreen).Render("scope ✓ " + text)
}

func (a *App) stateLabel() string {
	if a.busy && !a.runStarted.IsZero() {
		elapsed := int(time.Since(a.runStarted).Seconds())
		if elapsed < 0 {
			elapsed = 0
		}
		return boldFg(colYellow).Render(fmt.Sprintf("● RUNNING %02d:%02d", elapsed/60, elapsed%60))
	}
	return boldFg(colGreen).Render("● IDLE")
}

func (a *App) renderHeader() string {
	if a.width <= 0 {
		return ""
	}
	logo := boldFg(colRed).Render(" REDALERT ")
	scopePart := a.scopeLabel()
	left := logo + " " + scopePart
	state := a.stateLabel()
	modelName := a.cfg.Model
	if runeLen(modelName) > 32 {
		modelName = cutRunes(modelName, 32)
	}
	modelPart := fg(colDim).Render(modelName)
	right := modelPart + "  " + state + " "
	rw := ansi.StringWidth(right)
	if rw > a.width-12 {
		// Drop the model label first when space is tight.
		right = state + " "
		rw = ansi.StringWidth(right)
	}
	avail := a.width - rw
	if avail < 4 {
		avail = 4
	}
	left = fitANSICell(left, avail)
	used := ansi.StringWidth(left)
	gap := a.width - used - rw
	if gap < 0 {
		gap = 0
	}
	return left + strings.Repeat(" ", gap) + right
}

func (a *App) renderFooter() string {
	if a.width <= 0 {
		return ""
	}
	key := boldFg(colMuted)
	sep := fg(colBorder).Render(" · ")
	parts := []string{
		key.Render("F1") + dim().Render(" Help"),
		key.Render("F2") + dim().Render(" New"),
		key.Render("F3") + dim().Render(" Scope"),
		key.Render("F4") + dim().Render(" Model"),
		key.Render("F5") + dim().Render(" Report"),
		key.Render("F6") + dim().Render(" Sessions"),
		key.Render("Ctrl+X") + dim().Render(" Cancel"),
		key.Render("Ctrl+L") + dim().Render(" Clear"),
		key.Render("Ctrl+Q") + dim().Render(" Quit"),
	}
	line := " " + strings.Join(parts, sep)
	line = fitANSICell(line, a.width)
	return padANSIRight(line, a.width)
}

func (a *App) rightPanelLines(bodyH, rightW int) []string {
	inner := rightW - 1
	if inner < 4 {
		inner = 4
	}
	lines := make([]string, 0, bodyH)
	add := func(s string) {
		lines = append(lines, padANSIRight(" "+fitANSICell(s, inner), rightW))
	}
	add(boldFg(colPink).Render("ENGAGEMENT"))

	snap := a.orch.StatsSnapshot()
	findings, _ := a.store.ListFindings(a.sessionID())
	counts := map[string]int{}
	for _, f := range findings {
		counts[strVal(f["severity"])]++
	}
	var sumParts []string
	for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
		if counts[sev] > 0 {
			sumParts = append(sumParts, fmt.Sprintf("%d %s", counts[sev], sev))
		}
	}
	summary := strings.Join(sumParts, ", ")

	add(boldFg(colMuted).Render("session") + "  " + fg(colText).Render(a.sessionID()))
	findLine := boldFg(colMuted).Render("findings") + " " + fg(colText).Render(fmt.Sprintf("%d", len(findings)))
	if summary != "" {
		findLine += "  " + dim().Render("("+summary+")")
	}
	add(fitANSICell(findLine, inner))
	add(boldFg(colMuted).Render("tools") + "    " + fg(colText).Render(fmt.Sprintf("%d call(s)  ·  %d step(s)", snap.ToolCalls, snap.Steps)))
	add(boldFg(colMuted).Render("tokens") + "   " + fg(colText).Render(fmt.Sprintf("%s  ", commaInt(snap.TotalTokens))) + dim().Render(fmt.Sprintf("(in %s / out %s)", commaInt(snap.PromptTokens), commaInt(snap.CompletionTokens))))
	add("")

	add(boldFg(colPink).Render("FINDINGS"))
	avail := bodyH - len(lines) - 1 // -1 for ACTIVITY title
	if avail < 1 {
		avail = 1
	}
	findRows := clampInt(avail/2, 1, 8)
	if findRows > avail {
		findRows = avail
	}
	actRows := avail - findRows

	if len(a.findingOrder) == 0 {
		add(italicFg(colDim).Render("No findings yet"))
		for i := 1; i < findRows; i++ {
			add("")
		}
	} else {
		start := 0
		if len(a.findingOrder) > findRows {
			start = clampInt(a.findingsIndex-findRows+1, 0, len(a.findingOrder)-findRows)
		}
		for i := 0; i < findRows; i++ {
			idx := start + i
			if idx >= len(a.findingOrder) {
				add("")
				continue
			}
			id := a.findingOrder[idx]
			f := a.findingsCache[id]
			sev := strings.ToLower(strVal(f["severity"]))
			if sev == "" {
				sev = "info"
			}
			title := strVal(f["title"])
			idCell := padRight(cutRunes(strVal(f["id"]), 4), 4)
			sevCell := padRight(strings.ToUpper(cutRunes(sev, 8)), 8)
			titleW := inner - 4 - 8 - 1
			if titleW < 1 {
				titleW = 1
			}
			row := fg(colDim).Render(idCell) + " " +
				sevStyleFor(sev, "bold").Render(sevCell) + " " +
				fg(colText).Render(cutRunes(title, titleW))
			row = fitANSICell(row, inner)
			if idx == a.findingsIndex && a.findingsFocused {
				row = lipgloss.NewStyle().Width(inner).Background(lipgloss.Color(colSelectBg)).Render(row)
			}
			add(row)
		}
	}

	add(boldFg(colPink).Render("ACTIVITY"))
	act := a.activity
	if len(act) > actRows {
		act = act[len(act)-actRows:]
	}
	for i := 0; i < actRows; i++ {
		if i < len(act) {
			add(fitANSICell(act[i], inner))
		} else {
			add("")
		}
	}
	if len(lines) > bodyH {
		lines = lines[:bodyH]
	}
	return lines
}

// View implements tea.Model.
func (a *App) View() string {
	if !a.ready || a.width <= 0 || a.height <= 0 {
		return "Loading RedAlert…"
	}
	if a.modal != nil {
		return a.renderModal()
	}
	rightW, leftW := a.columnWidths()
	bodyH := a.bodyHeight()

	header := a.renderHeader()
	footer := a.renderFooter()

	// Left column: transcript viewport on top, prompt/input row at the bottom.
	vpH := bodyH - 1
	if vpH < 1 {
		vpH = 1
	}
	leftLines := make([]string, 0, bodyH)
	vpLines := strings.Split(a.transcriptVP.View(), "\n")
	for i := 0; i < vpH; i++ {
		l := ""
		if i < len(vpLines) {
			l = vpLines[i]
		}
		leftLines = append(leftLines, padANSIRight(fitANSICell(l, leftW-1), leftW))
	}
	inputLine := boldFg(colRed).Render("❯ ") + a.input.View()
	leftLines = append(leftLines, padANSIRight(fitANSICell(inputLine, leftW), leftW))

	// Right column.
	var rightLines []string
	if rightW > 1 {
		rightLines = a.rightPanelLines(bodyH, rightW-1)
	}

	sep := fg(colBorder).Render("│")
	rows := make([]string, 0, bodyH)
	for i := 0; i < bodyH; i++ {
		l := leftLines[i]
		if rightW > 0 {
			r := ""
			if i < len(rightLines) {
				r = rightLines[i]
			}
			rows = append(rows, l+sep+r)
		} else {
			rows = append(rows, l)
		}
	}

	body := strings.Join(rows, "\n")
	return header + "\n" + body + "\n" + footer
}
