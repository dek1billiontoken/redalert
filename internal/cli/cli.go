// Package cli implements the redalert command-line interface.
package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/spf13/pflag"

	"github.com/redalert/redalert/internal/agent"
	"github.com/redalert/redalert/internal/config"
	"github.com/redalert/redalert/internal/events"
	"github.com/redalert/redalert/internal/llm"
	"github.com/redalert/redalert/internal/report"
	"github.com/redalert/redalert/internal/scope"
	"github.com/redalert/redalert/internal/store"
	"github.com/redalert/redalert/internal/tools"
	"github.com/redalert/redalert/internal/tui"
)

// Version is the redalert release version.
const Version = "0.1.0"

var errHelpPrinted = errors.New("help printed")

const banner = `
  ____           _    _             _ 
 |  _ \ ___  ___| |  | | __ _ _ __ | |
 | |_) / _ \/ _` + "`" + ` | |  | |/ _` + "`" + ` | '_ \| |
 |  _ <  __/ (_| | |__| | (_| | |_) | |
 |_| \_\___|\__,_|____/ \__,_|\__,_|_|
 agentic AI offensive-security framework · open source`

// Options is the parsed command line.
type Options struct {
	Command     string
	Home        string
	Objective   string
	Scope       []string
	Authorized  bool
	Session     string
	Provider    string
	Model       string
	BaseURL     string
	APIKey      string
	MaxSteps    int
	Temperature float64
	TempSet     bool
	Workspace   string
	NoStream    bool
	Quiet       bool
	JSONEvents  bool

	// config command
	Show bool
	Set  []string

	// report command
	Output     string
	PrintMD    bool
	StdoutJSON bool
	Action     string
	SessionArg string
}

type flagBinder struct {
	fs   *pflag.FlagSet
	opts *Options
}

func (b *flagBinder) addHome() {
	b.fs.StringVar(&b.opts.Home, "home", b.opts.Home, "Override the RedAlert home directory (default ~/.redalert)")
}

func (b *flagBinder) addProviderModel() {
	b.fs.StringVar(&b.opts.Provider, "provider", "", "Model provider preset")
	b.fs.StringVar(&b.opts.Model, "model", "", "Model name")
	b.fs.StringVar(&b.opts.BaseURL, "base-url", "", "OpenAI-compatible base URL")
	b.fs.StringVar(&b.opts.APIKey, "api-key", "", "API key")
}

func validateProvider(provider string) error {
	if provider == "" {
		return nil
	}
	if _, ok := config.Providers[provider]; !ok {
		return fmt.Errorf("invalid argument %q for \"--provider\" flag: must be one of %s", provider, strings.Join(config.ProviderOrder, ", "))
	}
	return nil
}

// BuildParser parses argv (without the program name) into Options.
func BuildParser(argv []string) (*Options, error) {
	opts := &Options{Command: "tui"}

	// Top-level flags accepted before the subcommand.
	rest := argv
	for len(rest) > 0 {
		arg := rest[0]
		if arg == "--version" {
			fmt.Printf("redalert %s\n", Version)
			os.Exit(0)
		}
		if arg == "-h" || arg == "--help" {
			fmt.Print(usageText())
			os.Exit(0)
		}
		if arg == "--home" && len(rest) > 1 {
			opts.Home = rest[1]
			rest = rest[2:]
			continue
		}
		if strings.HasPrefix(arg, "--home=") {
			opts.Home = strings.TrimPrefix(arg, "--home=")
			rest = rest[1:]
			continue
		}
		break
	}
	if len(rest) == 0 {
		opts.Command = "tui"
		return opts, nil
	}
	cmd := rest[0]
	if strings.HasPrefix(cmd, "-") {
		return nil, fmt.Errorf("unrecognized option %q", cmd)
	}
	opts.Command = cmd
	args := rest[1:]
	// argparse-style subcommand help is successful output, not a parse error.
	if hasHelpFlag(args) {
		fmt.Printf("usage: redalert %s [options]\n\n", cmd)
		fs := pflag.NewFlagSet("redalert "+cmd, pflag.ContinueOnError)
		fs.SetOutput(os.Stdout)
		// Build the same flag set as normal parsing, then print pflag's help.
		helpOpts := *opts
		helpBinder := &flagBinder{fs: fs, opts: &helpOpts}
		switch cmd {
		case "tui":
			helpBinder.addHome()
			fs.StringVar(&helpOpts.Session, "session", "", "Resume a session id")
			helpBinder.addProviderModel()
			fs.BoolVar(&helpOpts.NoStream, "no-stream", false, "Disable streaming responses")
			fs.StringVar(&helpOpts.Workspace, "workspace", "", "Workspace directory")
		case "run":
			helpBinder.addHome()
			fs.StringArrayVarP(&helpOpts.Scope, "scope", "s", nil, "Authorized target (host, domain, wildcard, CIDR, URL). Repeatable/comma separated")
			fs.BoolVar(&helpOpts.Authorized, "authorized", false, "Confirm you are authorized to test the scope")
			fs.StringVar(&helpOpts.Session, "session", "", "Continue an existing session id")
			helpBinder.addProviderModel()
			fs.IntVar(&helpOpts.MaxSteps, "max-steps", 0, "Maximum orchestrator steps")
			fs.Float64Var(&helpOpts.Temperature, "temperature", 0, "Sampling temperature")
			fs.StringVar(&helpOpts.Workspace, "workspace", "", "Workspace directory")
			fs.BoolVar(&helpOpts.NoStream, "no-stream", false, "Disable streaming responses")
			fs.BoolVar(&helpOpts.Quiet, "quiet", false, "Only print the final summary")
			fs.BoolVar(&helpOpts.JSONEvents, "json-events", false, "Emit agent events as JSON lines")
		case "config":
			helpBinder.addHome()
			fs.BoolVar(&helpOpts.Show, "show", false, "Show configuration")
			helpBinder.addProviderModel()
			fs.Float64Var(&helpOpts.Temperature, "temperature", 0, "Sampling temperature")
			fs.IntVar(&helpOpts.MaxSteps, "max-steps", 0, "Maximum orchestrator steps")
			fs.StringArrayVar(&helpOpts.Set, "set", nil, "Set KEY=VALUE config field")
		case "tools", "sessions", "doctor":
			helpBinder.addHome()
			if cmd == "doctor" {
				helpBinder.addProviderModel()
			}
		case "report":
			helpBinder.addHome()
			fs.StringVarP(&helpOpts.Output, "output", "o", "", "Output directory")
			fs.BoolVar(&helpOpts.PrintMD, "print", false, "Print markdown to stdout")
			fs.BoolVar(&helpOpts.StdoutJSON, "stdout-json", false, "Print JSON to stdout")
		default:
			return nil, fmt.Errorf("invalid choice: %q", cmd)
		}
		fs.PrintDefaults()
		return nil, errHelpPrinted
	}

	fs := pflag.NewFlagSet("redalert "+cmd, pflag.ContinueOnError)
	fs.SetOutput(io.Discard)
	b := &flagBinder{fs: fs, opts: opts}

	switch cmd {
	case "tui":
		b.addHome()
		fs.StringVar(&opts.Session, "session", "", "Resume a session id")
		b.addProviderModel()
		fs.BoolVar(&opts.NoStream, "no-stream", false, "Disable streaming responses")
		fs.StringVar(&opts.Workspace, "workspace", "", "Workspace directory")
	case "run":
		b.addHome()
		fs.StringArrayVarP(&opts.Scope, "scope", "s", nil, "Authorized target (host, domain, wildcard, CIDR, URL). Repeatable/comma separated")
		fs.BoolVar(&opts.Authorized, "authorized", false, "Confirm you are authorized to test the scope")
		fs.StringVar(&opts.Session, "session", "", "Continue an existing session id")
		b.addProviderModel()
		fs.IntVar(&opts.MaxSteps, "max-steps", 0, "Maximum orchestrator steps")
		fs.Float64Var(&opts.Temperature, "temperature", 0, "Sampling temperature")
		fs.StringVar(&opts.Workspace, "workspace", "", "Workspace directory")
		fs.BoolVar(&opts.NoStream, "no-stream", false, "Disable streaming responses")
		fs.BoolVar(&opts.Quiet, "quiet", false, "Only print the final summary")
		fs.BoolVar(&opts.JSONEvents, "json-events", false, "Emit agent events as JSON lines")
	case "config":
		b.addHome()
		fs.BoolVar(&opts.Show, "show", false, "Show configuration")
		b.addProviderModel()
		fs.Float64Var(&opts.Temperature, "temperature", 0, "Sampling temperature")
		fs.IntVar(&opts.MaxSteps, "max-steps", 0, "Maximum orchestrator steps")
		fs.StringArrayVar(&opts.Set, "set", nil, "Set KEY=VALUE config field")
	case "tools":
		b.addHome()
	case "sessions":
		b.addHome()
	case "report":
		b.addHome()
		fs.StringVarP(&opts.Output, "output", "o", "", "Output directory")
		fs.BoolVar(&opts.PrintMD, "print", false, "Print markdown to stdout")
		fs.BoolVar(&opts.StdoutJSON, "stdout-json", false, "Print JSON to stdout")
	case "doctor":
		b.addHome()
		b.addProviderModel()
	default:
		return nil, fmt.Errorf("invalid choice: %q (choose from 'tui', 'run', 'config', 'tools', 'sessions', 'report', 'doctor')", cmd)
	}
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	opts.TempSet = fs.Changed("temperature")
	positional := fs.Args()
	switch cmd {
	case "run":
		if len(positional) == 0 {
			return nil, errors.New("the following arguments are required: objective")
		}
		opts.Objective = strings.Join(positional, " ")
	case "sessions":
		opts.Action = "list"
		if len(positional) > 0 {
			opts.Action = positional[0]
		}
		if len(positional) > 1 {
			opts.SessionArg = positional[1]
		}
		if opts.Action != "list" && opts.Action != "show" && opts.Action != "delete" {
			return nil, fmt.Errorf("invalid choice: %q (choose from 'list', 'show', 'delete')", opts.Action)
		}
	case "report":
		if len(positional) == 0 {
			return nil, errors.New("the following arguments are required: session")
		}
		opts.SessionArg = positional[0]
		if len(positional) > 1 {
			opts.Objective = strings.Join(positional[1:], " ")
		}
	}
	if opts.Command != "sessions" && opts.Command != "report" {
		// no positional arguments for these commands
	}
	if err := validateProvider(opts.Provider); err != nil {
		return nil, err
	}
	return opts, nil
}

func hasHelpFlag(args []string) bool {
	for _, arg := range args {
		if arg == "-h" || arg == "--help" {
			return true
		}
	}
	return false
}

func usageText() string {
	return `usage: redalert [-h] [--version] [--home HOME] {tui,run,config,tools,sessions,report,doctor} ...

RedAlert — open-source agentic AI offensive-security framework with a CLI TUI.

commands:
  tui       Launch the interactive TUI (default)
  run       Run a single headless agent turn
  config    Show or update configuration
  tools     List available tools
  sessions  List, inspect or delete sessions
  report    Render/export a session report
  doctor    Check configuration and endpoint connectivity
`
}

// BuildConfig applies CLI overrides to the loaded configuration.
func BuildConfig(opts *Options) *config.Config {
	cfg := config.LoadConfig(opts.Home)
	if opts.Provider != "" {
		cfg.ApplyProvider(opts.Provider, "")
	}
	if opts.Model != "" {
		cfg.Model = opts.Model
	}
	if opts.BaseURL != "" {
		cfg.BaseURL = opts.BaseURL
	}
	if opts.APIKey != "" {
		cfg.APIKey = opts.APIKey
	}
	if opts.MaxSteps > 0 {
		cfg.MaxSteps = opts.MaxSteps
	}
	if opts.TempSet {
		cfg.Temperature = opts.Temperature
	}
	if opts.NoStream {
		cfg.Stream = false
	}
	if opts.Workspace != "" {
		cfg.Workspace = opts.Workspace
	}
	return cfg
}

// ParseScope converts CLI scope flags into a Scope.
func ParseScope(opts *Options) *scope.Scope {
	entries := []string{}
	for _, item := range opts.Scope {
		for _, part := range strings.Split(item, ",") {
			part = strings.TrimSpace(part)
			if part != "" {
				entries = append(entries, part)
			}
		}
	}
	return scope.New(entries, opts.Authorized)
}

func printError(msg string) {
	fmt.Fprintln(os.Stderr, "error: "+msg)
}

// HeadlessRenderer renders agent events to the terminal.
type HeadlessRenderer struct {
	Quiet      bool
	JSONEvents bool
	midLine    bool
	agent      string
}

// NewHeadlessRenderer creates a renderer.
func NewHeadlessRenderer(quiet, jsonEvents bool) *HeadlessRenderer {
	return &HeadlessRenderer{Quiet: quiet, JSONEvents: jsonEvents}
}

func (r *HeadlessRenderer) write(s string) { fmt.Fprint(os.Stdout, s) }

func (r *HeadlessRenderer) breakLine() {
	if r.midLine {
		r.write("\n")
		r.midLine = false
	}
}

// Emit renders one event.
func (r *HeadlessRenderer) Emit(event events.Event) { r.Render(event) }

// Render renders one event.
func (r *HeadlessRenderer) Render(event events.Event) {
	if r.JSONEvents {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(map[string]any{"kind": event.Kind, "text": event.Text, "data": event.Data})
		r.write(buf.String())
		return
	}
	data := event.Data
	if data == nil {
		data = map[string]any{}
	}
	agentName, _ := data["agent"].(string)
	switch event.Kind {
	case "text":
		if delta, _ := data["delta"].(bool); delta {
			if agentName != "" && agentName != "orchestrator" && r.agent != agentName {
				r.breakLine()
				r.write("  ┌─ " + agentName + " \n")
				r.agent = agentName
			}
			if !r.midLine {
				prefix := ""
				if agentName != "" && agentName != "orchestrator" {
					prefix = "  │ "
				}
				r.write(prefix)
				r.midLine = true
			}
			r.write(event.Text)
		} else {
			r.breakLine()
			if r.Quiet {
				return
			}
		}
	case "tool_call":
		r.breakLine()
		args, _ := data["args"].(map[string]any)
		compact := formatArgsCompact(args, 80)
		label := "  ⚙ "
		if agentName != "" && agentName != "orchestrator" {
			label = "  ⚙ [" + agentName + "] "
		}
		r.write(label + fmt.Sprintf("%v(%s)", data["name"], compact) + "\n")
	case "tool_result":
		r.breakLine()
		ok := true
		if v, exists := data["ok"]; exists {
			ok = truthy(v)
		}
		symbol := "  ✓ "
		if !ok {
			symbol = "  ✗ "
		}
		elapsed := data["elapsed"]
		if elapsed == nil {
			elapsed = 0
		}
		label := ""
		if agentName != "" && agentName != "orchestrator" {
			label = "[" + agentName + "] "
		}
		r.write(fmt.Sprintf("%s%s%s (%vs)\n", symbol, label, truncRunes(strVal(data["summary"]), 140), elapsed))
	case "finding":
		r.breakLine()
		finding, _ := data["finding"].(map[string]any)
		if finding == nil {
			finding = map[string]any{}
		}
		sev := strings.ToUpper(strValDefault(finding["severity"], "info"))
		r.write(fmt.Sprintf("  ★ FINDING #%v [%s] %v\n", defaultAny(finding["id"], "?"), sev, finding["title"]))
	case "status":
		state, _ := data["state"].(string)
		switch state {
		case "subagent":
			r.breakLine()
			r.write(fmt.Sprintf("  ▶ delegating to %v: %s\n", data["agent"], truncRunes(strVal(data["detail"]), 120)))
		case "running":
			detail := strVal(data["detail"])
			if strings.HasPrefix(detail, "open port") {
				r.breakLine()
				r.write("    · " + detail + "\n")
			}
		case "idle":
			r.breakLine()
			r.agent = ""
		}
	case "error":
		r.breakLine()
		text := event.Text
		if text == "" {
			text = strVal(data["message"])
		}
		r.write("  ! " + text + "\n")
	case "cancelled":
		r.breakLine()
		r.write("  ■ cancelled by user\n")
	case "done":
		r.breakLine()
	}
}

func truthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return x != ""
	case int:
		return x != 0
	case float64:
		return x != 0
	}
	return true
}

func strVal(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}

func strValDefault(v any, def string) string {
	s := strVal(v)
	if s == "" {
		return def
	}
	return s
}

func defaultAny(v, def any) any {
	if v == nil || v == "" {
		return def
	}
	return v
}

func truncRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n])
}

func formatArgsCompact(args map[string]any, limit int) string {
	if len(args) == 0 {
		return ""
	}
	keys := make([]string, 0, len(args))
	for k := range args {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+pyRepr(truncRunes(strVal(args[k]), limit)))
	}
	return strings.Join(parts, ", ")
}

func pyRepr(s string) string {
	if !strings.Contains(s, "'") {
		return "'" + s + "'"
	}
	return strconv.Quote(s)
}

func newSession(st *store.Store, cfg *config.Config, sc *scope.Scope, title string) (map[string]any, error) {
	session, err := st.CreateSession(truncRunes(title, 80), cfg.Model, sc.ToMap(), "")
	if err != nil {
		return nil, err
	}
	id, _ := session["id"].(string)
	workspace := filepath.Join(cfg.WorkspaceDir(), id)
	if err := os.MkdirAll(workspace, 0o755); err != nil {
		return nil, err
	}
	if err := st.UpdateSession(id, map[string]any{"workspace": workspace}); err != nil {
		return nil, err
	}
	return st.GetSession(id)
}

func cmdRun(opts *Options) int {
	cfg := BuildConfig(opts)
	if cfg.NeedsSetup() {
		printError("No model configured. Run `redalert config --provider ollama --model qwen3-coder` or use the TUI setup (redalert).")
		return 2
	}
	st, err := store.Open(cfg.DBPath())
	if err != nil {
		printError(err.Error())
		return 2
	}
	defer st.Close()
	sc := ParseScope(opts)

	var session map[string]any
	if opts.Session != "" {
		existing, err := st.GetSession(opts.Session)
		if err != nil || existing == nil {
			printError(fmt.Sprintf("Session '%s' not found.", opts.Session))
			return 2
		}
		session = existing
		savedScope := scope.FromMap(store.ScopeOf(existing))
		if len(sc.Entries) > 0 {
			savedScope.Entries = sc.Entries
		}
		savedScope.Authorized = (len(sc.Entries) > 0 && sc.Authorized) || savedScope.Authorized
		sc = savedScope
		id, _ := session["id"].(string)
		_ = st.UpdateSession(id, map[string]any{"scope": sc.ToMap(), "model": cfg.Model})
		session, _ = st.GetSession(id)
	} else {
		session, err = newSession(st, cfg, sc, opts.Objective)
		if err != nil {
			printError(err.Error())
			return 2
		}
		id, _ := session["id"].(string)
		_ = st.UpdateSession(id, map[string]any{"model": cfg.Model})
		session, _ = st.GetSession(id)
	}
	sessionID, _ := session["id"].(string)
	workspace := strVal(session["workspace"])
	if workspace == "" {
		workspace = filepath.Join(cfg.WorkspaceDir(), sessionID)
	}
	if err := os.MkdirAll(workspace, 0o755); err != nil {
		printError(err.Error())
		return 2
	}

	if len(sc.Entries) == 0 {
		printError("No scope configured. Pass --scope <host-or-cidr> (repeatable) and --authorized to confirm you may test it.")
		return 2
	}
	if !sc.Authorized {
		printError("Scope is not authorized yet. Re-run with --authorized once you have permission to test the listed targets.")
		return 2
	}

	renderer := NewHeadlessRenderer(opts.Quiet, opts.JSONEvents)
	if !opts.Quiet && !opts.JSONEvents {
		fmt.Println(banner)
		fmt.Printf("session %s  ·  model %s  ·  scope %s\n", sessionID, cfg.Model, sc.Describe())
		fmt.Printf("workspace %s\n\n", workspace)
	}

	client := llm.New(cfg)
	orch := agent.New(cfg, client, sc, st, sessionID, workspace, renderer.Emit)
	exitCode := 0

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt)
	stopSig := make(chan struct{})
	go func() {
		select {
		case <-sigCh:
			orch.Cancel()
		case <-stopSig:
		}
	}()

	var sendErr error
	summary, sendErr := orch.Send(opts.Objective)
	if sendErr != nil {
		switch {
		case llm.IsCancelled(sendErr):
			exitCode = 130
		case isLLMError(sendErr):
			exitCode = 1
			renderer.breakLine()
			printError(sendErr.Error())
		default:
			exitCode = 1
			renderer.breakLine()
			printError(sendErr.Error())
		}
	} else {
		if opts.Quiet && !opts.JSONEvents {
			fmt.Println(summary)
		}
		mdPath, _, repErr := report.ExportReport(st, sessionID, filepath.Join(workspace, "reports"), true)
		if repErr == nil {
			findings, _ := st.ListFindings(sessionID)
			if !opts.Quiet && !opts.JSONEvents {
				fmt.Printf("\nTurn complete · %d finding(s) · %d tool call(s) · %d tokens\n", len(findings), orch.Stats.ToolCalls, orch.Stats.TotalTokens)
				fmt.Printf("report: %s\n", mdPath)
				fmt.Printf("resume: redalert run --session %s \"<next instruction>\"\n", sessionID)
			}
		}
	}
	signal.Stop(sigCh)
	close(stopSig)
	tools.StopAllC2()
	_ = orch.Close()
	return exitCode
}

func isLLMError(err error) bool {
	var le *llm.LLMError
	return errors.As(err, &le)
}

func cmdConfig(opts *Options) int {
	cfg := config.LoadConfig(opts.Home)
	changed := false
	if opts.Provider != "" {
		cfg.ApplyProvider(opts.Provider, opts.Model)
		changed = true
	} else if opts.Model != "" {
		cfg.Model = opts.Model
		changed = true
	}
	if opts.BaseURL != "" {
		cfg.BaseURL = opts.BaseURL
		changed = true
	}
	if opts.APIKey != "" {
		cfg.APIKey = opts.APIKey
		changed = true
	}
	if opts.TempSet {
		cfg.Temperature = opts.Temperature
		changed = true
	}
	if opts.MaxSteps > 0 {
		cfg.MaxSteps = opts.MaxSteps
		changed = true
	}
	for _, pair := range opts.Set {
		if !strings.Contains(pair, "=") {
			printError(fmt.Sprintf("--set expects KEY=VALUE, got '%s'", pair))
			return 2
		}
		key, value, _ := strings.Cut(pair, "=")
		if err := cfg.SetField(key, value); err != nil {
			if strings.Contains(err.Error(), "unknown config field") {
				printError(fmt.Sprintf("Unknown config field '%s'", key))
			} else {
				printError(fmt.Sprintf("Invalid value for %s: '%s'", key, value))
			}
			return 2
		}
		changed = true
	}
	if changed {
		path, err := cfg.Save()
		if err != nil {
			printError(err.Error())
			return 1
		}
		fmt.Printf("Saved config to %s\n", path)
	}
	if changed || opts.Show || opts.Provider == "" {
		fmt.Printf("RedAlert configuration (%s)\n", cfg.ConfigPath())
		masked := cfg.Masked()
		keys := []string{"provider", "base_url", "api_key", "model", "temperature", "max_tokens", "stream", "max_steps", "subagent_max_steps", "request_timeout", "max_tool_output", "home", "workspace"}
		for _, key := range keys {
			value := masked[key]
			text := ""
			if value != nil {
				text = fmt.Sprint(value)
			}
			fmt.Printf("%-20s %s\n", key, text)
		}
	}
	return 0
}

func catalogSorted() []tools.CatalogEntry {
	order := map[string]int{"active": 0, "passive": 1, "local": 2, "report": 3, "orchestration": 4}
	entries := tools.ToolCatalog()
	sort.SliceStable(entries, func(i, j int) bool {
		oi, ok := order[entries[i].Category]
		if !ok {
			oi = 9
		}
		oj, ok := order[entries[j].Category]
		if !ok {
			oj = 9
		}
		if oi != oj {
			return oi < oj
		}
		return entries[i].Name < entries[j].Name
	})
	return entries
}

func externalInstalled() []string {
	installed := []string{}
	for _, name := range tools.ExternalBinaryNames() {
		if _, err := exec.LookPath(name); err == nil {
			installed = append(installed, name)
		}
	}
	return installed
}

func cmdTools(_ *Options) int {
	fmt.Println("RedAlert built-in tools")
	fmt.Printf("%-28s %-14s %s\n", "Tool", "Category", "Description")
	for _, entry := range catalogSorted() {
		fmt.Printf("%-28s %-14s %s\n", entry.Name, entry.Category, truncRunes(entry.Description, 110))
	}
	installed := externalInstalled()
	text := strings.Join(installed, ", ")
	if text == "" {
		text = "(none — built-in tools still work)"
	}
	fmt.Println("External binaries detected: " + text)
	return 0
}

func marshalPretty(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

func cmdSessions(opts *Options) int {
	cfg := config.LoadConfig(opts.Home)
	st, err := store.Open(cfg.DBPath())
	if err != nil {
		printError(err.Error())
		return 2
	}
	defer st.Close()
	switch opts.Action {
	case "delete":
		if opts.SessionArg == "" {
			printError("Usage: redalert sessions delete <session-id>")
			return 2
		}
		_ = st.DeleteSession(opts.SessionArg)
		fmt.Printf("Deleted session %s\n", opts.SessionArg)
		return 0
	case "show":
		if opts.SessionArg == "" {
			printError("Usage: redalert sessions show <session-id>")
			return 2
		}
		session, err := st.GetSession(opts.SessionArg)
		if err != nil || session == nil {
			printError(fmt.Sprintf("Session '%s' not found.", opts.SessionArg))
			return 2
		}
		raw, _ := marshalPretty(session)
		fmt.Println(string(raw))
		findings, _ := st.ListFindings(opts.SessionArg)
		fmt.Printf("Findings: %d\n", len(findings))
		for _, f := range findings {
			fmt.Printf("  #%v [%s] %v — %v\n", f["id"], strings.ToUpper(strVal(f["severity"])), f["title"], f["target"])
		}
		eventsList, _ := st.GetEvents(opts.SessionArg, 0)
		calls := 0
		for _, e := range eventsList {
			if strVal(e["kind"]) == "tool_call" {
				calls++
			}
		}
		fmt.Printf("Tool calls: %d · events: %d\n", calls, len(eventsList))
		return 0
	}
	sessions, _ := st.ListSessions(100)
	fmt.Println("RedAlert sessions")
	fmt.Printf("%-14s %-52s %-20s %-9s %s\n", "ID", "Title", "Model", "Findings", "Updated")
	for _, s := range sessions {
		total := 0
		if counts, ok := s["finding_counts"].(map[string]int); ok {
			for _, n := range counts {
				total += n
			}
		}
		fmt.Printf("%-14s %-52s %-20s %-9d %s\n", strVal(s["id"]), truncRunes(strVal(s["title"]), 50), strVal(s["model"]), total, strVal(s["updated_at"]))
	}
	return 0
}

func cmdReport(opts *Options) int {
	cfg := config.LoadConfig(opts.Home)
	st, err := store.Open(cfg.DBPath())
	if err != nil {
		printError(err.Error())
		return 2
	}
	defer st.Close()
	session, err := st.GetSession(opts.SessionArg)
	if err != nil || session == nil {
		printError(fmt.Sprintf("Session '%s' not found.", opts.SessionArg))
		return 2
	}
	if opts.StdoutJSON {
		payload, err := report.RenderJSON(st, opts.SessionArg)
		if err != nil {
			printError(err.Error())
			return 2
		}
		raw, _ := marshalPretty(payload)
		fmt.Println(string(raw))
		return 0
	}
	if opts.PrintMD {
		md, err := report.RenderMarkdown(st, opts.SessionArg)
		if err != nil {
			printError(err.Error())
			return 2
		}
		fmt.Print(md)
		return 0
	}
	outDir := opts.Output
	if outDir == "" {
		ws := strVal(session["workspace"])
		outDir = filepath.Join(filepath.Dir(ws), "reports")
	}
	mdPath, jsonPath, err := report.ExportReport(st, opts.SessionArg, outDir, true)
	if err != nil {
		printError(err.Error())
		return 2
	}
	fmt.Printf("Markdown report: %s\n", mdPath)
	fmt.Printf("JSON report:     %s\n", jsonPath)
	return 0
}

func cmdDoctor(opts *Options) int {
	cfg := BuildConfig(opts)
	status := "not created yet"
	if _, err := os.Stat(cfg.ConfigPath()); err == nil {
		status = "exists"
	}
	fmt.Printf("Config file: %s (%s)\n", cfg.ConfigPath(), status)
	baseURL := cfg.BaseURL
	if baseURL == "" {
		baseURL = "(empty)"
	}
	model := cfg.Model
	if model == "" {
		model = "(empty)"
	}
	fmt.Printf("Provider: %s · Base URL: %s · Model: %s\n", cfg.Provider, baseURL, model)
	keyStatus := "MISSING"
	if cfg.APIKey != "" {
		keyStatus = "configured"
	} else if cfg.IsLocal() {
		keyStatus = "not needed (local)"
	}
	fmt.Printf("API key: %s\n", keyStatus)
	fmt.Printf("Home: %s · DB: %s\n", cfg.Home, cfg.DBPath())
	writeStatus := "Home directory writable: yes"
	if err := os.MkdirAll(cfg.Home, 0o755); err != nil {
		writeStatus = "Home directory NOT writable: " + err.Error()
	} else {
		probe := filepath.Join(cfg.Home, ".write-test")
		if err := os.WriteFile(probe, []byte("ok"), 0o644); err != nil {
			writeStatus = "Home directory NOT writable: " + err.Error()
		} else {
			_ = os.Remove(probe)
		}
	}
	fmt.Println(writeStatus)
	if !cfg.NeedsSetup() {
		client := llm.New(cfg)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		models, err := client.Ping(ctx)
		cancel()
		_ = client.Close()
		if err != nil {
			if isLLMError(err) {
				fmt.Printf("Endpoint check failed: %s\n", err.Error())
			} else {
				fmt.Printf("Endpoint check failed: %T: %s\n", err, err.Error())
			}
		} else if len(models) > 0 {
			present := "not listed (may still work)"
			for _, m := range models {
				if m == cfg.Model {
					present = "present"
					break
				}
			}
			fmt.Printf("Endpoint reachable — %d model(s) listed. Model '%s' %s.\n", len(models), cfg.Model, present)
		} else {
			fmt.Println("Endpoint reachable, but it listed no models.")
		}
	}
	installed := externalInstalled()
	installedSet := map[string]bool{}
	for _, name := range installed {
		installedSet[name] = true
	}
	missing := []string{}
	for _, name := range tools.ExternalBinaryNames() {
		if !installedSet[name] {
			missing = append(missing, name)
		}
	}
	fmt.Printf("External tools installed: %s\n", orNone(strings.Join(installed, ", ")))
	fmt.Printf("Optional external tools missing: %s\n", orNone(strings.Join(missing, ", ")))
	return 0
}

func orNone(s string) string {
	if s == "" {
		return "(none)"
	}
	return s
}

func cmdTUI(opts *Options) int {
	cfg := BuildConfig(opts)
	if err := tui.Run(cfg, opts.Session); err != nil {
		printError(err.Error())
		return 1
	}
	return 0
}

// Main runs the CLI and returns the process exit code.
func Main(argv []string) int {
	opts, err := BuildParser(argv)
	if err != nil {
		if errors.Is(err, errHelpPrinted) {
			return 0
		}
		printError(err.Error())
		return 2
	}
	switch opts.Command {
	case "run":
		return cmdRun(opts)
	case "config":
		return cmdConfig(opts)
	case "tools":
		return cmdTools(opts)
	case "sessions":
		return cmdSessions(opts)
	case "report":
		return cmdReport(opts)
	case "doctor":
		return cmdDoctor(opts)
	case "tui":
		return cmdTUI(opts)
	}
	return 2
}
