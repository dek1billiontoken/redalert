// Package tools implements RedAlert's tool framework and built-in tools.
package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/redalert/redalert/internal/config"
	"github.com/redalert/redalert/internal/events"
	"github.com/redalert/redalert/internal/scope"
	"github.com/redalert/redalert/internal/store"
)

// ToolResult is the outcome of running a tool.
type ToolResult struct {
	Content string         `json:"content"`
	OK      bool           `json:"ok"`
	Summary string         `json:"summary"`
	Data    map[string]any `json:"data"`
}

// NewResult builds a result, deriving the summary from content when empty.
func NewResult(content string) ToolResult {
	return ToolResult{Content: content, OK: true, Data: map[string]any{}}
}

// Finalize normalizes the result summary.
func (r *ToolResult) Finalize() {
	if r.Data == nil {
		r.Data = map[string]any{}
	}
	if r.Summary == "" {
		trimmed := strings.TrimSpace(r.Content)
		lines := strings.Split(trimmed, "\n")
		first := ""
		for _, line := range lines {
			if line != "" {
				first = line
				break
			}
		}
		r.Summary = firstRunes(first, 160)
	}
}

func firstRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}

func lastRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[len(r)-n:])
}

// Truncate truncates text to limit runes with a notice.
func Truncate(text string, limit int) string {
	r := []rune(text)
	if len(r) <= limit {
		return text
	}
	omitted := len(r) - limit
	return string(r[:limit]) + fmt.Sprintf("\n... [truncated %d chars]", omitted)
}

// ToolError is an error with a Python-like type name.
type ToolError struct {
	Type string
	Msg  string
}

func (e *ToolError) Error() string { return e.Msg }

func pyErr(typ, format string, args ...any) error {
	return &ToolError{Type: typ, Msg: fmt.Sprintf(format, args...)}
}

func typeName(err error) string {
	var te *ToolError
	if errors.As(err, &te) {
		return te.Type
	}
	var pe *os.PathError
	if errors.As(err, &pe) {
		return "OSError"
	}
	return "Error"
}

// ToolContext is the shared state passed to every tool handler.
type ToolContext struct {
	Config    *config.Config
	Scope     *scope.Scope
	SessionID string
	Workspace string
	Store     *store.Store
	Emit      events.Emit
	Ctx       context.Context
	Depth     int
	Delegate  func(kind, task string) (string, error)
}

// NewToolContext creates a context and ensures the workspace exists.
func NewToolContext(cfg *config.Config, sc *scope.Scope, sessionID, workspace string, st *store.Store, emit events.Emit) *ToolContext {
	ws, err := filepath.Abs(workspace)
	if err == nil {
		workspace = ws
	}
	_ = os.MkdirAll(workspace, 0o755)
	if emit == nil {
		emit = func(events.Event) {}
	}
	return &ToolContext{Config: cfg, Scope: sc, SessionID: sessionID, Workspace: workspace, Store: st, Emit: emit, Ctx: context.Background()}
}

// RequireScope enforces the configured scope for a target.
func (c *ToolContext) RequireScope(target string) (string, error) {
	return c.Scope.Require(target)
}

// Fit truncates text to the configured max tool output.
func (c *ToolContext) Fit(text string) string {
	return Truncate(text, c.Config.MaxToolOutput)
}

// Resolve resolves a path relative to the workspace (or absolute / ~).
func (c *ToolContext) Resolve(path string, forWrite bool) (string, error) {
	candidate := expandUser(path)
	if !filepath.IsAbs(candidate) {
		candidate = filepath.Join(c.Workspace, candidate)
	}
	abs, err := filepath.Abs(candidate)
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		abs = resolved
	}
	wsAbs, err := filepath.Abs(c.Workspace)
	if err == nil {
		if r, e := filepath.EvalSymlinks(wsAbs); e == nil {
			wsAbs = r
		}
	}
	if forWrite {
		rel, relErr := filepath.Rel(wsAbs, abs)
		inside := relErr == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
		if abs != wsAbs && !inside {
			return "", pyErr("ValueError", "Writes are restricted to the workspace (%s). Use a path inside it instead of %s.", wsAbs, pyRepr(path))
		}
	}
	return abs, nil
}

func expandUser(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, "~\\") {
		home, err := os.UserHomeDir()
		if err == nil {
			if p == "~" {
				return home
			}
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

// pyRepr mimics Python's repr for strings (single quotes unless it contains one).
func pyRepr(s string) string {
	if !strings.Contains(s, "'") {
		return "'" + strings.ReplaceAll(s, "\\", "\\\\") + "'"
	}
	if !strings.Contains(s, "\"") {
		return "\"" + strings.ReplaceAll(s, "\\", "\\\\") + "\""
	}
	return "'" + strings.ReplaceAll(strings.ReplaceAll(s, "\\", "\\\\"), "'", "\\'") + "'"
}

// AddNote stores a note when a store is available.
func (c *ToolContext) AddNote(key, value string) {
	if c.Store != nil {
		_ = c.Store.SetNote(c.SessionID, key, value)
	}
}

// GetNote returns a note value and whether it exists.
func (c *ToolContext) GetNote(key string) (string, bool) {
	if c.Store == nil {
		return "", false
	}
	val, ok, _ := c.Store.GetNote(c.SessionID, key)
	return val, ok
}

// RecordFinding stores and emits a finding.
func (c *ToolContext) RecordFinding(f store.FindingFields) map[string]any {
	if f.Severity == "" {
		f.Severity = "info"
	}
	if f.Title == "" {
		f.Title = "Untitled finding"
	}
	if f.Category == "" {
		f.Category = "general"
	}
	var finding map[string]any
	if c.Store != nil {
		finding, _ = c.Store.AddFinding(c.SessionID, f)
	}
	if finding == nil {
		finding = map[string]any{
			"id": 0, "severity": f.Severity, "title": f.Title, "category": f.Category,
			"target": f.Target, "description": f.Description, "evidence": f.Evidence,
			"remediation": f.Remediation, "cvss": f.CVSS,
		}
	}
	c.Emit(events.New("finding", fmt.Sprint(finding["title"]), map[string]any{"finding": finding}))
	return finding
}

// ToolHandler runs a tool with validated arguments.
type ToolHandler func(ctx *ToolContext, args map[string]any) (ToolResult, error)

// ToolSpec describes a registered tool.
type ToolSpec struct {
	Name        string
	Description string
	Parameters  map[string]any
	PropOrder   []string
	Required    []string
	Handler     ToolHandler
	Category    string
	NeedsScope  bool
}

// OpenAISchema returns the OpenAI function schema.
func (s *ToolSpec) OpenAISchema() map[string]any {
	return map[string]any{
		"type": "function",
		"function": map[string]any{
			"name":        s.Name,
			"description": s.Description,
			"parameters":  s.Parameters,
		},
	}
}

// Prop defines one property of a tool's object schema.
type Prop struct {
	Name     string
	Type     string
	Desc     string
	Required bool
	Default  any
	Enum     []string
	Raw      map[string]any
}

// Object builds an object JSON schema and returns it with ordered property names and required list.
func Object(props ...Prop) (map[string]any, []string, []string) {
	properties := map[string]any{}
	order := []string{}
	required := []string{}
	for _, p := range props {
		typ := p.Type
		if typ == "" {
			typ = "string"
		}
		info := map[string]any{"type": typ}
		if p.Desc != "" {
			info["description"] = p.Desc
		}
		if p.Default != nil {
			info["default"] = p.Default
		}
		if len(p.Enum) > 0 {
			enum := make([]any, len(p.Enum))
			for i, e := range p.Enum {
				enum[i] = e
			}
			info["enum"] = enum
		}
		for k, v := range p.Raw {
			info[k] = v
		}
		properties[p.Name] = info
		order = append(order, p.Name)
		if p.Required {
			required = append(required, p.Name)
		}
	}
	schema := map[string]any{
		"type":                 "object",
		"properties":           properties,
		"required":             stringSliceAny(required),
		"additionalProperties": false,
	}
	return schema, order, required
}

func stringSliceAny(in []string) []any {
	out := make([]any, len(in))
	for i, s := range in {
		out[i] = s
	}
	return out
}

// NewSpec builds a ToolSpec from ordered props.
func NewSpec(name, description, category string, handler ToolHandler, props ...Prop) *ToolSpec {
	schema, order, required := Object(props...)
	return &ToolSpec{
		Name:        name,
		Description: strings.TrimSpace(description),
		Parameters:  schema,
		PropOrder:   order,
		Required:    required,
		Handler:     handler,
		Category:    category,
	}
}

// Registry holds registered tools.
type Registry struct {
	order []string
	tools map[string]*ToolSpec
}

// NewRegistry creates an empty registry.
func NewRegistry() *Registry {
	return &Registry{tools: map[string]*ToolSpec{}}
}

// Register adds specs to the registry.
func (r *Registry) Register(specs ...*ToolSpec) *Registry {
	for _, spec := range specs {
		if _, exists := r.tools[spec.Name]; !exists {
			r.order = append(r.order, spec.Name)
		}
		r.tools[spec.Name] = spec
	}
	return r
}

// Names returns registered tool names in registration order.
func (r *Registry) Names() []string {
	out := make([]string, len(r.order))
	copy(out, r.order)
	return out
}

// Get returns a spec by name.
func (r *Registry) Get(name string) *ToolSpec { return r.tools[name] }

// Subset returns a new registry with only the named tools, in the requested order.
func (r *Registry) Subset(names []string) *Registry {
	sub := NewRegistry()
	if names == nil {
		for _, n := range r.order {
			sub.Register(r.tools[n])
		}
		return sub
	}
	for _, n := range names {
		if spec, ok := r.tools[n]; ok {
			sub.Register(spec)
		}
	}
	return sub
}

// Schemas returns OpenAI function schemas for the registry or a named subset.
func (r *Registry) Schemas(names []string) []map[string]any {
	target := r
	if names != nil {
		target = r.Subset(names)
	}
	out := make([]map[string]any, 0, len(target.order))
	for _, n := range target.order {
		out = append(out, target.tools[n].OpenAISchema())
	}
	return out
}

// Describe returns a human-readable tool list.
func (r *Registry) Describe() string {
	lines := []string{}
	for _, n := range r.order {
		spec := r.tools[n]
		props := map[string]any{}
		if p, ok := spec.Parameters["properties"].(map[string]any); ok {
			props = p
		}
		req := map[string]bool{}
		for _, key := range spec.Required {
			req[key] = true
		}
		args := []string{}
		for _, key := range spec.PropOrder {
			info, _ := props[key].(map[string]any)
			typ := "any"
			if t, ok := info["type"].(string); ok {
				typ = t
			}
			opt := "?"
			if req[key] {
				opt = ""
			}
			args = append(args, fmt.Sprintf("%s%s: %s", key, opt, typ))
		}
		desc := spec.Description
		if i := strings.Index(desc, "\n"); i >= 0 {
			desc = desc[:i]
		}
		lines = append(lines, fmt.Sprintf("- %s(%s) [%s] — %s", spec.Name, strings.Join(args, ", "), spec.Category, desc))
	}
	return strings.Join(lines, "\n")
}

// Execute validates and runs a tool.
func (r *Registry) Execute(name string, arguments map[string]any, ctx *ToolContext) ToolResult {
	spec, ok := r.tools[name]
	if !ok {
		return ToolResult{OK: false, Content: fmt.Sprintf("Unknown tool '%s'. Available: %s", name, strings.Join(r.order, ", ")), Summary: "unknown tool " + name, Data: map[string]any{}}
	}
	if arguments == nil {
		return ToolResult{OK: false, Content: "Tool arguments must be a JSON object.", Summary: "bad args", Data: map[string]any{}}
	}
	props := map[string]any{}
	if p, ok := spec.Parameters["properties"].(map[string]any); ok {
		props = p
	}
	unknown := []string{}
	for key := range arguments {
		if _, exists := props[key]; !exists {
			unknown = append(unknown, key)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		accepted := spec.PropOrder
		acceptedStr := "(none)"
		if len(accepted) > 0 {
			acceptedStr = strings.Join(accepted, ", ")
		}
		return ToolResult{OK: false, Content: fmt.Sprintf("Unexpected argument(s) for %s: %s. Accepted: %s", name, strings.Join(unknown, ", "), acceptedStr), Summary: "bad args", Data: map[string]any{}}
	}
	missing := []string{}
	for _, key := range spec.Required {
		v, exists := arguments[key]
		if !exists || v == nil {
			missing = append(missing, key)
			continue
		}
		if s, ok := v.(string); ok && s == "" {
			missing = append(missing, key)
		}
	}
	if len(missing) > 0 {
		return ToolResult{OK: false, Content: fmt.Sprintf("Missing required argument(s) for %s: %s", name, strings.Join(missing, ", ")), Summary: "missing args", Data: map[string]any{}}
	}
	kwargs := map[string]any{}
	for k, v := range arguments {
		if v != nil {
			kwargs[k] = v
		}
	}
	if ctx.Ctx == nil {
		ctx.Ctx = context.Background()
	}
	result, err := func() (res ToolResult, rerr error) {
		defer func() {
			if rec := recover(); rec != nil {
				rerr = fmt.Errorf("%v", rec)
			}
		}()
		return spec.Handler(ctx, kwargs)
	}()
	if err != nil {
		if scope.IsScopeError(err) {
			return ToolResult{OK: false, Content: "SCOPE ERROR: " + err.Error(), Summary: "out of scope", Data: map[string]any{}}
		}
		tname := typeName(err)
		return ToolResult{OK: false, Content: fmt.Sprintf("Tool '%s' failed: %s: %s", name, tname, err.Error()), Summary: "error: " + tname, Data: map[string]any{}}
	}
	result.Finalize()
	result.Content = ctx.Fit(result.Content)
	if len([]rune(result.Content)) > ctx.Config.MaxToolOutput {
		result.Summary = firstRunes(result.Summary, 160)
	}
	return result
}

// Arg helpers.

func argString(args map[string]any, key, def string) string {
	v, ok := args[key]
	if !ok || v == nil {
		return def
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}

func argStringPresent(args map[string]any, key string) (string, bool) {
	v, ok := args[key]
	if !ok || v == nil {
		return "", false
	}
	if s, ok := v.(string); ok {
		return s, true
	}
	return fmt.Sprint(v), true
}

func argFloat(args map[string]any, key string, def float64) float64 {
	v, ok := args[key]
	if !ok || v == nil {
		return def
	}
	switch x := v.(type) {
	case float64:
		return x
	case float32:
		return float64(x)
	case int:
		return float64(x)
	case int64:
		return float64(x)
	case json.Number:
		f, err := x.Float64()
		if err == nil {
			return f
		}
	case string:
		var f float64
		if _, err := fmt.Sscan(x, &f); err == nil {
			return f
		}
	}
	return def
}

func argInt(args map[string]any, key string, def int) int {
	v, ok := args[key]
	if !ok || v == nil {
		return def
	}
	switch x := v.(type) {
	case float64:
		return int(x)
	case int:
		return x
	case int64:
		return int(x)
	case json.Number:
		n, err := x.Int64()
		if err == nil {
			return int(n)
		}
	}
	return def
}

func argBool(args map[string]any, key string, def bool) bool {
	v, ok := args[key]
	if !ok || v == nil {
		return def
	}
	if b, ok := v.(bool); ok {
		return b
	}
	return def
}

func argAny(args map[string]any, key string) any { return args[key] }

func JSONText(value any) string {
	b, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return fmt.Sprint(value)
	}
	return string(b)
}

// formatFloat formats like Python str(float).
func formatFloat(v float64) string {
	s := fmt.Sprintf("%g", v)
	return s
}

// nilIfEmpty returns nil when empty (for nullable context fields).
func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}
