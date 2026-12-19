// Package agent implements the orchestrator loop, specialist subagents and tool execution.
package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/redalert/redalert/internal/config"
	"github.com/redalert/redalert/internal/events"
	"github.com/redalert/redalert/internal/llm"
	"github.com/redalert/redalert/internal/prompts"
	"github.com/redalert/redalert/internal/scope"
	"github.com/redalert/redalert/internal/store"
	"github.com/redalert/redalert/internal/tools"
)

// ChatClient is the subset of the LLM client the orchestrator needs.
type ChatClient interface {
	Chat(ctx context.Context, messages []llm.ChatMessage, tools []map[string]any, onText func(string)) (*llm.Response, error)
	Close() error
}

// AgentStats accumulates counters for a session.
type AgentStats struct {
	Steps            int `json:"steps"`
	ToolCalls        int `json:"tool_calls"`
	PromptTokens     int `json:"prompt_tokens"`
	CompletionTokens int `json:"completion_tokens"`
	TotalTokens      int `json:"total_tokens"`
}

// AddUsage accumulates token usage.
func (s *AgentStats) AddUsage(usage map[string]int) {
	s.PromptTokens += usage["prompt_tokens"]
	s.CompletionTokens += usage["completion_tokens"]
	s.TotalTokens += usage["total_tokens"]
}

// BuildRuntimeContext renders the per-turn runtime facts appended to system prompts.
func BuildRuntimeContext(ctx *tools.ToolContext, sessionID string) string {
	now := time.Now().Format("2006-01-02 15:04 MST")
	return "\n\n## Runtime context\n" +
		"- Time: " + now + "\n" +
		"- Platform: " + runtime.GOOS + " " + runtime.GOARCH + " (" + runtime.Version() + ")\n" +
		"- Session id: " + sessionID + "\n" +
		"- Workspace: " + ctx.Workspace + "\n" +
		"- Authorized scope: " + ctx.Scope.Describe() + "\n" +
		fmt.Sprintf("- Turn budget: up to %d steps for the orchestrator, %d steps per subagent.\n", ctx.Config.MaxSteps, ctx.Config.SubagentMaxSteps) +
		"Active tools refuse targets outside the scope with a SCOPE ERROR — respect it.\n"
}

func assistantWireToolCalls(calls []llm.ToolCall) []map[string]any {
	out := make([]map[string]any, 0, len(calls))
	for _, call := range calls {
		args := call.RawArguments
		if args == "" {
			if raw, err := json.Marshal(call.Arguments); err == nil {
				args = string(raw)
			} else {
				args = "{}"
			}
		}
		out = append(out, map[string]any{
			"id":   call.ID,
			"type": "function",
			"function": map[string]any{
				"name":      call.Name,
				"arguments": args,
			},
		})
	}
	return out
}

// Orchestrator runs multi-agent turns, persists the transcript and emits events.
type Orchestrator struct {
	Config     *config.Config
	Client     ChatClient
	Scope      *scope.Scope
	Store      *store.Store
	SessionID  string
	Workspace  string
	Stats      AgentStats
	Registry   *tools.Registry
	Messages   []llm.ChatMessage
	toolCtx    *tools.ToolContext
	external   events.Emit
	running    bool
	runCtx     context.Context
	cancelFunc context.CancelFunc
	mu         sync.Mutex
}

// New creates an orchestrator, loading any prior orchestrator history from the store.
func New(cfg *config.Config, client ChatClient, sc *scope.Scope, st *store.Store, sessionID, workspace string, emit events.Emit) *Orchestrator {
	o := &Orchestrator{
		Config:    cfg,
		Client:    client,
		Scope:     sc,
		Store:     st,
		SessionID: sessionID,
		Workspace: workspace,
		external:  emit,
	}
	if o.external == nil {
		o.external = func(events.Event) {}
	}
	o.toolCtx = tools.NewToolContext(cfg, sc, sessionID, workspace, st, o.emit)
	o.Registry = tools.BuildRegistry()
	delegateSpec := &tools.ToolSpec{
		Name:        "delegate",
		Description: prompts.DELEGATE_DESCRIPTION,
		Parameters:  prompts.DelegateParameters,
		PropOrder:   []string{"agent", "task"},
		Required:    []string{"agent", "task"},
		Handler:     o.delegateTool,
		Category:    "orchestration",
	}
	o.Registry.Register(delegateSpec)
	o.toolCtx.Delegate = func(kind, task string) (string, error) {
		return o.delegate(kind, task)
	}
	o.Messages = o.loadHistory()
	return o
}

func (o *Orchestrator) loadHistory() []llm.ChatMessage {
	if o.Store == nil {
		return nil
	}
	rows, err := o.Store.GetMessages(o.SessionID, "orchestrator")
	if err != nil {
		return nil
	}
	out := make([]llm.ChatMessage, 0, len(rows))
	for _, row := range rows {
		role, _ := row["role"].(string)
		content, _ := row["content"].(string)
		msg := llm.ChatMessage{Role: role, Content: content}
		switch tc := row["tool_calls"].(type) {
		case []map[string]any:
			msg.ToolCalls = tc
		case []any:
			for _, item := range tc {
				if m, ok := item.(map[string]any); ok {
					msg.ToolCalls = append(msg.ToolCalls, m)
				}
			}
		}
		if v, ok := row["tool_call_id"].(string); ok {
			msg.ToolCallID = v
		}
		if v, ok := row["name"].(string); ok {
			msg.Name = v
		}
		out = append(out, msg)
	}
	return out
}

// ApplyConfig swaps the configuration and LLM client (used after the model settings modal).
func (o *Orchestrator) ApplyConfig(cfg *config.Config, client ChatClient) {
	o.mu.Lock()
	o.Config = cfg
	if client != nil {
		o.Client = client
	}
	if o.toolCtx != nil {
		o.toolCtx.Config = cfg
	}
	o.mu.Unlock()
}

// StatsSnapshot returns a race-free copy of the agent counters.
func (o *Orchestrator) StatsSnapshot() AgentStats {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.Stats
}

// UpdateScope replaces the active scope and persists it on the session.
func (o *Orchestrator) UpdateScope(sc *scope.Scope) {
	o.mu.Lock()
	o.Scope = sc
	if o.toolCtx != nil {
		o.toolCtx.Scope = sc
	}
	o.mu.Unlock()
	if o.Store != nil {
		_ = o.Store.UpdateSession(o.SessionID, map[string]any{"scope": sc.ToMap()})
	}
}

// IsRunning reports whether a turn is in progress.
func (o *Orchestrator) IsRunning() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.running
}

// Cancel requests cancellation of the current turn.
func (o *Orchestrator) Cancel() {
	o.mu.Lock()
	cancel := o.cancelFunc
	o.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// ResetCancel clears any pending cancellation before the next turn.
func (o *Orchestrator) ResetCancel() {
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.running {
		o.runCtx, o.cancelFunc = context.WithCancel(context.Background())
	}
}

// SetExternalEmit replaces the event sink (useful for tests and UIs).
func (o *Orchestrator) SetExternalEmit(emit events.Emit) {
	if emit == nil {
		emit = func(events.Event) {}
	}
	o.mu.Lock()
	o.external = emit
	o.mu.Unlock()
}

func (o *Orchestrator) emit(event events.Event) {
	if event.Kind == "text" {
		if delta, _ := event.Data["delta"].(bool); delta {
			// streaming chunks are persisted via the final text event + messages table
			goto external
		}
	}
	if o.Store != nil {
		_ = o.Store.AddEvent(o.SessionID, event.Kind, event.Text, event.Data)
	}
external:
	o.mu.Lock()
	sink := o.external
	o.mu.Unlock()
	sink(event)
}

func (o *Orchestrator) persistMessage(message llm.ChatMessage, agent string) {
	if o.Store == nil {
		return
	}
	_ = o.Store.AddMessage(o.SessionID, message.Role, message.Content, message.ToolCalls, message.ToolCallID, message.Name, agent)
}

func (o *Orchestrator) isCancelled() bool {
	o.mu.Lock()
	ctx := o.runCtx
	o.mu.Unlock()
	return ctx != nil && ctx.Err() != nil
}

func (o *Orchestrator) context() context.Context {
	o.mu.Lock()
	ctx := o.runCtx
	o.mu.Unlock()
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

// Send runs one orchestrator turn for a user instruction and returns the final summary.
func (o *Orchestrator) Send(userText string) (string, error) {
	o.mu.Lock()
	if o.running {
		o.mu.Unlock()
		return "", fmt.Errorf("A turn is already running.")
	}
	o.running = true
	runCtx, cancel := context.WithCancel(context.Background())
	o.runCtx = runCtx
	o.cancelFunc = cancel
	o.mu.Unlock()

	defer func() {
		cancel()
		o.mu.Lock()
		o.running = false
		o.mu.Unlock()
		o.emit(events.New("status", "", map[string]any{"state": "idle"}))
	}()

	// Reset per-turn tool context state.
	o.toolCtx.Ctx = runCtx
	o.toolCtx.Depth = 0

	userMessage := llm.ChatMessage{Role: "user", Content: userText}
	o.Messages = append(o.Messages, userMessage)
	o.persistMessage(userMessage, "orchestrator")
	o.emit(events.New("status", "", map[string]any{"state": "running", "detail": "thinking"}))
	system := prompts.ORCHESTRATOR_PROMPT + BuildRuntimeContext(o.toolCtx, o.SessionID)
	summary, err := o.runLoop("orchestrator", system, o.Messages, o.Registry, o.Config.MaxSteps, "orchestrator", false, nil)
	if err != nil {
		if isRunCancelled(err) || o.isCancelled() {
			o.emit(events.New("cancelled", "", map[string]any{"agent": "orchestrator"}))
			return "", llm.RunCancelled{}
		}
		return "", err
	}
	o.Messages = o.messagesFor("orchestrator", o.Messages)
	o.emit(events.New("done", summary, map[string]any{"agent": "orchestrator"}))
	return summary, nil
}

// messagesFor is a hook kept for symmetry: messages mutations are shared via the slice pointer.
func (o *Orchestrator) messagesFor(_ string, msgs []llm.ChatMessage) []llm.ChatMessage { return msgs }

func isRunCancelled(err error) bool {
	if err == nil {
		return false
	}
	return llm.IsCancelled(err) || err == context.Canceled
}

func (o *Orchestrator) delegateTool(ctx *tools.ToolContext, args map[string]any) (tools.ToolResult, error) {
	agentName := ""
	if v, ok := args["agent"]; ok && v != nil {
		agentName = fmt.Sprint(v)
	}
	task := ""
	if v, ok := args["task"]; ok && v != nil {
		task = fmt.Sprint(v)
	}
	text, err := o.delegate(agentName, task)
	if err != nil {
		return tools.ToolResult{}, err
	}
	return tools.ToolResult{Content: text, OK: true, Summary: agentName + " subagent finished"}, nil
}

func (o *Orchestrator) delegate(agentName, task string) (string, error) {
	kind := strings.ToLower(strings.TrimSpace(agentName))
	if _, ok := prompts.SubagentPrompts[kind]; !ok {
		return fmt.Sprintf("Unknown specialist '%s'. Choose one of: %s", agentName, strings.Join(prompts.SubagentOrder, ", ")), nil
	}
	if o.isCancelled() {
		return "", llm.RunCancelled{}
	}
	o.toolCtx.Depth = 1
	o.emit(events.New("status", "", map[string]any{"state": "subagent", "agent": kind, "detail": firstRunes(task, 160)}))

	baseCtx := o.toolCtx
	subToolCtx := &tools.ToolContext{
		Config:    baseCtx.Config,
		Scope:     baseCtx.Scope,
		SessionID: baseCtx.SessionID,
		Workspace: baseCtx.Workspace,
		Store:     baseCtx.Store,
		Ctx:       o.context(),
		Depth:     1,
		Delegate:  nil,
	}
	// Events from the subagent carry the specialist name unless already set.
	subToolCtx.Emit = func(event events.Event) {
		data := map[string]any{}
		for k, v := range event.Data {
			data[k] = v
		}
		if _, exists := data["agent"]; !exists {
			data["agent"] = kind
		}
		o.emit(events.New(event.Kind, event.Text, data))
	}
	registry := o.Registry.Subset(prompts.SubagentTools[kind])
	system := prompts.SubagentPrompts[kind] + BuildRuntimeContext(subToolCtx, o.SessionID) +
		fmt.Sprintf("\nYou are the '%s' specialist. Complete the delegated task below and call `finish` with your final summary.\n", kind)
	messages := []llm.ChatMessage{
		{Role: "system", Content: system},
		{Role: "user", Content: task},
	}
	summary, err := o.runLoop(kind, system, messages, registry, o.Config.SubagentMaxSteps, kind, true, nil)
	o.toolCtx.Depth = 0
	if err != nil {
		return "", err
	}
	o.emit(events.New("status", "", map[string]any{"state": "running", "detail": kind + " subagent done"}))
	return summary, nil
}

func firstRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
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
	case int64:
		return x != 0
	case float64:
		return x != 0
	case map[string]any:
		return len(x) > 0
	}
	return true
}

// runLoop drives a single agent's tool-calling loop. The messages slice is mutated in
// place as new assistant/tool messages are appended by this loop.
func (o *Orchestrator) runLoop(role, systemPrompt string, messages []llm.ChatMessage, registry *tools.Registry, maxSteps int, persistAgent string, systemAlreadyInMessages bool, _ any) (string, error) {
	schemas := registry.Schemas(nil)
	// requestMessages rebuilds the wire request from the latest conversation state.
	requestMessages := func() []llm.ChatMessage {
		if systemAlreadyInMessages {
			return messages
		}
		out := make([]llm.ChatMessage, 0, len(messages)+1)
		out = append(out, llm.ChatMessage{Role: "system", Content: systemPrompt})
		out = append(out, messages...)
		return out
	}

	lastText := ""
	ctx := o.context()
	onText := func(chunk string) {
		o.emit(events.New("text", chunk, map[string]any{"agent": role, "delta": true}))
	}

	for step := 0; step < maxSteps; step++ {
		if o.isCancelled() {
			return "", llm.RunCancelled{}
		}
		o.mu.Lock()
		o.Stats.Steps++
		o.mu.Unlock()
		o.emit(events.New("status", "", map[string]any{"state": "running", "agent": role, "step": step + 1, "max_steps": maxSteps}))

		resp, err := o.Client.Chat(ctx, requestMessages(), schemas, onText)
		if err != nil {
			if o.isCancelled() || isRunCancelled(err) {
				return "", llm.RunCancelled{}
			}
			return "", err
		}
		if o.isCancelled() {
			return "", llm.RunCancelled{}
		}
		if resp == nil {
			resp = &llm.Response{}
		}
		if len(resp.Usage) > 0 {
			o.mu.Lock()
			o.Stats.AddUsage(resp.Usage)
			o.mu.Unlock()
			data := map[string]any{"agent": role}
			for k, v := range resp.Usage {
				data[k] = v
			}
			o.emit(events.New("usage", "", data))
		}
		if resp.Content != "" {
			lastText = resp.Content
			o.emit(events.New("text", resp.Content, map[string]any{"agent": role, "final": true, "delta": false}))
		} else if len(resp.ToolCalls) == 0 {
			o.emit(events.New("text", "", map[string]any{"agent": role, "final": true, "delta": false}))
		}

		calls := resp.ToolCalls
		if len(calls) == 0 {
			assistant := llm.ChatMessage{Role: "assistant", Content: resp.Content}
			messages = append(messages, assistant)
			o.storeMessagesBack(role, messages, systemAlreadyInMessages)
			o.persistMessage(assistant, persistAgent)
			text := strings.TrimSpace(resp.Content)
			if text == "" {
				text = strings.TrimSpace(lastText)
			}
			if text == "" {
				text = "(no response)"
			}
			return text, nil
		}

		assistant := llm.ChatMessage{
			Role:      "assistant",
			Content:   resp.Content,
			ToolCalls: assistantWireToolCalls(calls),
		}
		messages = append(messages, assistant)
		o.storeMessagesBack(role, messages, systemAlreadyInMessages)
		o.persistMessage(assistant, persistAgent)

		for _, call := range calls {
			if o.isCancelled() {
				return "", llm.RunCancelled{}
			}
			o.mu.Lock()
			o.Stats.ToolCalls++
			o.mu.Unlock()
			o.emit(events.New("tool_call", call.Name, map[string]any{
				"agent": role, "call_id": call.ID, "name": call.Name, "args": call.Arguments,
			}))
			started := time.Now()
			var result tools.ToolResult
			if call.ParseError != "" {
				result = tools.ToolResult{
					OK:      false,
					Content: fmt.Sprintf("Invalid arguments for %s: %s. Send valid JSON that matches the tool schema.", call.Name, call.ParseError),
					Summary: "invalid arguments",
				}
			} else {
				res, err := o.executeWithCancel(registry, call)
				if err != nil {
					return "", err
				}
				result = res
			}
			elapsed := time.Since(started).Seconds()
			o.emit(events.New("tool_result", result.Summary, map[string]any{
				"agent": role, "call_id": call.ID, "name": call.Name,
				"ok": result.OK, "summary": result.Summary, "elapsed": round2(elapsed),
			}))
			toolMessage := llm.ChatMessage{Role: "tool", Content: result.Content, ToolCallID: call.ID, Name: call.Name}
			messages = append(messages, toolMessage)
			o.storeMessagesBack(role, messages, systemAlreadyInMessages)
			o.persistMessage(toolMessage, persistAgent)
			if call.Name == "finish" && truthy(result.Data["finish"]) {
				summary := ""
				if s, ok := result.Data["summary"]; ok && s != nil {
					summary = fmt.Sprint(s)
				}
				if summary == "" {
					summary = "Completed."
				}
				return summary, nil
			}
		}
	}

	// Step budget exhausted: ask the model for a wrap-up without tools.
	budgetMsg := fmt.Sprintf("You have reached the step budget (%d steps). Do not call more tools. Write a concise summary of what was done, what was found (with finding ids), and what remains.", maxSteps)
	wrapMessages := append([]llm.ChatMessage{}, requestMessages()...)
	wrapMessages = append(wrapMessages, llm.ChatMessage{Role: "user", Content: budgetMsg})
	text := ""
	final, err := o.Client.Chat(ctx, wrapMessages, nil, onText)
	if err != nil {
		if o.isCancelled() || isRunCancelled(err) {
			return "", llm.RunCancelled{}
		}
		text = strings.TrimSpace(lastText)
	} else if final != nil {
		text = strings.TrimSpace(final.Content)
	}
	if text == "" {
		text = strings.TrimSpace(lastText)
	}
	if text == "" {
		text = fmt.Sprintf("Stopped after reaching the step budget (%d steps).", maxSteps)
	}
	assistant := llm.ChatMessage{Role: "assistant", Content: text}
	messages = append(messages, assistant)
	o.storeMessagesBack(role, messages, systemAlreadyInMessages)
	o.persistMessage(assistant, persistAgent)
	o.emit(events.New("text", text, map[string]any{"agent": role, "final": true, "delta": false}))
	o.emit(events.New("error", fmt.Sprintf("Step budget reached (%d)", maxSteps), map[string]any{"agent": role}))
	return text, nil
}

// storeMessagesBack keeps the orchestrator history in sync when a subagent slice is local.
func (o *Orchestrator) storeMessagesBack(role string, messages []llm.ChatMessage, local bool) {
	if local || role != "orchestrator" {
		return
	}
	o.Messages = messages
}

func round2(v float64) float64 {
	return float64(int64(v*100+0.5)) / 100
}

func (o *Orchestrator) executeWithCancel(registry *tools.Registry, call llm.ToolCall) (tools.ToolResult, error) {
	type outcome struct {
		res tools.ToolResult
	}
	done := make(chan outcome, 1)
	toolCtx := o.toolCtx
	// Snapshot the context so the goroutine sees the active run context.
	execCtx := *toolCtx
	execCtx.Ctx = o.context()
	go func() {
		done <- outcome{res: registry.Execute(call.Name, call.Arguments, &execCtx)}
	}()
	runCtx := o.context()
	select {
	case out := <-done:
		return out.res, nil
	case <-runCtx.Done():
		select {
		case out := <-done:
			return out.res, nil
		default:
			return tools.ToolResult{}, llm.RunCancelled{}
		}
	}
}

// Close releases the underlying client.
func (o *Orchestrator) Close() error {
	if o.Client != nil {
		return o.Client.Close()
	}
	return nil
}
