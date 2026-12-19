// Package llm implements an OpenAI-compatible chat client with streaming, tool calling and cancellation.
package llm

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/redalert/redalert/internal/config"
)

// LLMError is a request to the language model that failed.
type LLMError struct{ Msg string }

func (e *LLMError) Error() string { return e.Msg }

// RunCancelled is raised when the user cancels a running agent turn.
type RunCancelled struct{}

func (RunCancelled) Error() string { return "run cancelled" }

// IsCancelled reports whether err is a cancellation.
func IsCancelled(err error) bool {
	var rc RunCancelled
	return errors.As(err, &rc)
}

func errCancelled() error { return RunCancelled{} }

// ToolCall is a tool invocation requested by the model.
type ToolCall struct {
	ID           string
	Name         string
	Arguments    map[string]any
	RawArguments string
	ParseError   string
}

// ChatMessage is one message in the conversation.
type ChatMessage struct {
	Role       string
	Content    string
	ToolCalls  []map[string]any
	ToolCallID string
	Name       string
}

func textOf(content any) string {
	switch v := content.(type) {
	case nil:
		return ""
	case string:
		return v
	case []any:
		var b strings.Builder
		for _, item := range v {
			switch it := item.(type) {
			case string:
				b.WriteString(it)
			case map[string]any:
				t, _ := it["type"].(string)
				if t == "text" || t == "output_text" {
					if txt, ok := it["text"]; ok && txt != nil {
						b.WriteString(fmt.Sprint(txt))
					}
				}
			}
		}
		return b.String()
	default:
		return fmt.Sprint(v)
	}
}

// ToWire converts a message to the provider wire format.
func (m ChatMessage) ToWire() map[string]any {
	msg := map[string]any{"role": m.Role, "content": m.Content}
	if len(m.ToolCalls) > 0 {
		msg["tool_calls"] = m.ToolCalls
		if m.Content == "" {
			msg["content"] = nil
		}
	}
	if m.ToolCallID != "" {
		msg["tool_call_id"] = m.ToolCallID
	}
	if m.Name != "" {
		msg["name"] = m.Name
	}
	return msg
}

// Response is a complete model response.
type Response struct {
	Content      string
	ToolCalls    []ToolCall
	FinishReason string
	Usage        map[string]int
}

func pyTypeName(v any) string {
	switch x := v.(type) {
	case nil:
		return "NoneType"
	case bool:
		return "bool"
	case string:
		return "str"
	case float64:
		if math.Trunc(x) == x && !math.IsInf(x, 0) {
			return "int"
		}
		return "float"
	case []any:
		return "list"
	case map[string]any:
		return "dict"
	default:
		return fmt.Sprintf("%T", v)
	}
}

// LoadsArguments parses JSON tool arguments.
func LoadsArguments(raw string) (map[string]any, string) {
	text := strings.TrimSpace(raw)
	if text == "" {
		return map[string]any{}, ""
	}
	var value any
	if err := json.Unmarshal([]byte(text), &value); err != nil {
		return map[string]any{}, "arguments are not valid JSON: " + err.Error()
	}
	if value == nil {
		return map[string]any{}, ""
	}
	obj, ok := value.(map[string]any)
	if !ok {
		return map[string]any{}, "arguments must be a JSON object, got " + pyTypeName(value)
	}
	return obj, ""
}

func jsonDumps(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	return string(b)
}

func parseToolCalls(rawCalls []map[string]any, stream bool) []ToolCall {
	calls := make([]ToolCall, 0, len(rawCalls))
	for idx, raw := range rawCalls {
		var fn map[string]any
		if f, ok := raw["function"].(map[string]any); ok {
			fn = f
		}
		name, _ := fn["name"].(string)
		if name == "" {
			name, _ = raw["name"].(string)
		}
		rawArgs := fn["arguments"]
		var rawStr string
		var args map[string]any
		var errStr string
		if obj, ok := rawArgs.(map[string]any); ok {
			rawStr = jsonDumps(obj)
			args = obj
		} else if rawArgs != nil {
			rawStr = fmt.Sprint(rawArgs)
			if s, ok := rawArgs.(string); ok {
				rawStr = s
			} else {
				rawStr = jsonDumps(rawArgs)
			}
			args, errStr = LoadsArguments(rawStr)
		} else {
			args = map[string]any{}
		}
		id, _ := raw["id"].(string)
		if id == "" {
			nameOr := name
			if nameOr == "" {
				nameOr = "tool"
			}
			if stream {
				id = fmt.Sprintf("call_%d", idx)
			} else {
				id = fmt.Sprintf("call_%d_%s", idx, nameOr)
			}
		}
		if args == nil {
			args = map[string]any{}
		}
		calls = append(calls, ToolCall{
			ID:           id,
			Name:         name,
			Arguments:    args,
			RawArguments: rawStr,
			ParseError:   errStr,
		})
	}
	return calls
}

var (
	fenceRe = regexp.MustCompile("(?s)```(?:json|tool|tool_call)?\\s*\\n?(\\{.*?\\})\\s*```")
	tagRe   = regexp.MustCompile("(?s)<(?:tool_call|tool)>\\s*(\\{.*?\\})\\s*</(?:tool_call|tool)>")
)

// ParseFallbackToolCalls recovers tool calls embedded as JSON in plain text.
func ParseFallbackToolCalls(content string) (string, []ToolCall) {
	if content == "" || !(strings.Contains(content, "```") || strings.Contains(content, "<tool_call") || strings.Contains(content, "<tool>")) {
		return content, nil
	}
	calls := []ToolCall{}
	spans := [][2]int{}
	for _, pattern := range []*regexp.Regexp{fenceRe, tagRe} {
		matches := pattern.FindAllStringSubmatchIndex(content, -1)
		for _, m := range matches {
			raw := content[m[2]:m[3]]
			var parsed any
			if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
				continue
			}
			obj, ok := parsed.(map[string]any)
			if !ok {
				continue
			}
			name := ""
			for _, key := range []string{"tool", "name", "function"} {
				if v, ok := obj[key]; ok {
					if s, ok := v.(string); ok && s != "" {
						name = s
						break
					}
				}
			}
			var rawArgs any
			hasArgs := false
			for _, key := range []string{"args", "arguments", "parameters"} {
				if v, ok := obj[key]; ok {
					rawArgs = v
					hasArgs = true
					break
				}
			}
			if !hasArgs {
				rawArgs = map[string]any{}
			}
			var args map[string]any
			var errStr string
			switch a := rawArgs.(type) {
			case string:
				args, errStr = LoadsArguments(a)
			case map[string]any:
				args = a
			default:
				args, errStr = map[string]any{}, "arguments must be a JSON object"
			}
			if name == "" {
				continue
			}
			if args == nil {
				args = map[string]any{}
			}
			calls = append(calls, ToolCall{
				ID:           fmt.Sprintf("call_fb_%d", len(calls)),
				Name:         name,
				Arguments:    args,
				RawArguments: jsonDumps(args),
				ParseError:   errStr,
			})
			spans = append(spans, [2]int{m[0], m[1]})
		}
	}
	if len(calls) == 0 {
		return content, nil
	}
	cleaned := content
	sort.SliceStable(spans, func(i, j int) bool { return spans[i][0] > spans[j][0] })
	for _, sp := range spans {
		if sp[0] >= 0 && sp[1] <= len(cleaned) && sp[0] <= sp[1] {
			cleaned = cleaned[:sp[0]] + cleaned[sp[1]:]
		} else {
			// spans refer to the original string; remove by searching
			cleaned = strings.Replace(cleaned, content[sp[0]:sp[1]], "", 1)
		}
	}
	return strings.TrimSpace(cleaned), calls
}

// Client is an OpenAI-compatible LLM client.
type Client struct {
	Config  *config.Config
	headers map[string]string
	http    *http.Client
	stream  *http.Client
}

// New creates a Client for the given configuration.
func New(cfg *config.Config) *Client {
	headers := map[string]string{
		"Content-Type": "application/json",
		"Accept":       "application/json",
	}
	if cfg.APIKey != "" {
		headers["Authorization"] = "Bearer " + cfg.APIKey
	}
	if cfg.Provider == "openrouter" {
		headers["HTTP-Referer"] = "https://github.com/redalert"
		headers["X-Title"] = "RedAlert"
	}
	dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           dialer.DialContext,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: time.Duration(cfg.RequestTimeout * float64(time.Second)),
	}
	return &Client{
		Config:  cfg,
		headers: headers,
		http:    &http.Client{Transport: tr, Timeout: time.Duration(cfg.RequestTimeout * float64(time.Second))},
		stream:  &http.Client{Transport: tr},
	}
}

// Close releases client resources.
func (c *Client) Close() error {
	c.http.CloseIdleConnections()
	c.stream.CloseIdleConnections()
	return nil
}

func (c *Client) url(path string) string {
	return strings.TrimRight(c.Config.BaseURL, "/") + path
}

func (c *Client) applyHeaders(req *http.Request) {
	for k, v := range c.headers {
		req.Header.Set(k, v)
	}
}

func (c *Client) payload(messages []ChatMessage, tools []map[string]any) map[string]any {
	wire := make([]map[string]any, 0, len(messages))
	for _, m := range messages {
		wire = append(wire, m.ToWire())
	}
	p := map[string]any{
		"model":       c.Config.Model,
		"messages":    wire,
		"temperature": c.Config.Temperature,
		"max_tokens":  c.Config.MaxTokens,
		"stream":      c.Config.Stream,
	}
	if len(tools) > 0 {
		p["tools"] = tools
		p["tool_choice"] = "auto"
	}
	if c.Config.Stream {
		p["stream_options"] = map[string]any{"include_usage": true}
	}
	return p
}

// FriendlyHTTPError formats an HTTP failure for the user.
func FriendlyHTTPError(status int, body, model, baseURL string) string {
	snippet := strings.ReplaceAll(strings.TrimSpace(body), "\n", " ")
	if len(snippet) > 400 {
		snippet = snippet[:400]
	}
	var hint string
	switch {
	case status == 401:
		hint = "Authentication failed — check your API key (F4 / REDALERT_API_KEY)."
	case status == 402:
		hint = "Insufficient balance/quota for this provider."
	case status == 403:
		hint = "Access denied by the provider (model may be gated)."
	case status == 404:
		hint = fmt.Sprintf("Not found — is base URL '%s' correct and is model '%s' available? For Ollama try: ollama pull <model>.", baseURL, model)
	case status == 429:
		hint = "Rate limited / quota exceeded. Wait a moment or switch models."
	case status >= 500:
		hint = "The model provider returned a server error."
	default:
		hint = "Request rejected by the provider."
	}
	return strings.TrimSpace(fmt.Sprintf("HTTP %d: %s %s", status, hint, snippet))
}

type httpStatusError struct {
	status int
	body   string
}

func (e *httpStatusError) Error() string { return fmt.Sprintf("HTTP %d", e.status) }

func retryableStatus(status int) bool {
	switch status {
	case 408, 409, 425, 429, 500, 502, 503, 504:
		return true
	}
	return false
}

func normalizeUsage(raw any) map[string]int {
	obj, ok := raw.(map[string]any)
	if !ok {
		return map[string]int{}
	}
	toInt := func(v any) int {
		switch x := v.(type) {
		case float64:
			return int(x)
		case int:
			return x
		case string:
			n, _ := strconv.Atoi(x)
			return n
		}
		return 0
	}
	prompt := toInt(obj["prompt_tokens"])
	completion := toInt(obj["completion_tokens"])
	total := toInt(obj["total_tokens"])
	if total == 0 {
		total = prompt + completion
	}
	return map[string]int{"prompt_tokens": prompt, "completion_tokens": completion, "total_tokens": total}
}

func providerErrorText(v any) string {
	if m, ok := v.(map[string]any); ok {
		if msg, ok := m["message"]; ok && msg != nil {
			return fmt.Sprint(msg)
		}
	}
	return fmt.Sprint(v)
}

// Chat sends the conversation to the model, retrying transient failures.
func (c *Client) Chat(ctx context.Context, messages []ChatMessage, tools []map[string]any, onText func(string)) (*Response, error) {
	payload := c.payload(messages, tools)
	attempts := 3
	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		if ctx.Err() != nil {
			return nil, errCancelled()
		}
		var resp *Response
		var err error
		if c.Config.Stream {
			resp, err = c.chatStream(ctx, payload, onText)
		} else {
			resp, err = c.chatOnce(ctx, payload, onText)
		}
		if err == nil {
			return resp, nil
		}
		var le *LLMError
		if errors.As(err, &le) {
			return nil, err
		}
		if IsCancelled(err) {
			return nil, err
		}
		var he *httpStatusError
		if errors.As(err, &he) {
			msg := FriendlyHTTPError(he.status, he.body, c.Config.Model, c.Config.BaseURL)
			lastErr = &LLMError{Msg: msg}
			if !retryableStatus(he.status) || attempt == attempts-1 {
				return nil, lastErr
			}
		} else if isNetworkError(err) {
			hint := fmt.Sprintf("Cannot reach %s. For local Ollama: is `ollama serve` running? Otherwise check base URL / network.", c.Config.BaseURL)
			lastErr = &LLMError{Msg: fmt.Sprintf("%s (%s)", hint, err.Error())}
			if attempt == attempts-1 {
				return nil, lastErr
			}
		} else if isJSONError(err) {
			return nil, &LLMError{Msg: "Provider returned invalid JSON: " + err.Error()}
		} else {
			return nil, err
		}
		// backoff before retry, interruptible by cancel
		delay := time.Duration(1.5*float64(time.Second)) << attempt
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, errCancelled()
		case <-timer.C:
		}
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, &LLMError{Msg: "Unknown LLM error"}
}

func isNetworkError(err error) bool {
	var ne net.Error
	if errors.As(err, &ne) {
		return true
	}
	var ue *urlError
	if errors.As(err, &ue) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "connection refused") || strings.Contains(msg, "no such host") || strings.Contains(msg, "dial tcp") || strings.Contains(msg, "EOF")
}

type urlError struct{ err error }

func (e *urlError) Error() string { return e.err.Error() }

type jsonDecodeError struct{ err error }

func (e *jsonDecodeError) Error() string { return e.err.Error() }

func isJSONError(err error) bool {
	var je *jsonDecodeError
	return errors.As(err, &je)
}

func (c *Client) chatOnce(ctx context.Context, payload map[string]any, onText func(string)) (*Response, error) {
	body, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url("/chat/completions"), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	c.applyHeaders(req)
	resp, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, errCancelled()
		}
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		if ctx.Err() != nil {
			return nil, errCancelled()
		}
		return nil, err
	}
	if resp.StatusCode >= 400 {
		return nil, &httpStatusError{status: resp.StatusCode, body: string(raw)}
	}
	var data map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	// Use standard decoding (float64) for consistency with map assertions
	if err := json.Unmarshal(raw, &data); err != nil {
		return nil, &jsonDecodeError{err: err}
	}
	if e, ok := data["error"]; ok && e != nil && e != false {
		return nil, &LLMError{Msg: "Provider error: " + providerErrorText(e)}
	}
	choices, _ := data["choices"].([]any)
	if len(choices) == 0 {
		s := string(raw)
		if len(s) > 300 {
			s = s[:300]
		}
		return nil, &LLMError{Msg: "Provider returned no choices: " + s}
	}
	choice, _ := choices[0].(map[string]any)
	message, _ := choice["message"].(map[string]any)
	content := textOf(message["content"])
	var rawCalls []map[string]any
	if tcs, ok := message["tool_calls"].([]any); ok {
		for _, item := range tcs {
			if m, ok := item.(map[string]any); ok {
				rawCalls = append(rawCalls, m)
			}
		}
	}
	toolCalls := parseToolCalls(rawCalls, false)
	if len(toolCalls) == 0 {
		content, toolCalls = ParseFallbackToolCalls(content)
	}
	if content != "" && onText != nil {
		onText(content)
	}
	finish, _ := choice["finish_reason"].(string)
	return &Response{Content: content, ToolCalls: toolCalls, FinishReason: finish, Usage: normalizeUsage(data["usage"])}, nil
}

func (c *Client) chatStream(ctx context.Context, payload map[string]any, onText func(string)) (*Response, error) {
	body, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url("/chat/completions"), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	c.applyHeaders(req)
	resp, err := c.stream.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, errCancelled()
		}
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		raw, _ := io.ReadAll(resp.Body)
		return nil, &httpStatusError{status: resp.StatusCode, body: string(raw)}
	}
	var contentParts strings.Builder
	type slot struct {
		id, name, args string
	}
	toolAcc := map[int]*slot{}
	finishReason := ""
	usage := map[string]int{}
	sawData := false
	reader := bufio.NewReaderSize(resp.Body, 64*1024)
	for {
		if ctx.Err() != nil {
			return nil, errCancelled()
		}
		line, err := reader.ReadString('\n')
		if len(line) > 0 {
			line = strings.TrimSpace(line)
			if line != "" && !strings.HasPrefix(line, ":") && !strings.HasPrefix(line, "event:") && strings.HasPrefix(line, "data:") {
				dataStr := strings.TrimSpace(line[5:])
				if dataStr == "[DONE]" {
					break
				}
				var chunk map[string]any
				if jerr := json.Unmarshal([]byte(dataStr), &chunk); jerr == nil {
					sawData = true
					if e, ok := chunk["error"]; ok && e != nil && e != false {
						return nil, &LLMError{Msg: "Provider stream error: " + providerErrorText(e)}
					}
					if u, ok := chunk["usage"]; ok && u != nil {
						if m, ok := u.(map[string]any); ok && len(m) > 0 {
							usage = normalizeUsage(u)
						}
					}
					if choices, ok := chunk["choices"].([]any); ok && len(choices) > 0 {
						choice, _ := choices[0].(map[string]any)
						delta, _ := choice["delta"].(map[string]any)
						text := textOf(delta["content"])
						if text != "" {
							contentParts.WriteString(text)
							if onText != nil {
								onText(text)
							}
						}
						if tcs, ok := delta["tool_calls"].([]any); ok {
							for _, item := range tcs {
								tc, ok := item.(map[string]any)
								if !ok {
									continue
								}
								index := 0
								if f, ok := tc["index"].(float64); ok {
									index = int(f)
								}
								s, exists := toolAcc[index]
								if !exists {
									s = &slot{}
									toolAcc[index] = s
								}
								if id, ok := tc["id"].(string); ok && id != "" {
									s.id = id
								}
								fn, _ := tc["function"].(map[string]any)
								if name, ok := fn["name"].(string); ok && name != "" {
									s.name += name
								}
								if argsDelta, ok := fn["arguments"]; ok && argsDelta != nil {
									switch a := argsDelta.(type) {
									case map[string]any:
										s.args += jsonDumps(a)
									case string:
										if a != "" {
											s.args += a
										}
									}
								}
							}
						}
						if fr, ok := choice["finish_reason"].(string); ok && fr != "" {
							finishReason = fr
						}
					}
				}
			}
		}
		if err != nil {
			if err == io.EOF {
				break
			}
			if ctx.Err() != nil {
				return nil, errCancelled()
			}
			return nil, err
		}
	}
	content := contentParts.String()
	indices := make([]int, 0, len(toolAcc))
	for idx := range toolAcc {
		indices = append(indices, idx)
	}
	sort.Ints(indices)
	rawCalls := []map[string]any{}
	for _, idx := range indices {
		s := toolAcc[idx]
		if s.name == "" {
			continue
		}
		id := s.id
		if id == "" {
			id = fmt.Sprintf("call_%d", idx)
		}
		rawCalls = append(rawCalls, map[string]any{
			"id":       id,
			"function": map[string]any{"name": s.name, "arguments": s.args},
		})
	}
	toolCalls := parseToolCalls(rawCalls, true)
	if len(toolCalls) == 0 {
		content, toolCalls = ParseFallbackToolCalls(content)
	}
	if !sawData && content == "" && len(toolCalls) == 0 {
		return nil, &LLMError{Msg: "The provider returned an empty stream. Check that the model exists and that the endpoint is OpenAI-compatible."}
	}
	return &Response{Content: content, ToolCalls: toolCalls, FinishReason: finishReason, Usage: usage}, nil
}

// Ping lists available model ids from the provider.
func (c *Client) Ping(ctx context.Context) ([]string, error) {
	reqCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, c.url("/models"), nil)
	if err != nil {
		return nil, err
	}
	c.applyHeaders(req)
	resp, err := c.stream.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, errCancelled()
		}
		return nil, &LLMError{Msg: fmt.Sprintf("Cannot reach %s. For local Ollama: is `ollama serve` running? Otherwise check base URL / network. (%s)", c.Config.BaseURL, err.Error())}
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 400 {
		return nil, &LLMError{Msg: FriendlyHTTPError(resp.StatusCode, string(raw), c.Config.Model, c.Config.BaseURL)}
	}
	var data any
	if err := json.Unmarshal(raw, &data); err != nil {
		return nil, &LLMError{Msg: "Provider returned invalid JSON: " + err.Error()}
	}
	var items []any
	if obj, ok := data.(map[string]any); ok {
		if v, ok := obj["data"]; ok {
			items, _ = v.([]any)
		} else if v, ok := obj["models"]; ok {
			items, _ = v.([]any)
		}
	}
	seen := map[string]bool{}
	models := []string{}
	for _, item := range items {
		switch it := item.(type) {
		case map[string]any:
			var name string
			for _, key := range []string{"id", "name", "model"} {
				if v, ok := it[key]; ok && v != nil {
					if s, ok := v.(string); ok && s != "" {
						name = s
						break
					}
				}
			}
			if name != "" && !seen[name] {
				seen[name] = true
				models = append(models, name)
			}
		case string:
			if it != "" && !seen[it] {
				seen[it] = true
				models = append(models, it)
			}
		}
	}
	sort.Strings(models)
	return models, nil
}
