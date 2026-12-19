// Package config handles configuration loading, provider presets and persistence.
package config

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Provider describes an OpenAI-compatible provider preset.
type Provider struct {
	Label   string
	BaseURL string
	Model   string
	EnvKey  string
}

// Providers lists the built-in provider presets in display order.
var Providers = map[string]Provider{
	"ollama":     {"Ollama (local, free)", "http://localhost:11434/v1", "qwen3-coder", ""},
	"lmstudio":   {"LM Studio (local, free)", "http://localhost:1234/v1", "local-model", ""},
	"openai":     {"OpenAI", "https://api.openai.com/v1", "gpt-4.1-mini", "OPENAI_API_KEY"},
	"openrouter": {"OpenRouter", "https://openrouter.ai/api/v1", "openrouter/auto", "OPENROUTER_API_KEY"},
	"deepseek":   {"DeepSeek", "https://api.deepseek.com/v1", "deepseek-chat", "DEEPSEEK_API_KEY"},
	"groq":       {"Groq", "https://api.groq.com/openai/v1", "llama-3.3-70b-versatile", "GROQ_API_KEY"},
	"together":   {"Together AI", "https://api.together.xyz/v1", "Qwen/Qwen2.5-Coder-32B-Instruct", "TOGETHER_API_KEY"},
	"custom":     {"Custom OpenAI-compatible endpoint", "", "model", ""},
}

// ProviderOrder is the stable display order for provider choices.
var ProviderOrder = []string{"ollama", "lmstudio", "openai", "openrouter", "deepseek", "groq", "together", "custom"}

// Config holds all runtime settings.
type Config struct {
	Provider         string  `json:"provider"`
	BaseURL          string  `json:"base_url"`
	APIKey           string  `json:"api_key"`
	Model            string  `json:"model"`
	Temperature      float64 `json:"temperature"`
	MaxTokens        int     `json:"max_tokens"`
	Stream           bool    `json:"stream"`
	MaxSteps         int     `json:"max_steps"`
	SubagentMaxSteps int     `json:"subagent_max_steps"`
	RequestTimeout   float64 `json:"request_timeout"`
	MaxToolOutput    int     `json:"max_tool_output"`
	Home             string  `json:"home"`
	Workspace        string  `json:"workspace"`
}

// Default returns a Config with default values.
func Default() *Config {
	return &Config{
		Provider:         "ollama",
		BaseURL:          Providers["ollama"].BaseURL,
		APIKey:           "",
		Model:            Providers["ollama"].Model,
		Temperature:      0.2,
		MaxTokens:        4096,
		Stream:           true,
		MaxSteps:         25,
		SubagentMaxSteps: 12,
		RequestTimeout:   180.0,
		MaxToolOutput:    12000,
		Home:             filepath.Join(userHome(), ".redalert"),
	}
}

func userHome() string {
	if h, err := os.UserHomeDir(); err == nil && h != "" {
		return h
	}
	return "."
}

func (c *Config) ConfigPath() string { return filepath.Join(c.Home, "config.toml") }
func (c *Config) DBPath() string     { return filepath.Join(c.Home, "redalert.db") }
func (c *Config) ReportsDir() string { return filepath.Join(c.Home, "reports") }
func (c *Config) WorkspaceDir() string {
	if c.Workspace != "" {
		return c.Workspace
	}
	return filepath.Join(c.Home, "workspace")
}

// IsLocal reports whether the provider is a local endpoint that needs no API key.
func (c *Config) IsLocal() bool {
	if c.Provider == "ollama" || c.Provider == "lmstudio" {
		return true
	}
	for _, h := range []string{"localhost", "127.0.0.1", "0.0.0.0", "[::1]"} {
		if strings.Contains(c.BaseURL, h) {
			return true
		}
	}
	return false
}

// NeedsSetup reports whether a model or base URL is missing.
func (c *Config) NeedsSetup() bool {
	return c.Model == "" || c.BaseURL == ""
}

// maskedKey hides most of the API key for display.
func maskedKey(raw string) string {
	r := []rune(raw)
	if len(r) > 10 {
		return string(r[:4]) + "…" + string(r[len(r)-4:])
	}
	return strings.Repeat("•", len(r))
}

// Masked returns a copy of the config safe for display.
func (c *Config) Masked() map[string]any {
	return map[string]any{
		"provider":           c.Provider,
		"base_url":           c.BaseURL,
		"api_key":            maskedKey(c.APIKey),
		"model":              c.Model,
		"temperature":        c.Temperature,
		"max_tokens":         c.MaxTokens,
		"stream":             c.Stream,
		"max_steps":          c.MaxSteps,
		"subagent_max_steps": c.SubagentMaxSteps,
		"request_timeout":    c.RequestTimeout,
		"max_tool_output":    c.MaxToolOutput,
		"home":               c.Home,
		"workspace":          nil,
	}
}

// ApplyProvider switches to a provider preset, optionally overriding the model.
func (c *Config) ApplyProvider(provider, model string) {
	preset, ok := Providers[provider]
	if !ok {
		provider = "custom"
		preset = Providers["custom"]
	}
	c.Provider = provider
	c.BaseURL = preset.BaseURL
	if model != "" {
		c.Model = model
	} else {
		c.Model = preset.Model
	}
	if preset.EnvKey != "" && os.Getenv(preset.EnvKey) != "" {
		c.APIKey = os.Getenv(preset.EnvKey)
	} else if !c.IsLocal() {
		c.APIKey = ""
	}
}

func tomlEscape(value string) string {
	value = strings.ReplaceAll(value, "\\", "\\\\")
	value = strings.ReplaceAll(value, "\"", "\\\"")
	return value
}

// Save writes config.toml in the home directory.
func (c *Config) Save() (string, error) {
	if err := os.MkdirAll(c.Home, 0o755); err != nil {
		return "", err
	}
	lines := []string{
		fmt.Sprintf("provider = \"%s\"", tomlEscape(c.Provider)),
		fmt.Sprintf("base_url = \"%s\"", tomlEscape(c.BaseURL)),
		fmt.Sprintf("api_key = \"%s\"", tomlEscape(c.APIKey)),
		fmt.Sprintf("model = \"%s\"", tomlEscape(c.Model)),
		fmt.Sprintf("temperature = %s", strconv.FormatFloat(c.Temperature, 'g', -1, 64)),
		fmt.Sprintf("max_tokens = %d", c.MaxTokens),
		fmt.Sprintf("stream = %t", c.Stream),
		fmt.Sprintf("max_steps = %d", c.MaxSteps),
		fmt.Sprintf("subagent_max_steps = %d", c.SubagentMaxSteps),
		fmt.Sprintf("request_timeout = %s", strconv.FormatFloat(c.RequestTimeout, 'g', -1, 64)),
		fmt.Sprintf("max_tool_output = %d", c.MaxToolOutput),
		fmt.Sprintf("home = \"%s\"", tomlEscape(c.Home)),
	}
	if c.Workspace != "" {
		lines = append(lines, fmt.Sprintf("workspace = \"%s\"", tomlEscape(c.Workspace)))
	}
	path := c.ConfigPath()
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		return "", err
	}
	return path, nil
}

func loadDotenv(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || !strings.Contains(line, "=") {
			continue
		}
		key, value, _ := strings.Cut(line, "=")
		key = strings.TrimSpace(key)
		value = strings.Trim(strings.TrimSpace(value), "\"'")
		if key == "" {
			continue
		}
		if _, exists := os.LookupEnv(key); !exists {
			_ = os.Setenv(key, value)
		}
	}
}

// parseTOML parses flat key = value lines (strings, numbers and booleans).
func parseTOML(content string) map[string]any {
	out := map[string]any{}
	sc := bufio.NewScanner(strings.NewReader(content))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if i := strings.Index(value, " #"); i >= 0 && !strings.HasPrefix(value, "\"") {
			value = strings.TrimSpace(value[:i])
		}
		switch {
		case strings.HasPrefix(value, "\""):
			if unq, err := strconv.Unquote(value); err == nil {
				out[key] = unq
			} else {
				out[key] = strings.Trim(value, "\"")
			}
		case value == "true":
			out[key] = true
		case value == "false":
			out[key] = false
		default:
			if n, err := strconv.ParseInt(value, 10, 64); err == nil {
				out[key] = float64(n)
			} else if f, err := strconv.ParseFloat(value, 64); err == nil {
				out[key] = f
			} else {
				out[key] = value
			}
		}
	}
	return out
}

func asString(v any) (string, bool) { s, ok := v.(string); return s, ok }
func asFloat(v any) (float64, bool) { f, ok := v.(float64); return f, ok }
func asBool(v any) (bool, bool)     { b, ok := v.(bool); return b, ok }

func parseBoolValue(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// LoadConfig loads ~/.redalert/config.toml and applies environment overrides.
func LoadConfig(home string) *Config {
	if cwd, err := os.Getwd(); err == nil {
		loadDotenv(filepath.Join(cwd, ".env"))
	}
	effective := home
	if effective == "" {
		effective = os.Getenv("REDALERT_HOME")
	}
	if effective == "" {
		effective = filepath.Join(userHome(), ".redalert")
	}
	effective = expandHome(effective)
	loadDotenv(filepath.Join(effective, ".env"))

	cfg := Default()
	cfg.Home = effective
	raw := map[string]any{}
	if data, err := os.ReadFile(filepath.Join(effective, "config.toml")); err == nil {
		raw = parseTOML(string(data))
	}
	apply := func(key string, set func(any)) {
		if v, ok := raw[key]; ok && v != nil {
			set(v)
		}
	}
	apply("provider", func(v any) {
		if s, ok := asString(v); ok {
			cfg.Provider = s
		}
	})
	apply("base_url", func(v any) {
		if s, ok := asString(v); ok {
			cfg.BaseURL = s
		}
	})
	apply("api_key", func(v any) {
		if s, ok := asString(v); ok {
			cfg.APIKey = s
		}
	})
	apply("model", func(v any) {
		if s, ok := asString(v); ok {
			cfg.Model = s
		}
	})
	apply("temperature", func(v any) {
		if f, ok := asFloat(v); ok {
			cfg.Temperature = f
		}
	})
	apply("max_tokens", func(v any) {
		if f, ok := asFloat(v); ok {
			cfg.MaxTokens = int(f)
		}
	})
	apply("stream", func(v any) {
		if b, ok := asBool(v); ok {
			cfg.Stream = b
		}
	})
	apply("max_steps", func(v any) {
		if f, ok := asFloat(v); ok {
			cfg.MaxSteps = int(f)
		}
	})
	apply("subagent_max_steps", func(v any) {
		if f, ok := asFloat(v); ok {
			cfg.SubagentMaxSteps = int(f)
		}
	})
	apply("request_timeout", func(v any) {
		if f, ok := asFloat(v); ok {
			cfg.RequestTimeout = f
		}
	})
	apply("max_tool_output", func(v any) {
		if f, ok := asFloat(v); ok {
			cfg.MaxToolOutput = int(f)
		}
	})
	if s, ok := raw["workspace"].(string); ok && s != "" {
		cfg.Workspace = expandHome(s)
	}
	cfg.Home = effective

	// Environment variables win over the config file.
	type envSpec struct {
		name string
		set  func(string)
	}
	envs := []envSpec{
		{"REDALERT_PROVIDER", func(v string) { cfg.Provider = v }},
		{"REDALERT_BASE_URL", func(v string) { cfg.BaseURL = v }},
		{"REDALERT_API_KEY", func(v string) { cfg.APIKey = v }},
		{"REDALERT_MODEL", func(v string) { cfg.Model = v }},
		{"REDALERT_TEMPERATURE", func(v string) {
			if f, err := strconv.ParseFloat(v, 64); err == nil {
				cfg.Temperature = f
			}
		}},
		{"REDALERT_MAX_TOKENS", func(v string) {
			if n, err := strconv.Atoi(v); err == nil {
				cfg.MaxTokens = n
			}
		}},
		{"REDALERT_MAX_STEPS", func(v string) {
			if n, err := strconv.Atoi(v); err == nil {
				cfg.MaxSteps = n
			}
		}},
		{"REDALERT_SUBAGENT_MAX_STEPS", func(v string) {
			if n, err := strconv.Atoi(v); err == nil {
				cfg.SubagentMaxSteps = n
			}
		}},
		{"REDALERT_TIMEOUT", func(v string) {
			if f, err := strconv.ParseFloat(v, 64); err == nil {
				cfg.RequestTimeout = f
			}
		}},
		{"REDALERT_STREAM", func(v string) { cfg.Stream = parseBoolValue(v) }},
		{"REDALERT_WORKSPACE", func(v string) { cfg.Workspace = expandHome(v) }},
	}
	for _, e := range envs {
		if v := os.Getenv(e.name); v != "" {
			e.set(v)
		}
	}
	if cfg.APIKey == "" {
		if preset, ok := Providers[cfg.Provider]; ok && preset.EnvKey != "" {
			if v := os.Getenv(preset.EnvKey); v != "" {
				cfg.APIKey = v
			}
		}
	}
	if cfg.BaseURL == "" {
		if preset, ok := Providers[cfg.Provider]; ok {
			cfg.BaseURL = preset.BaseURL
		}
	}
	return cfg
}

func expandHome(p string) string {
	if p == "~" {
		return userHome()
	}
	if strings.HasPrefix(p, "~/") || strings.HasPrefix(p, "~\\") {
		return filepath.Join(userHome(), p[2:])
	}
	return p
}

// SetField converts and assigns a --set KEY=VALUE pair.
func (c *Config) SetField(key, value string) error {
	setFloat := func(dst *float64) error {
		f, err := strconv.ParseFloat(value, 64)
		if err != nil {
			return err
		}
		*dst = f
		return nil
	}
	setInt := func(dst *int) error {
		n, err := strconv.Atoi(value)
		if err != nil {
			return err
		}
		*dst = n
		return nil
	}
	switch key {
	case "provider":
		c.Provider = value
	case "base_url":
		c.BaseURL = value
	case "api_key":
		c.APIKey = value
	case "model":
		c.Model = value
	case "temperature":
		return setFloat(&c.Temperature)
	case "max_tokens":
		return setInt(&c.MaxTokens)
	case "stream":
		c.Stream = parseBoolValue(value)
	case "max_steps":
		return setInt(&c.MaxSteps)
	case "subagent_max_steps":
		return setInt(&c.SubagentMaxSteps)
	case "request_timeout":
		return setFloat(&c.RequestTimeout)
	case "max_tool_output":
		return setInt(&c.MaxToolOutput)
	case "home":
		c.Home = expandHome(value)
	case "workspace":
		c.Workspace = expandHome(value)
	default:
		return fmt.Errorf("unknown config field %q", key)
	}
	return nil
}
