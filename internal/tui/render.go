package tui

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

const (
	colRed      = "#ff4d4d"
	colPink     = "#ff6b6b"
	colDim      = "#8b93a1"
	colMuted    = "#9aa4b2"
	colText     = "#d6d9de"
	colBright   = "#e6e8eb"
	colGreen    = "#7ee787"
	colYellow   = "#ffcc66"
	colOrange   = "#ffb454"
	colBlue     = "#6cb6ff"
	colPurple   = "#d2a8ff"
	colError    = "#ff7b72"
	colPanelBg  = "#0d1015"
	colHeaderBg = "#11141a"
	colDialogBg = "#141922"
	colBorder   = "#2a2f3a"
	colFocus    = "#e5484d"
	colFieldBg  = "#0b0d10"
	colSelectBg = "#263042"
	colInputBg  = "#1b2230"
)

func fg(color string) lipgloss.Style {
	return lipgloss.NewStyle().Foreground(lipgloss.Color(color))
}

func boldFg(color string) lipgloss.Style {
	return lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(color))
}

func italicFg(color string) lipgloss.Style {
	return lipgloss.NewStyle().Italic(true).Foreground(lipgloss.Color(color))
}

func dim() lipgloss.Style {
	return lipgloss.NewStyle().Foreground(lipgloss.Color(colDim))
}

// sevStyleFor mirrors Python's SEV_STYLE.get(sev, fallback) lookups.
func sevStyleFor(sev, fallback string) lipgloss.Style {
	switch sev {
	case "critical":
		return lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#ff4d4d"))
	case "high":
		return lipgloss.NewStyle().Foreground(lipgloss.Color("#ff7b72"))
	case "medium":
		return lipgloss.NewStyle().Foreground(lipgloss.Color("#ffcc66"))
	case "low":
		return lipgloss.NewStyle().Foreground(lipgloss.Color("#6cb6ff"))
	case "info":
		return lipgloss.NewStyle().Foreground(lipgloss.Color("#8b93a1"))
	}
	if fallback == "bold" {
		return lipgloss.NewStyle().Bold(true)
	}
	return lipgloss.NewStyle().Foreground(lipgloss.Color("#ffffff"))
}

func agentColor(agent string) string {
	switch agent {
	case "recon":
		return "#6cb6ff"
	case "web":
		return "#d2a8ff"
	case "exploit":
		return "#ff9e64"
	case "patch":
		return "#7ee787"
	case "analyst":
		return "#f0c674"
	}
	return "#d2a8ff"
}

func clampInt(v, lo, hi int) int {
	if hi < lo {
		hi = lo
	}
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func cutRunes(s string, n int) string {
	if n <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}

// clipANSI truncates a styled string to a display width, adding an ellipsis.
func clipANSI(s string, w int) string {
	if w <= 0 {
		return ""
	}
	if ansi.StringWidth(s) <= w {
		return s
	}
	return ansi.Truncate(s, w, "…")
}

// clipPlain truncates plain text to at most w runes, adding an ellipsis.
func clipPlain(s string, w int) string {
	if w <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= w {
		return s
	}
	if w == 1 {
		return "…"
	}
	return string(r[:w-1]) + "…"
}

// padRight pads plain text on the right to w display cells.
func padRight(s string, w int) string {
	width := ansi.StringWidth(s)
	if width >= w {
		return s
	}
	return s + strings.Repeat(" ", w-width)
}

func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	lines := strings.Split(s, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}

// wrapBlock word-wraps every line of a (possibly styled) block to w cells.
func wrapBlock(s string, w int) string {
	if w < 1 {
		w = 1
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	lines := strings.Split(s, "\n")
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		if line == "" {
			out = append(out, "")
			continue
		}
		out = append(out, ansi.Wrap(line, w, ""))
	}
	return strings.Join(out, "\n")
}

// padLines ensures a block has exactly n lines.
func padLines(s string, n int) string {
	if n < 1 {
		n = 1
	}
	lines := strings.Split(s, "\n")
	if len(lines) >= n {
		return strings.Join(lines[:n], "\n")
	}
	for len(lines) < n {
		lines = append(lines, "")
	}
	return strings.Join(lines, "\n")
}

func commaInt(n int) string {
	neg := n < 0
	if neg {
		n = -n
	}
	s := strconv.Itoa(n)
	var b strings.Builder
	for i, r := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(r)
	}
	if neg {
		return "-" + b.String()
	}
	return b.String()
}

func strVal(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case []byte:
		return string(x)
	case bool:
		if x {
			return "true"
		}
		return "false"
	case float64:
		return strconv.FormatFloat(x, 'g', -1, 64)
	case float32:
		return strconv.FormatFloat(float64(x), 'g', -1, 32)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case json.Number:
		return x.String()
	default:
		return fmt.Sprint(x)
	}
}

func boolVal(v any) bool {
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
	}
	return true
}

func intVal(v any) int {
	switch x := v.(type) {
	case int:
		return x
	case int64:
		return int(x)
	case float64:
		return int(x)
	case json.Number:
		if n, err := x.Int64(); err == nil {
			return int(n)
		}
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(x)); err == nil {
			return n
		}
	}
	return 0
}

func asMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func pyReprStr(s string) string {
	if !strings.Contains(s, "'") {
		return "'" + s + "'"
	}
	if !strings.Contains(s, "\"") {
		return "\"" + s + "\""
	}
	s = strings.ReplaceAll(s, "\\", "\\\\")
	s = strings.ReplaceAll(s, "'", "\\'")
	return "'" + s + "'"
}

// formatTUIArgs renders tool arguments like the Python TUI: key='value', ... .
func formatTUIArgs(args map[string]any) string {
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
		parts = append(parts, k+"="+pyReprStr(cutRunes(strVal(args[k]), 90)))
	}
	return strings.Join(parts, ", ")
}

func pyMapRepr(m map[string]int) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, pyReprStr(k)+": "+strconv.Itoa(m[k]))
	}
	return "{" + strings.Join(parts, ", ") + "}"
}

func expandUserPath(p string) string {
	if p == "~" {
		if h, err := os.UserHomeDir(); err == nil {
			return h
		}
		return p
	}
	if strings.HasPrefix(p, "~/") || strings.HasPrefix(p, "~\\") {
		if h, err := os.UserHomeDir(); err == nil {
			return filepath.Join(h, p[2:])
		}
	}
	return p
}

func runeLen(s string) int { return utf8.RuneCountInString(s) }
