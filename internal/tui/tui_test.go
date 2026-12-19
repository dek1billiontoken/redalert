package tui

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/redalert/redalert/internal/config"
)

func TestAppStartupAndToolsCommand(t *testing.T) {
	cfg := config.Default()
	cfg.Home = t.TempDir()
	app, err := NewApp(cfg, "")
	if err != nil {
		t.Fatal(err)
	}
	defer app.cleanup()

	if app.sessionID() == "" {
		t.Fatal("startup did not create a session")
	}
	if app.input.Placeholder == "" {
		t.Fatal("input placeholder was not initialized")
	}

	model, _ := app.Update(tea.WindowSizeMsg{Width: 120, Height: 36})
	app = model.(*App)
	app.handleCommand("/tools")
	if len(app.transcript) < 5 {
		t.Fatalf("expected /tools to populate transcript, got %d lines", len(app.transcript))
	}
	if !strings.Contains(strings.Join(app.transcript, "\n"), "http_request") {
		t.Fatal("/tools output did not include the built-in tool catalog")
	}
	if view := app.View(); !strings.Contains(view, "REDALERT") {
		t.Fatal("TUI view did not render the header")
	}
}

func TestAppScopeModalAndResponsiveLayout(t *testing.T) {
	cfg := config.Default()
	cfg.Home = t.TempDir()
	app, err := NewApp(cfg, "")
	if err != nil {
		t.Fatal(err)
	}
	defer app.cleanup()

	model, _ := app.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	app = model.(*App)
	app.openScopeModal()
	if app.modal == nil || app.modal.kind != modalScope {
		t.Fatal("scope command did not open the scope modal")
	}
	view := app.View()
	if !strings.Contains(view, "AUTHORIZATION SCOPE") {
		t.Fatal("scope modal title missing from view")
	}
	model, _ = app.Update(tea.WindowSizeMsg{Width: 140, Height: 42})
	app = model.(*App)
	if !strings.Contains(app.View(), "AUTHORIZATION SCOPE") {
		t.Fatal("scope modal was lost after resize")
	}
}
