package tools

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

var installHints = []struct{ name, hint string }{
	{"nmap", "https://nmap.org/download"},
	{"nuclei", "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"},
	{"ffuf", "go install github.com/ffuf/ffuf/v2@latest"},
	{"sqlmap", "https://github.com/sqlmapproject/sqlmap (needs python)"},
	{"nikto", "https://github.com/sullo/nikto"},
	{"whatweb", "https://github.com/urbanadventurer/WhatWeb"},
	{"subfinder", "go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"},
	{"searchsploit", "https://gitlab.com/exploit-database/exploitdb (or apt install exploitdb)"},
}

// ExternalBinaryNames returns the optional external binaries in display order.
func ExternalBinaryNames() []string {
	out := make([]string, 0, len(installHints))
	for _, h := range installHints {
		out = append(out, h.name)
	}
	return out
}

// InstallHints returns the install hint for a binary.
func installHint(binary string) string {
	for _, h := range installHints {
		if h.name == binary {
			return h.hint
		}
	}
	return ""
}

var builtinPaths = []string{
	"admin", "admin/", "api", "api/", "api/v1", "api/v2", "backup", "backup/", "backup.zip", "robots.txt",
	"sitemap.xml", ".git/HEAD", ".git/config", ".env", ".env.bak", ".svn/entries", ".DS_Store",
	"config", "config.json", "config.php", "console", "dashboard", "debug", "docs", "graphql", "health",
	"healthz", "index.php", "info.php", "login", "logout", "metrics", "phpinfo.php", "server-status",
	"static/", "status", "swagger", "swagger.json", "swagger-ui.html", "openapi.json", "test", "uploads/",
	"upload", "user", "users", "web.config", "wp-admin/", "wp-login.php", "xmlrpc.php", "actuator",
	"actuator/health", "actuator/env", "api-docs", "v1", "v2", "version", "flag", "flag.txt",
}

func missingBinary(binary string) ToolResult {
	hint := installHint(binary)
	if hint == "" {
		hint = "see project docs"
	}
	return ToolResult{
		OK:      false,
		Content: fmt.Sprintf("'%s' is not installed or not on PATH. Install: %s. You can still use built-in tools (port_scan, http_request, web_crawl, dns_lookup).", binary, hint),
		Summary: binary + " missing",
		Data:    map[string]any{},
	}
}

func runExternal(ctx *ToolContext, args []string, timeout float64, cwd string) ToolResult {
	binary := args[0]
	if _, err := exec.LookPath(binary); err != nil {
		return missingBinary(binary)
	}
	parent := ctx.Ctx
	if parent == nil {
		parent = context.Background()
	}
	to := timeout
	if to < 1.0 {
		to = 1.0
	}
	runCtx, cancel := context.WithTimeout(parent, time.Duration(to*float64(time.Second)))
	defer cancel()
	cmd := exec.CommandContext(runCtx, binary, args[1:]...)
	if cwd != "" {
		cmd.Dir = cwd
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return ToolResult{OK: false, Content: fmt.Sprintf("Failed to launch %s: %s", binary, err.Error()), Data: map[string]any{}}
	}
	waitErr := cmd.Wait()
	if runCtx.Err() == context.DeadlineExceeded {
		killProcessTree(cmd)
		return ToolResult{OK: false, Content: fmt.Sprintf("%s timed out after %.0fs and was killed.", binary, timeout), Data: map[string]any{}}
	}
	if parent.Err() != nil {
		killProcessTree(cmd)
		return ToolResult{OK: false, Content: fmt.Sprintf("%s cancelled.", binary), Data: map[string]any{}}
	}
	exitCode := 0
	if waitErr != nil {
		var ee *exec.ExitError
		if errors.As(waitErr, &ee) {
			exitCode = ee.ExitCode()
		} else {
			exitCode = 1
		}
	}
	out := stdout.String()
	errOut := stderr.String()
	text := strings.TrimSpace(out)
	if strings.TrimSpace(errOut) != "" {
		e := strings.TrimSpace(errOut)
		if text != "" {
			text += "\n\n[stderr]\n" + firstRunes(e, 2000)
		} else {
			text = firstRunes(e, 4000)
		}
	}
	if text == "" {
		text = fmt.Sprintf("%s exited with code %d and no output.", binary, exitCode)
	}
	return ToolResult{OK: exitCode == 0 || strings.TrimSpace(out) != "", Content: text, Data: map[string]any{}}
}

func ensureWordlist(ctx *ToolContext, wordlist string) (string, error) {
	if wordlist != "" {
		path, err := ctx.Resolve(wordlist, false)
		if err != nil {
			return "", err
		}
		if _, serr := os.Stat(path); serr == nil {
			return path, nil
		}
	}
	target, err := ctx.Resolve(filepath.Join("wordlists", "common.txt"), true)
	if err != nil {
		return "", err
	}
	if _, serr := os.Stat(target); serr != nil {
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return "", err
		}
		if err := os.WriteFile(target, []byte(strings.Join(builtinPaths, "\n")+"\n"), 0o644); err != nil {
			return "", err
		}
	}
	return target, nil
}

func externalSpecs() []*ToolSpec {
	nmap := NewSpec(
		"nmap_scan",
		"Run nmap (<target>) with service/version detection if installed. Uses -Pn -sV --version-light -T4 by default. Host must be in scope.",
		"active",
		func(ctx *ToolContext, args map[string]any) (ToolResult, error) {
			target := argString(args, "target", "")
			ports := argString(args, "ports", "")
			extra := argString(args, "extra_args", "")
			timeout := argFloat(args, "timeout", 300)
			host, err := ctx.RequireScope(target)
			if err != nil {
				return ToolResult{}, err
			}
			cmdArgs := []string{"nmap", "-Pn", "-sV", "--version-light", "-T4"}
			if ports != "" {
				cmdArgs = append(cmdArgs, "-p", ports)
			}
			if extra != "" {
				for _, token := range strings.Fields(extra) {
					if strings.ContainsAny(token, ";&|`$><") {
						return ToolResult{OK: false, Content: "extra_args must not contain shell metacharacters.", Data: map[string]any{}}, nil
					}
					cmdArgs = append(cmdArgs, token)
				}
			}
			cmdArgs = append(cmdArgs, host)
			return runExternal(ctx, cmdArgs, timeout, ""), nil
		},
		Prop{Name: "target", Desc: "Host, IP or CIDR in scope", Required: true},
		Prop{Name: "ports", Desc: "Optional port list, e.g. '80,443' or '1-1000'"},
		Prop{Name: "extra_args", Desc: "Optional extra nmap flags (no shell metacharacters)"},
		Prop{Name: "timeout", Type: "number", Default: 300},
	)

	nuclei := NewSpec(
		"nuclei_scan",
		"Run nuclei template scanner against a URL/host in scope and return JSONL findings.",
		"active",
		func(ctx *ToolContext, args map[string]any) (ToolResult, error) {
			target := argString(args, "target", "")
			severity := argString(args, "severity", "info,low,medium,high,critical")
			tags := argString(args, "tags", "")
			timeout := argFloat(args, "timeout", 300)
			host, err := ctx.RequireScope(target)
			if err != nil {
				return ToolResult{}, err
			}
			u := target
			low := strings.ToLower(target)
			if !strings.HasPrefix(low, "http://") && !strings.HasPrefix(low, "https://") {
				u = "http://" + host
			}
			cmdArgs := []string{"nuclei", "-u", u, "-silent", "-no-color", "-jsonl", "-severity", severity}
			if tags != "" {
				cmdArgs = append(cmdArgs, "-tags", tags)
			}
			return runExternal(ctx, cmdArgs, timeout, ""), nil
		},
		Prop{Name: "target", Desc: "URL or host in scope", Required: true},
		Prop{Name: "severity", Default: "info,low,medium,high,critical"},
		Prop{Name: "tags", Desc: "Optional comma separated template tags, e.g. 'cve,sqli'"},
		Prop{Name: "timeout", Type: "number", Default: 300},
	)

	ffuf := NewSpec(
		"ffuf_scan",
		"Run ffuf content discovery against a URL in scope. The URL must contain FUZZ (appended if missing). Uses the provided wordlist or a small built-in common-paths list.",
		"active",
		func(ctx *ToolContext, args map[string]any) (ToolResult, error) {
			u := argString(args, "url", "")
			wordlist := argString(args, "wordlist", "")
			timeout := argFloat(args, "timeout", 300)
			low := strings.ToLower(u)
			if !strings.HasPrefix(low, "http://") && !strings.HasPrefix(low, "https://") {
				u = "http://" + u
			}
			if _, err := ctx.RequireScope(u); err != nil {
				return ToolResult{}, err
			}
			if !strings.Contains(u, "FUZZ") {
				u = strings.TrimRight(u, "/") + "/FUZZ"
			}
			path, err := ensureWordlist(ctx, wordlist)
			if err != nil {
				return ToolResult{}, err
			}
			cmdArgs := []string{"ffuf", "-u", u, "-w", path, "-mc", "200,204,301,302,307,401,403,405,500", "-s", "-noninteractive", "-t", "40", "-timeout", "10"}
			return runExternal(ctx, cmdArgs, timeout, ""), nil
		},
		Prop{Name: "url", Desc: "URL with or without FUZZ placeholder", Required: true},
		Prop{Name: "wordlist", Desc: "Optional wordlist path (relative to workspace or absolute)"},
		Prop{Name: "timeout", Type: "number", Default: 300},
	)

	sqlmap := NewSpec(
		"sqlmap_scan",
		"Run sqlmap in batch mode against a URL in scope (level/risk 1-5). Returns sqlmap stdout. Only test targets you are authorized to test; keep risk low unless needed.",
		"active",
		func(ctx *ToolContext, args map[string]any) (ToolResult, error) {
			u := argString(args, "url", "")
			level := argInt(args, "level", 1)
			risk := argInt(args, "risk", 1)
			timeout := argFloat(args, "timeout", 600)
			low := strings.ToLower(u)
			if !strings.HasPrefix(low, "http://") && !strings.HasPrefix(low, "https://") {
				u = "http://" + u
			}
			if _, err := ctx.RequireScope(u); err != nil {
				return ToolResult{}, err
			}
			if level < 1 {
				level = 1
			}
			if level > 5 {
				level = 5
			}
			if risk < 1 {
				risk = 1
			}
			if risk > 5 {
				risk = 5
			}
			outDir, err := ctx.Resolve(".sqlmap", true)
			if err != nil {
				return ToolResult{}, err
			}
			_ = os.MkdirAll(outDir, 0o755)
			cmdArgs := []string{"sqlmap", "-u", u, "--batch", "--smart", "--level", fmt.Sprint(level), "--risk", fmt.Sprint(risk), "--output-dir", outDir, "--disable-coloring"}
			return runExternal(ctx, cmdArgs, timeout, ""), nil
		},
		Prop{Name: "url", Required: true},
		Prop{Name: "level", Type: "integer", Default: 1},
		Prop{Name: "risk", Type: "integer", Default: 1},
		Prop{Name: "timeout", Type: "number", Default: 600},
	)

	nikto := NewSpec(
		"nikto_scan",
		"Run nikto web server scanner against a host/URL in scope.",
		"active",
		func(ctx *ToolContext, args map[string]any) (ToolResult, error) {
			target := argString(args, "target", "")
			timeout := argFloat(args, "timeout", 420)
			host, err := ctx.RequireScope(target)
			if err != nil {
				return ToolResult{}, err
			}
			t := host
			if strings.Contains(target, "://") {
				t = target
			}
			return runExternal(ctx, []string{"nikto", "-h", t, "-nointeractive", "-maxtime", "300s"}, timeout, ""), nil
		},
		Prop{Name: "target", Required: true},
		Prop{Name: "timeout", Type: "number", Default: 420},
	)

	whatweb := NewSpec(
		"whatweb_scan",
		"Run whatweb fingerprinting against a URL in scope.",
		"active",
		func(ctx *ToolContext, args map[string]any) (ToolResult, error) {
			target := argString(args, "target", "")
			timeout := argFloat(args, "timeout", 120)
			host, err := ctx.RequireScope(target)
			if err != nil {
				return ToolResult{}, err
			}
			u := target
			if !strings.Contains(target, "://") {
				u = "http://" + host
			}
			return runExternal(ctx, []string{"whatweb", "--color=never", "-a", "3", u}, timeout, ""), nil
		},
		Prop{Name: "target", Required: true},
		Prop{Name: "timeout", Type: "number", Default: 120},
	)

	subfinder := NewSpec(
		"subfinder_enum",
		"Passively enumerate subdomains with subfinder for a root domain in scope.",
		"passive",
		func(ctx *ToolContext, args map[string]any) (ToolResult, error) {
			domain := argString(args, "domain", "")
			timeout := argFloat(args, "timeout", 120)
			host, err := ctx.RequireScope(domain)
			if err != nil {
				return ToolResult{}, err
			}
			return runExternal(ctx, []string{"subfinder", "-d", host, "-silent"}, timeout, ""), nil
		},
		Prop{Name: "domain", Required: true},
		Prop{Name: "timeout", Type: "number", Default: 120},
	)

	searchsploit := NewSpec(
		"searchsploit",
		"Search the local Exploit-DB database with searchsploit (offline). Example queries: 'apache 2.4.49', 'wordpress plugin'.",
		"local",
		func(ctx *ToolContext, args map[string]any) (ToolResult, error) {
			query := argString(args, "query", "")
			return runExternal(ctx, []string{"searchsploit", "--color", "never", query}, 60, ""), nil
		},
		Prop{Name: "query", Required: true},
	)

	status := NewSpec(
		"external_tool_status",
		"Report which optional external security binaries are installed on this machine.",
		"local",
		func(ctx *ToolContext, args map[string]any) (ToolResult, error) {
			installed := []string{}
			missing := []string{}
			for _, h := range installHints {
				if _, err := exec.LookPath(h.name); err == nil {
					installed = append(installed, h.name)
				} else {
					missing = append(missing, h.name)
				}
			}
			instStr := "(none)"
			if len(installed) > 0 {
				instStr = strings.Join(installed, ", ")
			}
			missStr := "(none)"
			if len(missing) > 0 {
				missStr = strings.Join(missing, ", ")
			}
			lines := []string{"Installed: " + instStr, "Missing: " + missStr}
			for _, name := range missing {
				lines = append(lines, fmt.Sprintf("  - %s: %s", name, installHint(name)))
			}
			return ToolResult{OK: true, Content: strings.Join(lines, "\n"), Data: map[string]any{}}, nil
		},
	)

	return []*ToolSpec{nmap, nuclei, ffuf, sqlmap, nikto, whatweb, subfinder, searchsploit, status}
}
