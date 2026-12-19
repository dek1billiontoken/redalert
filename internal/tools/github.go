package tools

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	githubAPI       = "https://api.github.com"
	githubUserAgent = "RedAlert/0.1 (open-source security tool hub)"
)

var (
	githubRepoRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	ghURLRe      = regexp.MustCompile(`^https?://(www\.)?github\.com/`)
	ghSSHRe      = regexp.MustCompile(`^git@github\.com:`)

	ghTokenMu     sync.Mutex
	ghTokenCached *string
)

func ghGetToken() string {
	ghTokenMu.Lock()
	defer ghTokenMu.Unlock()
	if ghTokenCached != nil {
		return *ghTokenCached
	}
	token := os.Getenv("GITHUB_TOKEN")
	if token == "" {
		token = os.Getenv("GH_TOKEN")
	}
	if token == "" {
		if _, err := exec.LookPath("gh"); err == nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			cmd := exec.CommandContext(ctx, "gh", "auth", "token")
			var out bytes.Buffer
			cmd.Stdout = &out
			if err := cmd.Run(); err == nil {
				token = strings.TrimSpace(out.String())
			}
			cancel()
		}
	}
	ghTokenCached = &token
	return token
}

func normalizeRepo(repo string) (string, bool) {
	value := strings.TrimSpace(repo)
	value = ghURLRe.ReplaceAllString(value, "")
	value = ghSSHRe.ReplaceAllString(value, "")
	if i := strings.IndexAny(value, "?#"); i >= 0 {
		value = value[:i]
	}
	value = strings.Trim(value, "/")
	value = strings.TrimSpace(value)
	value = strings.TrimSuffix(value, ".git")
	parts := strings.Split(value, "/")
	if len(parts) < 2 {
		return "", false
	}
	candidate := parts[0] + "/" + parts[1]
	if githubRepoRe.MatchString(candidate) {
		return candidate, true
	}
	return "", false
}

func githubHeaders() map[string]string {
	h := map[string]string{
		"Accept":               "application/vnd.github+json",
		"X-GitHub-Api-Version": "2022-11-28",
		"User-Agent":           githubUserAgent,
	}
	if token := ghGetToken(); token != "" {
		h["Authorization"] = "Bearer " + token
	}
	return h
}

func githubAPIError(status int, body, what string) string {
	snippet := firstRunes(strings.ReplaceAll(strings.TrimSpace(body), "\n", " "), 300)
	if status == 403 && strings.Contains(strings.ToLower(body), "rate limit") {
		return fmt.Sprintf("%s rate limit hit (HTTP 403). Set GITHUB_TOKEN/GH_TOKEN or run `gh auth login` for higher limits. Details: %s", what, snippet)
	}
	if status == 404 {
		return "Not found on GitHub (HTTP 404): " + snippet
	}
	if status == 422 {
		return "GitHub rejected the query (HTTP 422): " + snippet
	}
	return fmt.Sprintf("%s error HTTP %d: %s", what, status, snippet)
}

func githubHTTPError(err error) string {
	name := "ConnectError"
	if ne, ok := err.(interface{ Timeout() bool }); ok && ne.Timeout() {
		name = "TimeoutException"
	} else if strings.Contains(err.Error(), "context deadline exceeded") || strings.Contains(strings.ToLower(err.Error()), "timeout") {
		name = "TimeoutException"
	}
	return fmt.Sprintf("GitHub request failed: %s: %s", name, err.Error())
}

func githubGet(url string, headers map[string]string, follow bool) (int, []byte, error) {
	client := &http.Client{Timeout: 20 * time.Second}
	if !follow {
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }
	} else {
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return fmt.Errorf("stopped after 10 redirects")
			}
			return nil
		}
	}
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return 0, nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, rerr := io.ReadAll(resp.Body)
	if rerr != nil {
		return resp.StatusCode, nil, rerr
	}
	return resp.StatusCode, body, nil
}

func jsonDecodeMap(raw []byte) map[string]any {
	var data map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&data); err != nil || data == nil {
		return map[string]any{}
	}
	return data
}

func jsonDecodeAny(raw []byte) any {
	var data any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&data); err != nil {
		return nil
	}
	return data
}

func jsonIntVal(v any) int {
	switch x := v.(type) {
	case json.Number:
		if n, err := x.Int64(); err == nil {
			return int(n)
		}
		if f, err := x.Float64(); err == nil {
			return int(f)
		}
	case float64:
		return int(x)
	case int:
		return x
	case int64:
		return int(x)
	}
	return 0
}

func jsonFloatVal(v any) float64 {
	switch x := v.(type) {
	case json.Number:
		f, _ := x.Float64()
		return f
	case float64:
		return x
	case int:
		return float64(x)
	}
	return 0
}

func jsonStrVal(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}

func jsonStrSlice(v any) []string {
	out := []string{}
	if arr, ok := v.([]any); ok {
		for _, it := range arr {
			out = append(out, jsonStrVal(it))
		}
	}
	return out
}

func githubSearchReposSpec() *ToolSpec {
	return NewSpec(
		"github_search_repos",
		"Search GitHub repositories (e.g. for an offensive-security tool, scanner, exploit framework or wordlist). Returns name, stars, language, description and topics. Follow up with github_repo_info and github_install_tool.",
		"local",
		func(ctx *ToolContext, args map[string]any) (ToolResult, error) {
			query := argString(args, "query", "")
			limit := argInt(args, "limit", 10)
			sortBy := argString(args, "sort", "stars")
			language, _ := argStringPresent(args, "language")
			q := strings.TrimSpace(query)
			if language != "" {
				q += " language:" + language
			}
			if q == "" {
				return ToolResult{OK: false, Content: "Empty query.", Data: map[string]any{}}, nil
			}
			if limit < 1 {
				limit = 1
			}
			if limit > 20 {
				limit = 20
			}
			params := map[string]string{"q": q, "per_page": fmt.Sprint(limit), "order": "desc"}
			if sortBy == "stars" || sortBy == "updated" {
				params["sort"] = sortBy
			}
			url := githubAPI + "/search/repositories?" + encodeQuery(params)
			status, body, err := githubGet(url, githubHeaders(), false)
			if err != nil {
				return ToolResult{OK: false, Content: githubHTTPError(err), Data: map[string]any{}}, nil
			}
			text := string(body)
			if status >= 400 {
				return ToolResult{OK: false, Content: githubAPIError(status, text, "GitHub search"), Data: map[string]any{}}, nil
			}
			data := jsonDecodeMap(body)
			items, _ := data["items"].([]any)
			if len(items) == 0 {
				return NewResult(fmt.Sprintf("No GitHub repositories matched %s.", pyRepr(query))), nil
			}
			total := "?"
			if v, ok := data["total_count"]; ok && v != nil {
				total = fmt.Sprint(jsonIntVal(v))
			}
			lines := []string{fmt.Sprintf("GitHub search %s: %d result(s) (total %s)", pyRepr(query), len(items), total)}
			repos := []string{}
			for idx, it := range items {
				item, _ := it.(map[string]any)
				fullName := jsonStrVal(item["full_name"])
				repos = append(repos, fullName)
				stars := jsonIntVal(item["stargazers_count"])
				lang := "?"
				if l, ok := item["language"].(string); ok && l != "" {
					lang = l
				}
				pushed := jsonStrVal(item["pushed_at"])
				if len(pushed) > 10 {
					pushed = pushed[:10]
				}
				archived := ""
				if b, ok := item["archived"].(bool); ok && b {
					archived = " [ARCHIVED]"
				}
				desc := firstRunes(strings.TrimSpace(jsonStrVal(item["description"])), 220)
				topicsList := jsonStrSlice(item["topics"])
				if len(topicsList) > 6 {
					topicsList = topicsList[:6]
				}
				topics := strings.Join(topicsList, ", ")
				lines = append(lines, fmt.Sprintf("%d. %s  ★%d  %s  updated %s%s", idx+1, fullName, stars, lang, pushed, archived))
				lines = append(lines, "   "+desc)
				if topics != "" {
					lines = append(lines, "   topics: "+topics)
				}
				lines = append(lines, "   url: "+jsonStrVal(item["html_url"]))
			}
			lines = append(lines, "")
			lines = append(lines, "Next: github_repo_info(repo='owner/name') to read docs, then github_install_tool(repo='owner/name') to clone it into the workspace.")
			r := NewResult(strings.Join(lines, "\n"))
			r.Data = map[string]any{"repos": repos}
			return r, nil
		},
		Prop{Name: "query", Desc: "GitHub search query, e.g. 'nuclei templates' or 'web fuzzer language:go'", Required: true},
		Prop{Name: "limit", Type: "integer", Default: 10, Desc: "Number of results (1-20)"},
		Prop{Name: "sort", Enum: []string{"stars", "updated", "best-match"}, Default: "stars"},
		Prop{Name: "language", Desc: "Optional language filter, e.g. 'python', 'go'"},
	)
}

func encodeQuery(params map[string]string) string {
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, url.QueryEscape(k)+"="+url.QueryEscape(params[k]))
	}
	return strings.Join(parts, "&")
}

func githubRepoInfoSpec() *ToolSpec {
	return NewSpec(
		"github_repo_info",
		"Read a GitHub repository's metadata, top-level files and README excerpt so you can judge whether it is relevant, trustworthy and how to install/run it. No code is executed.",
		"local",
		func(ctx *ToolContext, args map[string]any) (ToolResult, error) {
			repo := argString(args, "repo", "")
			readmeChars := argInt(args, "readme_chars", 3500)
			full, ok := normalizeRepo(repo)
			if !ok {
				return ToolResult{OK: false, Content: fmt.Sprintf("Invalid repository %s; expected 'owner/name' or a GitHub URL.", pyRepr(repo)), Data: map[string]any{}}, nil
			}
			if readmeChars < 400 {
				readmeChars = 400
			}
			if readmeChars > 12000 {
				readmeChars = 12000
			}
			status, body, err := githubGet(fmt.Sprintf("%s/repos/%s", githubAPI, full), githubHeaders(), false)
			if err != nil {
				return ToolResult{OK: false, Content: githubHTTPError(err), Data: map[string]any{}}, nil
			}
			if status >= 400 {
				return ToolResult{OK: false, Content: githubAPIError(status, string(body), "GitHub repo lookup"), Data: map[string]any{}}, nil
			}
			meta := jsonDecodeMap(body)
			names := []string{}
			cStatus, cBody, cErr := githubGet(fmt.Sprintf("%s/repos/%s/contents", githubAPI, full), githubHeaders(), false)
			if cErr == nil && cStatus == 200 {
				if arr, ok := jsonDecodeAny(cBody).([]any); ok {
					for _, it := range arr {
						if m, ok := it.(map[string]any); ok {
							names = append(names, jsonStrVal(m["name"]))
						}
					}
				}
			}
			readme := ""
			rStatus, rBody, rErr := githubGet(fmt.Sprintf("%s/repos/%s/readme", githubAPI, full), githubHeaders(), false)
			if rErr == nil && rStatus == 200 {
				payload := jsonDecodeMap(rBody)
				content := jsonStrVal(payload["content"])
				cleaned := strings.Map(func(r rune) rune {
					if r == '\n' || r == '\r' || r == ' ' || r == '\t' {
						return -1
					}
					return r
				}, content)
				if decoded, derr := base64.StdEncoding.DecodeString(cleaned); derr == nil {
					readme = strings.ToValidUTF8(string(decoded), "\uFFFD")
				}
			}
			licenseName := "unknown"
			if lic, ok := meta["license"].(map[string]any); ok {
				if spdx := jsonStrVal(lic["spdx_id"]); spdx != "" {
					licenseName = spdx
				}
			}
			stars := jsonIntVal(meta["stargazers_count"])
			forks := jsonIntVal(meta["forks_count"])
			lang := "?"
			if l, ok := meta["language"].(string); ok && l != "" {
				lang = l
			}
			desc := jsonStrVal(meta["description"])
			if desc == "" {
				desc = "(none)"
			}
			pushed := jsonStrVal(meta["pushed_at"])
			if len(pushed) > 10 {
				pushed = pushed[:10]
			}
			archived := false
			if b, ok := meta["archived"].(bool); ok {
				archived = b
			}
			topicsList := jsonStrSlice(meta["topics"])
			topics := "(none)"
			if len(topicsList) > 0 {
				topics = strings.Join(topicsList, ", ")
			}
			topFiles := "(unavailable)"
			if len(names) > 0 {
				n := names
				if len(n) > 40 {
					n = n[:40]
				}
				topFiles = strings.Join(n, ", ")
			}
			var b strings.Builder
			fmt.Fprintf(&b, "%s  ★%d  forks %d  %s  license %s\n", jsonStrVal(meta["full_name"]), stars, forks, lang, licenseName)
			fmt.Fprintf(&b, "url: %s\n", jsonStrVal(meta["html_url"]))
			fmt.Fprintf(&b, "description: %s\n", desc)
			fmt.Fprintf(&b, "default branch: %s  ·  pushed: %s  ·  size: %d KB  ·  archived: %s\n", jsonStrVal(meta["default_branch"]), pushed, jsonIntVal(meta["size"]), pyBool(archived))
			fmt.Fprintf(&b, "topics: %s\n", topics)
			fmt.Fprintf(&b, "top-level files: %s\n", topFiles)
			b.WriteString("\n")
			fmt.Fprintf(&b, "README excerpt (%d chars total):\n", len([]rune(readme)))
			rr := []rune(readme)
			if len(rr) > readmeChars {
				b.WriteString(string(rr[:readmeChars]))
				b.WriteString("\n... [truncated]")
			} else {
				b.WriteString(readme)
			}
			if archived {
				b.WriteString("\n\nNOTE: this repository is archived; it may be unmaintained.")
			}
			r := NewResult(b.String())
			r.Data = map[string]any{"repo": full, "default_branch": meta["default_branch"]}
			return r, nil
		},
		Prop{Name: "repo", Desc: "'owner/name' or full GitHub URL", Required: true},
		Prop{Name: "readme_chars", Type: "integer", Default: 3500},
	)
}

func pyBool(b bool) string {
	if b {
		return "True"
	}
	return "False"
}

func githubInstallToolSpec() *ToolSpec {
	return NewSpec(
		"github_install_tool",
		"Clone a GitHub repository (shallow) into <workspace>/tools/<name> so it can be inspected and run via run_command. Does not execute anything. Review the README and install scripts before running third-party code.",
		"local",
		func(ctx *ToolContext, args map[string]any) (ToolResult, error) {
			repo := argString(args, "repo", "")
			ref, _ := argStringPresent(args, "ref")
			reinstall := argBool(args, "reinstall", false)
			full, ok := normalizeRepo(repo)
			if !ok {
				return ToolResult{OK: false, Content: fmt.Sprintf("Invalid repository %s; expected 'owner/name' or a GitHub URL.", pyRepr(repo)), Data: map[string]any{}}, nil
			}
			if _, err := exec.LookPath("git"); err != nil {
				return ToolResult{OK: false, Content: "git is not installed or not on PATH; cannot clone repositories.", Data: map[string]any{}}, nil
			}
			refRe := regexp.MustCompile(`^[A-Za-z0-9_./-]+$`)
			if ref != "" && !refRe.MatchString(ref) {
				return ToolResult{OK: false, Content: fmt.Sprintf("Invalid ref %s.", pyRepr(ref)), Data: map[string]any{}}, nil
			}
			nonAlnum := regexp.MustCompile(`[^A-Za-z0-9_.-]`)
			repoName := full[strings.Index(full, "/")+1:]
			name := strings.ToLower(nonAlnum.ReplaceAllString(repoName, "-"))
			toolsDir, err := ctx.Resolve("tools", true)
			if err != nil {
				return ToolResult{}, err
			}
			_ = os.MkdirAll(toolsDir, 0o755)
			dest := filepath.Join(toolsDir, name)
			if resolved, rerr := filepath.EvalSymlinks(dest); rerr == nil {
				dest = resolved
			}
			if st, serr := os.Stat(dest); serr == nil && st.IsDir() {
				entries, _ := os.ReadDir(dest)
				if len(entries) > 0 {
					if !reinstall {
						r := NewResult(fmt.Sprintf("%s already cloned at %s. Use github_repo_info/read_file to inspect it or pass reinstall=true to refresh.", full, dest))
						r.Data = map[string]any{"path": dest, "already_installed": true}
						return r, nil
					}
					if filepath.Dir(dest) != toolsDir {
						return ToolResult{OK: false, Content: "Refusing to remove unexpected path " + dest, Data: map[string]any{}}, nil
					}
					_ = os.RemoveAll(dest)
				} else {
					_ = os.Remove(dest)
				}
			}
			cloneArgs := []string{"clone", "--depth", "1"}
			if ref != "" {
				cloneArgs = append(cloneArgs, "--branch", ref)
			}
			cloneArgs = append(cloneArgs, fmt.Sprintf("https://github.com/%s.git", full), dest)
			runCtx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
			defer cancel()
			cmd := exec.CommandContext(runCtx, "git", cloneArgs...)
			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			runErr := cmd.Run()
			if runCtx.Err() == context.DeadlineExceeded {
				return ToolResult{OK: false, Content: fmt.Sprintf("git clone timed out after 180s for %s", full), Data: map[string]any{}}, nil
			}
			if runErr != nil {
				errText := strings.TrimSpace(stderr.String())
				if errText == "" {
					errText = strings.TrimSpace(stdout.String())
				}
				return ToolResult{OK: false, Content: fmt.Sprintf("git clone failed for %s: %s", full, firstRunes(errText, 600)), Data: map[string]any{}}, nil
			}
			entries, _ := os.ReadDir(dest)
			top := []string{}
			for _, e := range entries {
				if e.Name() == ".git" {
					continue
				}
				suffix := ""
				if e.IsDir() {
					suffix = "/"
				}
				top = append(top, e.Name()+suffix)
			}
			sort.Strings(top)
			if len(top) > 40 {
				top = top[:40]
			}
			topStr := "(empty)"
			if len(top) > 0 {
				topStr = strings.Join(top, ", ")
			}
			manifestCandidates := []string{"README.md", "README.rst", "README", "requirements.txt", "pyproject.toml", "setup.py", "package.json", "go.mod", "Cargo.toml", "Makefile", "Dockerfile", "docker-compose.yml", "install.sh", "setup.sh"}
			manifests := []string{}
			for _, m := range manifestCandidates {
				if _, serr := os.Stat(filepath.Join(dest, m)); serr == nil {
					manifests = append(manifests, m)
				}
			}
			manifestStr := "(none)"
			if len(manifests) > 0 {
				manifestStr = strings.Join(manifests, ", ")
			}
			readmeText := ""
			for _, cand := range []string{"README.md", "README.rst", "README", "readme.md"} {
				p := filepath.Join(dest, cand)
				if st, serr := os.Stat(p); serr == nil && !st.IsDir() {
					if raw, rerr := os.ReadFile(p); rerr == nil {
						readmeText = string([]rune(strings.ToValidUTF8(string(raw), "\uFFFD"))[:minInt(len([]rune(strings.ToValidUTF8(string(raw), "\uFFFD"))), 1800)])
					}
					break
				}
			}
			readmeOut := readmeText
			if readmeOut == "" {
				readmeOut = "(no README found)"
			}
			lines := []string{
				fmt.Sprintf("Cloned %s into %s", full, dest),
				"Top-level: " + topStr,
				"Detected install files: " + manifestStr,
				"",
				"README excerpt:",
				readmeOut,
				"",
				"Next steps: read the README/install scripts, then run the tool with run_command using cwd='tools/" + name + "'. Prefer isolated environments (venv) and review third-party code before executing it.",
			}
			r := NewResult(strings.Join(lines, "\n"))
			r.Data = map[string]any{"path": dest, "repo": full}
			return r, nil
		},
		Prop{Name: "repo", Desc: "'owner/name' or full GitHub URL", Required: true},
		Prop{Name: "ref", Desc: "Optional branch/tag/commit to check out"},
		Prop{Name: "reinstall", Type: "boolean", Default: false, Desc: "Delete and re-clone if already present"},
	)
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func githubListInstalledSpec() *ToolSpec {
	return NewSpec(
		"github_list_installed",
		"List third-party tools cloned into the workspace under tools/.",
		"local",
		func(ctx *ToolContext, args map[string]any) (ToolResult, error) {
			toolsDir, err := ctx.Resolve("tools", false)
			if err != nil {
				return ToolResult{}, err
			}
			st, serr := os.Stat(toolsDir)
			if serr != nil || !st.IsDir() {
				return NewResult("No tools installed yet in this workspace (tools/ is empty)."), nil
			}
			entries, _ := os.ReadDir(toolsDir)
			dirs := []os.DirEntry{}
			for _, e := range entries {
				if e.IsDir() {
					dirs = append(dirs, e)
				}
			}
			if len(dirs) == 0 {
				return NewResult("No tools installed yet in this workspace (tools/ is empty)."), nil
			}
			sort.Slice(dirs, func(i, j int) bool { return dirs[i].Name() < dirs[j].Name() })
			lines := []string{fmt.Sprintf("%d installed tool(s) under %s:", len(dirs), toolsDir)}
			markerCandidates := []string{"README.md", "requirements.txt", "pyproject.toml", "package.json", "go.mod", "Makefile", "install.sh"}
			for _, d := range dirs {
				dirPath := filepath.Join(toolsDir, d.Name())
				var total int64
				_ = filepath.WalkDir(dirPath, func(p string, de os.DirEntry, werr error) error {
					if werr != nil || de.IsDir() {
						return nil
					}
					if info, ierr := de.Info(); ierr == nil {
						total += info.Size()
					}
					return nil
				})
				sizeKB := total / 1024
				markers := []string{}
				for _, m := range markerCandidates {
					if _, serr := os.Stat(filepath.Join(dirPath, m)); serr == nil {
						markers = append(markers, m)
					}
				}
				mstr := "n/a"
				if len(markers) > 0 {
					mstr = strings.Join(markers, ", ")
				}
				lines = append(lines, fmt.Sprintf("  tools/%s  (~%d KB)  files: %s", d.Name(), sizeKB, mstr))
			}
			return NewResult(strings.Join(lines, "\n")), nil
		},
	)
}

func githubFetchFileSpec() *ToolSpec {
	return NewSpec(
		"github_fetch_file",
		"Fetch and read a single text file from a GitHub repository (e.g. a README, Dockerfile, install script or wordlist) without cloning.",
		"local",
		func(ctx *ToolContext, args map[string]any) (ToolResult, error) {
			repo := argString(args, "repo", "")
			path := argString(args, "path", "")
			ref := argString(args, "ref", "HEAD")
			full, ok := normalizeRepo(repo)
			if !ok {
				return ToolResult{OK: false, Content: fmt.Sprintf("Invalid repository %s.", pyRepr(repo)), Data: map[string]any{}}, nil
			}
			refRe := regexp.MustCompile(`^[A-Za-z0-9_./-]+$`)
			if !refRe.MatchString(ref) || strings.Contains(path, "..") || strings.HasPrefix(path, "/") {
				return ToolResult{OK: false, Content: "Invalid ref or path.", Data: map[string]any{}}, nil
			}
			url := fmt.Sprintf("https://raw.githubusercontent.com/%s/%s/%s", full, ref, strings.TrimLeft(path, "/"))
			status, body, err := githubGet(url, map[string]string{"User-Agent": githubUserAgent}, true)
			if err != nil {
				return ToolResult{OK: false, Content: githubHTTPError(err), Data: map[string]any{}}, nil
			}
			if status >= 400 {
				return ToolResult{OK: false, Content: fmt.Sprintf("Could not fetch %s/%s@%s (HTTP %d).", full, path, ref, status), Data: map[string]any{}}, nil
			}
			fullText := strings.ToValidUTF8(string(body), "\uFFFD")
			runes := []rune(fullText)
			text := fullText
			note := ""
			if len(runes) > 30000 {
				text = string(runes[:30000])
				note = fmt.Sprintf("\n... [truncated; file is %d chars]", len(runes))
			}
			return NewResult(fmt.Sprintf("%s/%s @ %s:\n\n%s%s", full, path, ref, text, note)), nil
		},
		Prop{Name: "repo", Desc: "'owner/name' or full GitHub URL", Required: true},
		Prop{Name: "path", Desc: "File path inside the repository", Required: true},
		Prop{Name: "ref", Default: "HEAD", Desc: "Branch, tag or commit"},
	)
}

func githubSpecs() []*ToolSpec {
	return []*ToolSpec{githubSearchReposSpec(), githubRepoInfoSpec(), githubInstallToolSpec(), githubListInstalledSpec(), githubFetchFileSpec()}
}
