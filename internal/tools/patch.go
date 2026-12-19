package tools

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

var securityKeywords = []string{
	"auth", "token", "password", "secret", "credential", "session", "cookie", "permission", "privilege",
	"admin", "sanitize", "escape", "validate", "verify", "filter", "encode", "decode", "sql", "query",
	"exec", "eval", "command", "shell", "system", "upload", "download", "file", "path", "traversal",
	"deserialize", "pickle", "yaml", "xml", "xxe", "overflow", "bounds", "buffer", "integer", "race",
	"cors", "csrf", "ssrf", "redirect", "proxy", "template", "render", "crypto", "encrypt", "hash",
	"random", "nonce", "signature", "header", "url", "uri", "host", "origin", "regex", "memory", "leak",
	"free", "use-after", "type confusion", "null", "assert", "bypass", "check", "guard", "trust", "limit",
}

var gitRefRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_./~^@{}:-]*$`)

func runGit(repo string, args []string, timeout float64) (int, string, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeout*float64(time.Second)))
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", repo}, args...)...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		if errors.Is(err, exec.ErrNotFound) || strings.Contains(strings.ToLower(err.Error()), "executable file not found") {
			return 0, "", "", pyErr("RuntimeError", "git is not installed or not on PATH")
		}
		return 0, "", "", pyErr("RuntimeError", "git is not installed or not on PATH")
	}
	waitErr := cmd.Wait()
	if ctx.Err() == context.DeadlineExceeded {
		killProcessTree(cmd)
		return 124, "", fmt.Sprintf("git timed out after %ss", formatPyFloat(timeout)), nil
	}
	code := 0
	if waitErr != nil {
		var ee *exec.ExitError
		if errors.As(waitErr, &ee) {
			code = ee.ExitCode()
		} else {
			code = 1
		}
	}
	out := strings.ToValidUTF8(stdout.String(), "\uFFFD")
	errStr := strings.ToValidUTF8(stderr.String(), "\uFFFD")
	return code, out, errStr, nil
}

func formatPyFloat(v float64) string {
	if v == float64(int64(v)) {
		return fmt.Sprintf("%.1f", v)
	}
	return fmt.Sprintf("%g", v)
}

func repoRoot(ctx *ToolContext, repo string) (string, error) {
	path, err := ctx.Resolve(repo, false)
	if err != nil {
		return "", err
	}
	hasGit := func(p string) bool {
		_, e := os.Stat(filepath.Join(p, ".git"))
		return e == nil
	}
	if !hasGit(path) && path != filepath.Dir(path) {
		probe := path
		for probe != filepath.Dir(probe) && !hasGit(probe) {
			probe = filepath.Dir(probe)
		}
		if hasGit(probe) {
			return probe, nil
		}
	}
	return path, nil
}

func hintLines(diff string) []string {
	hits := map[string]int{}
	for _, line := range splitLines(diff) {
		if strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++") {
			lower := strings.ToLower(line)
			for _, kw := range securityKeywords {
				if strings.Contains(lower, kw) {
					hits[kw]++
				}
			}
		}
	}
	type kv struct {
		word  string
		count int
	}
	pairs := make([]kv, 0, len(hits))
	for k, v := range hits {
		pairs = append(pairs, kv{k, v})
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].count != pairs[j].count {
			return pairs[i].count > pairs[j].count
		}
		return pairs[i].word < pairs[j].word
	})
	if len(pairs) > 15 {
		pairs = pairs[:15]
	}
	out := make([]string, 0, len(pairs))
	for _, p := range pairs {
		out = append(out, fmt.Sprintf("  %s: %d", p.word, p.count))
	}
	return out
}

func repoInfoSpec() *ToolSpec {
	return NewSpec(
		"repo_info",
		"Show git repository metadata: current branch, remotes, latest tag/commit and working-tree status.",
		"local",
		func(ctx *ToolContext, args map[string]any) (ToolResult, error) {
			repo := argString(args, "repo", ".")
			root, err := repoRoot(ctx, repo)
			if err != nil {
				return ToolResult{}, err
			}
			if _, serr := os.Stat(filepath.Join(root, ".git")); serr != nil {
				return ToolResult{OK: false, Content: root + " is not a git repository.", Data: map[string]any{}}, nil
			}
			_, branch, _, _ := runGit(root, []string{"rev-parse", "--abbrev-ref", "HEAD"}, 60.0)
			_, describe, _, _ := runGit(root, []string{"describe", "--tags", "--always", "--dirty"}, 60.0)
			_, remotes, _, _ := runGit(root, []string{"remote", "-v"}, 60.0)
			_, status, _, _ := runGit(root, []string{"status", "--short"}, 60.0)
			_, last, _, _ := runGit(root, []string{"log", "-3", "--format=%h %ad %an — %s", "--date=short"}, 60.0)
			indent := func(text string, max int) string {
				lines := splitLines(strings.TrimSpace(text))
				if len(lines) == 0 {
					return ""
				}
				if max > 0 && len(lines) > max {
					lines = lines[:max]
				}
				out := make([]string, len(lines))
				for i, l := range lines {
					out[i] = "  " + l
				}
				return strings.Join(out, "\n")
			}
			branchTrim := strings.TrimSpace(branch)
			if branchTrim == "" {
				branchTrim = "?"
			}
			rem := indent(remotes, 0)
			if rem == "" {
				rem = "  (none)"
			}
			st := indent(status, 30)
			if st == "" {
				st = "  (clean)"
			}
			rc := indent(last, 0)
			if rc == "" {
				rc = "  (none)"
			}
			lines := []string{
				"repo: " + root,
				"branch: " + branchTrim,
				"describe: " + strings.TrimSpace(describe),
				"remotes:\n" + rem,
				"status:\n" + st,
				"recent commits:\n" + rc,
			}
			return NewResult(strings.Join(lines, "\n")), nil
		},
		Prop{Name: "repo", Default: "."},
	)
}

func gitLogSpec() *ToolSpec {
	return NewSpec(
		"git_log",
		"List commits in a git repository, optionally filtered by a regex over commit messages and/or a path.",
		"local",
		func(ctx *ToolContext, args map[string]any) (ToolResult, error) {
			repo := argString(args, "repo", ".")
			limit := argInt(args, "limit", 30)
			grep, _ := argStringPresent(args, "grep")
			path, _ := argStringPresent(args, "path")
			root, err := repoRoot(ctx, repo)
			if err != nil {
				return ToolResult{}, err
			}
			if limit < 1 {
				limit = 1
			}
			if limit > 200 {
				limit = 200
			}
			gitArgs := []string{"log", fmt.Sprintf("-n%d", limit), "--format=%h %ad %s", "--date=short"}
			if grep != "" {
				gitArgs = append(gitArgs, "-i", "--extended-regexp", "--grep", grep)
			}
			if path != "" {
				gitArgs = append(gitArgs, "--", path)
			}
			code, out, errStr, gerr := runGit(root, gitArgs, 60.0)
			if gerr != nil {
				return ToolResult{}, gerr
			}
			if code != 0 {
				return ToolResult{OK: false, Content: "git log failed: " + firstRunes(strings.TrimSpace(errStr), 500), Data: map[string]any{}}, nil
			}
			trimmed := strings.TrimSpace(out)
			if trimmed == "" {
				trimmed = "(no commits matched)"
			}
			return NewResult(trimmed), nil
		},
		Prop{Name: "repo", Default: "."},
		Prop{Name: "limit", Type: "integer", Default: 30},
		Prop{Name: "grep", Desc: "Case-insensitive regex on commit message"},
		Prop{Name: "path", Desc: "Restrict history to this path"},
	)
}

func findPatchCommitsSpec() *ToolSpec {
	return NewSpec(
		"find_patch_commits",
		"Find security-relevant patch commits in a git repository. Scans commit messages and changed files for security keywords (auth, token, boundary, sanitize, overflow, ...) and lists each commit with its files. Use this to locate patches that may fix a vulnerability, then inspect them with patch_diff.",
		"local",
		func(ctx *ToolContext, args map[string]any) (ToolResult, error) {
			repo := argString(args, "repo", ".")
			keywords, _ := argStringPresent(args, "keywords")
			limit := argInt(args, "limit", 25)
			path, _ := argStringPresent(args, "path")
			root, err := repoRoot(ctx, repo)
			if err != nil {
				return ToolResult{}, err
			}
			if limit < 1 {
				limit = 1
			}
			if limit > 200 {
				limit = 200
			}
			gitArgs := []string{"log", fmt.Sprintf("-n%d", limit), "--format=@@%h\t%ad\t%s", "--date=short", "--name-only"}
			if path != "" {
				gitArgs = append(gitArgs, "--", path)
			}
			code, out, errStr, gerr := runGit(root, gitArgs, 60.0)
			if gerr != nil {
				return ToolResult{}, gerr
			}
			if code != 0 {
				return ToolResult{OK: false, Content: "git log failed: " + firstRunes(strings.TrimSpace(errStr), 500), Data: map[string]any{}}, nil
			}
			words := []string{}
			for _, w := range strings.Split(keywords, ",") {
				w = strings.ToLower(strings.TrimSpace(w))
				if w != "" {
					words = append(words, w)
				}
			}
			if len(words) == 0 {
				words = securityKeywords
			}
			type commit struct {
				hash    string
				date    string
				subject string
				files   []string
				hits    []string
			}
			commits := []*commit{}
			var current *commit
			for _, line := range splitLines(out) {
				if strings.HasPrefix(line, "@@") {
					parts := strings.SplitN(line[2:], "\t", 3)
					c := &commit{files: []string{}, hits: []string{}}
					if len(parts) > 0 {
						c.hash = parts[0]
					}
					if len(parts) > 1 {
						c.date = parts[1]
					}
					if len(parts) > 2 {
						c.subject = parts[2]
					}
					current = c
					commits = append(commits, c)
				} else if strings.TrimSpace(line) != "" && current != nil {
					current.files = append(current.files, strings.TrimSpace(line))
				}
			}
			results := []*commit{}
			for _, c := range commits {
				haystack := strings.ToLower(c.subject + " " + strings.Join(c.files, " "))
				hitSet := map[string]bool{}
				for _, w := range words {
					if strings.Contains(haystack, w) {
						hitSet[w] = true
					}
				}
				if len(hitSet) > 0 {
					for w := range hitSet {
						c.hits = append(c.hits, w)
					}
					sort.Strings(c.hits)
					results = append(results, c)
				}
			}
			if len(results) == 0 {
				return NewResult(fmt.Sprintf("No security-keyword commits among the last %d commits in %s. Try different keywords or a larger limit.", limit, root)), nil
			}
			lines := []string{fmt.Sprintf("%d of %d recent commits in %s matched security keywords:", len(results), len(commits), root)}
			for i, c := range results {
				if i >= 60 {
					break
				}
				lines = append(lines, fmt.Sprintf("\n%s %s %s", c.hash, c.date, c.subject))
				hits := c.hits
				if len(hits) > 10 {
					hits = hits[:10]
				}
				lines = append(lines, "  keywords: "+strings.Join(hits, ", "))
				files := c.files
				if len(files) > 12 {
					files = files[:12]
				}
				fstr := strings.Join(files, ", ")
				if fstr == "" {
					fstr = "(none)"
				}
				lines = append(lines, "  files: "+fstr)
			}
			return NewResult(strings.Join(lines, "\n")), nil
		},
		Prop{Name: "repo", Default: "."},
		Prop{Name: "keywords", Desc: "Comma separated keywords; empty = built-in security keyword set"},
		Prop{Name: "limit", Type: "integer", Default: 25, Desc: "Number of recent commits to inspect"},
		Prop{Name: "path", Desc: "Optional path filter"},
	)
}

func patchDiffSpec() *ToolSpec {
	return NewSpec(
		"patch_diff",
		"Show the unified diff between two git revisions (e.g. base=v1.2.3, head=v1.2.4 or base=<sha>^, head=<sha>) and highlight security-relevant added lines. Use stats_only=true for just the file list and line counts.",
		"local",
		func(ctx *ToolContext, args map[string]any) (ToolResult, error) {
			base := argString(args, "base", "")
			head := argString(args, "head", "HEAD")
			repo := argString(args, "repo", ".")
			path, _ := argStringPresent(args, "path")
			statsOnly := argBool(args, "stats_only", false)
			contextLines := argInt(args, "context", 3)
			maxLines := argInt(args, "max_lines", 700)
			root, err := repoRoot(ctx, repo)
			if err != nil {
				return ToolResult{}, err
			}
			for _, ref := range []string{base, head} {
				if !gitRefRe.MatchString(ref) || strings.HasPrefix(ref, "-") {
					return ToolResult{OK: false, Content: "Invalid git revision " + pyRepr(ref), Data: map[string]any{}}, nil
				}
			}
			if contextLines < 1 {
				contextLines = 1
			}
			if contextLines > 20 {
				contextLines = 20
			}
			diffArgs := []string{"diff", "--no-color", fmt.Sprintf("-U%d", contextLines), base, head}
			if path != "" {
				diffArgs = append(diffArgs, "--", path)
			}
			code, out, errStr, gerr := runGit(root, diffArgs, 120)
			if gerr != nil {
				return ToolResult{}, gerr
			}
			if code != 0 {
				return ToolResult{OK: false, Content: "git diff failed: " + firstRunes(strings.TrimSpace(errStr), 500), Data: map[string]any{}}, nil
			}
			statArgs := []string{"diff", "--stat", base, head}
			fileArgs := []string{"diff", "--name-status", base, head}
			if path != "" {
				statArgs = append(statArgs, "--", path)
				fileArgs = append(fileArgs, "--", path)
			}
			_, stat, _, _ := runGit(root, statArgs, 60.0)
			_, files, _, _ := runGit(root, fileArgs, 60.0)
			if strings.TrimSpace(out) == "" {
				msg := fmt.Sprintf("No diff between %s and %s", base, head)
				if path != "" {
					msg += " for path " + path
				}
				return NewResult(msg + "."), nil
			}
			filesTxt := strings.TrimSpace(files)
			if filesTxt == "" {
				filesTxt = "(none)"
			}
			statTxt := strings.TrimSpace(stat)
			if statTxt == "" {
				statTxt = "(none)"
			}
			header := []string{fmt.Sprintf("Diff %s..%s in %s", base, head, root), "Changed files:", filesTxt, "Stats:", statTxt}
			if statsOnly {
				return NewResult(strings.Join(header, "\n")), nil
			}
			hints := hintLines(out)
			if len(hints) > 0 {
				header = append(header, "Security-relevant keywords in added lines:")
				header = append(header, hints...)
			}
			lines := splitLines(out)
			limit := maxLines
			if limit < 50 {
				limit = 50
			}
			if limit > 3000 {
				limit = 3000
			}
			bodyLines := lines
			if len(bodyLines) > limit {
				bodyLines = bodyLines[:limit]
			}
			body := strings.Join(bodyLines, "\n")
			if len(lines) > limit {
				body += fmt.Sprintf("\n... [diff truncated: showing %d of %d lines; use path or stats_only]", limit, len(lines))
			}
			return NewResult(strings.Join(header, "\n") + "\n\n" + body), nil
		},
		Prop{Name: "repo", Default: "."},
		Prop{Name: "base", Desc: "Base revision (older)", Required: true},
		Prop{Name: "head", Default: "HEAD", Desc: "Head revision (newer)"},
		Prop{Name: "path", Desc: "Optional path filter"},
		Prop{Name: "stats_only", Type: "boolean", Default: false},
		Prop{Name: "context", Type: "integer", Default: 3},
		Prop{Name: "max_lines", Type: "integer", Default: 700},
	)
}

func gitShowCommitSpec() *ToolSpec {
	return NewSpec(
		"git_show_commit",
		"Show the full patch and metadata of a single commit (short hash or ref).",
		"local",
		func(ctx *ToolContext, args map[string]any) (ToolResult, error) {
			commit := argString(args, "commit", "")
			repo := argString(args, "repo", ".")
			maxLines := argInt(args, "max_lines", 500)
			if !gitRefRe.MatchString(commit) || strings.HasPrefix(commit, "-") {
				return ToolResult{OK: false, Content: "Invalid commit ref " + pyRepr(commit), Data: map[string]any{}}, nil
			}
			root, err := repoRoot(ctx, repo)
			if err != nil {
				return ToolResult{}, err
			}
			code, out, errStr, gerr := runGit(root, []string{"show", "--no-color", "--stat", "--patch", commit}, 120)
			if gerr != nil {
				return ToolResult{}, gerr
			}
			if code != 0 {
				return ToolResult{OK: false, Content: "git show failed: " + firstRunes(strings.TrimSpace(errStr), 500), Data: map[string]any{}}, nil
			}
			lines := splitLines(out)
			limit := maxLines
			if limit < 50 {
				limit = 50
			}
			if limit > 3000 {
				limit = 3000
			}
			bodyLines := lines
			if len(bodyLines) > limit {
				bodyLines = bodyLines[:limit]
			}
			body := strings.Join(bodyLines, "\n")
			if len(lines) > limit {
				body += fmt.Sprintf("\n... [truncated: showing %d of %d lines]", limit, len(lines))
			}
			hints := hintLines(out)
			if len(hints) > 0 {
				body += "\n\nSecurity-relevant keywords in added lines:\n" + strings.Join(hints, "\n")
			}
			return NewResult(body), nil
		},
		Prop{Name: "repo", Default: "."},
		Prop{Name: "commit", Required: true},
		Prop{Name: "max_lines", Type: "integer", Default: 500},
	)
}
