package tools

import (
	"bufio"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

type magicEntry struct {
	prefix []byte
	label  string
}

var magicList = []magicEntry{
	{[]byte{0x7f, 'E', 'L', 'F'}, "ELF executable"},
	{[]byte("MZ"), "PE/DOS executable"},
	{[]byte{'P', 'K', 0x03, 0x04}, "ZIP archive / Office document"},
	{[]byte("%PDF-"), "PDF document"},
	{[]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}, "PNG image"},
	{[]byte{0xff, 0xd8, 0xff}, "JPEG image"},
	{[]byte{0x1f, 0x8b}, "gzip archive"},
	{[]byte("BZh"), "bzip2 archive"},
	{[]byte{0xfd, '7', 'z', 'X', 'Z', 0x00}, "xz archive"},
	{[]byte{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c}, "7z archive"},
	{[]byte("Rar!"), "RAR archive"},
	{[]byte("SQLite format 3\x00"), "SQLite database"},
	{[]byte{0xca, 0xfe, 0xba, 0xbe}, "Mach-O / Java class (fat)"},
	{[]byte{0xcf, 0xfa, 0xed, 0xfe}, "Mach-O 64-bit"},
	{[]byte("#!"), "script with shebang"},
}

func describeMagic(data []byte) string {
	for _, m := range magicList {
		if len(data) >= len(m.prefix) && string(data[:len(m.prefix)]) == string(m.prefix) {
			return m.label
		}
	}
	head := data
	if len(head) > 64 {
		head = head[:64]
	}
	printable := true
	for _, b := range head {
		if b < 0x20 || b > 0x7e {
			printable = false
			break
		}
	}
	noNul := true
	lim := len(data)
	if lim > 1024 {
		lim = 1024
	}
	for _, b := range data[:lim] {
		if b == 0 {
			noNul = false
			break
		}
	}
	if printable || noNul {
		return "text / unknown"
	}
	return "binary / unknown"
}

func latin1(data []byte) string {
	r := make([]rune, len(data))
	for i, b := range data {
		r[i] = rune(b)
	}
	return string(r)
}

func splitLines(text string) []string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	text = strings.ReplaceAll(text, "\u2028", "\n")
	text = strings.ReplaceAll(text, "\u2029", "\n")
	lines := strings.Split(text, "\n")
	// Python splitlines drops a trailing empty line produced by a final newline.
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}

func decodeUTF8Lossy(data []byte) string {
	if utf8.Valid(data) {
		return string(data)
	}
	return strings.ToValidUTF8(string(data), "\uFFFD")
}

func readFileSpec() *ToolSpec {
	return NewSpec(
		"read_file",
		"Read a text file (source code, config, logs, exploit output). Relative paths resolve inside the workspace. Returns numbered lines; use start_line/end_line to page through large files.",
		"local",
		func(ctx *ToolContext, args map[string]any) (ToolResult, error) {
			path := argString(args, "path", "")
			target, err := ctx.Resolve(path, false)
			if err != nil {
				return ToolResult{}, err
			}
			st, err := os.Stat(target)
			if err != nil {
				return ToolResult{OK: false, Content: "File not found: " + target, Data: map[string]any{}}, nil
			}
			if st.IsDir() {
				return ToolResult{OK: false, Content: target + " is a directory; use list_dir.", Data: map[string]any{}}, nil
			}
			raw, err := os.ReadFile(target)
			if err != nil {
				return ToolResult{}, &ToolError{Type: "OSError", Msg: err.Error()}
			}
			if len(raw) > 4096 {
				hasNul := false
				for _, b := range raw[:4096] {
					if b == 0 {
						hasNul = true
						break
					}
				}
				if hasNul {
					label := describeMagic(raw)
					if label != "script with shebang" && label != "text / unknown" {
						preview := raw
						if len(preview) > 2000 {
							preview = preview[:2000]
						}
						return ToolResult{OK: true, Content: fmt.Sprintf("Binary file (%s, %d bytes). First bytes as latin-1:\n%s", label, len(raw), latin1(preview)), Data: map[string]any{}}, nil
					}
				}
			}
			lines := splitLines(decodeUTF8Lossy(raw))
			start := argInt(args, "start_line", 1)
			if start < 1 {
				start = 1
			}
			maxLines := argInt(args, "max_lines", 300)
			if maxLines < 1 {
				maxLines = 1
			}
			if maxLines > 800 {
				maxLines = 800
			}
			end := start + maxLines - 1
			if _, has := args["end_line"]; has && args["end_line"] != nil {
				end = argInt(args, "end_line", end)
			}
			if end > start+maxLines-1 {
				end = start + maxLines - 1
			}
			if end > len(lines) {
				end = len(lines)
			}
			if start > len(lines) {
				return ToolResult{OK: true, Content: fmt.Sprintf("%s: %d lines total; start_line %d is past EOF.", target, len(lines), start), Data: map[string]any{}}, nil
			}
			var b strings.Builder
			for idx := start; idx <= end; idx++ {
				if idx > start {
					b.WriteString("\n")
				}
				fmt.Fprintf(&b, "%5d | %s", idx, lines[idx-1])
			}
			if end < len(lines) {
				fmt.Fprintf(&b, "\n\n[%s — lines %d-%d of %d]", target, start, end, len(lines))
			} else {
				fmt.Fprintf(&b, "\n\n[%s — %d lines]", target, len(lines))
			}
			return ToolResult{OK: true, Content: b.String(), Data: map[string]any{}}, nil
		},
		Prop{Name: "path", Required: true},
		Prop{Name: "start_line", Type: "integer", Default: 1},
		Prop{Name: "end_line", Type: "integer", Desc: "Inclusive end line (default start+300)"},
		Prop{Name: "max_lines", Type: "integer", Default: 300},
	)
}

func writeFileSpec() *ToolSpec {
	return NewSpec(
		"write_file",
		"Create or overwrite a file inside the workspace (e.g. PoC scripts, extracted artifacts, notes). Parent directories are created automatically. Writes outside the workspace are rejected.",
		"local",
		func(ctx *ToolContext, args map[string]any) (ToolResult, error) {
			path := argString(args, "path", "")
			content := argString(args, "content", "")
			appendMode := argBool(args, "append", false)
			target, err := ctx.Resolve(path, true)
			if err != nil {
				return ToolResult{}, err
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return ToolResult{}, &ToolError{Type: "OSError", Msg: err.Error()}
			}
			flags := os.O_CREATE | os.O_WRONLY
			if appendMode {
				flags |= os.O_APPEND
			} else {
				flags |= os.O_TRUNC
			}
			f, err := os.OpenFile(target, flags, 0o644)
			if err != nil {
				return ToolResult{}, &ToolError{Type: "OSError", Msg: err.Error()}
			}
			_, werr := f.WriteString(content)
			cerr := f.Close()
			if werr != nil {
				return ToolResult{}, &ToolError{Type: "OSError", Msg: werr.Error()}
			}
			if cerr != nil {
				return ToolResult{}, &ToolError{Type: "OSError", Msg: cerr.Error()}
			}
			st, err := os.Stat(target)
			size := int64(0)
			if err == nil {
				size = st.Size()
			}
			verb := "Wrote"
			if appendMode {
				verb = "Appended to"
			}
			return ToolResult{OK: true, Content: fmt.Sprintf("%s %s (%d bytes on disk).", verb, target, size), Data: map[string]any{}}, nil
		},
		Prop{Name: "path", Desc: "Path relative to the workspace", Required: true},
		Prop{Name: "content", Required: true},
		Prop{Name: "append", Type: "boolean", Default: false},
	)
}

func listDirSpec() *ToolSpec {
	return NewSpec(
		"list_dir",
		"List files and directories for a path (default: workspace root).",
		"local",
		func(ctx *ToolContext, args map[string]any) (ToolResult, error) {
			path := argString(args, "path", ".")
			target, err := ctx.Resolve(path, false)
			if err != nil {
				return ToolResult{}, err
			}
			st, err := os.Stat(target)
			if err != nil {
				return ToolResult{OK: false, Content: "Path not found: " + target, Data: map[string]any{}}, nil
			}
			if !st.IsDir() {
				return ToolResult{OK: true, Content: fmt.Sprintf("%s (file, %d bytes)", target, st.Size()), Data: map[string]any{}}, nil
			}
			dirEntries, err := os.ReadDir(target)
			if err != nil {
				return ToolResult{}, &ToolError{Type: "OSError", Msg: err.Error()}
			}
			type entry struct {
				name  string
				isDir bool
				size  int64
				ok    bool
			}
			entries := make([]entry, 0, len(dirEntries))
			for _, de := range dirEntries {
				info, e := de.Info()
				ent := entry{name: de.Name(), isDir: de.IsDir()}
				if e == nil {
					ent.size = info.Size()
					ent.ok = true
					ent.isDir = info.IsDir()
				}
				entries = append(entries, ent)
			}
			sort.SliceStable(entries, func(i, j int) bool {
				fi := !entries[i].isDir
				fj := !entries[j].isDir
				if fi != fj {
					return !fi
				}
				return strings.ToLower(entries[i].name) < strings.ToLower(entries[j].name)
			})
			lines := []string{}
			for i, ent := range entries {
				if i >= 500 {
					break
				}
				if ent.isDir {
					lines = append(lines, "  [dir]  "+ent.name+"/")
				} else if ent.ok {
					lines = append(lines, fmt.Sprintf("  %10d  %s", ent.size, ent.name))
				} else {
					lines = append(lines, fmt.Sprintf("  %10s  %s", "?", ent.name))
				}
			}
			more := ""
			if len(entries) > 500 {
				more = fmt.Sprintf("\n... (%d more)", len(entries)-500)
			}
			content := fmt.Sprintf("%s: %d entries\n%s%s", target, len(entries), strings.Join(lines, "\n"), more)
			return ToolResult{OK: true, Content: content, Data: map[string]any{}}, nil
		},
		Prop{Name: "path", Default: "."},
	)
}

func fileInfoSpec() *ToolSpec {
	return NewSpec(
		"file_info",
		"Identify a file's type (magic bytes), size, and MD5/SHA-1/SHA-256 hashes. Useful for binary analysis triage.",
		"local",
		func(ctx *ToolContext, args map[string]any) (ToolResult, error) {
			path := argString(args, "path", "")
			target, err := ctx.Resolve(path, false)
			if err != nil {
				return ToolResult{}, err
			}
			st, err := os.Stat(target)
			if err != nil || !st.Mode().IsRegular() {
				return ToolResult{OK: false, Content: "Not a file: " + target, Data: map[string]any{}}, nil
			}
			data, err := os.ReadFile(target)
			if err != nil {
				return ToolResult{}, &ToolError{Type: "OSError", Msg: err.Error()}
			}
			m := md5.Sum(data)
			s1 := sha1.Sum(data)
			s256 := sha256.Sum256(data)
			lines := []string{
				"path: " + target,
				fmt.Sprintf("size: %d bytes", len(data)),
				"type: " + describeMagic(data),
				"md5: " + hex.EncodeToString(m[:]),
				"sha1: " + hex.EncodeToString(s1[:]),
				"sha256: " + hex.EncodeToString(s256[:]),
			}
			if len(data) > 20 && string(data[:4]) == "\x7fELF" {
				class := "32-bit"
				if data[4] == 2 {
					class = "64-bit"
				}
				endian := "big"
				if data[5] == 1 {
					endian = "little"
				}
				lines = append(lines, fmt.Sprintf("ELF class: %s, endian: %s", class, endian))
			}
			if len(data) > 0x40 && string(data[:2]) == "MZ" {
				peOffset := int(binary.LittleEndian.Uint32(data[0x3C:0x40]))
				if peOffset >= 0 && peOffset+4 <= len(data) && string(data[peOffset:peOffset+4]) == "PE\x00\x00" && peOffset+6 <= len(data) {
					machine := binary.LittleEndian.Uint16(data[peOffset+4 : peOffset+6])
					machines := map[uint16]string{0x14C: "x86", 0x8664: "x64", 0x1C0: "ARM", 0xAA64: "ARM64"}
					label, ok := machines[machine]
					if !ok {
						label = fmt.Sprintf("0x%x", machine)
					}
					lines = append(lines, "PE machine: "+label)
				}
			}
			return ToolResult{OK: true, Content: strings.Join(lines, "\n"), Data: map[string]any{}}, nil
		},
		Prop{Name: "path", Required: true},
	)
}

func stringsExtractSpec() *ToolSpec {
	return NewSpec(
		"strings_extract",
		"Extract printable ASCII strings from a binary or file (like `strings`). Optionally filter with a regex.",
		"local",
		func(ctx *ToolContext, args map[string]any) (ToolResult, error) {
			path := argString(args, "path", "")
			target, err := ctx.Resolve(path, false)
			if err != nil {
				return ToolResult{}, err
			}
			st, err := os.Stat(target)
			if err != nil || !st.Mode().IsRegular() {
				return ToolResult{OK: false, Content: "Not a file: " + target, Data: map[string]any{}}, nil
			}
			data, err := os.ReadFile(target)
			if err != nil {
				return ToolResult{}, &ToolError{Type: "OSError", Msg: err.Error()}
			}
			minLen := argInt(args, "min_length", 5)
			if minLen < 3 {
				minLen = 3
			}
			rx := regexp.MustCompile(fmt.Sprintf("[\\x20-\\x7e]{%d,}", minLen))
			rawMatches := rx.FindAll(data, -1)
			matches := make([]string, 0, len(rawMatches))
			for _, m := range rawMatches {
				matches = append(matches, string(m))
			}
			grep, hasGrep := argStringPresent(args, "grep")
			if hasGrep && grep != "" {
				grx, err := regexp.Compile("(?i)" + grep)
				if err != nil {
					return ToolResult{OK: false, Content: "Invalid grep regex: " + err.Error(), Data: map[string]any{}}, nil
				}
				filtered := []string{}
				for _, m := range matches {
					if grx.MatchString(m) {
						filtered = append(filtered, m)
					}
				}
				matches = filtered
			}
			limit := argInt(args, "limit", 300)
			if limit < 1 {
				limit = 1
			}
			if limit > 2000 {
				limit = 2000
			}
			shown := matches
			if len(shown) > limit {
				shown = shown[:limit]
			}
			more := ""
			if len(matches) > len(shown) {
				more = fmt.Sprintf("\n... (%d more matches)", len(matches)-len(shown))
			}
			grepPart := ""
			if hasGrep && grep != "" {
				grepPart = " for /" + grep + "/"
			}
			header := fmt.Sprintf("Strings from %s (%d matches%s):", filepath.Base(target), len(matches), grepPart)
			return ToolResult{OK: true, Content: header + "\n" + strings.Join(shown, "\n") + more, Data: map[string]any{}}, nil
		},
		Prop{Name: "path", Required: true},
		Prop{Name: "min_length", Type: "integer", Default: 5},
		Prop{Name: "limit", Type: "integer", Default: 300},
		Prop{Name: "grep", Desc: "Optional regex filter"},
	)
}

func grepWorkspaceSpec() *ToolSpec {
	return NewSpec(
		"grep_workspace",
		"Search text files inside the workspace with a regular expression. Returns matching file:line:text entries.",
		"local",
		func(ctx *ToolContext, args map[string]any) (ToolResult, error) {
			pattern := argString(args, "pattern", "")
			path := argString(args, "path", ".")
			maxResults := argInt(args, "max_results", 100)
			target, err := ctx.Resolve(path, false)
			if err != nil {
				return ToolResult{}, err
			}
			rx, err := regexp.Compile(pattern)
			if err != nil {
				return ToolResult{OK: false, Content: "Invalid regex: " + err.Error(), Data: map[string]any{}}, nil
			}
			files := []string{}
			if st, serr := os.Stat(target); serr == nil && st.Mode().IsRegular() {
				files = append(files, target)
			} else {
				_ = filepath.WalkDir(target, func(p string, d os.DirEntry, werr error) error {
					if werr != nil {
						return nil
					}
					if d.IsDir() {
						if d.Name() == ".git" {
							return filepath.SkipDir
						}
						return nil
					}
					info, ierr := d.Info()
					if ierr != nil || !info.Mode().IsRegular() || info.Size() >= 2_000_000 {
						return nil
					}
					files = append(files, p)
					return nil
				})
			}
			limit := maxResults
			if limit < 1 {
				limit = 1
			}
			if limit > 1000 {
				limit = 1000
			}
			hits := []string{}
			for _, file := range files {
				if len(hits) >= limit {
					break
				}
				f, oerr := os.Open(file)
				if oerr != nil {
					continue
				}
				reader := bufio.NewReader(f)
				lineno := 0
				for len(hits) < limit {
					line, rerr := reader.ReadString('\n')
					if len(line) == 0 && rerr != nil {
						if rerr != io.EOF {
							// skip unreadable remainder
						}
						break
					}
					lineno++
					clean := strings.TrimRight(line, "\r\n")
					if rx.MatchString(clean) {
						clean = strings.TrimRightFunc(clean, func(r rune) bool {
							return r == ' ' || r == '\t' || r == '\r' || r == '\n' || r == '\v' || r == '\f'
						})
						hits = append(hits, fmt.Sprintf("%s:%d: %s", file, lineno, firstRunes(clean, 240)))
					}
					if rerr == io.EOF {
						break
					}
					if rerr != nil {
						break
					}
				}
				_ = f.Close()
			}
			if len(hits) == 0 {
				return ToolResult{OK: true, Content: fmt.Sprintf("No matches for /%s/ under %s", pattern, target), Data: map[string]any{}}, nil
			}
			return ToolResult{OK: true, Content: fmt.Sprintf("%d match(es) for /%s/:\n%s", len(hits), pattern, strings.Join(hits, "\n")), Data: map[string]any{}}, nil
		},
		Prop{Name: "pattern", Required: true},
		Prop{Name: "path", Default: "."},
		Prop{Name: "max_results", Type: "integer", Default: 100},
	)
}
