package tools

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

func runCommandSpec() *ToolSpec {
	return NewSpec(
		"run_command",
		`Run a shell command in the workspace and return exit code, stdout and stderr (truncated). Use for running PoC scripts, curl, openssl, git, or other CLI tools not covered by dedicated tools. The working directory defaults to the session workspace. Commands that touch the network must target hosts inside the authorized scope; prefer the dedicated scope-checked tools where possible. Avoid destructive, denial-of-service or persistence actions unless the user explicitly requested them.`,
		"local",
		func(ctx *ToolContext, args map[string]any) (ToolResult, error) {
			command := argString(args, "command", "")
			cwd := argString(args, "cwd", ".")
			timeout := argFloat(args, "timeout", 120)
			workdir, err := ctx.Resolve(cwd, false)
			if err != nil {
				return ToolResult{}, err
			}
			if st, err := os.Stat(workdir); err != nil || !st.IsDir() {
				return ToolResult{OK: false, Content: "Working directory does not exist: " + workdir, Data: map[string]any{}}, nil
			}
			if timeout < 1.0 {
				timeout = 1.0
			}
			if timeout > 1800.0 {
				timeout = 1800.0
			}
			parent := ctx.Ctx
			if parent == nil {
				parent = context.Background()
			}
			runCtx, cancel := context.WithTimeout(parent, time.Duration(timeout*float64(time.Second)))
			defer cancel()
			var cmd *exec.Cmd
			if runtime.GOOS == "windows" {
				cmd = exec.CommandContext(runCtx, "cmd", "/C", command)
			} else {
				cmd = exec.CommandContext(runCtx, "/bin/sh", "-c", command)
			}
			cmd.Dir = workdir
			cmd.Env = append(os.Environ(), "REDALERT_WORKSPACE="+ctx.Workspace)
			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			// Kill the whole process tree on timeout/cancel where possible.
			configureProcessGroup(cmd)
			if err := cmd.Start(); err != nil {
				return ToolResult{OK: false, Content: "Failed to start command: " + err.Error(), Data: map[string]any{}}, nil
			}
			waitErr := cmd.Wait()
			if runCtx.Err() == context.DeadlineExceeded || (errors.Is(runCtx.Err(), context.Canceled) && parent.Err() == nil) {
				killProcessTree(cmd)
				return ToolResult{OK: false, Content: fmt.Sprintf("Command timed out after %.0fs and was killed: %s", timeout, firstRunes(command, 200)), Data: map[string]any{}}, nil
			}
			if parent.Err() != nil {
				killProcessTree(cmd)
				return ToolResult{}, parent.Err()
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
			out := strings.TrimSpace(stdout.String())
			errOut := strings.TrimSpace(stderr.String())
			parts := []string{"$ " + command, fmt.Sprintf("exit_code: %d", exitCode)}
			if out != "" {
				parts = append(parts, "stdout:\n"+out)
			}
			if errOut != "" {
				parts = append(parts, "stderr:\n"+firstRunes(errOut, 4000))
			}
			if out == "" && errOut == "" {
				parts = append(parts, "(no output)")
			}
			return ToolResult{OK: exitCode == 0, Content: strings.Join(parts, "\n"), Data: map[string]any{"exit_code": exitCode}}, nil
		},
		Prop{Name: "command", Desc: "Command line to execute", Required: true},
		Prop{Name: "cwd", Desc: "Working directory (relative to workspace)", Default: "."},
		Prop{Name: "timeout", Type: "number", Desc: "Seconds before the process is killed", Default: 120},
	)
}
