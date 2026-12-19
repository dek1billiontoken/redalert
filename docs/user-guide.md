# User guide

## Launching

Run `redalert` or `redalert tui` to open the interactive terminal UI. Start
with `redalert --help` to list commands.

The TUI has a transcript/input column and an engagement panel showing
session statistics, findings, and recent activity.

## TUI keys

| Key | Action |
|---|---|
| `F1` | Help |
| `F2` | New session |
| `F3` | Edit authorized scope |
| `F4` | Model/provider settings |
| `F5` | Export and preview report |
| `F6` | Load a saved session |
| `Tab` | Toggle focus between input and findings |
| `Up` / `Down` while findings focused | Select a finding |
| `Enter` while finding selected | Print finding details |
| `Ctrl+X` | Cancel the current turn |
| `Ctrl+L` | Clear transcript view |
| `Ctrl+Q` or `Ctrl+C` | Exit |

Use **F3** to enter targets one per line and explicitly confirm authorization.
Scope belongs to the current session. The header shows whether scope is
missing, unconfirmed, or authorized.

## Slash commands

| Command | Purpose |
|---|---|
| `/help` | Open help |
| `/scope` | Open the scope editor |
| `/scope add <target>` | Add a scope entry; review/confirm it in F3 |
| `/scope remove <target>` | Remove a scope entry |
| `/model` or `/config` | Open model settings |
| `/new` | Start a new session |
| `/sessions` | Open the saved-session picker |
| `/load <session-id>` | Load a session by ID |
| `/report [directory]` | Export and preview Markdown/JSON |
| `/findings` | List recorded findings |
| `/tools` | List available tools |
| `/c2` | Show this session's C2 status and recent loot |
| `/cancel` | Cancel the current turn |
| `/clear` | Clear the transcript view |
| `/quit`, `/exit`, `/q` | Exit |

The transcript clear command only clears the visible transcript; it does not
delete stored session events or findings.

## Headless runs

Every headless run must supply at least one scope entry and `--authorized`:

```sh
redalert run "Enumerate the approved lab host" \
  --scope 192.0.2.10 --authorized
```

Multiple entries may be supplied by repeating `--scope` or as comma-separated
values:

```sh
redalert run "Review the lab" \
  --scope 192.0.2.10 --scope '*.lab.example' --authorized
```

Relevant options:

| Option | Purpose |
|---|---|
| `--session ID` | Continue an existing session |
| `--provider NAME` | Override provider |
| `--model NAME` | Override model |
| `--base-url URL` | Override API base URL |
| `--api-key KEY` | Override API key for this process |
| `--max-steps N` | Override orchestrator step budget |
| `--temperature N` | Override sampling temperature |
| `--no-stream` | Disable streaming |
| `--quiet` | Print only the final summary (not JSON mode) |
| `--json-events` | Emit events as JSON Lines |
| `--workspace PATH` | Override workspace |
| `--home PATH` | Use another RedAlert home |

Example JSON Lines run:

```sh
redalert run "Inspect approved host" \
  --scope 192.0.2.10 --authorized --json-events
```

Headless mode stops RedAlert-managed C2 listeners when the command exits.
Interrupting a run requests cancellation.

## Sessions and reports

```sh
redalert sessions list
redalert sessions show SESSION_ID
redalert sessions delete SESSION_ID
redalert report SESSION_ID
redalert report SESSION_ID --output ./reports
redalert report SESSION_ID --print
redalert report SESSION_ID --stdout-json
```

`redalert run` creates a session unless `--session` is supplied. Sessions
store messages, events, findings, notes, model, scope, and workspace metadata
in SQLite. The TUI can resume sessions using F6 or `/load`.

Reports include session details, scope, findings, notes, and selected
tool-related events. Review generated reports before sharing them; they may
contain sensitive target and evidence information.

## Troubleshooting

Run `redalert doctor` to inspect the selected provider, key presence, local
write access, endpoint connectivity, and optional external binaries. The
doctor command makes a request to the configured model endpoint.

If model setup is missing, configure a provider using F4 or:

```sh
redalert config --provider ollama
```

If active tools refuse a target, check that the target is within the current
session scope and that authorization is confirmed. See
[Scope and safety](scope-and-safety.md).
