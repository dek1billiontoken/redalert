# RedAlert

RedAlert is a free, open-source, MIT-licensed AI-assisted security-testing CLI
written in Go. It combines an interactive terminal UI, a headless command,
scope-aware tools, specialist agents, persistent sessions, and Markdown/JSON
reports.

> **Authorized testing only.** Use RedAlert only on systems you own or have
> explicit permission to assess. Configure and confirm scope before active
> testing. RedAlert is a tool, not authorization.

## Quick start

Requirements: Go 1.24.2 or newer and an OpenAI-compatible model endpoint.
Ollama is the default provider; it must be installed and running separately.

```sh
git clone https://github.com/redalert/redalert.git
cd redalert
go build -o redalert ./cmd/redalert
./redalert
```

Windows PowerShell:

```powershell
git clone https://github.com/redalert/redalert.git
Set-Location redalert
go build -o redalert.exe .\cmd\redalert
.\redalert.exe
```

Configure the provider in the TUI with **F4**, or from a terminal:

```sh
redalert config --provider ollama
redalert config --show
```

See [Installation](docs/installation.md) and [Configuration](docs/configuration.md)
for platform-specific setup and provider options.

## Headless example

Provide a target allowlist and explicitly confirm authorization:

```sh
redalert run "Review the authorized lab host" \
  --scope 192.0.2.10 --authorized
```

Runs persist as sessions and export a report when the turn completes. Use
`--json-events` for JSON Lines output, `--quiet` for the final summary only, or
`--session ID` to continue an existing session.

## Documentation

- [Installation and first run](docs/installation.md)
- [Configuration and providers](docs/configuration.md)
- [User guide: TUI, CLI, sessions, reports](docs/user-guide.md)
- [Scope and safety model](docs/scope-and-safety.md)
- [Built-in tool reference](docs/tools-reference.md)
- [C2 lab guide](docs/c2-lab-guide.md)
- [Architecture](docs/architecture.md)
- [Development and testing](docs/development.md)

## Project status

RedAlert is an actively developed security-testing framework. Network activity,
model output, optional external binaries, and generated payloads must be
reviewed by the operator. See the safety guide for limitations and operational
guidance.

## License

MIT. See [LICENSE](LICENSE).
