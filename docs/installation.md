# Installation and first run

## Requirements

- Go 1.24.2 or newer (the module declares Go 1.24.2).
- A model server or OpenAI-compatible API endpoint.
- Optional scanner binaries are only needed for their corresponding wrappers.

RedAlert does not install, start, or manage Ollama or other model services.

## Build from source

Clone the repository and build the CLI:

```sh
git clone <repository-url>
cd redalert
go build -o redalert ./cmd/redalert
```

Run it:

```sh
./redalert
```

Windows PowerShell:

```powershell
git clone <repository-url>
Set-Location redalert
go build -o redalert.exe .\cmd\redalert
.\redalert.exe
```

The default command launches the TUI. Use `redalert --help` for the top-level
command list and `redalert <command> --help` for command-specific flags.

## First-run checklist

1. Start a compatible model endpoint.
2. Launch `redalert`.
3. Press **F4** to select/configure a provider and model. Use **Test** before
   saving if you want to check endpoint connectivity.
4. Press **F3** to add authorized targets and tick the authorization
   confirmation.
5. Enter a bounded objective. Review tool activity and findings.
6. Press **F5** or use `/report` to export the engagement report.

The default model preset is Ollama at `http://localhost:11434/v1` with model
`qwen3-coder`. This preset does not install the model. Configure the model in
your model server first.

## Optional external tools

RedAlert includes built-in network, workspace, GitHub, finding, and reporting
tools. Some scanner wrappers additionally use executables on `PATH`, such as
`nmap`, `nuclei`, `ffuf`, `sqlmap`, `nikto`, `whatweb`, `subfinder`, and
`searchsploit`. These are optional and are not installed by RedAlert.

Check availability with:

```sh
redalert tools
```

Installing an external binary does not expand authorization or scope.

## Data locations

By default, configuration and the SQLite database live under
`~/.redalert` (the user's home directory on the current platform). Session
workspaces and reports are created under the configured RedAlert home or
workspace. Override the home with `--home PATH` or `REDALERT_HOME`.

See [Configuration](configuration.md) for precedence and environment
variables, and [Development](development.md) for build/test commands.
