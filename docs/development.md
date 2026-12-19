# Development and testing

## Prerequisites

- Go 1.24.2 or newer.
- Git.
- A model endpoint is optional for unit tests; no live model is required by
  the test suite.

## Build, test, vet

From the repository root:

```sh
go test ./...
go vet ./...
go build ./...
```

Build the executable:

```sh
go build -o redalert ./cmd/redalert
```

Windows:

```powershell
go build -o redalert.exe .\cmd\redalert
```

The tests cover scope matching, CLI parsing, LLM fallback parsing,
orchestrator response persistence, store/report round trips, and TUI startup
and interactions. Tests do not make real provider requests or validate a
deployed C2 network.

## Repository layout

```text
cmd/redalert/       CLI entry point
internal/agent/     orchestration and delegation
internal/c2/        C2 protocol/server
internal/cli/       CLI commands and flags
internal/config/    provider/config handling
internal/events/    shared event types
internal/llm/       OpenAI-compatible client
internal/prompts/   agent prompts
internal/report/    Markdown/JSON export
internal/scope/     scope enforcement
internal/store/     SQLite persistence
internal/tools/     built-in tool registry/handlers
internal/tui/       Bubble Tea application
docs/               user and developer documentation
```

## Contribution workflow

1. Read the relevant package and existing tests before changing behavior.
2. Keep changes focused and follow existing Go package boundaries.
3. Add or update tests for behavior changes.
4. Run `gofmt` on changed Go files.
5. Run `go test ./...`, `go vet ./...`, and `go build ./...`.
6. Update user-facing documentation when commands, defaults, safety
   boundaries, or tool behavior changes.
7. Never include API keys, C2 tokens, private findings, or real target
   information in tests, examples, or commits.

## Adding or changing a tool

Tool implementations live in `internal/tools`. Register the spec with the
built-in registry, define a clear description and JSON parameter schema, use
the tool context's scope/workspace/store/event interfaces, and return a
structured result. Active target operations must use the scope gate. Keep
operations bounded, provide useful errors, and document the tool in
`docs/tools-reference.md`.

## Security-sensitive changes

Changes to scope checks, active network tools, shell execution, C2, file
resolution, or API-key handling require special care. Prefer safe local tests,
do not test against a real target without explicit authorization, and do not
weaken guards to make a test pass.

## Release notes

There is currently no documented release automation or release checklist in
the repository. Verify the build and tests manually before distributing a
binary.
