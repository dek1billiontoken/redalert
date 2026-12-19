# Architecture

## Overview

RedAlert is a Go CLI with an interactive Bubble Tea UI and a headless
single-turn mode. The orchestrator talks to an OpenAI-compatible chat client,
exposes registered tool schemas, executes returned tool calls, persists
messages/events, and emits events to the active renderer.

```text
CLI (cmd/redalert)
       |
  internal/cli -------- headless event renderer
       |
  internal/tui -------- Bubble Tea view, modals, input
       |
  internal/agent ------- orchestrator + specialist delegation
       |                     |
       |                 tool registry
       |                     |
       +---- LLM client      +---- internal/tools
                                  |-- scope checks
                                  |-- workspace/Git/GitHub
                                  |-- network/scanner tools
                                  |-- C2
                                  +-- findings/notes
       |
  internal/store ------- SQLite sessions/messages/events/findings/notes
       |
  internal/report ------ Markdown and JSON exports
```

## Packages

| Package | Responsibility |
|---|---|
| `cmd/redalert` | Process entry point; delegates to `cli.Main`. |
| `internal/cli` | Argument parsing, configuration overrides, headless run, sessions, reports, doctor, and tool listing. |
| `internal/tui` | Bubble Tea application, transcript/activity rendering, key handling, slash commands, and modals. |
| `internal/agent` | Orchestrator loop, tool-call handling, specialist delegation, cancellation, usage stats, and session persistence. |
| `internal/llm` | OpenAI-compatible request/response handling, streaming, usage parsing, and fallback tool-call parsing. |
| `internal/tools` | Tool definitions, JSON schemas, registry, scope/workspace context, and built-in tool handlers. |
| `internal/scope` | Scope normalization, target matching, and authorization checks. |
| `internal/store` | SQLite schema and session/message/event/finding/note persistence. |
| `internal/report` | Markdown/JSON report rendering and export. |
| `internal/c2` | HTTP listener, enrollment/check-in, task queue/results, beacon templates, and loot handling. |
| `internal/config` | Provider presets, TOML-like configuration persistence, environment overrides, and defaults. |
| `internal/events` | Event data structure and emission type shared by agent and renderers. |
| `internal/prompts` | Orchestrator and specialist prompts and tool subsets. |

## Agent turn flow

1. The CLI/TUI creates or loads a session, workspace, store, and LLM client.
2. User input is persisted as an orchestrator message.
3. The orchestrator builds a runtime prompt including session, workspace,
   scope, platform, and step budgets.
4. The model receives tool schemas from the registry.
5. Tool calls are validated/executed, and tool results are added to the
   conversation and persisted. Events are emitted for renderers.
6. The loop continues until a final response, `finish`, cancellation, error,
   or step budget handling.
7. Headless runs export reports after successful completion; TUI users can
   export with F5 or `/report`.

Specialists use a bounded subset of tools and share the session's scope,
workspace, store, and cancellation context. Delegation does not grant broader
permissions.

## Persistence model

SQLite stores:

- Sessions and their model, scope, workspace, and status metadata.
- Per-agent conversation messages and tool-call relationships.
- Event history used for transcript replay.
- Findings and their evidence/remediation fields.
- Engagement notes.

The database is opened in WAL mode. A session workspace contains local
artifacts such as reports, installed GitHub tools, generated payloads, and C2
loot. Treat both the database and workspace as sensitive.

## Tool execution and boundaries

Each tool has a name, description, category, JSON parameter schema, and
handler. The registry exposes schemas to the LLM and dispatches calls by
name. Tool contexts carry configuration, scope, session ID, workspace, store,
event sink, cancellation context, and delegation callback.

Scope enforcement is applied by active operations. Workspace resolution
confines workspace-oriented file operations to the session workspace where
implemented. These controls are safeguards, not substitutes for OS/network
isolation or human review.

## Cancellation and lifecycle

Headless Ctrl+C and TUI Ctrl+X request cancellation of the current turn.
Exiting the TUI cancels and waits for the turn, stops RedAlert-managed C2
servers, closes the LLM client, and closes the store. Headless mode also stops
C2 servers before returning.
