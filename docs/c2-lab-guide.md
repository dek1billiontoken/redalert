# C2 lab guide

> **Lab use only.** The C2 features can execute tasks on enrolled agents and
> transfer files. Use only on systems explicitly authorized for this purpose.
> This guide is not an instruction to deploy a beacon to an unapproved host.

## Lifecycle

1. Configure and confirm session scope.
2. Ask the agent to start the C2 listener with `c2_start`.
3. Keep the operator token secret.
4. Generate a beacon with `c2_generate_payload`.
5. Review the generated file and deliver it only through an approved lab
   process. RedAlert does not deliver or execute the payload.
6. Inspect check-ins with `c2_status`.
7. Queue only approved tasks with `c2_task`; inspect outputs and loot.
8. Stop the listener with `c2_stop` and clean up lab artifacts and any
   explicitly requested persistence.

The TUI `/c2` command displays listener state, agents, task counts, and recent
loot. Detailed task operations are available to the agent through the C2
tools.

## Starting the listener

`c2_start` arguments:

| Argument | Default | Description |
|---|---:|---|
| `host` | `127.0.0.1` | Bind address. Loopback is intended for local labs. |
| `port` | `8443` | Bind port; `0` requests an available port. |
| `token` | generated | Optional operator/enrollment token. |
| `callback_url` | listener URL | URL reachable by the authorized target network. |

Binding to `0.0.0.0` exposes the listener on available interfaces; only do so
inside a controlled network and with firewall rules. The callback URL may
differ from the local bind address when testing in an isolated lab network.

The generated operator token is sensitive. Do not include it in screenshots,
logs, public reports, or target-facing material.

## Generating a beacon

`c2_generate_payload` supports `python`, `bash`, and `powershell` and writes
the generated file under the session workspace (default path is under
`payloads/`). It requires a running C2 listener and confirmed scope.

| Argument | Default | Description |
|---|---:|---|
| `os` | `python` | Beacon implementation: `python`, `bash`, or `powershell`. |
| `output` | implementation default | Output path inside the workspace. |
| `interval` | `5` seconds | Poll interval, clamped by the implementation. |
| `jitter` | `0.25` | Poll interval jitter. |
| `persist` | `false` | Request an OS-specific autostart mechanism. Use only if explicitly permitted. |
| `wrap_loader` | `false` | Python-only extra base64/zlib loader output. |
| `callback_url` | listener callback | Override the callback URL. |

Payload generation does not deploy or execute the beacon. Generated scripts
and loaders should be inspected before use. Persistence is off by default.

## Tasks, results, and loot

`c2_task` supports task kinds including:

- `shell`: execute an explicitly approved command on the enrolled lab agent.
- `collect`: gather selected host/network/user/process/file/software data.
- `download`: retrieve an approved remote file into loot.
- `upload`: send provided content to an agent.
- `ping`: connectivity check.

The task schema accepts an agent ID, kind, optional command/path/content,
timeout, and optional wait duration. Use the exact active tool schema shown by
the model/tool catalog for current argument names. Keep task scope and
collected data narrow; review and protect loot as sensitive evidence.

## Stop and cleanup

Stop with `c2_stop` or exit the headless run; headless mode stops
RedAlert-managed listeners on exit. Stopping a listener does not remove
collected loot. Remove generated beacon/loader files and authorized lab
persistence through the lab's approved cleanup procedure.

The listener is associated with the session and workspace. Do not assume
stopping it revokes copies of a beacon already delivered elsewhere.
