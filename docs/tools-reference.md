# Built-in tool reference

The orchestrator selects tools based on the user's objective and may delegate
work to specialists. Tool names below are also shown by `redalert tools` and
the TUI `/tools` command. Tool schemas and descriptions in the running binary
are authoritative if this summary ever differs.

## Categories

- **Active**: sends traffic, scans a target, starts C2, or otherwise performs
  an active operation. Active target operations are scope-gated.
- **Passive**: gathers information without directly probing the target in the
  same way as an active scanner. Check each tool's description and engagement
  rules; passive does not mean risk-free or automatically authorized.
- **Local**: operates on the local workspace, GitHub metadata/files, or local
  executables.
- **Report**: reads or records engagement findings.
- **Orchestration**: controls agent flow.

## Active

| Tool | Purpose |
|---|---|
| `http_request` | Make an HTTP request to an in-scope URL and return response details. |
| `port_scan` | TCP-connect scan selected ports and optionally grab banners. |
| `tls_info` | Inspect TLS certificate and negotiated connection details. |
| `web_crawl` | Crawl pages on the same host and summarize links/forms. |
| `ffuf_scan` | Run ffuf content discovery when installed. |
| `nikto_scan` | Run Nikto when installed. |
| `nmap_scan` | Run Nmap service/version detection when installed. |
| `nuclei_scan` | Run Nuclei templates when installed. |
| `sqlmap_scan` | Run sqlmap checks when installed. |
| `whatweb_scan` | Run WhatWeb fingerprinting when installed. |
| `c2_start` | Start the session's HTTP C2 listener. |
| `c2_generate_payload` | Write a Python, Bash, or PowerShell beacon into the workspace. |
| `c2_status` | Inspect agents, task counts, and recent tasks. |
| `c2_task` | Queue a task such as shell, collect, download, upload, or ping. |
| `c2_wait` | Wait for a queued task's result. |
| `c2_results` | Retrieve completed task results. |
| `c2_collect` | Convenience wrapper for collecting data from an agent. |
| `c2_loot` | List or inspect collected loot. |
| `c2_stop` | Stop the session's C2 listener. |

External scanner tools require their corresponding executable on `PATH`.
`redalert tools` reports which optional binaries are detected.

## Passive

| Tool | Purpose |
|---|---|
| `dns_lookup` | Resolve common DNS record types using DNS-over-HTTPS with a system resolver fallback. |
| `subfinder_enum` | Use Subfinder for passive subdomain enumeration when installed. |

## Local and workspace

| Tool | Purpose |
|---|---|
| `external_tool_status` | Report availability of optional external binaries. |
| `file_info` | Identify a file, report size, and calculate hashes. |
| `find_patch_commits` | Search Git history for security-relevant fixes. |
| `git_log` | List repository commits with optional filtering. |
| `git_show_commit` | Show commit metadata and patch. |
| `github_search_repos` | Search GitHub repositories. |
| `github_repo_info` | Inspect repository metadata and README excerpt. |
| `github_install_tool` | Shallow-clone a repository under workspace `tools/` for inspection. It does not automatically execute it. |
| `github_fetch_file` | Fetch a text file from a GitHub repository into the workspace. |
| `github_list_installed` | List repositories installed under workspace `tools/`. |
| `grep_workspace` | Search text files in the workspace. |
| `list_dir` | List files/directories under the workspace. |
| `note_get` | Retrieve an engagement note. |
| `note_list` | List engagement note keys. |
| `note_set` | Store an engagement note. |
| `patch_diff` | Compare Git revisions and display a unified patch. |
| `read_file` | Read a text file from the workspace. |
| `repo_info` | Show Git repository metadata and working-tree status. |
| `run_command` | Run a shell command with workspace-oriented restrictions and a timeout. Review commands before allowing execution. |
| `searchsploit` | Search a local Exploit-DB installation when available. |
| `strings_extract` | Extract printable strings from a local file. |
| `write_file` | Write a file within the workspace. |

GitHub Tool Hub results and cloned repositories are untrusted input. Inspect
their code and licensing before use. Installation into the workspace is not
approval to execute a tool.

## Reports and orchestration

| Tool | Purpose |
|---|---|
| `list_findings` | List findings recorded for the current session. |
| `save_finding` | Record or update a finding in the session. |
| `finish` | Signal that the current agent task is complete. |
| `delegate` | Internal orchestration tool used to assign work to a specialist. |

## Specialist agents

The orchestrator can delegate to:

| Specialist | Focus |
|---|---|
| `recon` | DNS, ports/services, TLS, headers, crawling, scanners |
| `web` | Web application discovery and testing |
| `exploit` | Minimal PoCs and evidence capture |
| `patch` | Git history and patch-diff analysis |
| `analyst` | Finding QA, summary, and next steps |

Delegation is controlled by the orchestrator and configured tool subsets; it
does not change the session's scope.
