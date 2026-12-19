# Scope and safety model

## Authorization is the operator's responsibility

Use RedAlert only for systems you own or are explicitly authorized to test,
such as a lab, CTF, training range, or written engagement. The operator is
responsible for obtaining permission, setting boundaries, reviewing actions,
and complying with applicable law and engagement rules.

RedAlert cannot determine whether permission is valid. The authorization
checkbox/flag is an explicit operator confirmation, not a legal or technical
verification of ownership.

## Configure scope

In the TUI, press **F3**, enter allowed targets, tick the authorization
confirmation, and save.

In headless mode, provide `--scope` and `--authorized`:

```sh
redalert run "Assess the approved lab" \
  --scope 192.0.2.10 --authorized
```

Supported entries include:

- Hostnames and domains, such as `lab.example`.
- Wildcard subdomains, such as `*.lab.example` (does not include the apex
  `lab.example`).
- IPv4/IPv6 addresses.
- CIDR ranges, such as `192.0.2.0/24`.
- URLs; the scope matcher normalizes URLs to their hostname.

Entries are normalized to lowercase and deduplicated. Hostnames and URLs are
matched by host; a URL path is not a separate authorization boundary. A CIDR
entry is matched against IP addresses.

Scope is stored with each session. Adding a target with `/scope add` does not
confirm authorization; use F3 to review and confirm. Changes made to one
session do not implicitly update other sessions.

## Enforcement behavior

Active network tools and C2 start/payload-generation actions check scope and
authorization before proceeding. Tools also perform operation-specific
validation. A refusal should be treated as a hard boundary: do not work
around it by using another tool or launching an external command.

Scope enforcement is not a network firewall. It does not replace outbound
network controls, host isolation, least privilege, or operator review.
Workspace-local and shell tools also require careful use: only run commands
and inspect/write files in environments you are authorized to use.

## Safe operating practices

1. Use a dedicated lab or engagement workspace and account.
2. Scope the smallest possible set of hosts; avoid broad CIDRs unless
   explicitly approved.
3. Prefer low-impact checks and conservative scan settings.
4. Review generated commands, payloads, and tool results before execution.
5. Treat findings, transcripts, tokens, and loot as sensitive.
6. Stop listeners, remove generated persistence, and clean up authorized lab
   payloads when the engagement ends.
7. Do not paste API keys, C2 operator tokens, or sensitive evidence into
   prompts, issue trackers, or public reports.

## C2-specific warning

The C2 subsystem can generate beacon scripts, accept agent check-ins, and
queue remote tasks, including shell and file-transfer operations. It is
disabled until started, but a listener bound to a non-loopback address may be
reachable by other systems. Generated payloads are not delivered or executed
automatically. Optional persistence must be explicitly requested and should
only be used where the engagement permits it.

See the [C2 lab guide](c2-lab-guide.md) for safe lab-only operation.
