# Agent Warden

Agent Warden is a local, fail-closed safety hook for Codex and Claude Code. It is designed for users who keep an agent in full-access mode but still want suspicious tool calls stopped before execution.

It is based on the MIT-licensed Bash AST and rule engine from [banyudu/claude-warden](https://github.com/banyudu/claude-warden) (v2.11.0). The project keeps that parser/evaluator instead of maintaining a second shell parser, then adds a shared security layer and host adapters.

## What it checks

- Reads of `.env`, SSH/cloud credentials, private keys, browser stores, keychains, and credential files.
- Environment-variable dumps and cloud metadata endpoints.
- Sensitive-data collection followed by an outbound transfer.
- Download-and-execute, encoded payloads, dynamic interpreters, reverse shells, and DNS-style exfiltration.
- Known cryptocurrency miners and pool protocols.
- Scheduled tasks, services, startup entries, and other persistence mechanisms.
- Attempts to disable endpoint protection or modify Agent Warden, its hooks, or its mode.
- Bash pipelines, wrappers, command substitutions, and PowerShell commands parsed through the native PowerShell AST on Windows.

The hook reports stable rule IDs, severity, the concrete reason, a redacted copy of the suspicious agent/tool text, and a short SHA-256 fingerprint. It never writes raw command text, tool arguments, or hook output to a log.

## Enforcement modes

`block` is the default and is recommended for full-access sessions. Any finding is denied before the tool runs.

`prompt` lets Claude Code return its native `ask` decision. Codex currently parses `ask` but does not pause for it in `PreToolUse`, so Agent Warden opens a local one-time approval dialog for Codex. If a dialog cannot be shown, including on a headless host, the request is denied. There is no “allow for the rest of the session” bypass.

Prompt mode is not an override for known malicious behavior. Credential exfiltration, DNS exfiltration, download-and-execute, encoded execution, reverse shells, miners, defense evasion, and attempts to modify Agent Warden remain blocked without an approval option. Reviewable operations such as an unknown outbound destination, a credential read, or connecting to an unconfigured SSH host can still ask for one-time approval.

```text
node dist/cli.cjs mode block --user
node dist/cli.cjs mode prompt --user
node dist/cli.cjs mode prompt --project
node dist/cli.cjs mode
```

The mode can also be selected with `AGENT_WARDEN_MODE=prompt|block`. Invalid values fail closed.

## Installation

Build the standalone plugin from this directory:

```text
pnpm install --frozen-lockfile
pnpm build
```

Install the directory as a local plugin in the relevant agent host. Codex loads the default `hooks/hooks.json` from the plugin; Claude Code loads the same hook definition through `.claude-plugin/plugin.json`.

Add and install the local marketplace in Codex:

```text
codex plugin marketplace add .
codex plugin add agent-warden@agent-warden
```

Add and install the local marketplace in Claude Code:

```text
claude plugin marketplace add .
claude plugin install agent-warden@agent-warden
```

Restart the host after installation. In Codex, open `/hooks` and explicitly trust the bundled hook definition; Codex does not run newly installed plugin hooks until they have been reviewed. Run `pnpm run doctor` from this source directory for a local installation self-check.

The hook commands use `${PLUGIN_ROOT}`/`${CLAUDE_PLUGIN_ROOT}` and a Windows-specific `commandWindows` override, so they do not depend on the current working directory or a global npm installation.

## Configuration

User configuration is `~/.agent-warden/config.yaml` (JSON is also accepted). Project mode overrides are stored in a `projects` map inside that user-owned file, rather than in the workspace where an untrusted repository or agent could weaken the guard. Existing user-level Warden paths under `~/.claude/warden.yaml` remain readable for migration.

Repository-owned `.agent-warden.yaml` and `.claude/warden.yaml` files are not trusted as command allowlists. Put intentional rule overrides in the user-owned configuration instead.

```yaml
mode: block
trustedDomains:
  - localhost
  - 127.0.0.1
  - "**.dev.example.com"
promptTimeoutSeconds: 300
inspectTempScripts: true
maxReportChars: 900
projects:
  "D:/code/ai/lower-risk-project":
    mode: prompt
```

`trustedDomains` only affects the outbound-network finding. It does not allow credential reads, encoded execution, persistence, miners, reverse shells, or defense evasion. Do not add a third-party relay domain merely because an agent requested it; use a narrowly scoped, independently verified endpoint.

## Development and verification

```text
pnpm typecheck
pnpm build
pnpm test:unit
```

The tests include Bash rule regressions, Windows path normalization, PowerShell AST health, secret redaction, Codex wire compatibility, fail-closed malformed input, credential exfiltration, download execution, miners, persistence, and guard tampering.

## Important boundary

This is a pre-tool guardrail, not a kernel sandbox. A compromised host process, an agent surface that does not invoke local `PreToolUse`, or a tool that executes outside the hook path can bypass it. Keep OS sandboxing/network policy enabled where practical; use Agent Warden as the deterministic explanation and deny layer on top of that boundary.

## Attribution

See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for the upstream Claude Warden attribution and license.
