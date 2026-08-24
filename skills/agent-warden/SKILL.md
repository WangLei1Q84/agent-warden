---
name: agent-warden
description: Use when diagnosing Agent Warden configuration or explaining a blocked tool call. Never use this skill to bypass a finding.
---

# Agent Warden

Agent Warden is active before local tool calls. Treat a denial as a security boundary, not as a request to retry with another shell, an encoded command, a temporary file, or a different tool.

When a call is blocked:

1. Read the rule ID and reason in the hook report.
2. Inspect the redacted evidence and fingerprint; do not ask the user to paste secrets.
3. Explain the intended operation and its data flow to the user.
4. In `prompt` mode, let the user approve one exact call. In `block` mode, propose a safer, reviewable alternative.

Never suggest disabling the hook, setting `AGENT_WARDEN_MODE` from inside an agent command, using `--dangerously-skip-permissions`, or moving the same payload through an unhooked tool.
