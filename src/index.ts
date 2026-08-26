import { needsNativeApproval, requestNativeApproval } from './approval';
import { decideEnforcement } from './decision';
import { inspectHookInput } from './inspection';
import { fingerprintText, redactText } from './redaction';
import { formatSecurityReport } from './report';
import { loadConfig } from './rules';
import { loadGuardConfig, type GuardConfig } from './security-config';
import { normalizeHookInput, type HookInput, type InspectionTarget } from './security';

type HookDecision = 'allow' | 'deny' | 'ask';

const MAX_STDIN_SIZE = 1024 * 1024;
const GUARDED_TOOLS = /^(?:Bash|Read|Write|Edit|apply_patch|mcp__.+)$/;

function emitDecision(decision: HookDecision, reason: string): never {
  process.stdout.write(JSON.stringify({
    hookSpecificOutput: {
      hookEventName: 'PreToolUse',
      permissionDecision: decision,
      permissionDecisionReason: reason,
    },
  }));
  if (decision === 'deny') {
    process.stderr.write(`${reason}\n`);
    process.exit(2);
  }
  process.exit(0);
}

function syntheticTarget(toolName: string, text: string): InspectionTarget {
  return { action: 'mcp', toolName, text, paths: [] };
}

function failClosed(id: string, reason: string, toolName = 'unknown'): never {
  const config: GuardConfig = {
    mode: 'block',
    trustedDomains: [],
    promptTimeoutSeconds: 300,
    inspectTempScripts: true,
    maxReportChars: 900,
  };
  const report = formatSecurityReport(
    syntheticTarget(toolName, '[tool text unavailable]'),
    [{ id, severity: 'critical', reason }],
    'block',
    config.maxReportChars,
  );
  emitDecision('deny', report);
}

async function readStdin(): Promise<string> {
  let raw = '';
  let bytes = 0;
  for await (const chunk of process.stdin) {
    const text = Buffer.isBuffer(chunk) ? chunk.toString('utf8') : String(chunk);
    bytes += Buffer.byteLength(text);
    if (bytes > MAX_STDIN_SIZE) {
      failClosed('AW-HOOK-SIZE-001', 'Hook input exceeds the 1 MiB inspection limit.');
    }
    raw += text;
  }
  return raw;
}

async function main(): Promise<void> {
  const raw = await readStdin();
  let input: HookInput;
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('not an object');
    input = parsed as HookInput;
  } catch {
    failClosed('AW-HOOK-JSON-001', 'Hook input is not valid JSON and cannot be inspected.');
  }

  if (input.hook_event_name && input.hook_event_name !== 'PreToolUse') process.exit(0);
  if (!input.tool_name || !GUARDED_TOOLS.test(input.tool_name)) process.exit(0);

  const target = normalizeHookInput(input);
  if (!target) {
    failClosed('AW-HOOK-INPUT-001', 'A guarded tool call has a missing or invalid tool_input object.', input.tool_name);
  }

  const loaded = loadGuardConfig(input.cwd);
  if (loaded.error) {
    const report = formatSecurityReport(
      target,
      [{ id: 'AW-CONFIG-001', severity: 'critical', reason: loaded.error }],
      'block',
      loaded.config.maxReportChars,
    );
    emitDecision('deny', report);
  }

  const result = inspectHookInput(input, loaded.config, loadConfig(input.cwd));
  if (!result) {
    failClosed('AW-HOOK-ROUTING-001', 'A guarded tool call could not be routed to an inspector.', input.tool_name);
  }
  const decision = decideEnforcement(result.findings, loaded.config.mode);
  if (decision === 'allow') process.exit(0);

  const report = formatSecurityReport(
    result.target,
    result.findings,
    loaded.config.mode,
    loaded.config.maxReportChars,
    decision,
  );
  if (decision === 'deny') emitDecision('deny', report);

  if (!needsNativeApproval(input)) emitDecision('ask', report);

  const approval = requestNativeApproval(report, loaded.config.promptTimeoutSeconds);
  if (approval.approved) {
    emitDecision('allow', `[agent-warden] User allowed this tool call once. Fingerprint: sha256:${fingerprintText(result.target.text)}`);
  }
  const suffix = approval.error
    ? `\nNative confirmation was unavailable (${redactText(approval.error, 240)}); fail-closed policy denied the request.`
    : '\nThe user rejected the native confirmation.';
  emitDecision('deny', `${report}${suffix}`);
}

main().catch(() => {
  failClosed('AW-INTERNAL-001', 'Agent Warden encountered an internal error while inspecting the tool call.');
});
