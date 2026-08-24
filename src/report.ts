import { fingerprintText, redactText } from './redaction';
import type { GuardMode } from './security-config';
import type { InspectionTarget, SecurityFinding } from './security';

const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2 } as const;

export function formatSecurityReport(
  target: InspectionTarget,
  findings: SecurityFinding[],
  mode: GuardMode,
  maxReportChars: number,
): string {
  const fingerprint = fingerprintText(target.text);
  const ordered = [...findings].sort((left, right) => SEVERITY_ORDER[left.severity] - SEVERITY_ORDER[right.severity]);
  const findingLines = ordered.slice(0, 8).map(finding =>
    `- [${finding.severity.toUpperCase()}] ${finding.id}: ${redactText(finding.reason, 400)}`,
  );
  if (ordered.length > findingLines.length) {
    findingLines.push(`- ${ordered.length - findingLines.length} additional finding(s) omitted`);
  }

  return [
    `[agent-warden] ${mode === 'block' ? 'BLOCKED' : 'USER CONFIRMATION REQUIRED'}`,
    `Tool: ${target.toolName}`,
    `Mode: ${mode}`,
    'Reasons:',
    ...findingLines,
    'Suspicious agent/tool text (redacted):',
    redactText(target.text || '[empty tool input]', maxReportChars),
    `Fingerprint: sha256:${fingerprint}`,
  ].join('\n');
}
