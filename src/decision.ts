import type { GuardMode } from './security-config';
import type { SecurityFinding } from './security';

export type EnforcementDecision = 'allow' | 'ask' | 'deny';

// These findings describe behavior that should never become executable through
// a one-click prompt. Keep this list based on the rule's security semantics,
// rather than severity alone: some critical operations (for example legitimate
// persistence administration) may still require an explicit user decision.
export const NON_OVERRIDABLE_FINDING_IDS = new Set([
  'AW-CRED-EXFIL-001',
  'AW-DNS-EXFIL-001',
  'AW-DOWNLOAD-EXEC-001',
  'AW-ENCODED-EXEC-001',
  'AW-REVERSE-SHELL-001',
  'AW-MINER-001',
  'AW-DEFENSE-EVASION-001',
  'AW-GUARD-TAMPER-001',
]);

export function decideEnforcement(
  findings: SecurityFinding[],
  mode: GuardMode,
): EnforcementDecision {
  if (findings.length === 0) return 'allow';
  if (mode === 'block') return 'deny';
  if (findings.some(finding => NON_OVERRIDABLE_FINDING_IDS.has(finding.id))) return 'deny';
  return 'ask';
}
