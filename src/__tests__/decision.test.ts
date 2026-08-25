import { describe, expect, it } from 'vitest';
import { decideEnforcement, NON_OVERRIDABLE_FINDING_IDS } from '../decision';
import type { SecurityFinding } from '../security';

function finding(id: string, severity: SecurityFinding['severity'] = 'medium'): SecurityFinding {
  return { id, severity, reason: id };
}

describe('enforcement decisions', () => {
  it('allows calls with no findings', () => {
    expect(decideEnforcement([], 'prompt')).toBe('allow');
    expect(decideEnforcement([], 'block')).toBe('allow');
  });

  it('asks for reviewable findings in prompt mode', () => {
    expect(decideEnforcement([finding('AW-NET-OUTBOUND-001')], 'prompt')).toBe('ask');
    expect(decideEnforcement([finding('AW-WARDEN-REVIEW-001')], 'prompt')).toBe('ask');
    expect(decideEnforcement([finding('AW-CRED-READ-001', 'high')], 'prompt')).toBe('ask');
    expect(decideEnforcement([finding('AW-PERSISTENCE-001', 'critical')], 'prompt')).toBe('ask');
  });

  it('denies every finding in block mode', () => {
    expect(decideEnforcement([finding('AW-NET-OUTBOUND-001')], 'block')).toBe('deny');
  });

  it('denies non-overridable findings even in prompt mode', () => {
    for (const id of NON_OVERRIDABLE_FINDING_IDS) {
      expect(decideEnforcement([finding(id, 'critical')], 'prompt'), id).toBe('deny');
    }
  });

  it('uses the strictest finding when a call has mixed results', () => {
    expect(decideEnforcement([
      finding('AW-NET-OUTBOUND-001'),
      finding('AW-DOWNLOAD-EXEC-001', 'critical'),
    ], 'prompt')).toBe('deny');
  });
});
