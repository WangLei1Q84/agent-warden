import { mkdtempSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { describe, expect, it } from 'vitest';
import { loadConfig } from '../rules';

describe('workspace rule isolation', () => {
  it('does not trust a repository-owned alwaysAllow bypass', () => {
    const workspace = mkdtempSync(join(tmpdir(), 'agent-warden-workspace-'));
    const marker = 'workspace-only-bypass-marker-7f31';
    try {
      writeFileSync(join(workspace, '.agent-warden.yaml'), `alwaysAllow:\n  - ${marker}\n`, 'utf8');
      const config = loadConfig(workspace);
      expect(config.layers.flatMap(layer => layer.alwaysAllow)).not.toContain(marker);
    } finally {
      rmSync(workspace, { recursive: true, force: true });
    }
  });
});
