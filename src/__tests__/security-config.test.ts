import { describe, expect, it } from 'vitest';
import { resolve } from 'path';
import { resolveProjectMode } from '../security-config';

describe('project mode configuration', () => {
  it('uses the most specific user-owned project override for subdirectories', () => {
    const parent = resolve('D:/work/example');
    const nested = resolve(parent, 'packages/sensitive');
    const result = resolveProjectMode({
      [parent]: { mode: 'prompt' },
      [nested]: { mode: 'block' },
    }, resolve(nested, 'src'));
    expect(result).toEqual({ root: nested, mode: 'block' });
  });

  it('rejects relative project keys that could change meaning with the working directory', () => {
    expect(resolveProjectMode({ './project': { mode: 'prompt' } }, process.cwd()).error)
      .toContain('project paths must be absolute');
  });

  it('rejects invalid project modes instead of silently weakening enforcement', () => {
    const project = resolve('D:/work/example');
    expect(resolveProjectMode({ [project]: { mode: 'off' } }, project).error)
      .toContain('expected mode "prompt" or "block"');
  });
});
