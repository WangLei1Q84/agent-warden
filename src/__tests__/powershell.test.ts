import { describe, expect, it } from 'vitest';
import { parsePowerShell, shouldUsePowerShell } from '../powershell';

describe('PowerShell adapter', () => {
  it('uses native PowerShell syntax detection on Windows', () => {
    if (process.platform !== 'win32') return;
    expect(shouldUsePowerShell('Get-Content .env')).toBe(true);
    const parsed = parsePowerShell('Get-Content .env | Select-String token');
    expect(parsed.parseError).toBe(false);
    expect(parsed.commands.map(command => command.command)).toEqual(['get-content', 'select-string']);
  });

  it('does not route ordinary native executable arguments to PowerShell', () => {
    if (process.platform !== 'win32') return;
    expect(shouldUsePowerShell('xmrig.exe -o stratum+tcp://pool.example:3333')).toBe(false);
  });
});
