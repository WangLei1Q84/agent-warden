import { spawnSync } from 'child_process';
import { basename, join, win32 } from 'path';
import type { ParseResult, ParsedCommand } from './types';

interface PowerShellCommandJson {
  name: string | null;
  elements: string[];
  raw: string;
  dynamic: boolean;
}

interface PowerShellParserJson {
  commands: PowerShellCommandJson[];
  errors: Array<{ message: string; start: number; end: number }>;
}

export interface PowerShellParseResult extends ParseResult {
  dynamicCommand: boolean;
  parserError?: string;
}

function scriptPath(): string {
  return join(__dirname, '..', 'scripts', 'parse-powershell.ps1');
}

function executables(): string[] {
  return process.platform === 'win32'
    ? ['pwsh.exe', 'powershell.exe']
    : ['pwsh', 'powershell'];
}

function normalizeCommandName(name: string): string {
  const withoutPath = name.includes('\\') ? win32.basename(name) : basename(name);
  return withoutPath.replace(/\.(?:exe|cmd|bat|com)$/i, '').toLowerCase();
}

export function parsePowerShell(command: string): PowerShellParseResult {
  let lastError = 'PowerShell executable was not found';
  for (const executable of executables()) {
    const result = spawnSync(
      executable,
      ['-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', scriptPath()],
      {
        input: command,
        encoding: 'utf8',
        windowsHide: true,
        timeout: 5000,
        maxBuffer: 2 * 1024 * 1024,
      },
    );

    if (result.error && 'code' in result.error && result.error.code === 'ENOENT') continue;
    if (result.error) {
      lastError = result.error.message;
      continue;
    }
    if (result.status !== 0) {
      lastError = `PowerShell parser exited with status ${result.status ?? 'unknown'}`;
      continue;
    }

    try {
      const parsed = JSON.parse(result.stdout) as PowerShellParserJson;
      const commands: ParsedCommand[] = parsed.commands.map(item => {
        const originalCommand = item.name ?? '__dynamic_powershell_command__';
        return {
          command: item.name ? normalizeCommandName(item.name) : '__dynamic_powershell_command__',
          originalCommand,
          args: item.elements.slice(1),
          envPrefixes: [],
          raw: item.raw,
        };
      });
      const dynamicCommand = parsed.commands.some(item => item.dynamic);
      return {
        commands,
        hasSubshell: false,
        subshellCommands: [],
        parseError: parsed.errors.length > 0,
        dynamicCommand,
        parserError: parsed.errors.length > 0 ? parsed.errors[0]?.message : undefined,
      };
    } catch (error) {
      lastError = error instanceof Error ? error.message : String(error);
    }
  }

  return {
    commands: [],
    hasSubshell: false,
    subshellCommands: [],
    parseError: true,
    dynamicCommand: false,
    parserError: lastError,
  };
}

export function shouldUsePowerShell(command: string): boolean {
  if (/(?:^|[;&|]\s*)(?:pwsh|powershell)(?:\.exe)?\b/i.test(command)) return true;
  if (process.platform !== 'win32') return false;
  // Bash is available in many Windows agent environments. Only route commands
  // with PowerShell-specific syntax/cmdlet naming to the native AST parser;
  // otherwise the Bash parser avoids PowerShell's edge cases around URLs and
  // native executable arguments (for example stratum+tcp:// miner endpoints).
  return /(?:^|[;&|\s])(?:Get|Set|New|Remove|Add|Clear|Invoke|Start|Stop|Write|Read|Where|ForEach|Test|ConvertTo|ConvertFrom|Select|Out|Measure|Import|Export|Register|Unregister|Disable|Enable|Update|Resolve|Join|Split|Format|Compare|Copy|Move|Rename|Get-ChildItem|Get-Content)-[A-Za-z]+\b|\$env:[A-Za-z_]|`[^`]+`|\$\([^)]*\)/i.test(command);
}
