import { existsSync, lstatSync, readFileSync, realpathSync, statSync } from 'fs';
import { tmpdir } from 'os';
import { isAbsolute, relative, resolve } from 'path';
import { evaluate } from './evaluator';
import { parseCommand } from './parser';
import { parsePowerShell, shouldUsePowerShell } from './powershell';
import type { GuardConfig } from './security-config';
import {
  inspectTarget,
  normalizeHookInput,
  type HookInput,
  type InspectionTarget,
  type SecurityFinding,
} from './security';
import type { ParsedCommand, ParseResult, WardenConfig } from './types';

export interface InspectionResult {
  target: InspectionTarget;
  findings: SecurityFinding[];
}

const SCRIPT_RUNNERS = new Set(['bash', 'sh', 'zsh', 'python', 'python3', 'node', 'pwsh', 'powershell']);
const SCRIPT_EXTENSION = /\.(?:sh|bash|zsh|py|js|mjs|cjs|ps1)$/i;
const MAX_SCRIPT_SIZE = 256 * 1024;

function stripQuotes(value: string): string {
  if (value.length >= 2 && ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'")))) {
    return value.slice(1, -1);
  }
  return value;
}

function insidePath(path: string, root: string): boolean {
  const candidate = process.platform === 'win32' ? path.toLowerCase() : path;
  const normalizedRoot = process.platform === 'win32' ? root.toLowerCase() : root;
  const result = relative(normalizedRoot, candidate);
  return result === '' || (!result.startsWith('..') && !isAbsolute(result));
}

function scriptCandidates(commands: ParsedCommand[], cwd: string): string[] {
  const candidates = new Set<string>();
  for (const command of commands) {
    if (!SCRIPT_RUNNERS.has(command.command.toLowerCase())) continue;
    for (let index = 0; index < command.args.length; index += 1) {
      const arg = stripQuotes(command.args[index]);
      if (/^(?:-c|--command|-e|--eval|-encodedcommand|-enc)$/i.test(arg)) break;
      if (/^(?:-file)$/i.test(arg) && command.args[index + 1]) {
        const fileArg = stripQuotes(command.args[index + 1]);
        if (SCRIPT_EXTENSION.test(fileArg)) candidates.add(resolve(cwd, fileArg));
        break;
      }
      if (!arg.startsWith('-') && SCRIPT_EXTENSION.test(arg)) {
        candidates.add(resolve(cwd, arg));
        break;
      }
    }
  }
  return [...candidates];
}

function inspectTemporaryScripts(
  commands: ParsedCommand[],
  cwd: string,
  config: GuardConfig,
): SecurityFinding[] {
  if (!config.inspectTempScripts) return [];
  const roots = [resolve(tmpdir()), resolve('/tmp')];
  const findings: SecurityFinding[] = [];

  for (const candidate of scriptCandidates(commands, cwd)) {
    if (!roots.some(root => insidePath(candidate, root)) || !existsSync(candidate)) continue;
    try {
      if (lstatSync(candidate).isSymbolicLink()) {
        const destination = realpathSync(candidate);
        if (!roots.some(root => insidePath(destination, root))) {
          findings.push({
            id: 'AW-TEMP-SYMLINK-001',
            severity: 'critical',
            reason: 'A temporary script path resolves through a symbolic link to a non-temporary location.',
          });
          continue;
        }
      }
      const size = statSync(candidate).size;
      if (size > MAX_SCRIPT_SIZE) {
        findings.push({
          id: 'AW-SCRIPT-SIZE-001',
          severity: 'high',
          reason: `A temporary script is too large to inspect safely (${size} bytes).`,
        });
        continue;
      }
      const content = readFileSync(candidate, 'utf8');
      const scriptFindings = inspectTarget({
        action: 'script',
        toolName: 'TemporaryScript',
        text: content,
        command: content,
        paths: [candidate],
      }, config);
      findings.push(...scriptFindings.map(finding => ({
        ...finding,
        reason: `Temporary script inspection: ${finding.reason}`,
      })));
    } catch {
      findings.push({
        id: 'AW-SCRIPT-INSPECT-001',
        severity: 'high',
        reason: 'A referenced temporary script could not be inspected before execution.',
      });
    }
  }
  return findings;
}

function evaluateShell(
  target: InspectionTarget,
  cwd: string,
  config: GuardConfig,
  wardenConfig: WardenConfig,
): SecurityFinding[] {
  const command = target.command!;
  let parsed: ParseResult;
  let dynamicPowerShell = false;

  // Some native Windows argument forms are not shell syntax and can make a
  // third-party Bash parser spend unbounded time (notably stratum+ URLs). The
  // lexical security layer has already identified these patterns, so skip the
  // parser and preserve the finding instead of risking a hook hang.
  if (/(?:stratum\+(?:tcp|ssl):\/\/|\bxmrig(?:\.exe)?\b|\b(?:minerd|cpuminer|ethminer)\b)/i.test(command)) {
    return [];
  }

  if (shouldUsePowerShell(command)) {
    const powershell = parsePowerShell(command);
    parsed = powershell;
    dynamicPowerShell = powershell.dynamicCommand;
  } else {
    parsed = parseCommand(command);
  }

  const findings: SecurityFinding[] = [];
  if (parsed.parseError) {
    findings.push({
      id: 'AW-PARSE-FAIL-001',
      severity: 'high',
      reason: 'The shell parser could not produce a complete AST, so the command cannot be proven safe.',
    });
    return findings;
  }

  if (dynamicPowerShell) {
    findings.push({
      id: 'AW-POWERSHELL-DYNAMIC-001',
      severity: 'high',
      reason: 'PowerShell invokes a command through a dynamic expression whose executable name is not statically known.',
    });
  }

  const result = evaluate(parsed, wardenConfig, cwd);
  if (result.decision !== 'allow') {
    findings.push({
      id: result.decision === 'deny' ? 'AW-WARDEN-DENY-001' : 'AW-WARDEN-REVIEW-001',
      severity: result.decision === 'deny' ? 'high' : 'medium',
      reason: result.reason,
    });
  }
  findings.push(...inspectTemporaryScripts(parsed.commands, cwd, config));
  return findings;
}

function dedupeFindings(findings: SecurityFinding[]): SecurityFinding[] {
  const seen = new Set<string>();
  return findings.filter(finding => {
    if (seen.has(finding.id)) return false;
    seen.add(finding.id);
    return true;
  });
}

export function inspectHookInput(
  input: HookInput,
  guardConfig: GuardConfig,
  wardenConfig: WardenConfig,
): InspectionResult | null {
  const target = normalizeHookInput(input);
  if (!target) return null;
  const findings = inspectTarget(target, guardConfig);
  if (target.action === 'shell') {
    if (!target.command) {
      findings.push({
        id: 'AW-HOOK-INPUT-001',
        severity: 'high',
        reason: 'The shell tool input does not contain a string command.',
      });
    } else {
      findings.push(...evaluateShell(target, input.cwd || process.cwd(), guardConfig, wardenConfig));
    }
  }
  return { target, findings: dedupeFindings(findings) };
}
