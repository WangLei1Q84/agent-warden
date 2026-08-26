import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'fs';
import { dirname, join, resolve } from 'path';
import { parse as parseYaml, stringify as stringifyYaml } from 'yaml';
import { decideEnforcement } from './decision';
import { inspectHookInput } from './inspection';
import { parsePowerShell } from './powershell';
import { fingerprintText, redactText } from './redaction';
import { formatSecurityReport } from './report';
import { loadConfig, setQuiet } from './rules';
import { loadGuardConfig, USER_CONFIG_PATHS, type GuardMode } from './security-config';
import type { HookInput } from './security';

setQuiet(false);

function printHelp(): void {
  process.stdout.write([
    'Usage: agent-warden <command> [options]',
    '',
    'Commands:',
    '  eval [--cwd <dir>] [--json] <shell command>  Inspect without executing',
    '  doctor [--cwd <dir>]                         Check installation and parser health',
    '  mode [prompt|block] [--user|--project]       Show or set enforcement mode',
    '',
    'Modes:',
    '  prompt  Ask the host or native approval dialog before suspicious calls',
    '  block   Reject suspicious calls and show the redacted evidence (default)',
    '',
  ].join('\n'));
}

function valueAfter(argv: string[], flag: string): string | undefined {
  const index = argv.indexOf(flag);
  return index >= 0 ? argv[index + 1] : undefined;
}

function runEval(argv: string[]): never {
  const cwd = valueAfter(argv, '--cwd') || process.cwd();
  const json = argv.includes('--json');
  const positional = argv.filter((arg, index) => {
    if (arg === '--json') return false;
    if (arg === '--cwd' || argv[index - 1] === '--cwd') return false;
    return true;
  });
  const command = positional.join(' ').trim();
  if (!command) {
    process.stderr.write('Error: no command provided.\n');
    process.exit(1);
  }

  const loaded = loadGuardConfig(cwd);
  if (loaded.error) {
    process.stderr.write(`${redactText(loaded.error)}\n`);
    process.exit(2);
  }
  const input: HookInput = {
    hook_event_name: 'PreToolUse',
    tool_name: 'Bash',
    tool_input: { command },
    cwd,
  };
  const result = inspectHookInput(input, loaded.config, loadConfig(cwd));
  if (!result) {
    process.stderr.write('Agent Warden could not inspect the command.\n');
    process.exit(2);
  }
  const decision = decideEnforcement(result.findings, loaded.config.mode);
  if (json) {
    process.stdout.write(`${JSON.stringify({
      decision,
      mode: loaded.config.mode,
      findings: result.findings,
      suspiciousText: redactText(result.target.text, loaded.config.maxReportChars),
      fingerprint: `sha256:${fingerprintText(result.target.text)}`,
    }, null, 2)}\n`);
  } else if (result.findings.length === 0) {
    process.stdout.write('allow: no suspicious behavior detected\n');
  } else {
    process.stdout.write(`${formatSecurityReport(
      result.target,
      result.findings,
      loaded.config.mode,
      loaded.config.maxReportChars,
      decision,
    )}\n`);
  }
  process.exit(decision === 'allow' ? 0 : decision === 'ask' ? 1 : 2);
}

function runDoctor(argv: string[]): never {
  const cwd = valueAfter(argv, '--cwd') || process.cwd();
  const loaded = loadGuardConfig(cwd);
  const root = join(__dirname, '..');
  const checks: Array<{ name: string; ok: boolean; detail: string }> = [
    {
      name: 'Node.js',
      ok: Number(process.versions.node.split('.')[0]) >= 18,
      detail: process.version,
    },
    {
      name: 'Configuration',
      ok: !loaded.error,
      detail: loaded.error ? redactText(loaded.error, 300) : `mode=${loaded.config.mode}; sources=${loaded.sources.join(', ') || 'defaults'}`,
    },
    {
      name: 'Codex manifest',
      ok: existsSync(join(root, '.codex-plugin', 'plugin.json')),
      detail: join(root, '.codex-plugin', 'plugin.json'),
    },
    {
      name: 'Claude Code manifest',
      ok: existsSync(join(root, '.claude-plugin', 'plugin.json')),
      detail: join(root, '.claude-plugin', 'plugin.json'),
    },
    {
      name: 'Hook definition',
      ok: existsSync(join(root, 'hooks', 'hooks.json')),
      detail: join(root, 'hooks', 'hooks.json'),
    },
  ];

  if (process.platform === 'win32') {
    const parsed = parsePowerShell('Get-Date');
    checks.push({
      name: 'PowerShell AST parser',
      ok: !parsed.parseError && parsed.commands[0]?.command === 'get-date',
      detail: parsed.parseError ? redactText(parsed.parserError || 'parser error', 240) : 'available',
    });
  }

  for (const check of checks) {
    process.stdout.write(`${check.ok ? 'PASS' : 'FAIL'}  ${check.name}: ${check.detail}\n`);
  }
  process.stdout.write('NOTE  Codex prompt mode uses a native local dialog because PreToolUse ask is not supported.\n');
  process.exit(checks.every(check => check.ok) ? 0 : 1);
}

function readMutableConfig(path: string): Record<string, unknown> {
  if (!existsSync(path)) return {};
  const parsed = path.endsWith('.json') ? JSON.parse(readFileSync(path, 'utf8')) : parseYaml(readFileSync(path, 'utf8'));
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`Configuration root must be an object: ${path}`);
  }
  return parsed as Record<string, unknown>;
}

function runMode(argv: string[]): never {
  const requested = argv.find(arg => arg === 'prompt' || arg === 'block') as GuardMode | undefined;
  const cwd = valueAfter(argv, '--cwd') || process.cwd();
  if (!requested) {
    const loaded = loadGuardConfig(cwd);
    if (loaded.error) {
      process.stderr.write(`${redactText(loaded.error)}\n`);
      process.exit(2);
    }
    process.stdout.write(`${loaded.config.mode}\n`);
    process.exit(0);
  }

  const project = argv.includes('--project');
  if (project && argv.includes('--user')) {
    process.stderr.write('Choose only one scope: --user or --project.\n');
    process.exit(1);
  }
  const path = USER_CONFIG_PATHS[0];
  try {
    const config = readMutableConfig(path);
    if (project) {
      const projects = config.projects;
      if (projects !== undefined && (!projects || typeof projects !== 'object' || Array.isArray(projects))) {
        throw new Error(`Configuration projects must be an object: ${path}`);
      }
      const projectModes = (projects ?? {}) as Record<string, unknown>;
      const projectRoot = resolve(cwd);
      const current = projectModes[projectRoot];
      projectModes[projectRoot] = {
        ...(current && typeof current === 'object' && !Array.isArray(current) ? current : {}),
        mode: requested,
      };
      config.projects = projectModes;
    } else {
      config.mode = requested;
    }
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, stringifyYaml(config), { encoding: 'utf8', mode: 0o600 });
    const scope = project ? `project ${resolve(cwd)}` : 'user default';
    process.stdout.write(`Mode set to ${requested} for ${scope} in ${path}\n`);
    process.exit(0);
  } catch (error) {
    process.stderr.write(`${redactText(error instanceof Error ? error.message : String(error), 300)}\n`);
    process.exit(2);
  }
}

function main(): void {
  const [subcommand, ...argv] = process.argv.slice(2);
  if (!subcommand || subcommand === '-h' || subcommand === '--help') {
    printHelp();
    process.exit(0);
  }
  if (subcommand === 'eval') runEval(argv);
  if (subcommand === 'doctor') runDoctor(argv);
  if (subcommand === 'mode') runMode(argv);
  process.stderr.write(`Unknown subcommand: ${subcommand}\n`);
  printHelp();
  process.exit(1);
}

main();
