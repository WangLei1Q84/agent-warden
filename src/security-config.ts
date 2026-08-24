import { existsSync, readFileSync } from 'fs';
import { homedir } from 'os';
import { isAbsolute, join, relative, resolve } from 'path';
import { parse as parseYaml } from 'yaml';

export type GuardMode = 'prompt' | 'block';

export interface GuardConfig {
  mode: GuardMode;
  trustedDomains: string[];
  promptTimeoutSeconds: number;
  inspectTempScripts: boolean;
  maxReportChars: number;
}

export interface GuardConfigResult {
  config: GuardConfig;
  error?: string;
  sources: string[];
}

const DEFAULT_CONFIG: GuardConfig = {
  mode: 'block',
  trustedDomains: ['localhost', '127.0.0.1', '::1'],
  promptTimeoutSeconds: 300,
  inspectTempScripts: true,
  maxReportChars: 900,
};

export const USER_CONFIG_PATHS = [
  join(homedir(), '.agent-warden', 'config.yaml'),
  join(homedir(), '.agent-warden', 'config.json'),
  join(homedir(), '.claude', 'warden.yaml'),
  join(homedir(), '.claude', 'warden.json'),
];

function readConfig(path: string): { value?: Record<string, unknown>; error?: string } {
  try {
    const raw = readFileSync(path, 'utf8');
    const parsed = path.endsWith('.json') ? JSON.parse(raw) : parseYaml(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { error: `Configuration root must be an object: ${path}` };
    }
    return { value: parsed as Record<string, unknown> };
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    return { error: `Cannot parse Agent Warden configuration ${path}: ${reason}` };
  }
}

export interface ProjectModeResult {
  mode?: GuardMode;
  root?: string;
  error?: string;
}

function insidePath(path: string, root: string): boolean {
  const candidate = process.platform === 'win32' ? path.toLowerCase() : path;
  const normalizedRoot = process.platform === 'win32' ? root.toLowerCase() : root;
  const result = relative(normalizedRoot, candidate);
  return result === '' || (!result.startsWith('..') && !isAbsolute(result));
}

export function resolveProjectMode(projects: unknown, cwd?: string): ProjectModeResult {
  if (projects === undefined) return {};
  if (!projects || typeof projects !== 'object' || Array.isArray(projects)) {
    return { error: 'Invalid projects configuration; expected a map of absolute project paths' };
  }

  const entries: Array<{ root: string; mode: GuardMode }> = [];
  for (const [projectPath, value] of Object.entries(projects as Record<string, unknown>)) {
    if (!isAbsolute(projectPath)) {
      return { error: `Invalid projects entry "${projectPath}"; project paths must be absolute` };
    }
    if (!value || typeof value !== 'object' || Array.isArray(value)) {
      return { error: `Invalid projects entry "${projectPath}"; expected an object` };
    }
    const mode = (value as Record<string, unknown>).mode;
    if (mode !== 'prompt' && mode !== 'block') {
      return { error: `Invalid projects entry "${projectPath}"; expected mode "prompt" or "block"` };
    }
    entries.push({ root: resolve(projectPath), mode });
  }

  if (!cwd) return {};
  const candidate = resolve(cwd);
  const match = entries
    .filter(entry => insidePath(candidate, entry.root))
    .sort((left, right) => right.root.length - left.root.length)[0];
  return match ?? {};
}

function applyLayer(config: GuardConfig, raw: Record<string, unknown>, path: string): string | undefined {
  if (raw.mode !== undefined) {
    if (raw.mode !== 'prompt' && raw.mode !== 'block') {
      return `Invalid mode in ${path}; expected "prompt" or "block"`;
    }
    config.mode = raw.mode;
  }

  if (raw.trustedDomains !== undefined) {
    if (!Array.isArray(raw.trustedDomains) || raw.trustedDomains.some(value => typeof value !== 'string')) {
      return `Invalid trustedDomains in ${path}; expected an array of host names`;
    }
    config.trustedDomains = [...new Set([...config.trustedDomains, ...raw.trustedDomains])];
  }

  if (raw.promptTimeoutSeconds !== undefined) {
    if (!Number.isInteger(raw.promptTimeoutSeconds) || Number(raw.promptTimeoutSeconds) < 10 || Number(raw.promptTimeoutSeconds) > 600) {
      return `Invalid promptTimeoutSeconds in ${path}; expected an integer from 10 to 600`;
    }
    config.promptTimeoutSeconds = Number(raw.promptTimeoutSeconds);
  }

  if (raw.inspectTempScripts !== undefined) {
    if (typeof raw.inspectTempScripts !== 'boolean') {
      return `Invalid inspectTempScripts in ${path}; expected true or false`;
    }
    config.inspectTempScripts = raw.inspectTempScripts;
  }

  if (raw.maxReportChars !== undefined) {
    if (!Number.isInteger(raw.maxReportChars) || Number(raw.maxReportChars) < 200 || Number(raw.maxReportChars) > 4000) {
      return `Invalid maxReportChars in ${path}; expected an integer from 200 to 4000`;
    }
    config.maxReportChars = Number(raw.maxReportChars);
  }
  return undefined;
}

export function loadGuardConfig(cwd?: string): GuardConfigResult {
  const config = structuredClone(DEFAULT_CONFIG);
  const sources: string[] = [];

  const userPath = USER_CONFIG_PATHS.find(path => existsSync(path));
  if (userPath) {
    const loaded = readConfig(userPath);
    if (loaded.error) return { config, error: loaded.error, sources };
    const error = applyLayer(config, loaded.value!, userPath);
    if (error) return { config, error, sources };
    sources.push(userPath);

    const project = resolveProjectMode(loaded.value!.projects, cwd);
    if (project.error) return { config, error: `${project.error} in ${userPath}`, sources };
    if (project.mode && project.root) {
      config.mode = project.mode;
      sources.push(`${userPath}#projects[${project.root}]`);
    }
  }

  const environmentMode = process.env.AGENT_WARDEN_MODE;
  if (environmentMode !== undefined) {
    if (environmentMode !== 'prompt' && environmentMode !== 'block') {
      return {
        config,
        error: 'Invalid AGENT_WARDEN_MODE; expected "prompt" or "block"',
        sources,
      };
    }
    config.mode = environmentMode;
    sources.push('AGENT_WARDEN_MODE');
  }

  return { config, sources };
}

export function domainMatches(host: string, patterns: string[]): boolean {
  const normalizedHost = host.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  return patterns.some(pattern => {
    const normalizedPattern = pattern.toLowerCase().replace(/\.$/, '');
    if (normalizedPattern.startsWith('*.')) {
      const suffix = normalizedPattern.slice(1);
      return normalizedHost.endsWith(suffix) && normalizedHost !== normalizedPattern.slice(2);
    }
    if (normalizedPattern.startsWith('**.')) {
      const suffix = normalizedPattern.slice(3);
      return normalizedHost === suffix || normalizedHost.endsWith(`.${suffix}`);
    }
    return normalizedHost === normalizedPattern;
  });
}
