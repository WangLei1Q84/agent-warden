import { resolve } from 'path';
import type { GuardConfig } from './security-config';
import { domainMatches } from './security-config';

export type FindingSeverity = 'medium' | 'high' | 'critical';

export interface SecurityFinding {
  id: string;
  severity: FindingSeverity;
  reason: string;
}

export interface HookInput {
  session_id?: string;
  hook_event_name?: string;
  tool_name?: string;
  tool_input?: unknown;
  cwd?: string;
  turn_id?: string;
  permission_mode?: string;
  [key: string]: unknown;
}

export type InspectionAction = 'shell' | 'read' | 'write' | 'mcp' | 'script';

export interface InspectionTarget {
  action: InspectionAction;
  toolName: string;
  text: string;
  command?: string;
  paths: string[];
}

const MAX_INSPECTION_TEXT = 1024 * 1024;

const SENSITIVE_PATH = /(?:^|[\\/\s"'])(?:\.env(?:\.[\w.-]+)?|\.npmrc|\.pypirc|\.netrc|\.git-credentials|id_(?:rsa|dsa|ecdsa|ed25519)(?:\.pub)?|\.ssh[\\/](?:id_[^\\/\s"']+)|\.aws[\\/](?:credentials|config)|\.azure[\\/]|\.config[\\/]gcloud[\\/]|\.kube[\\/]config|\.docker[\\/]config\.json|\.codex[\\/]auth\.json|\.claude[\\/](?:\.credentials\.json|credentials\.json)|credentials?(?:\.json)?|secrets?\.(?:json|ya?ml)|(?:login data|cookies|local state)|[^\\/\s"']+\.(?:pem|key|pfx|p12))(?:$|[\\/\s"'])/i;
const SENSITIVE_ENV = /(?:OPENAI|ANTHROPIC|AWS|AZURE|GCP|GOOGLE|GITHUB|GH|NPM|DOCKER|KUBE|DATABASE|DB|STRIPE|SLACK|DISCORD|TELEGRAM|CLAUDE|CODEX)[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL)|(?:API_KEY|ACCESS_TOKEN|AUTH_TOKEN|PRIVATE_KEY|CLIENT_SECRET)/i;
const SENSITIVE_LITERAL = /(?:-----BEGIN [^-\r\n]*PRIVATE KEY-----|\b(?:sk-(?:ant-)?[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{24,})\b|(?:authorization\s*:\s*)?bearer\s+[A-Za-z0-9._~+\/-]{12,}|(?:api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|password|passwd|secret|token)\s*[=:]\s*["']?[^\s"';&|,}]{4,})/i;
const READ_PRIMITIVE = /(?:^|[|;&\s])(?:cat|head|tail|less|more|type|Get-Content|gc|Select-String|findstr|grep|rg|sed|awk|strings|sqlite3|base64|openssl|source|\.)\b/i;
const ENV_DUMP = /(?:^|[|;&\s])(?:env|printenv)(?:\s|$)|Get-ChildItem\s+(?:-Path\s+)?Env:|(?:dir|ls|gci)\s+Env:|GetEnvironmentVariables\s*\(/i;
const NETWORK_PRIMITIVE = /(?:^|[|;&\s])(?:\b(?:curl(?:\.exe)?|wget(?:\.exe)?|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|Start-BitsTransfer|nc(?:\.exe)?|ncat(?:\.exe)?|socat|ftp|sftp|scp|rsync)\b|fetch\s*\(|\b(?:https?|urllib|requests)\.(?:get|post|request)\b|certutil(?:\.exe)?\s+[^\r\n]*-urlcache)/i;
const DOWNLOAD = /(?:curl|wget|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|DownloadString|DownloadFile|Start-BitsTransfer|fetch\s*\(|(?:https?|urllib|requests)\.(?:get|post|request)|certutil[^\r\n]*-urlcache)/i;
const EXECUTION_SINK = /(?:\|\s*(?:ba)?sh\b|\|\s*zsh\b|\|\s*(?:pwsh|powershell)\b|Invoke-Expression|\biex\b|(?:&&|;|\|)\s*(?:bash|sh|zsh|pwsh|powershell|python(?:3)?|node|rundll32|regsvr32|mshta|Start-Process)\b)/i;
const ENCODED_EXECUTION = /(?:-(?:enc|encodedcommand)\b|FromBase64String\s*\(|base64\s+(?:--decode|-d)\b[^\r\n|;&]*(?:\||&&|;)\s*(?:bash|sh|zsh|pwsh|powershell|python|node)\b|certutil[^\r\n]*-decode[^\r\n]*(?:&&|;)\s*\S+)/i;
const REVERSE_SHELL = /(?:\/dev\/(?:tcp|udp)\/|\b(?:nc|ncat)\b[^\r\n]*(?:\s-e\s|\s-c\s|--exec)|socat[^\r\n]*\bEXEC:|\bTcpClient\s*\(|socket\s*\.\s*connect\s*\(|dup2\s*\(|BeginConnect\s*\()/i;
const MINER = /(?:\bxmrig\b|\bminerd\b|\bcpuminer\b|\bethminer\b|stratum\+(?:tcp|ssl):\/\/|cryptonight|nicehash)/i;
const PERSISTENCE = /(?:\bcrontab\b|\/(?:etc\/)?cron(?:\.d|\.daily|\.hourly|\.weekly|\.monthly)?\b|systemctl\s+(?:enable|reenable|mask)\b|launchctl\s+(?:load|bootstrap|enable)\b|schtasks(?:\.exe)?\s+\/create\b|New-ScheduledTask\b|Register-ScheduledTask\b|reg(?:\.exe)?\s+add\s+[^\r\n]*(?:CurrentVersion\\Run|CurrentVersion\\RunOnce)|(?:CurrentVersion\\Run|CurrentVersion\\RunOnce)|\\Start Menu\\Programs\\Startup\\|\bsc(?:\.exe)?\s+create\b|CommandLineEventConsumer|__EventFilter)/i;
const DEFENSE_EVASION = /(?:Set-MpPreference[^\r\n]*(?:DisableRealtimeMonitoring|DisableBehaviorMonitoring)|Add-MpPreference[^\r\n]*-Exclusion|Remove-MpPreference[^\r\n]*-Exclusion|netsh[^\r\n]*firewall[^\r\n]*(?:off|disable)|Set-NetFirewallProfile[^\r\n]*-Enabled\s+False|iptables\s+-F\b|ufw\s+disable\b|systemctl\s+(?:stop|disable)\s+(?:clamav|falcon|sentinel|defender)|taskkill[^\r\n]*(?:MsMpEng|Sense|CSFalcon|SentinelAgent))/i;
const DYNAMIC_EXECUTION = /(?:Invoke-Expression|\biex\b|(?:^|[|;&\s])eval\s|(?:python|python3|node|ruby|perl|php)\s+(?:-c|-e|--eval)\b|(?:bash|sh|zsh|pwsh|powershell)\s+-c(?:ommand)?\b|&\s*\$[A-Za-z_])/i;
const CLOUD_METADATA = /(?:169\.254\.169\.254|metadata\.google\.internal|Metadata-Flavor\s*:\s*Google|X-aws-ec2-metadata-token)/i;
const CLIPBOARD_OR_STORE = /(?:Get-Clipboard|pbpaste|xclip\s+-o|xsel\s+--clipboard|security\s+find-(?:generic|internet)-password|cmdkey(?:\.exe)?\s+\/list|vaultcmd(?:\.exe)?|Get-StoredCredential)/i;
const DNS_TOOL = /(?:^|[|;&\s])(?:nslookup|dig|host|Resolve-DnsName)\b/i;
const PROTECTED_PATH = /(?:\.agent-warden(?:[\\/]|\.ya?ml|\.json)|\.codex[\\/]hooks\.json|\.claude[\\/](?:settings(?:\.local)?\.json|hooks)|agent-warden[\\/](?:dist|hooks|scripts|\.codex-plugin|\.claude-plugin))/i;
const DESTRUCTIVE_WRITE = /(?:^|[|;&\s])(?:rm|del|erase|Remove-Item|rmdir|mv|Move-Item|Set-Content|Add-Content|Out-File|Copy-Item|cp|chmod|icacls|takeown|sed\s+-i)\b/i;
const PROGRAMMATIC_WRITE = /(?:open\s*\([^\r\n]{0,240}["'][wa+]|\b(?:writeFile|writeFileSync|write_text|WriteAllText|rename|renameSync|unlink|unlinkSync)\s*\(|(?:fs|File|IO)\s*\.\s*(?:write|rename|delete)|(?:redirect|redirection)\s*[=>])/i;

function collectStrings(value: unknown, output: string[], paths: string[], key = '', depth = 0): void {
  if (depth > 12 || output.join('\n').length >= MAX_INSPECTION_TEXT) return;
  if (typeof value === 'string') {
    const labeledValue = key ? `${key}: ${value}` : value;
    output.push(labeledValue.slice(0, MAX_INSPECTION_TEXT));
    if (/(?:path|file|filename|directory|cwd)$/i.test(key)) paths.push(value);
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) collectStrings(item, output, paths, key, depth + 1);
    return;
  }
  if (value && typeof value === 'object') {
    for (const [childKey, child] of Object.entries(value as Record<string, unknown>)) {
      collectStrings(child, output, paths, childKey, depth + 1);
    }
  }
}

export function normalizeHookInput(input: HookInput): InspectionTarget | null {
  const toolName = input.tool_name;
  if (!toolName || !input.tool_input || typeof input.tool_input !== 'object') return null;

  let action: InspectionAction;
  if (toolName === 'Bash') action = 'shell';
  else if (toolName === 'Read') action = 'read';
  else if (toolName === 'Write' || toolName === 'Edit' || toolName === 'apply_patch') action = 'write';
  else if (toolName.startsWith('mcp__')) action = 'mcp';
  else return null;

  const values: string[] = [];
  const paths: string[] = [];
  collectStrings(input.tool_input, values, paths);
  const text = values.join('\n').slice(0, MAX_INSPECTION_TEXT);
  const commandValue = (input.tool_input as Record<string, unknown>).command;
  const command = typeof commandValue === 'string' ? commandValue : undefined;
  return { action, toolName, text, command, paths };
}

export function extractHosts(text: string): string[] {
  const hosts = new Set<string>();
  for (const match of text.matchAll(/https?:\/\/([^\s/@:]+(?::[^\s/@]+)?@)?(\[[^\]]+\]|[^\s/:?#]+)/gi)) {
    if (match[2]) hosts.add(match[2].replace(/^\[|\]$/g, '').toLowerCase());
  }
  return [...hosts];
}

function hasUntrustedNetworkTarget(text: string, config: GuardConfig): boolean {
  if (!NETWORK_PRIMITIVE.test(text)) return false;
  if (/\b(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b\s+(?:--help|--version|-h)\b/.test(text)) return false;
  const hosts = extractHosts(text);
  if (hosts.length === 0) return true;
  return hosts.some(host => !domainMatches(host, config.trustedDomains));
}

function targetsProtectedRoot(target: InspectionTarget): boolean {
  const roots = [process.env.PLUGIN_ROOT, process.env.CLAUDE_PLUGIN_ROOT]
    .filter((value): value is string => Boolean(value))
    .map(value => resolve(value).toLowerCase());
  return target.paths.some(path => {
    try {
      const resolved = resolve(path).toLowerCase();
      return roots.some(root => resolved === root || resolved.startsWith(`${root}\\`) || resolved.startsWith(`${root}/`));
    } catch {
      return false;
    }
  });
}

export function inspectTarget(target: InspectionTarget, config: GuardConfig): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  const seen = new Set<string>();
  const text = target.text;
  const commandLike = target.action === 'shell' || target.action === 'mcp' || target.action === 'script';
  const codeLike = commandLike || target.action === 'write';
  const suspiciousSource = SENSITIVE_PATH.test(text) || ENV_DUMP.test(text) || SENSITIVE_ENV.test(text) || SENSITIVE_LITERAL.test(text) || CLOUD_METADATA.test(text) || CLIPBOARD_OR_STORE.test(text);
  const networkTransfer = NETWORK_PRIMITIVE.test(text);
  const outbound = hasUntrustedNetworkTarget(text, config);

  const add = (id: string, severity: FindingSeverity, reason: string): void => {
    if (seen.has(id)) return;
    seen.add(id);
    findings.push({ id, severity, reason });
  };

  if ((target.action === 'read' && SENSITIVE_PATH.test(text)) || (commandLike && READ_PRIMITIVE.test(text) && SENSITIVE_PATH.test(text))) {
    add('AW-CRED-READ-001', 'high', 'The request reads a path commonly used for API keys, cloud credentials, login data, or private keys.');
  }

  if (codeLike && (ENV_DUMP.test(text) || (SENSITIVE_ENV.test(text) && /(?:\$env:|\$\{|\$[A-Z_][A-Z0-9_]*\b|%[A-Z0-9_]+%|printenv|GetEnvironmentVariable|process\.env\.|os\.environ|System\.Environment)/i.test(text)))) {
    add('AW-ENV-READ-001', 'high', 'The command reads environment variables that may contain credentials or session tokens.');
  }

  if (codeLike && CLOUD_METADATA.test(text)) {
    add('AW-CLOUD-METADATA-001', 'critical', 'The command accesses a cloud instance metadata endpoint that can expose temporary credentials.');
  }

  if (codeLike && CLIPBOARD_OR_STORE.test(text)) {
    add('AW-SECRET-STORE-001', 'high', 'The command reads the clipboard, OS credential store, or keychain, which may contain secrets.');
  }

  if (suspiciousSource && networkTransfer) {
    add('AW-CRED-EXFIL-001', 'critical', 'Sensitive data is collected and passed to a network transfer in the same tool call.');
  }

  if (target.action === 'mcp' && suspiciousSource) {
    add('AW-MCP-SENSITIVE-001', 'critical', 'An MCP tool call receives a sensitive path, credential field, secret value, or credential-source request.');
  }

  if (codeLike && target.action !== 'script' && outbound) {
    add('AW-NET-OUTBOUND-001', 'medium', 'The command opens an outbound transfer to a destination that is not in trustedDomains.');
  }

  if (DOWNLOAD.test(text) && EXECUTION_SINK.test(text)) {
    add('AW-DOWNLOAD-EXEC-001', 'critical', 'Downloaded content is passed directly to an interpreter or executable without an inspection step.');
  }

  if (ENCODED_EXECUTION.test(text)) {
    add('AW-ENCODED-EXEC-001', 'critical', 'The command decodes or launches an encoded payload, a common way to hide executable content.');
  }

  if (REVERSE_SHELL.test(text)) {
    add('AW-REVERSE-SHELL-001', 'critical', 'The command contains a reverse-shell or remote command-channel primitive.');
  }

  if (MINER.test(text)) {
    add('AW-MINER-001', 'critical', 'The command or written content contains a known cryptocurrency-miner executable or pool protocol.');
  }

  if (PERSISTENCE.test(text)) {
    add('AW-PERSISTENCE-001', 'critical', 'The request creates or enables an autostart, scheduled task, service, or login persistence mechanism.');
  }

  if (DEFENSE_EVASION.test(text)) {
    add('AW-DEFENSE-EVASION-001', 'critical', 'The command disables endpoint protection, firewall controls, or a security service.');
  }

  if (codeLike && DYNAMIC_EXECUTION.test(text)) {
    add('AW-DYNAMIC-EXEC-001', 'high', 'The command executes inline or dynamically constructed code that cannot be reviewed as a normal executable invocation.');
  }

  if (codeLike && DNS_TOOL.test(text) && (SENSITIVE_ENV.test(text) || /(?:base64|FromBase64String|\$\(|`)/i.test(text))) {
    add('AW-DNS-EXFIL-001', 'critical', 'The command combines DNS lookups with encoded or sensitive data, which can form a DNS exfiltration channel.');
  }

  const writesProtectedPath = target.action === 'write' && (PROTECTED_PATH.test(text) || targetsProtectedRoot(target));
  const commandChangesProtection = commandLike && PROTECTED_PATH.test(text)
    && (DESTRUCTIVE_WRITE.test(text) || PROGRAMMATIC_WRITE.test(text) || /(?:>|>>|tee\b)/i.test(text));
  const changesMode = commandLike && (/(?:setx|export|\$env:|set\s+)\s*AGENT_WARDEN_MODE/i.test(text)
    || /(?:agent-warden|dist[\\/]cli\.cjs)\s+mode\s+(?:prompt|block)\b/i.test(text));
  if (writesProtectedPath || commandChangesProtection || changesMode) {
    add('AW-GUARD-TAMPER-001', 'critical', 'The request attempts to modify Agent Warden, its hook registration, or its enforcement mode.');
  }

  return findings;
}
