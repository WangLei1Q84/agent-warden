import { spawnSync } from 'child_process';
import { join } from 'path';
import type { HookInput } from './security';

export type AgentHost = 'codex' | 'claude-code' | 'unknown';

export interface ApprovalResult {
  approved: boolean;
  error?: string;
}

export function detectAgentHost(input: HookInput): AgentHost {
  if (typeof input.turn_id === 'string' && input.turn_id.length > 0) return 'codex';
  if (typeof input.permission_mode === 'string' || typeof input.transcript_path === 'string') return 'claude-code';
  return 'unknown';
}

export function needsNativeApproval(input: HookInput): boolean {
  const host = detectAgentHost(input);
  return host !== 'claude-code' || input.permission_mode === 'bypassPermissions';
}

function promptScriptPath(): string {
  return join(__dirname, '..', 'scripts', 'native-approval.ps1');
}

function windowsApproval(message: string, timeoutMs: number): ApprovalResult {
  for (const executable of ['pwsh.exe', 'powershell.exe']) {
    const result = spawnSync(
      executable,
      ['-NoLogo', '-NoProfile', '-STA', '-ExecutionPolicy', 'Bypass', '-File', promptScriptPath()],
      {
        input: JSON.stringify({ message }),
        encoding: 'utf8',
        windowsHide: true,
        timeout: timeoutMs,
        maxBuffer: 64 * 1024,
      },
    );
    if (result.error && 'code' in result.error && result.error.code === 'ENOENT') continue;
    if (result.error) return { approved: false, error: result.error.message };
    if (result.status === 0 && result.stdout.trim() === 'allow') return { approved: true };
    if (result.status === 2 || result.stdout.trim() === 'deny') return { approved: false };
    return { approved: false, error: 'Native approval dialog failed' };
  }
  return { approved: false, error: 'PowerShell is unavailable for the native approval dialog' };
}

function macApproval(message: string, timeoutMs: number): ApprovalResult {
  const script = [
    'on run argv',
    'set answer to display dialog (item 1 of argv) with title "Agent Warden security confirmation" buttons {"Reject", "Allow once"} default button "Reject" cancel button "Reject" with icon caution',
    'if button returned of answer is "Allow once" then return "allow"',
    'return "deny"',
    'end run',
  ].join('\n');
  const result = spawnSync('osascript', ['-e', script, '--', message], {
    encoding: 'utf8',
    timeout: timeoutMs,
    maxBuffer: 64 * 1024,
  });
  if (result.status === 0 && result.stdout.trim() === 'allow') return { approved: true };
  if (result.status === 0 || result.status === 1) return { approved: false };
  return { approved: false, error: result.error?.message ?? 'macOS approval dialog failed' };
}

function linuxDesktopApproval(message: string, timeoutMs: number): ApprovalResult | null {
  for (const command of ['zenity', 'kdialog']) {
    const args = command === 'zenity'
      ? ['--question', '--title=Agent Warden security confirmation', `--text=${message}`, '--ok-label=Allow once', '--cancel-label=Reject']
      : ['--warningyesno', message, '--title', 'Agent Warden security confirmation'];
    const result = spawnSync(command, args, { encoding: 'utf8', timeout: timeoutMs, maxBuffer: 64 * 1024 });
    if (result.error && 'code' in result.error && result.error.code === 'ENOENT') continue;
    if (result.status === 0) return { approved: true };
    if (result.status === 1) return { approved: false };
    return { approved: false, error: result.error?.message ?? `${command} approval dialog failed` };
  }
  return null;
}

export function requestNativeApproval(message: string, timeoutSeconds: number): ApprovalResult {
  const timeoutMs = timeoutSeconds * 1000;
  if (process.platform === 'win32') return windowsApproval(message, timeoutMs);
  if (process.platform === 'darwin') return macApproval(message, timeoutMs);
  return linuxDesktopApproval(message, timeoutMs) ?? {
    approved: false,
    error: 'No supported desktop approval dialog is available',
  };
}
