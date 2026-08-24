import { createHash } from 'crypto';

const PRIVATE_KEY_BLOCK = /-----BEGIN [^-\r\n]*PRIVATE KEY-----[\s\S]*?-----END [^-\r\n]*PRIVATE KEY-----/gi;
const KNOWN_TOKEN = /\b(?:sk-(?:ant-)?[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{24,})\b/g;
const BEARER_TOKEN = /(\b(?:authorization\s*:\s*)?bearer\s+)[A-Za-z0-9._~+\/-]{12,}/gi;
const SECRET_ASSIGNMENT = /((?:api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|password|passwd|secret|token)\s*[=:]\s*["']?)[^\s"';&|,}]{4,}/gi;
const SECRET_FLAG = /(\s--?(?:api[_-]?key|token|password|secret|authorization)(?:=|\s+))["']?[^\s"';&|]{4,}/gi;
const NETWORK_PAYLOAD_FLAG = /(\s(?:-d|--data(?:-ascii|-binary|-raw|-urlencode)?|-F|--form(?:-string)?|-H|--header|-u|--user)(?:=|\s+))(?:(?:"(?:\\.|[^"])*")|(?:'(?:\\.|[^'])*')|[^\s;&|]+)/gi;
const URL_USERINFO = /(https?:\/\/)[^\s/@:]+:[^\s/@]+@/gi;
const URL_SECRET_QUERY = /([?&](?:access_token|api_key|apikey|key|secret|signature|sig|token)=)[^&#\s]+/gi;
const SENSITIVE_PATH_BASENAME = /(?:^|[\\/])(?:id_(?:rsa|dsa|ecdsa|ed25519)(?:\.pub)?|\.env(?:\.[\w.-]+)?|\.npmrc|\.pypirc|\.netrc|\.git-credentials|credentials?(?:\.json)?|secrets?\.(?:json|ya?ml)|config\.json|[^\\/\s"';&|]+\.(?:pem|key|pfx|p12))(?=$|[\\/\s"';&|])/gi;
const LONG_BLOB = /\b[A-Za-z0-9+/=_-]{64,}\b/g;

export function fingerprintText(text: string): string {
  return createHash('sha256').update(text).digest('hex').slice(0, 16);
}

export function redactText(text: string, maxLength = 900): string {
  let redacted = text
    .replace(PRIVATE_KEY_BLOCK, '[REDACTED_PRIVATE_KEY]')
    .replace(KNOWN_TOKEN, '[REDACTED_TOKEN]')
    .replace(BEARER_TOKEN, '$1[REDACTED]')
    .replace(SECRET_ASSIGNMENT, '$1[REDACTED]')
    .replace(SECRET_FLAG, '$1[REDACTED]')
    .replace(NETWORK_PAYLOAD_FLAG, '$1[REDACTED_NETWORK_VALUE]')
    .replace(URL_USERINFO, '$1[REDACTED]@')
    .replace(URL_SECRET_QUERY, '$1[REDACTED]')
    .replace(SENSITIVE_PATH_BASENAME, value => value.slice(0, 1) === '/' || value.slice(0, 1) === '\\'
      ? `${value.slice(0, 1)}[REDACTED_SENSITIVE_PATH]`
      : '[REDACTED_SENSITIVE_PATH]')
    .replace(LONG_BLOB, value => `[REDACTED_BLOB:${value.length}]`)
    .replace(/\r\n/g, '\n')
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, '?');

  if (redacted.length > maxLength) {
    const omitted = redacted.length - maxLength;
    redacted = `${redacted.slice(0, maxLength)}\n...[${omitted} characters omitted]`;
  }
  return redacted;
}
