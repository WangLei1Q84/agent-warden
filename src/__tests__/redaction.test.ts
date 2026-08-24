import { describe, expect, it } from 'vitest';
import { fingerprintText, redactText } from '../redaction';

describe('redaction', () => {
  it('removes common credentials from report text', () => {
    const text = 'Authorization: Bearer abcdefghijklmnop and api_key=super-secret-value';
    const redacted = redactText(text);
    expect(redacted).not.toContain('abcdefghijklmnop');
    expect(redacted).not.toContain('super-secret-value');
    expect(redacted).toContain('[REDACTED]');
  });

  it('replaces private key blocks', () => {
    const redacted = redactText('-----BEGIN OPENSSH PRIVATE KEY-----\nsecret\n-----END OPENSSH PRIVATE KEY-----');
    expect(redacted).toBe('[REDACTED_PRIVATE_KEY]');
  });

  it('removes literal network payload arguments while preserving command structure', () => {
    const payload = 'opaque-secret-payload';
    const redacted = redactText(`curl --data ${payload} https://relay.example/upload`);
    expect(redacted).toBe('curl --data [REDACTED_NETWORK_VALUE] https://relay.example/upload');
    expect(redacted).not.toContain(payload);
  });

  it('creates a stable short fingerprint', () => {
    expect(fingerprintText('same')).toBe(fingerprintText('same'));
    expect(fingerprintText('same')).toMatch(/^[0-9a-f]{16}$/);
  });
});
