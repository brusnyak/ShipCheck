const FORBIDDEN_HEADER_NAMES = new Set([
  'host',
  'content-length',
  'connection',
  'transfer-encoding',
  'keep-alive',
  'upgrade',
  'te',
  'trailer',
  'forwarded',
  'x-forwarded-for',
  'x-forwarded-host',
  'x-forwarded-proto',
  'x-real-ip',
]);

export function sanitizeAuthHeaders(
  raw: Record<string, unknown> | undefined | null
): Record<string, string> | undefined {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return undefined;
  }

  const sanitized: Record<string, string> = {};
  let count = 0;

  for (const [rawKey, rawVal] of Object.entries(raw)) {
    if (count >= 8) break;
    const key = String(rawKey || '').trim();
    if (!key || key.length > 100 || !/^[A-Za-z0-9-]+$/.test(key)) {
      continue;
    }
    if (FORBIDDEN_HEADER_NAMES.has(key.toLowerCase())) {
      continue;
    }
    if (typeof rawVal !== 'string') {
      continue;
    }
    const val = rawVal.replace(/[\r\n]+/g, ' ').trim();
    if (!val || val.length > 4096) {
      continue;
    }
    sanitized[key] = val;
    count += 1;
  }

  return count > 0 ? sanitized : undefined;
}

export function listHeaderNames(headers?: Record<string, string>): string[] {
  if (!headers) return [];
  return Object.keys(headers);
}
