import { createHash } from 'node:crypto';

// Only the first five SHA-1 characters leave this process. The full hash and
// the password itself are never sent to the breach-check provider.
const prefixCache = new Map<string, { expiresAt: number; suffixes: Set<string> }>();
const CACHE_TTL_MS = 15 * 60 * 1000;
const MAX_CACHE_ENTRIES = 1000;

const COMMON_PASSWORDS = new Set([
  'password123456', 'password123456789', 'qwerty123456', 'qwertyuiop12',
  '123456789012', '1234567890123', '111111111111', '000000000000',
  'admin12345678', 'letmein123456', 'welcome123456', 'iloveyou12345',
  'пароль123456', 'парольпароль', 'йцукенгшщзх'
]);

function isLocallyWeak(password: string): boolean {
  const normalized = password.trim().toLowerCase();
  if (COMMON_PASSWORDS.has(normalized)) return true;
  if (/^(.)\1{11,}$/.test(normalized)) return true;
  if (/^(0123456789|1234567890|9876543210|0987654321)/.test(normalized)) return true;
  return false;
}

async function getCompromisedSuffixes(prefix: string): Promise<Set<string> | null> {
  const cached = prefixCache.get(prefix);
  if (cached && cached.expiresAt > Date.now()) return cached.suffixes;
  try {
    const response = await fetch('https://api.pwnedpasswords.com/range/' + prefix, {
      method: 'GET',
      headers: { 'Add-Padding': 'true', 'User-Agent': 'AVERON-password-security/1.0' },
      signal: AbortSignal.timeout(3500)
    });
    if (!response.ok) return null;
    const body = await response.text();
    const suffixes = new Set<string>();
    for (const line of body.split(/\r?\n/)) {
      const suffix = line.split(':', 1)[0]?.trim().toUpperCase();
      if (/^[A-F0-9]{35}$/.test(suffix || '')) suffixes.add(suffix!);
    }
    if (prefixCache.size >= MAX_CACHE_ENTRIES) {
      const oldest = prefixCache.keys().next().value;
      if (oldest) prefixCache.delete(oldest);
    }
    prefixCache.set(prefix, { expiresAt: Date.now() + CACHE_TTL_MS, suffixes });
    return suffixes;
  } catch {
    return null;
  }
}

export async function checkPasswordSafety(password: string): Promise<{ allowed: boolean; status: 'safe' | 'compromised' | 'weak' | 'unavailable' }> {
  if (isLocallyWeak(password)) return { allowed: false, status: 'weak' };
  const fullHash = createHash('sha1').update(password, 'utf8').digest('hex').toUpperCase();
  const prefix = fullHash.slice(0, 5);
  const suffix = fullHash.slice(5);
  const compromisedSuffixes = await getCompromisedSuffixes(prefix);
  if (!compromisedSuffixes) return { allowed: true, status: 'unavailable' };
  return compromisedSuffixes.has(suffix)
    ? { allowed: false, status: 'compromised' }
    : { allowed: true, status: 'safe' };
}
