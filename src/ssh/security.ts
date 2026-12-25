// Ported from aozorae/EdgeSSH (https://github.com/aozorae/EdgeSSH),
// src/backend/security.ts (SSRF target validation portion only; the
// ticket helpers were not ported), licensed under the Apache License 2.0.
// See LICENSE-EdgeSSH in this directory for the full license text.
function isIPv4(host: string): boolean {
  return /^(?:\d{1,3}\.){3}\d{1,3}$/.test(host)
    && host.split('.').every((part) => Number(part) <= 255 && (part === '0' || !part.startsWith('0')));
}

function normalizeIPv6(host: string): string {
  try {
    return new URL(`http://[${host}]`).hostname.replace(/^\[|\]$/g, '').toLowerCase();
  } catch {
    return host.toLowerCase();
  }
}

export function isPrivateAddress(host: string): boolean {
  const value = host.toLowerCase().replace(/^\[|\]$/g, '');
  if (value === 'localhost' || value.endsWith('.localhost') || value === '0.0.0.0'
    || value === 'metadata.google.internal' || value.endsWith('.internal')) return true;
  if (isIPv4(value)) {
    const [a, b, c] = value.split('.').map(Number);
    return a === 0 || a === 10 || a === 127
      || (a === 100 && b >= 64 && b <= 127)
      || (a === 169 && b === 254)
      || (a === 172 && b >= 16 && b <= 31)
      || (a === 192 && b === 0 && c === 0)
      || (a === 192 && b === 0 && c === 2)
      || (a === 192 && b === 88 && c === 99)
      || (a === 192 && b === 168)
      || (a === 198 && (b === 18 || b === 19))
      || (a === 198 && b === 51 && c === 100)
      || (a === 203 && b === 0 && c === 113)
      || a >= 224;
  }
  if (!value.includes(':')) return false;
  const ipv6 = normalizeIPv6(value);
  if (ipv6 === '::' || ipv6 === '::1'
    || /^f[cd]/.test(ipv6)
    || /^fe[89ab]/.test(ipv6)
    || ipv6.startsWith('2001:db8:')
    || ipv6.startsWith('ff')) return true;
  if (ipv6.startsWith('::ffff:')) {
    const mapped = ipv6.slice('::ffff:'.length);
    if (isIPv4(mapped)) return isPrivateAddress(mapped);
    const halves = mapped.split(':');
    if (halves.length === 2 && halves.every((part) => /^[0-9a-f]{1,4}$/.test(part))) {
      const numeric = (Number.parseInt(halves[0], 16) * 0x10000 + Number.parseInt(halves[1], 16)) >>> 0;
      return isPrivateAddress(`${numeric >>> 24}.${numeric >>> 16 & 0xff}.${numeric >>> 8 & 0xff}.${numeric & 0xff}`);
    }
    return true;
  }
  return false;
}

// cloudflare:sockets connect() joins hostname and port into a single
// "host:port" authority string, so an IPv6 literal must be bracketed
// (RFC 3986) or the egress proxy cannot parse it and rejects the
// connection with "proxy request failed".
export function toSocketHostname(address: string): string {
  if (address.includes(':') && !address.startsWith('[')) return `[${address}]`;
  return address;
}

interface DnsAnswer { type: number; data: string }

async function resolveDnsType(host: string, type: 'A' | 'AAAA'): Promise<string[]> {
  const endpoint = 'https://cloudflare-dns.com/dns-query';
  const headers = { Accept: 'application/dns-json' };
  const response = await fetch(`${endpoint}?name=${encodeURIComponent(host)}&type=${type}`, {
    headers,
    redirect: 'manual',
    signal: AbortSignal.timeout(5000),
  });
  if (!response.ok) throw new Error('Unable to verify the target DNS records');
  const responseUrl = new URL(response.url);
  if (responseUrl.origin !== 'https://cloudflare-dns.com'
    || !responseUrl.pathname.startsWith('/dns-query')
    || !response.headers.get('Content-Type')?.toLowerCase().startsWith('application/dns-json')) {
    throw new Error('Unexpected DNS resolver response');
  }
  const result = await response.json<{ Status: number; Answer?: DnsAnswer[] }>();
  if (result.Status !== 0 && result.Status !== 3) throw new Error('Unable to verify the target DNS records');
  if ((result.Answer?.length ?? 0) > 64) throw new Error('Target DNS response has too many records');
  const addresses: string[] = [];
  for (const answer of result.Answer ?? []) {
    if (answer.type === 1 && isIPv4(answer.data)) addresses.push(answer.data);
    if (answer.type === 28 && answer.data.includes(':')) {
      const normalized = normalizeIPv6(answer.data);
      if (!normalized.includes('%') && normalized.includes(':')) addresses.push(normalized);
    }
  }
  return addresses;
}

export async function resolvePublicAddresses(host: string, mode: 'strict' | 'best-effort' = 'strict'): Promise<string[]> {
  if (host.includes(':') || isIPv4(host)) return [host];
  const types = ['A', 'AAAA'] as const;
  const results = await Promise.allSettled(types.map((type) => resolveDnsType(host, type)));
  const addresses: string[] = [];
  for (const result of results) {
    if (result.status === 'rejected') {
      if (mode === 'strict') throw result.reason;
      continue;
    }
    addresses.push(...result.value);
  }
  return addresses;
}

export async function assertPublicTarget(host: string): Promise<string[]> {
  if (isPrivateAddress(host)) throw new Error('Private and reserved SSH targets are disabled');
  const addresses = await resolvePublicAddresses(host);
  if (addresses.length === 0) throw new Error('SSH target did not resolve to an address');
  for (const address of addresses) if (isPrivateAddress(address)) throw new Error('Target DNS resolves to a private or reserved address');
  const unique = [...new Set(addresses.map((address) => address.toLowerCase()))];
  if (unique.length > 16) throw new Error('SSH target resolves to too many addresses');
  return unique;
}
