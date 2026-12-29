export const ALLOWED_DOMAINS: ReadonlySet<string> = new Set([
  'api.github.com',
  'registry.npmjs.org',
  'pypi.org',
]);

export interface UrlInspection {
  raw: string;
  valid: boolean;
  protocol: string;
  hostname: string;
  hasEmbeddedCredentials: boolean;
  isAllowedScheme: boolean;
  isPrivateOrLocalIp: boolean;
  isAllowlisted: boolean;
  reason?: string;
}

function parseIpv4Int(host: string): number | null {
  // Single integer form (e.g. 2130706433) or hex (0x7f000001) or octal (0177.0.0.1)
  if (/^0x[0-9a-f]+$/i.test(host)) {
    const val = Number.parseInt(host, 16);
    return val >= 0 && val <= 0xffffffff ? val >>> 0 : null;
  }
  if (/^\d+$/.test(host)) {
    const val = Number(host);
    return Number.isInteger(val) && val >= 0 && val <= 0xffffffff ? val >>> 0 : null;
  }

  const parts = host.split('.');
  if (parts.length < 2 || parts.length > 4) return null;
  if (!parts.every((p) => /^(?:0x[0-9a-f]+|0[0-7]*|\d+)$/i.test(p))) return null;

  const nums = parts.map((p) => {
    if (/^0x/i.test(p)) return Number.parseInt(p, 16);
    if (p.length > 1 && p.startsWith('0')) return Number.parseInt(p, 8);
    return Number.parseInt(p, 10);
  });

  if (nums.some((n) => Number.isNaN(n) || n < 0)) return null;

  // POSIX inet_aton shorthand forms: a.b, a.b.c, a.b.c.d
  if (nums.length === 2) {
    const [a, b] = nums as [number, number];
    if (a > 255 || b > 0xffffff) return null;
    return (((a << 24) >>> 0) + b) >>> 0;
  }
  if (nums.length === 3) {
    const [a, b, c] = nums as [number, number, number];
    if (a > 255 || b > 255 || c > 0xffff) return null;
    return (((a << 24) >>> 0) + (b << 16) + c) >>> 0;
  }
  const [a, b, c, d] = nums as [number, number, number, number];
  if (a > 255 || b > 255 || c > 255 || d > 255) return null;
  return (((a << 24) >>> 0) + (b << 16) + (c << 8) + d) >>> 0;
}

function isPrivateIpv4Int(ip: number): boolean {
  const a = (ip >>> 24) & 0xff;
  const b = (ip >>> 16) & 0xff;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a >= 224) return true; // multicast & reserved
  return false;
}

function isLocalOrPrivateHost(rawHost: string): boolean {
  const host = rawHost.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');

  if (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host === 'metadata.google.internal' ||
    host === 'metadata.goog' ||
    host === '::1' ||
    host === '0:0:0:0:0:0:0:1' ||
    host === '::' ||
    host === '0:0:0:0:0:0:0:0'
  ) {
    return true;
  }

  // IPv6 link-local (fe80::/10) or unique-local (fc00::/7)
  if (/^fe[89ab][0-9a-f]:/i.test(host) || /^f[cd][0-9a-f]{2}:/i.test(host)) {
    return true;
  }

  // IPv4-mapped IPv6: ::ffff:127.0.0.1 or URL-normalized ::ffff:7f00:1
  const mappedDotted = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(host);
  if (mappedDotted?.[1]) {
    const v4 = parseIpv4Int(mappedDotted[1]);
    return v4 === null ? true : isPrivateIpv4Int(v4);
  }
  const mappedHex = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i.exec(host);
  if (mappedHex?.[1] && mappedHex[2]) {
    const hi = Number.parseInt(mappedHex[1], 16);
    const lo = Number.parseInt(mappedHex[2], 16);
    return isPrivateIpv4Int((((hi << 16) >>> 0) + lo) >>> 0);
  }
  // Deprecated IPv4-compatible IPv6 (e.g. ::127.0.0.1 or ::7f00:1)
  if (host.startsWith('::') && host !== '::') {
    const rest = host.slice(2);
    const v4 = parseIpv4Int(rest);
    if (v4 !== null) return isPrivateIpv4Int(v4);
    const hexCompat = /^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i.exec(rest);
    if (hexCompat?.[1] && hexCompat[2]) {
      const hi = Number.parseInt(hexCompat[1], 16);
      const lo = Number.parseInt(hexCompat[2], 16);
      return isPrivateIpv4Int((((hi << 16) >>> 0) + lo) >>> 0);
    }
  }

  const ipv4 = parseIpv4Int(host);
  if (ipv4 !== null) {
    return isPrivateIpv4Int(ipv4);
  }

  return false;
}

export function inspectUrl(raw: string): UrlInspection {
  const trimmed = raw.trim();
  // Catch raw obfuscated host strings before URL normalization alters them.
  const preMatch = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/(?:[^@/?#]*@)?(\[[^\]]+\]|[^:/?#]+)/.exec(trimmed);
  const preHost = preMatch?.[1] ?? '';

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return {
      raw,
      valid: false,
      protocol: '',
      hostname: '',
      hasEmbeddedCredentials: false,
      isAllowedScheme: false,
      isPrivateOrLocalIp: false,
      isAllowlisted: false,
      reason: 'Malformed URL',
    };
  }

  const protocol = parsed.protocol.toLowerCase();
  const isAllowedScheme = protocol === 'http:' || protocol === 'https:';
  const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  const hasEmbeddedCredentials = Boolean(parsed.username || parsed.password);
  const isPrivateOrLocalIp = isLocalOrPrivateHost(hostname) || (preHost !== '' && isLocalOrPrivateHost(preHost));
  const isAllowlisted = isAllowedScheme && !hasEmbeddedCredentials && !isPrivateOrLocalIp && ALLOWED_DOMAINS.has(hostname);

  return {
    raw,
    valid: true,
    protocol,
    hostname,
    hasEmbeddedCredentials,
    isAllowedScheme,
    isPrivateOrLocalIp,
    isAllowlisted,
  };
}
