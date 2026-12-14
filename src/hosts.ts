// Host binding. A pattern is an exact host or "*.domain" (subdomains only, not the apex).
// A pattern WITHOUT a port only matches https on the default port (443): a secret never goes out in
// plain text to a real host by accident. Plain http needs an explicit port in the pattern (dev/mocks).
// A pattern WITH a port ("127.0.0.1:9000") must match host and port exactly.
export function hostAllowed(patterns: string[], url: URL): boolean {
  const host = url.hostname.toLowerCase().replace(/\.$/, ''); // URL already resolved userinfo tricks
  return patterns.some((raw) => {
    const p = raw.toLowerCase().replace(/\.$/, '');
    const i = p.lastIndexOf(':');
    const hasPort = i > -1 && !p.endsWith(']');
    const pHost = hasPort ? p.slice(0, i) : p;
    if (hasPort ? url.port !== p.slice(i + 1) : url.port !== '' || url.protocol !== 'https:') return false;
    if (pHost.startsWith('*.')) return host.endsWith(pHost.slice(1)) && host.length > pHost.length - 1;
    return host === pHost;
  });
}
