// A secret and the hosts it may be sent to (see hosts.ts). Empty hosts = never usable.
export type Secret = { value: string; hosts: string[] };

// Common interface so the proxy does not care where secrets live.
export interface SecretStore {
  put(userId: string, handle: string, value: string, hosts: string[]): Promise<void>;
  get(userId: string, handle: string): Promise<Secret | undefined>;
}

export function requireValue(value: string): void {
  if (value.length < 8) throw new Error('secret too short (min 8 chars): response scrubbing needs distinctive values');
}

export function requireHosts(hosts: string[]): void {
  if (!hosts.length || hosts.some((h) => !h.trim())) throw new Error('a secret must be bound to at least one host');
}
