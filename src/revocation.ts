import type { Caller } from './sessions.ts';
import type { RedisClient } from './redis.ts';

// Kill switch. Different from expiry (time-based) and rotation (new value): this flips a credential
// or an identity to "dead" right now. No TTL, no local cache: every request asks Redis.
//   user         - user disconnected: everything of theirs stops
//   agent        - agent flagged: that user's agent stops (all its sessions)
//   credential   - one user's one secret handle stops
//   placeholder  - a handle stops for EVERYONE (e.g. a leaked or retired service key)
export type RevokeKind = 'user' | 'agent' | 'credential' | 'placeholder';
export type RevokeHit = { kind: RevokeKind };

export interface Revocation {
  // null = fine. Rejects if the check cannot be made: the proxy then FAILS CLOSED.
  check(caller: Caller, handles: string[]): Promise<RevokeHit | null>;
}

export class NoRevocation implements Revocation { async check(): Promise<null> { return null; } } // tests only

const e = encodeURIComponent; // keeps ":" in ids from making two different targets collide

export class RedisRevocation implements Revocation {
  private r: RedisClient;
  private prefix: string;
  constructor(client: RedisClient, prefix = 'revoked:') { this.r = client; this.prefix = prefix; }

  private key(kind: RevokeKind, ...parts: string[]): string { return this.prefix + kind + ':' + parts.map(e).join(':'); }

  async revoke(kind: RevokeKind, parts: string[], reason = ''): Promise<void> {
    await this.r.command('SET', this.key(kind, ...parts), JSON.stringify({ at: new Date().toISOString(), reason }));
  }
  async restore(kind: RevokeKind, parts: string[]): Promise<boolean> {
    return (await this.r.command('DEL', this.key(kind, ...parts))) === 1;
  }
  async list(): Promise<string[]> {
    return (await this.r.command('KEYS', this.prefix + '*')) as string[]; // dev-sized only
  }

  async check(caller: Caller, handles: string[]): Promise<RevokeHit | null> {
    const probes: { kind: RevokeKind; key: string }[] = [
      { kind: 'user', key: this.key('user', caller.userId) },
      { kind: 'agent', key: this.key('agent', caller.userId, caller.agentId) },
      ...handles.flatMap((h) => [
        { kind: 'credential' as const, key: this.key('credential', caller.userId, h) },
        { kind: 'placeholder' as const, key: this.key('placeholder', h) },
      ]),
    ];
    const vals = (await this.r.command('MGET', ...probes.map((p) => p.key))) as (string | null)[]; // ONE round trip
    const i = vals.findIndex((v) => v !== null);
    return i === -1 ? null : { kind: probes[i].kind };
  }
}
