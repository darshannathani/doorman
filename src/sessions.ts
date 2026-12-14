import { createHash, randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';

export type Caller = { userId: string; agentId: string };

const hash = (t: string) => createHash('sha256').update(t).digest('hex');

// Maps an agent session token -> (user, agent). Only SHA-256 of the token is stored.
// Real deployments would use Keycloak/OIDC or mTLS instead (later step).
export class SessionStore {
  private path: string;
  constructor(path: string) { this.path = path; }

  private load(): Record<string, Caller> {
    return existsSync(this.path) ? JSON.parse(readFileSync(this.path, 'utf8')) : {};
  }

  issue(userId: string, agentId: string): string {
    const token = 'sess_' + randomBytes(24).toString('hex');
    const all = this.load();
    all[hash(token)] = { userId, agentId };
    mkdirSync(dirname(this.path), { recursive: true });
    writeFileSync(this.path, JSON.stringify(all, null, 2));
    return token;
  }

  lookup(token: string): Caller | undefined {
    const all = this.load();
    const h = hash(token);
    return Object.hasOwn(all, h) ? all[h] : undefined;
  }
}
