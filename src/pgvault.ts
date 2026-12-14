import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from 'node:crypto';
import { requireHosts, requireValue, type Secret, type SecretStore } from './store.ts';

// Minimal shape of a node-postgres Pool, so this file has no hard import of 'pg'.
export type PgPool = { query(text: string, values?: unknown[]): Promise<{ rows: any[] }>; end(): Promise<void> };

export const SCHEMA = `
CREATE TABLE IF NOT EXISTS secrets (
  user_id    text NOT NULL,
  handle     text NOT NULL,
  salt       bytea NOT NULL,
  iv         bytea NOT NULL,
  tag        bytea NOT NULL,
  ciphertext bytea NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (user_id, handle)
);
ALTER TABLE secrets ADD COLUMN IF NOT EXISTS hosts text[] NOT NULL DEFAULT '{}';`;

// Per-row AES-256-GCM. Key = HKDF(master key, per-row salt). AAD = user_id|handle|hosts, so a row
// copied to another user/handle, or with edited hosts, fails to decrypt. Postgres only ever sees ciphertext.
export class PgVault implements SecretStore {
  private pool: PgPool;
  private master: Buffer;

  constructor(pool: PgPool, masterKey: string) {
    if (!masterKey) throw new Error('master key is required');
    this.pool = pool;
    this.master = Buffer.from(masterKey, 'utf8');
  }

  async init(): Promise<void> { await this.pool.query(SCHEMA); }

  private key(salt: Buffer): Buffer {
    return Buffer.from(hkdfSync('sha256', this.master, salt, 'doorman/v1', 32));
  }

  private aad(userId: string, handle: string, hosts: string[]): Buffer {
    return Buffer.from(`${userId}|${handle}|${hosts.join(',')}`);
  }

  async put(userId: string, handle: string, value: string, hosts: string[]): Promise<void> {
    requireHosts(hosts);
    requireValue(value);
    const salt = randomBytes(16), iv = randomBytes(12);
    const c = createCipheriv('aes-256-gcm', this.key(salt), iv);
    c.setAAD(this.aad(userId, handle, hosts));
    const ct = Buffer.concat([c.update(value, 'utf8'), c.final()]);
    await this.pool.query(
      `INSERT INTO secrets (user_id, handle, salt, iv, tag, ciphertext, hosts) VALUES ($1,$2,$3,$4,$5,$6,$7)
       ON CONFLICT (user_id, handle) DO UPDATE SET salt=$3, iv=$4, tag=$5, ciphertext=$6, hosts=$7`,
      [userId, handle, salt, iv, c.getAuthTag(), ct, hosts]);
  }

  async get(userId: string, handle: string): Promise<Secret | undefined> {
    const { rows } = await this.pool.query(
      'SELECT salt, iv, tag, ciphertext, hosts FROM secrets WHERE user_id=$1 AND handle=$2', [userId, handle]);
    if (!rows.length) return undefined;
    const r = rows[0];
    const d = createDecipheriv('aes-256-gcm', this.key(r.salt), r.iv);
    d.setAAD(this.aad(userId, handle, r.hosts));
    d.setAuthTag(r.tag);
    const value = Buffer.concat([d.update(r.ciphertext), d.final()]).toString('utf8');
    return { value, hosts: r.hosts };
  }
}
