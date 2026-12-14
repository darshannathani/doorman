import { createCipheriv, createDecipheriv, randomBytes, scryptSync } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { requireHosts, requireValue, type Secret, type SecretStore } from './store.ts';

// userId -> handle -> secret value
type Records = Record<string, Record<string, Secret>>;

// Whole-file AES-256-GCM vault. Key = scrypt(master key, per-save random salt).
export class Vault implements SecretStore {
  private path: string;
  private masterKey: string;
  constructor(path: string, masterKey: string) {
    this.path = path;
    this.masterKey = masterKey;
    if (!masterKey) throw new Error('master key is required');
  }

  private load(): Records {
    if (!existsSync(this.path)) return {};
    const f = JSON.parse(readFileSync(this.path, 'utf8'));
    const key = scryptSync(this.masterKey, Buffer.from(f.salt, 'base64'), 32);
    const d = createDecipheriv('aes-256-gcm', key, Buffer.from(f.iv, 'base64'));
    d.setAuthTag(Buffer.from(f.tag, 'base64'));
    const plain = Buffer.concat([d.update(Buffer.from(f.data, 'base64')), d.final()]);
    return JSON.parse(plain.toString('utf8'));
  }

  private save(r: Records): void {
    const salt = randomBytes(16);
    const iv = randomBytes(12);
    const key = scryptSync(this.masterKey, salt, 32);
    const c = createCipheriv('aes-256-gcm', key, iv);
    const data = Buffer.concat([c.update(JSON.stringify(r), 'utf8'), c.final()]);
    mkdirSync(dirname(this.path), { recursive: true });
    writeFileSync(this.path, JSON.stringify({
      v: 1,
      salt: salt.toString('base64'),
      iv: iv.toString('base64'),
      tag: c.getAuthTag().toString('base64'),
      data: data.toString('base64'),
    }));
  }

  async put(userId: string, handle: string, value: string, hosts: string[]): Promise<void> {
    requireHosts(hosts);
    requireValue(value);
    const r = this.load();
    if (!Object.hasOwn(r, userId)) r[userId] = Object.create(null);
    r[userId][handle] = { value, hosts };
    this.save(r);
  }

  async get(userId: string, handle: string): Promise<Secret | undefined> {
    const u = this.load()[userId];
    if (!u || !Object.hasOwn(u, handle)) return undefined;
    const e = u[handle] as Secret | string;
    return typeof e === 'string' ? { value: e, hosts: [] } : e; // old records: no hosts -> unusable
  }
}
