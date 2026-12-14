import { Vault } from './vault.ts';
import { SessionStore } from './sessions.ts';
import { FilePolicy } from './policy.ts';
import { RedisClient } from './redis.ts';
import { RedisRevocation, type RevokeKind } from './revocation.ts';
import { CertAuthority, initCa } from './ca.ts';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { FileAudit } from './audit.ts';
import { createProxy } from './proxy.ts';

const [cmd, ...args] = process.argv.slice(2);
import type { SecretStore } from './store.ts';
import { PgVault } from './pgvault.ts';

const masterKey = process.env.BROKER_MASTER_KEY ?? '';
let vault: SecretStore;
if (process.env.VAULT_BACKEND === 'postgres') {
  // 'pg' is an npm dependency you install yourself: npm install pg
  const { default: pg } = await import('pg');
  const pgv = new PgVault(new pg.Pool({ connectionString: process.env.DATABASE_URL }), masterKey);
  await pgv.init();
  vault = pgv;
} else {
  vault = new Vault(process.env.VAULT_PATH ?? 'data/vault.enc', masterKey);
}
const sessions = new SessionStore(process.env.SESSIONS_PATH ?? 'data/sessions.json');

async function stdin(): Promise<string> {
  let s = '';
  for await (const c of process.stdin) s += c;
  return s.replace(/\r?\n$/, '');
}

if (cmd === 'add-secret' && args.length === 3) {
  // Value comes from stdin so it never lands in shell history or process list.
  const value = await stdin();
  if (!value) throw new Error('empty secret on stdin');
  await vault.put(args[0], args[1], value, args[2].split(',').map((h) => h.trim()));
  console.log(`stored handle "${args[1]}" for user "${args[0]}" (placeholder: __${args[1]}__), hosts: ${args[2]}`);
} else if (cmd === 'add-session' && args.length === 2) {
  console.log(sessions.issue(args[0], args[1]));
} else if (cmd === 'revoke' || cmd === 'restore' || cmd === 'revoked') {
  const rc = new RedisClient(process.env.REDIS_URL ?? 'redis://127.0.0.1:6379');
  const rev = new RedisRevocation(rc);
  const shape: Record<string, number> = { user: 1, agent: 2, credential: 2, placeholder: 1 };
  if (cmd === 'revoked') console.log((await rev.list()).join('\n') || '(nothing revoked)');
  else if (shape[args[0]] && args.length >= 1 + shape[args[0]]) {
    const parts = args.slice(1, 1 + shape[args[0]]);
    if (cmd === 'revoke') { await rev.revoke(args[0] as RevokeKind, parts, args.slice(1 + shape[args[0]]).join(' ')); console.log(`revoked ${args[0]} ${parts.join(' ')}`); }
    else console.log((await rev.restore(args[0] as RevokeKind, parts)) ? `restored ${args[0]} ${parts.join(' ')}` : 'was not revoked');
  } else { console.log('usage: revoke|restore user <u> | agent <u> <a> | credential <u> <handle> | placeholder <handle>   |   revoked'); process.exit(1); }
  rc.close();
} else if (cmd === 'init-ca') {
  const dir = process.env.CA_DIR ?? 'data/ca';
  await initCa(dir);
  console.log(`CA created in ${dir}. Give the AGENT machine only ${join(dir, 'ca.pem')} (public). Keep ca.key on the broker machine.`);
} else if (cmd === 'serve') {
  const caDir = process.env.CA_DIR ?? 'data/ca';
  const ca = existsSync(join(caDir, 'ca.key')) ? new CertAuthority(caDir) : undefined;
  const upstreamCa = process.env.UPSTREAM_CA_FILE ? readFileSync(process.env.UPSTREAM_CA_FILE, 'utf8') : undefined;
  console.log(ca ? 'HTTPS (CONNECT) enabled' : 'HTTPS disabled: run init-ca to enable');
  const port = Number(process.env.PORT ?? 8080);
  createProxy({ ca, upstreamCa, vault, sessions, policy: new FilePolicy(process.env.POLICY_PATH ?? 'data/policy.json'),
    audit: new FileAudit(process.env.AUDIT_PATH ?? 'data/audit.log'),
    revocation: new RedisRevocation(new RedisClient(process.env.REDIS_URL ?? 'redis://127.0.0.1:6379')) }).listen(port, '127.0.0.1', () => console.log(`broker listening on 127.0.0.1:${port}`));
} else {
  console.log('usage:\n  add-secret <user> <handle> <host[,host]>   (secret on stdin; e.g. api.github.com)\n  add-session <user> <agent>\n  init-ca\n  revoke|restore|revoked ...\n  serve');
  process.exit(1);
}
