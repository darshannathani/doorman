import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { AddressInfo } from 'node:net';
import { Vault } from '../src/vault.ts';
import { SessionStore } from '../src/sessions.ts';
import { createProxy } from '../src/proxy.ts';
import { StaticPolicy } from '../src/policy.ts';
import { FileAudit } from '../src/audit.ts';
import { RedisClient, parseReply } from '../src/redis.ts';
import { RedisRevocation } from '../src/revocation.ts';
import type { SecretStore } from '../src/store.ts';

test('RESP parser: simple, int, bulk, null, array, error, and incomplete input', () => {
  assert.deepEqual(parseReply(Buffer.from('+OK\r\n')), { val: 'OK', end: 5 });
  assert.deepEqual(parseReply(Buffer.from(':42\r\n'))?.val, 42);
  assert.deepEqual(parseReply(Buffer.from('$5\r\nhello\r\n'))?.val, 'hello');
  assert.deepEqual(parseReply(Buffer.from('$-1\r\n'))?.val, null);
  assert.deepEqual(parseReply(Buffer.from('*3\r\n$1\r\na\r\n$-1\r\n:7\r\n'))?.val, ['a', null, 7]);
  assert.ok(parseReply(Buffer.from('-ERR nope\r\n'))?.val instanceof Error);
  assert.equal(parseReply(Buffer.from('$5\r\nhel')), null);
  assert.equal(parseReply(Buffer.from('*2\r\n$1\r\na\r\n')), null);
});

const REDIS_URL = process.env.REDIS_URL ?? 'redis://127.0.0.1:6379';
const REAL = 'ghp_DEV_NOT_REAL_123';
const prefix = `revoked-test-${randomBytes(4).toString('hex')}:`; // isolated from real revocations
let dir: string, skip: string | false = false;
let rc: RedisClient, rev: RedisRevocation, up: http.Server, proxy: http.Server, audit: FileAudit, auditPath: string;
let tokA1: string, tokA2: string, tokB: string, upHits = 0, vaultReads = 0;
const port = (s: http.Server) => (s.address() as AddressInfo).port;
const listen = (s: http.Server) => new Promise<void>((r) => s.listen(0, '127.0.0.1', r));

before(async () => {
  try {
    rc = new RedisClient(REDIS_URL, { timeoutMs: 1500 });
    assert.equal(await rc.command('PING'), 'PONG');
  } catch { skip = 'redis unreachable (docker compose up -d)'; return; }
  rev = new RedisRevocation(rc, prefix);
  dir = mkdtempSync(join(tmpdir(), 'doorman6-'));
  up = http.createServer((_q, r) => { upHits++; r.end('ok'); });
  await listen(up);
  const file = new Vault(join(dir, 'v.enc'), 'dev-test-master-key');
  const hosts = [`127.0.0.1:${port(up)}`];
  await file.put('alice', 'github_api_token', REAL, hosts);
  await file.put('alice', 'jira_api_token', 'jira_DEV_NOT_REAL_1', hosts);
  await file.put('bob', 'github_api_token', 'ghp_DEV_BOB_NOT_REAL', hosts);
  const vault: SecretStore = { put: file.put.bind(file), get: async (u, h) => { vaultReads++; return file.get(u, h); } };
  const sessions = new SessionStore(join(dir, 's.json'));
  tokA1 = sessions.issue('alice', 'agent-1'); tokA2 = sessions.issue('alice', 'agent-2'); tokB = sessions.issue('bob', 'agent-1');
  auditPath = join(dir, 'audit.log'); audit = new FileAudit(auditPath);
  proxy = createProxy({ vault, sessions, audit, revocation: rev,
    policy: new StaticPolicy([{ user: '*', agent: '*', methods: ['*'], paths: ['/**'] }]) });
  await listen(proxy);
});
after(async () => {
  if (skip) return;
  const keys = (await rc.command('KEYS', prefix + '*')) as string[];
  if (keys.length) await rc.command('DEL', ...keys);
  rc.close(); up.close(); proxy.close(); rmSync(dir, { recursive: true, force: true });
});

function call(tok: string, handle = 'github_api_token'): Promise<number> {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port: port(proxy), path: `http://127.0.0.1:${port(up)}/x`,
      headers: { 'proxy-authorization': `Bearer ${tok}`, authorization: `Bearer __${handle}__` } }, (res) => { res.resume(); res.on('end', () => resolve(res.statusCode!)); });
    req.on('error', reject); req.end();
  });
}
// Runs one scenario: revoke -> blocked with nothing forwarded and no secret decrypted -> restore -> works.
async function scenario(kind: Parameters<RedisRevocation['revoke']>[0], parts: string[], blocked: () => Promise<number>, stillFine: () => Promise<number>) {
  assert.equal(await blocked(), 200);
  await rev.revoke(kind, parts, 'test');
  const hits = upHits, reads = vaultReads;
  assert.equal(await blocked(), 403, 'blocked immediately');
  assert.equal(upHits, hits, 'nothing forwarded');
  assert.equal(vaultReads, reads, 'secret never even fetched from the vault');
  assert.equal(await stillFine(), 200, 'unrelated callers unaffected');
  assert.equal(await rev.restore(kind, parts), true);
  assert.equal(await blocked(), 200, 'works again after restore');
}

test('revoke a USER (disconnect): all their agents stop, other users unaffected', async (t) => {
  if (skip) return t.skip(skip);
  await scenario('user', ['alice'], () => call(tokA1), () => call(tokB));
  await rev.revoke('user', ['alice']);
  assert.equal(await call(tokA2), 403); // every agent of that user
  await rev.restore('user', ['alice']);
});
test('revoke an AGENT (flagged): only that user+agent stops', async (t) => {
  if (skip) return t.skip(skip);
  await scenario('agent', ['alice', 'agent-1'], () => call(tokA1), () => call(tokA2));
});
test('revoke one CREDENTIAL: that handle stops for that user only; their other handles still work', async (t) => {
  if (skip) return t.skip(skip);
  await scenario('credential', ['alice', 'github_api_token'], () => call(tokA1), () => call(tokA1, 'jira_api_token'));
  await rev.revoke('credential', ['alice', 'github_api_token']);
  assert.equal(await call(tokB), 200); // bob's same-named handle unaffected
  await rev.restore('credential', ['alice', 'github_api_token']);
});
test('revoke a PLACEHOLDER: stops for every user', async (t) => {
  if (skip) return t.skip(skip);
  await scenario('placeholder', ['github_api_token'], () => call(tokA1), () => call(tokA1, 'jira_api_token'));
  await rev.revoke('placeholder', ['github_api_token']);
  assert.equal(await call(tokB), 403);
  await rev.restore('placeholder', ['github_api_token']);
});
test('revoked request carrying NO placeholder is still blocked when the agent/user is revoked', async (t) => {
  if (skip) return t.skip(skip);
  await rev.revoke('agent', ['alice', 'agent-1']);
  const status = await new Promise<number>((resolve, reject) => {
    const r = http.request({ host: '127.0.0.1', port: port(proxy), path: `http://127.0.0.1:${port(up)}/x`, headers: { 'proxy-authorization': `Bearer ${tokA1}` } },
      (res) => { res.resume(); res.on('end', () => resolve(res.statusCode!)); });
    r.on('error', reject); r.end();
  });
  assert.equal(status, 403);
  await rev.restore('agent', ['alice', 'agent-1']);
});
test("ids containing ':' cannot collide with other targets", async (t) => {
  if (skip) return t.skip(skip);
  await rev.revoke('agent', ['a:b', 'c']);          // must NOT equal user "a", agent "b:c"
  assert.equal((await rev.check({ userId: 'a', agentId: 'b:c' }, [])), null);
  assert.deepEqual(await rev.check({ userId: 'a:b', agentId: 'c' }, []), { kind: 'agent' });
});
test('revocations are audited with the kind, and no secret values', async (t) => {
  if (skip) return t.skip(skip);
  await audit.flush();
  const { readFileSync } = await import('node:fs');
  const raw = readFileSync(auditPath, 'utf8');
  assert.match(raw, /blocked: revoked \(user\)/);
  assert.match(raw, /blocked: revoked \(agent\)/);
  assert.match(raw, /blocked: revoked \(credential\)/);
  assert.match(raw, /blocked: revoked \(placeholder\)/);
  assert.ok(!raw.includes(REAL));
});
test('FAIL CLOSED: if Redis is unreachable, requests are refused (503), not allowed', async (t) => {
  if (skip) return t.skip(skip);
  const dead = new RedisRevocation(new RedisClient('redis://127.0.0.1:1', { timeoutMs: 300 }), prefix);
  const sessions = new SessionStore(join(dir, 's.json'));
  const file = new Vault(join(dir, 'v.enc'), 'dev-test-master-key');
  const p2 = createProxy({ vault: file, sessions, audit, revocation: dead, policy: new StaticPolicy([{ user: '*', agent: '*', methods: ['*'], paths: ['/**'] }]) });
  await listen(p2);
  const hits = upHits;
  const status = await new Promise<number>((resolve, reject) => {
    const r = http.request({ host: '127.0.0.1', port: port(p2), path: `http://127.0.0.1:${port(up)}/x`,
      headers: { 'proxy-authorization': `Bearer ${tokA1}`, authorization: 'Bearer __github_api_token__' } }, (res) => { res.resume(); res.on('end', () => resolve(res.statusCode!)); });
    r.on('error', reject); r.end();
  });
  assert.equal(status, 503);
  assert.equal(upHits, hits);
  p2.close();
});
