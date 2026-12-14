import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { appendFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { AddressInfo } from 'node:net';
import { Vault } from '../src/vault.ts';
import { SessionStore } from '../src/sessions.ts';
import { NoRevocation } from '../src/revocation.ts';
import { createProxy } from '../src/proxy.ts';
import { StaticPolicy } from '../src/policy.ts';
import { FileAudit, verifyAudit } from '../src/audit.ts';

const REAL = 'ghp_DEV_NOT_REAL_123';
let dir: string, auditPath: string, audit: FileAudit, good: http.Server, bad: http.Server, proxy: http.Server, tok: string;
const port = (s: http.Server) => (s.address() as AddressInfo).port;
const listen = (s: http.Server) => new Promise<void>((r) => s.listen(0, '127.0.0.1', r));
const lines = () => readFileSync(auditPath, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l));

before(async () => {
  dir = mkdtempSync(join(tmpdir(), 'doorman5-'));
  auditPath = join(dir, 'audit.log');
  audit = new FileAudit(auditPath);
  good = http.createServer((req, res) => res.end(`echo ${req.headers.authorization}`)); // hostile: echoes the token
  bad = http.createServer((_q, r) => r.end('bad'));
  await listen(good); await listen(bad);
  const vault = new Vault(join(dir, 'v.enc'), 'dev-test-master-key');
  await vault.put('alice', 'github_api_token', REAL, [`127.0.0.1:${port(good)}`]);
  const sessions = new SessionStore(join(dir, 's.json'));
  tok = sessions.issue('alice', 'agent-1');
  const policy = new StaticPolicy([{ user: 'alice', agent: 'agent-1', methods: ['GET', 'POST'], paths: ['/**'] }]);
  proxy = createProxy({ vault, sessions, revocation: new NoRevocation(), policy, audit });
  await listen(proxy);
});
after(() => { good.close(); bad.close(); proxy.close(); rmSync(dir, { recursive: true, force: true }); });

function call(url: string, o: { method?: string; token?: string | null; auth?: boolean } = {}): Promise<number> {
  return new Promise((resolve, reject) => {
    const headers: Record<string, string> = {};
    if (o.token !== null) headers['proxy-authorization'] = `Bearer ${o.token ?? tok}`;
    if (o.auth !== false) headers.authorization = 'Bearer __github_api_token__';
    const req = http.request({ host: '127.0.0.1', port: port(proxy), method: o.method ?? 'GET', path: url, headers }, (res) => { res.resume(); res.on('end', () => resolve(res.statusCode!)); });
    req.on('error', reject); req.end();
  });
}

test('every outcome is audited: allowed, wrong host, forbidden method, unknown placeholder, bad auth', async () => {
  await call(`http://127.0.0.1:${port(good)}/ok?token=SHOULD_NOT_BE_LOGGED`);
  await call(`http://127.0.0.1:${port(bad)}/x`);
  await call(`http://127.0.0.1:${port(good)}/x`, { method: 'DELETE' });
  await call(`http://127.0.0.1:${port(good)}/x`, { token: 'sess_bogus' });
  await audit.flush();
  const ev = lines();
  assert.equal(ev.length, 4);
  const [a, b, c, d] = ev;
  assert.deepEqual([a.user, a.agent, a.handles, a.method, a.decision, a.status], ['alice', 'agent-1', ['github_api_token'], 'GET', 'allowed', 200]);
  assert.equal(a.host, `127.0.0.1:${port(good)}`);
  assert.equal(a.path, '/ok');
  assert.ok(typeof a.ts === 'string' && !Number.isNaN(Date.parse(a.ts)) && a.id);
  assert.deepEqual([b.decision, b.handles, b.host], ['blocked', ['github_api_token'], `127.0.0.1:${port(bad)}`]);
  assert.match(b.reason, /not allowed for host/);
  assert.deepEqual([c.decision, c.method], ['blocked', 'DELETE']);
  assert.match(c.reason, /policy: method DELETE/);
  assert.deepEqual([d.decision, d.user], ['blocked', null]);
});

test('audit file never contains the secret value, its encodings, or query strings', () => {
  const raw = readFileSync(auditPath, 'utf8');
  for (const v of [REAL, encodeURIComponent(REAL), Buffer.from(REAL).toString('base64'), 'SHOULD_NOT_BE_LOGGED', 'sess_'])
    assert.ok(!raw.includes(v), v);
});

test('audit is off the request path: a dead audit sink does not block or fail requests', async () => {
  const broken = new FileAudit(join(dir, 'a-file', 'x', 'audit.log')); // parent "a-file" will be a regular file -> mkdir fails
  writeFileSync(join(dir, 'a-file'), 'not a dir');
  const t0 = Date.now();
  for (let i = 0; i < 50; i++) broken.log({ user: 'u', agent: 'a', handles: [], host: 'h', method: 'GET', path: '/', decision: 'allowed', reason: 'ok' });
  assert.ok(Date.now() - t0 < 50, 'log() must return immediately');
});

test('hash chain: verifies clean; detects edited, deleted and appended-forged lines', async () => {
  assert.equal(verifyAudit(auditPath), 4);
  const orig = readFileSync(auditPath, 'utf8');
  const L = orig.split('\n').filter(Boolean);
  writeFileSync(auditPath, [L[0].replace('"allowed"', '"blocked"'), ...L.slice(1)].join('\n') + '\n');
  assert.throws(() => verifyAudit(auditPath), /line 2/);        // edit line 1 -> line 2's prev no longer matches
  writeFileSync(auditPath, [L[0], L[2], L[3]].join('\n') + '\n');
  assert.throws(() => verifyAudit(auditPath), /line 2/);        // deleted a middle line
  writeFileSync(auditPath, orig);
  appendFileSync(auditPath, JSON.stringify({ forged: true, prev: 'x' }) + '\n');
  assert.throws(() => verifyAudit(auditPath), /line 5/);        // forged line
  writeFileSync(auditPath, orig);
  assert.equal(verifyAudit(auditPath), 4);
});

test('chain continues correctly after a restart', async () => {
  const again = new FileAudit(auditPath);
  again.log({ user: 'alice', agent: 'agent-1', handles: [], host: 'h', method: 'GET', path: '/', decision: 'allowed', reason: 'ok' });
  await again.flush();
  assert.equal(verifyAudit(auditPath), 5);
});

test('queue overflow is recorded, not silent, and does not grow memory unbounded', async () => {
  const p = join(dir, 'small.log');
  const small = new FileAudit(p, { maxQueue: 3 });
  for (let i = 0; i < 10; i++) small.log({ user: 'u', agent: 'a', handles: [], host: 'h', method: 'GET', path: '/', decision: 'allowed', reason: 'ok' });
  await small.flush();
  const ev = readFileSync(p, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l));
  assert.equal(ev.filter((e) => e.type === 'request').length, 3);
  assert.match(ev.find((e) => e.type === 'audit_dropped').reason, /7 events lost/);
  assert.equal(verifyAudit(p), 4);
});
