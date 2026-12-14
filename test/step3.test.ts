import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { AddressInfo } from 'node:net';
import { Vault } from '../src/vault.ts';
import { SessionStore } from '../src/sessions.ts';
import { NoAudit } from '../src/audit.ts';
import { NoRevocation } from '../src/revocation.ts';
import { createProxy } from '../src/proxy.ts';
import { StaticPolicy } from '../src/policy.ts';
import { hostAllowed } from '../src/hosts.ts';

const u = (s: string) => new URL(s);

test('hostAllowed: exact, wildcard, default port, userinfo and trailing-dot tricks', () => {
  assert.ok(hostAllowed(['api.github.com'], u('https://api.github.com/user')));
  assert.ok(hostAllowed(['api.github.com'], u('https://API.GitHub.com/user')));
  assert.ok(!hostAllowed(['api.github.com'], u('https://evil.example/user')));
  assert.ok(!hostAllowed(['api.github.com'], u('https://api.github.com.evil.example/')));
  assert.ok(!hostAllowed(['api.github.com'], u('https://evil.example/api.github.com')));
  assert.ok(!hostAllowed(['api.github.com'], u('https://api.github.com@evil.example/')));
  assert.ok(hostAllowed(['api.github.com'], u('https://evil.example@api.github.com/')));
  assert.ok(hostAllowed(['api.github.com'], u('https://api.github.com./user')));
  assert.ok(!hostAllowed(['api.github.com'], u('https://api.github.com:8443/user'))); // other port
  assert.ok(hostAllowed(['*.atlassian.net'], u('https://acme.atlassian.net/x')));
  assert.ok(!hostAllowed(['*.atlassian.net'], u('https://atlassian.net/x')));
  assert.ok(!hostAllowed(['*.atlassian.net'], u('https://evilatlassian.net/x')));
  assert.ok(hostAllowed(['127.0.0.1:9000'], u('http://127.0.0.1:9000/')));
  assert.ok(!hostAllowed(['127.0.0.1:9000'], u('http://127.0.0.1:9001/')));
  assert.ok(!hostAllowed([], u('https://api.github.com/')));
});

let dir: string, good: http.Server, bad: http.Server, proxy: http.Server, tok: string;
const hits = { good: 0, bad: 0 };
const REAL = 'ghp_DEV_NOT_REAL';
const port = (s: http.Server) => (s.address() as AddressInfo).port;
const listen = (s: http.Server) => new Promise<void>((r) => s.listen(0, '127.0.0.1', r));

before(async () => {
  dir = mkdtempSync(join(tmpdir(), 'doorman3-'));
  good = http.createServer((_q, r) => { hits.good++; r.end('ok'); });
  bad = http.createServer((_q, r) => { hits.bad++; r.end('ok'); });
  await listen(good); await listen(bad);
  const vault = new Vault(join(dir, 'v.enc'), 'dev-test-master-key');
  await vault.put('alice', 'github_api_token', REAL, [`127.0.0.1:${port(good)}`]);
  const sessions = new SessionStore(join(dir, 's.json'));
  tok = sessions.issue('alice', 'agent-1');
  proxy = createProxy({ vault, sessions, revocation: new NoRevocation(), audit: new NoAudit(), policy: new StaticPolicy([{ user: '*', agent: '*', methods: ['*'], paths: ['/**'] }]) });
  await listen(proxy);
});
after(() => { good.close(); bad.close(); proxy.close(); rmSync(dir, { recursive: true, force: true }); });

function call(target: string, o: { headers?: Record<string, string>; body?: string; method?: string } = {}): Promise<{ status: number; text: string }> {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port: port(proxy), method: o.method ?? 'GET', path: target,
      headers: { 'proxy-authorization': `Bearer ${tok}`, ...o.headers } }, (res) => {
      let t = ''; res.on('data', (c) => (t += c)); res.on('end', () => resolve({ status: res.statusCode!, text: t }));
    });
    req.on('error', reject); req.end(o.body);
  });
}
const auth = { authorization: 'Bearer __github_api_token__' };

test('placeholder to the bound host works', async () => {
  const h = hits.good;
  assert.equal((await call(`http://127.0.0.1:${port(good)}/x`, { headers: auth })).status, 200);
  assert.equal(hits.good, h + 1);
});

test('injection: placeholder sent to ANOTHER host is refused, nothing forwarded', async () => {
  const r = await call(`http://127.0.0.1:${port(bad)}/x`, { headers: auth });
  assert.equal(r.status, 403);
  assert.equal(hits.bad, 0);
  assert.ok(!r.text.includes(REAL));
});

test('injection: placeholder in a BODY to another host is refused too', async () => {
  const r = await call(`http://127.0.0.1:${port(bad)}/x`, { method: 'POST', body: '{"k":"__github_api_token__"}' });
  assert.equal(r.status, 403);
  assert.equal(hits.bad, 0);
});

test('injection: userinfo trick cannot smuggle the bound host', async () => {
  const r = await call(`http://127.0.0.1:${port(good)}@127.0.0.1:${port(bad)}/x`, { headers: auth });
  assert.equal(r.status, 403);
  assert.equal(hits.bad, 0);
});

test('requests with no placeholder to any host are still just forwarded (policy decides)', async () => {
  assert.equal((await call(`http://127.0.0.1:${port(bad)}/x`)).status, 200);
});

test('a secret cannot be stored without host binding', async () => {
  await assert.rejects(new Vault(join(dir, 'v2.enc'), 'k').put('alice', 'x', 'long_enough_value', []));
});
