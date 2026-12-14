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

let dir: string, upstream: http.Server, proxy: http.Server, tok: string, hits = 0;

before(async () => {
  dir = mkdtempSync(join(tmpdir(), 'doorman2-'));
  const vault = new Vault(join(dir, 'v.enc'), 'dev-test-master-key');
  const sessions = new SessionStore(join(dir, 's.json'));
  tok = sessions.issue('alice', 'agent-1');
  upstream = http.createServer((_q, r) => { hits++; r.end('ok'); });
  await new Promise<void>((r) => upstream.listen(0, '127.0.0.1', r));
  await vault.put('alice', 'github_api_token', 'ghp_DEV_NOT_REAL', [`127.0.0.1:${(upstream.address() as AddressInfo).port}`]);
  const policy = new StaticPolicy([{ user: 'alice', agent: 'agent-1', methods: ['GET', 'POST'], paths: ['/repos/*/issues'] }]);
  proxy = createProxy({ vault, sessions, revocation: new NoRevocation(), policy, audit: new NoAudit() });
  await new Promise<void>((r) => proxy.listen(0, '127.0.0.1', r));
});
after(() => { upstream.close(); proxy.close(); rmSync(dir, { recursive: true, force: true }); });

function call(method: string, path: string): Promise<number> {
  const up = (upstream.address() as AddressInfo).port;
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port: (proxy.address() as AddressInfo).port, method, path: `http://127.0.0.1:${up}${path}`,
      headers: { 'proxy-authorization': `Bearer ${tok}`, authorization: 'Bearer __github_api_token__' } }, (res) => { res.resume(); res.on('end', () => resolve(res.statusCode!)); });
    req.on('error', reject); req.end();
  });
}

test('allowed call is forwarded', async () => {
  const h = hits;
  assert.equal(await call('GET', '/repos/x/issues'), 200);
  assert.equal(hits, h + 1);
});
test('DELETE is blocked and never reaches upstream', async () => {
  const h = hits;
  assert.equal(await call('DELETE', '/repos/x/issues'), 403);
  assert.equal(hits, h);
});
test('non-granted resource is blocked and never reaches upstream', async () => {
  const h = hits;
  assert.equal(await call('GET', '/admin/keys'), 403);
  assert.equal(hits, h);
});
