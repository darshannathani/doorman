import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { AddressInfo } from 'node:net';
import { Vault } from '../src/vault.ts';
import { SessionStore } from '../src/sessions.ts';
import { NoAudit } from '../src/audit.ts';
import { NoRevocation } from '../src/revocation.ts';
import { createProxy } from '../src/proxy.ts';
import { StaticPolicy } from '../src/policy.ts';

// Obvious dev values only.
const ALICE_REAL = 'ghp_DEV_ALICE_NOT_REAL';
const BOB_REAL = 'ghp_DEV_BOB_NOT_REAL';

let dir: string, vaultPath: string, upstream: http.Server, proxy: http.Server;
let upstreamHits = 0, lastUpstream: { headers: http.IncomingHttpHeaders; body: string };
let aliceTok: string, bobTok: string;

// Mock "GitHub": answers only whether the token it saw is a valid dev token. Never echoes it.
before(async () => {
  dir = mkdtempSync(join(tmpdir(), 'doorman-'));
  vaultPath = join(dir, 'vault.enc');
  const vault = new Vault(vaultPath, 'dev-test-master-key');
  const sessions = new SessionStore(join(dir, 'sessions.json'));
  aliceTok = sessions.issue('alice', 'agent-1');
  bobTok = sessions.issue('bob', 'agent-1');

  upstream = http.createServer((req, res) => {
    upstreamHits++;
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      lastUpstream = { headers: req.headers, body };
      const auth = req.headers.authorization ?? '';
      res.end(JSON.stringify({ who: auth === `Bearer ${ALICE_REAL}` ? 'alice' : auth === `Bearer ${BOB_REAL}` ? 'bob' : 'nobody' }));
    });
  });
  await new Promise<void>((r) => upstream.listen(0, '127.0.0.1', r));
  const bound = [`127.0.0.1:${(upstream.address() as AddressInfo).port}`];
  await vault.put('alice', 'github_api_token', ALICE_REAL, bound);
  await vault.put('bob', 'github_api_token', BOB_REAL, bound);
  proxy = createProxy({ vault, sessions, revocation: new NoRevocation(), audit: new NoAudit(), policy: new StaticPolicy([{ user: '*', agent: '*', methods: ['*'], paths: ['/**'] }]) });
  await new Promise<void>((r) => proxy.listen(0, '127.0.0.1', r));
});

after(() => { upstream.close(); proxy.close(); rmSync(dir, { recursive: true, force: true }); });

function viaProxy(opts: { token?: string; headers?: Record<string, string>; body?: string; method?: string }): Promise<{ status: number; text: string }> {
  const up = (upstream.address() as AddressInfo).port;
  const headers: Record<string, string> = { ...opts.headers };
  if (opts.token) headers['proxy-authorization'] = `Bearer ${opts.token}`;
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port: (proxy.address() as AddressInfo).port, method: opts.method ?? 'GET', path: `http://127.0.0.1:${up}/user`, headers }, (res) => {
      let t = ''; res.on('data', (c) => (t += c)); res.on('end', () => resolve({ status: res.statusCode!, text: t }));
    });
    req.on('error', reject);
    req.end(opts.body);
  });
}

test('placeholder in header is swapped for the real secret', async () => {
  const r = await viaProxy({ token: aliceTok, headers: { authorization: 'Bearer __github_api_token__' } });
  assert.equal(JSON.parse(r.text).who, 'alice');
});

test('same placeholder text, different user -> that user\'s own secret', async () => {
  const r = await viaProxy({ token: bobTok, headers: { authorization: 'Bearer __github_api_token__' } });
  assert.equal(JSON.parse(r.text).who, 'bob');
});

test('placeholder in body is swapped', async () => {
  await viaProxy({ token: aliceTok, method: 'POST', body: '{"t":"__github_api_token__"}' });
  assert.equal(lastUpstream.body, `{"t":"${ALICE_REAL}"}`);
});

test('unknown placeholder in a header is refused and never forwarded', async () => {
  const before = upstreamHits;
  const r = await viaProxy({ token: aliceTok, headers: { authorization: 'Bearer __jira_token__' } });
  assert.equal(r.status, 403);
  assert.equal(upstreamHits, before);
});

test('unknown placeholder-looking text in a body is left alone', async () => {
  await viaProxy({ token: aliceTok, method: 'POST', body: 'def __init__(self): pass' });
  assert.equal(lastUpstream.body, 'def __init__(self): pass');
});

test('no / bad session token -> 407, nothing forwarded', async () => {
  const before = upstreamHits;
  assert.equal((await viaProxy({ headers: { authorization: 'Bearer __github_api_token__' } })).status, 407);
  assert.equal((await viaProxy({ token: 'sess_bogus', headers: { authorization: 'Bearer __github_api_token__' } })).status, 407);
  assert.equal(upstreamHits, before);
});

test('proxy-authorization (session token) is not forwarded upstream', async () => {
  await viaProxy({ token: aliceTok, headers: { authorization: 'Bearer __github_api_token__' } });
  assert.equal(lastUpstream.headers['proxy-authorization'], undefined);
});

test('vault file on disk contains no plaintext secrets', () => {
  const raw = readFileSync(vaultPath, 'utf8');
  assert.ok(!raw.includes(ALICE_REAL) && !raw.includes(BOB_REAL) && !raw.includes('alice'));
});

test('wrong master key cannot open the vault', async () => {
  await assert.rejects(new Vault(vaultPath, 'wrong-key').get('alice', 'github_api_token'));
});
