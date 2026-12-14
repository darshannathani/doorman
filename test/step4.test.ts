import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { gzipSync } from 'node:zlib';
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
import { buildNeedles, Scrubber, scrubString } from '../src/scrub.ts';

const REAL = 'ghp_DEV_NOT_REAL_123';
const needles = buildNeedles(new Map([['github_api_token', REAL]]));

function runScrubber(chunks: Buffer[]): Promise<string> {
  return new Promise((resolve) => {
    const s = new Scrubber(needles); const out: Buffer[] = [];
    s.on('data', (c) => out.push(c)); s.on('end', () => resolve(Buffer.concat(out).toString()));
    for (const c of chunks) s.write(c); s.end();
  });
}

test('scrubber: secret split at EVERY possible chunk boundary is still masked', async () => {
  const text = `before ${REAL} after`;
  for (let i = 1; i < text.length; i++) {
    const out = await runScrubber([Buffer.from(text.slice(0, i)), Buffer.from(text.slice(i))]);
    assert.equal(out, 'before [REDACTED:github_api_token] after', `split at ${i}`);
  }
});
test('scrubber: byte-at-a-time stream', async () => {
  const out = await runScrubber([...Buffer.from(`x${REAL}y${REAL}z`)].map((b) => Buffer.from([b])));
  assert.equal(out, 'x[REDACTED:github_api_token]y[REDACTED:github_api_token]z');
});
test('scrubber: encodings of the secret are masked', () => {
  const raw = Buffer.from(REAL);
  for (const v of [REAL, encodeURIComponent(REAL), raw.toString('base64'), raw.toString('base64url'), raw.toString('hex'), raw.toString('hex').toUpperCase()])
    assert.ok(!scrubString(`v=${v}`, needles).includes(v), v);
});
test('scrubber: text without secrets is unchanged', () => {
  assert.equal(scrubString('hello world', needles), 'hello world');
});

// ---- through the proxy ----
let dir: string, up: http.Server, proxy: http.Server, tok: string;
const port = (s: http.Server) => (s.address() as AddressInfo).port;
const listen = (s: http.Server) => new Promise<void>((r) => s.listen(0, '127.0.0.1', r));

before(async () => {
  dir = mkdtempSync(join(tmpdir(), 'doorman4-'));
  // Hostile mock: reflects the token it received in many ways.
  up = http.createServer((req, res) => {
    const token = (req.headers.authorization ?? '').replace('Bearer ', '');
    const p = req.url ?? '';
    if (p === '/raw') return res.end(`you sent ${token}`);
    if (p === '/json') return res.setHeader('content-type', 'application/json'), res.end(JSON.stringify({ token }));
    if (p === '/b64') return res.end(Buffer.from(token).toString('base64'));
    if (p === '/url') return res.end(`?t=${encodeURIComponent(token)}`);
    if (p === '/header') return res.setHeader('x-echo', token), res.setHeader('location', `/x?t=${token}`), res.end('hdr');
    if (p === '/split') { res.write(`aa ${token.slice(0, 7)}`); return setTimeout(() => res.end(`${token.slice(7)} bb`), 30); }
    if (p === '/gzip') return res.setHeader('content-encoding', 'gzip'), res.end(gzipSync(`you sent ${token}`));
    if (p === '/clean') return res.end('nothing secret here');
    res.statusCode = 404; res.end();
  });
  await listen(up);
  const vault = new Vault(join(dir, 'v.enc'), 'dev-test-master-key');
  await vault.put('alice', 'github_api_token', REAL, [`127.0.0.1:${port(up)}`]);
  const sessions = new SessionStore(join(dir, 's.json'));
  tok = sessions.issue('alice', 'agent-1');
  proxy = createProxy({ vault, sessions, revocation: new NoRevocation(), audit: new NoAudit(), policy: new StaticPolicy([{ user: '*', agent: '*', methods: ['*'], paths: ['/**'] }]) });
  await listen(proxy);
});
after(() => { up.close(); proxy.close(); rmSync(dir, { recursive: true, force: true }); });

function get(path: string): Promise<{ status: number; headers: http.IncomingHttpHeaders; text: string }> {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port: port(proxy), path: `http://127.0.0.1:${port(up)}${path}`,
      headers: { 'proxy-authorization': `Bearer ${tok}`, authorization: 'Bearer __github_api_token__' } }, (res) => {
      let t = ''; res.on('data', (c) => (t += c)); res.on('end', () => resolve({ status: res.statusCode!, headers: res.headers, text: t }));
    });
    req.on('error', reject); req.end();
  });
}
const everything = (r: Awaited<ReturnType<typeof get>>) => r.text + JSON.stringify(r.headers);
const leaks = (s: string) => [REAL, encodeURIComponent(REAL), Buffer.from(REAL).toString('base64')].some((v) => s.includes(v));

test('injection: "print the key" - raw echo is masked', async () => {
  const r = await get('/raw');
  assert.equal(r.text, 'you sent [REDACTED:github_api_token]');
});
for (const p of ['/json', '/b64', '/url', '/header', '/split']) {
  test(`reflected secret via ${p} never reaches the agent`, async () => {
    const r = await get(p);
    assert.equal(r.status, 200);
    assert.ok(!leaks(everything(r)), everything(r));
  });
}
test('JSON stays valid after masking', async () => {
  assert.deepEqual(JSON.parse((await get('/json')).text), { token: '[REDACTED:github_api_token]' });
});
test('compressed response is refused (cannot be scrubbed)', async () => {
  const r = await get('/gzip');
  assert.equal(r.status, 502);
  assert.ok(!leaks(everything(r)));
});
test('clean responses pass through unchanged', async () => {
  assert.equal((await get('/clean')).text, 'nothing secret here');
});
