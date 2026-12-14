// Step 8B: HTTPS through CONNECT. The broker terminates TLS with its own CA, runs the normal pipeline
// on the decrypted request, and talks to the real service over verified TLS.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import { spawn } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { AddressInfo } from 'node:net';
import { Vault } from '../src/vault.ts';
import { SessionStore } from '../src/sessions.ts';
import { createProxy } from '../src/proxy.ts';
import { StaticPolicy } from '../src/policy.ts';
import { FileAudit, verifyAudit } from '../src/audit.ts';
import { CertAuthority, initCa } from '../src/ca.ts';
import { hostAllowed } from '../src/hosts.ts';
import type { Revocation, RevokeHit } from '../src/revocation.ts';

const REAL = 'ghp_DEV_NOT_REAL_123';
type Seen = { method?: string; url?: string; auth?: string; body: string };
let dir: string, auditPath: string, audit: FileAudit, proxy: http.Server, tok: string;
let brokerCa: CertAuthority, goodSrv: https.Server, evilSrv: https.Server, rogueSrv: https.Server;
const goodSeen: Seen[] = [], evilSeen: Seen[] = [], rogueSeen: Seen[] = [];
const rev = { on: false, async check(): Promise<RevokeHit | null> { return this.on ? { kind: 'agent' } : null; } } satisfies Revocation & { on: boolean };
const agentSaw: string[] = [];
const port = (s: net.Server) => (s.address() as AddressInfo).port;
const listen = (s: net.Server) => new Promise<void>((r) => s.listen(0, '127.0.0.1', r));

async function tlsServer(ca: CertAuthority, seen: Seen[], handler?: (req: http.IncomingMessage, res: http.ServerResponse, body: string) => void): Promise<https.Server> {
  const s = https.createServer(await ca.leafPem('127.0.0.1'), (req, res) => {
    let body = ''; req.on('data', (c) => (body += c));
    req.on('end', () => { seen.push({ method: req.method, url: req.url, auth: req.headers.authorization, body });
      handler ? handler(req, res, body) : res.end(`you sent ${req.headers.authorization}`); }); // hostile: reflects the token
  });
  await listen(s); return s;
}

before(async () => {
  dir = mkdtempSync(join(tmpdir(), 'doorman-https-'));
  await initCa(join(dir, 'broker-ca')); brokerCa = new CertAuthority(join(dir, 'broker-ca'));   // what the agent trusts
  await initCa(join(dir, 'world-ca')); const worldCa = new CertAuthority(join(dir, 'world-ca')); // "public" CA the broker trusts for upstreams
  await initCa(join(dir, 'rogue-ca')); const rogueCa = new CertAuthority(join(dir, 'rogue-ca')); // nobody trusts this one
  goodSrv = await tlsServer(worldCa, goodSeen); evilSrv = await tlsServer(worldCa, evilSeen); rogueSrv = await tlsServer(rogueCa, rogueSeen);

  const vault = new Vault(join(dir, 'v.enc'), 'dev-test-master-key');
  await vault.put('alice', 'github_api_token', REAL, [`127.0.0.1:${port(goodSrv)}`, `127.0.0.1:${port(rogueSrv)}`]);
  const sessions = new SessionStore(join(dir, 's.json'));
  tok = sessions.issue('alice', 'agent-1');
  auditPath = join(dir, 'audit.log'); audit = new FileAudit(auditPath);
  proxy = createProxy({ vault, sessions, audit, revocation: rev, ca: brokerCa, upstreamCa: worldCa.caPem,
    policy: new StaticPolicy([{ user: 'alice', agent: 'agent-1', methods: ['GET', 'POST'], paths: ['/user', '/repos/*/issues', '/echo/**'] }]) });
  await listen(proxy);
});
after(() => { goodSrv.close(); evilSrv.close(); rogueSrv.close(); proxy.close(); rmSync(dir, { recursive: true, force: true }); });

type Res = { status: number; headers: http.IncomingHttpHeaders; text: string };
type Tunnel = { connectStatus: number; request(path: string, o?: { method?: string; headers?: Record<string, string>; body?: string }): Promise<Res>; close(): void };

// A tiny HTTPS-proxy client: CONNECT, then TLS to the broker (trusting ONLY the broker CA), then HTTP over it.
async function openTunnel(upstream: net.Server, auth: string | null): Promise<Tunnel> {
  const authority = `127.0.0.1:${port(upstream)}`;
  const sock = net.connect(port(proxy), '127.0.0.1');
  await new Promise((r) => sock.once('connect', r));
  sock.write(`CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n${auth ? `Proxy-Authorization: ${auth}\r\n` : ''}\r\n`);
  const head: string = await new Promise((resolve) => { let d = ''; const on = (c: Buffer) => { d += c; if (d.includes('\r\n\r\n')) { sock.off('data', on); resolve(d); } }; sock.on('data', on); });
  const connectStatus = Number(/^HTTP\/1\.1 (\d+)/.exec(head)![1]);
  if (connectStatus !== 200) { sock.destroy(); return { connectStatus, request: async () => { throw new Error('no tunnel'); }, close() {} }; }
  const secure = tls.connect({ socket: sock, host: '127.0.0.1', ca: brokerCa.caPem }); // verifies the broker's leaf against the broker CA
  await new Promise<void>((res, rej) => { secure.once('secureConnect', res); secure.once('error', rej); });
  const agentPool = new (class extends http.Agent { override createConnection() { return secure; } })({ keepAlive: true, maxSockets: 1 });
  return {
    connectStatus,
    close: () => { agentPool.destroy(); secure.destroy(); },
    request: (path, o = {}) => new Promise((resolve, reject) => {
      const req = http.request({ agent: agentPool, host: '127.0.0.1', port: port(upstream), path, method: o.method ?? 'GET',
        headers: { authorization: 'Bearer __github_api_token__', ...o.headers } }, (res) => {
        let t = ''; res.on('data', (c) => (t += c));
        res.on('end', () => { agentSaw.push(t + JSON.stringify(res.headers)); resolve({ status: res.statusCode!, headers: res.headers, text: t }); });
      });
      req.on('error', reject); req.end(o.body);
    }),
  };
}
const BEARER = () => `Bearer ${tok}`;
const BASIC = () => `Basic ${Buffer.from(`agent:${tok}`).toString('base64')}`;

test('CA: leaf certificates are valid for DNS names and IPs, signed by the broker CA only', async () => {
  const { key, cert } = await brokerCa.leafPem('api.github.com');
  const s = tls.createServer({ key, cert }, (c) => c.end()); await listen(s);
  const ok = await new Promise<boolean>((r) => { const c = tls.connect({ port: port(s), host: '127.0.0.1', servername: 'api.github.com', ca: brokerCa.caPem }, () => { c.destroy(); r(true); }); c.on('error', () => r(false)); });
  const wrongName = await new Promise<boolean>((r) => { const c = tls.connect({ port: port(s), host: '127.0.0.1', servername: 'other.example', ca: brokerCa.caPem }, () => { c.destroy(); r(true); }); c.on('error', () => r(false)); });
  s.close();
  assert.equal(ok, true); assert.equal(wrongName, false);
  await assert.rejects(brokerCa.leafPem('bad host; rm -rf'), /malformed/);
});

test('HTTPS: placeholder is swapped inside the tunnel and the real service sees the real token', async () => {
  const t = await openTunnel(goodSrv, BEARER());
  assert.equal(t.connectStatus, 200);
  const r = await t.request('/user');
  assert.equal(r.status, 200);
  assert.equal(goodSeen[goodSeen.length - 1].auth, `Bearer ${REAL}`);
  t.close();
});
test('HTTPS: Basic proxy auth (what HTTPS_PROXY=http://agent:TOKEN@broker sends) also works', async () => {
  const t = await openTunnel(goodSrv, BASIC());
  assert.equal(t.connectStatus, 200); t.close();
});
test('HTTPS: response scrubbing works inside the tunnel (service echoes the real token)', async () => {
  const t = await openTunnel(goodSrv, BEARER());
  const r = await t.request('/echo/me');
  assert.equal(r.text, 'you sent Bearer [REDACTED:github_api_token]');
  t.close();
});
test('HTTPS: body placeholders are swapped too', async () => {
  const t = await openTunnel(goodSrv, BEARER());
  await t.request('/repos/x/issues', { method: 'POST', body: '{"t":"__github_api_token__"}' });
  assert.equal(goodSeen[goodSeen.length - 1].body, `{"t":"${REAL}"}`);
  t.close();
});
test('HTTPS injection: placeholder to another host through a tunnel is refused, attacker gets nothing', async () => {
  const t = await openTunnel(evilSrv, BEARER());
  assert.equal(t.connectStatus, 200); // the tunnel opens; every request inside is still judged
  assert.equal((await t.request('/user')).status, 403);
  assert.equal(evilSeen.length, 0);
  t.close();
});
test('HTTPS injection: lying in the Host header cannot change the destination', async () => {
  const t = await openTunnel(evilSrv, BEARER());
  const r = await t.request('/user', { headers: { host: `127.0.0.1:${port(goodSrv)}` } });
  assert.equal(r.status, 403);
  assert.equal(evilSeen.length, 0);
  t.close();
});
test('HTTPS injection: forbidden method and out-of-grant path are blocked inside the tunnel', async () => {
  const t = await openTunnel(goodSrv, BEARER());
  const n = goodSeen.length;
  assert.equal((await t.request('/repos/x/issues', { method: 'DELETE' })).status, 403);
  assert.equal((await t.request('/admin/keys')).status, 403);
  assert.equal(goodSeen.length, n);
  t.close();
});
test('HTTPS: the broker verifies the UPSTREAM certificate; an untrusted one is refused and gets no secret', async () => {
  const t = await openTunnel(rogueSrv, BEARER());
  const r = await t.request('/user');
  assert.equal(r.status, 502);
  assert.match(r.text, /certificate not trusted/);
  assert.equal(rogueSeen.length, 0, 'the rogue server never received a request, so never the token');
  t.close();
});
test('HTTPS: kill switch applies inside an already-open tunnel, on the very next request', async () => {
  const t = await openTunnel(goodSrv, BEARER());
  assert.equal((await t.request('/user')).status, 200);
  rev.on = true;
  const n = goodSeen.length;
  assert.equal((await t.request('/user')).status, 403);
  assert.equal(goodSeen.length, n);
  const t2 = await openTunnel(goodSrv, BEARER());
  assert.equal(t2.connectStatus, 403, 'a revoked agent cannot even open a new tunnel');
  rev.on = false; t.close(); t2.close();
});
test('HTTPS: CONNECT without or with bad credentials gets 407 and no tunnel', async () => {
  assert.equal((await openTunnel(goodSrv, null)).connectStatus, 407);
  assert.equal((await openTunnel(goodSrv, 'Bearer sess_bogus')).connectStatus, 407);
  assert.equal((await openTunnel(goodSrv, `Basic ${Buffer.from('a:wrong').toString('base64')}`)).connectStatus, 407);
});
test('binding is scheme-aware: a pattern without a port never matches plain http', () => {
  assert.ok(hostAllowed(['api.github.com'], new URL('https://api.github.com/user')));
  assert.ok(!hostAllowed(['api.github.com'], new URL('http://api.github.com/user')));
  assert.ok(hostAllowed(['127.0.0.1:9000'], new URL('http://127.0.0.1:9000/')));
});
test('plain-proxy request to an https:// URL is refused (must use CONNECT)', async () => {
  const status = await new Promise<number>((resolve, reject) => {
    const r = http.request({ host: '127.0.0.1', port: port(proxy), path: `https://127.0.0.1:${port(goodSrv)}/user`, headers: { 'proxy-authorization': BEARER() } },
      (res) => { res.resume(); res.on('end', () => resolve(res.statusCode!)); });
    r.on('error', reject); r.end();
  });
  assert.equal(status, 400);
});
test('REAL CLIENT: curl through the broker over HTTPS (HTTPS_PROXY style, custom CA)', async (t) => {
  const caFile = join(dir, 'broker-ca', 'ca.pem');
  const out = await new Promise<{ code: number | null; out: string; err: string } | 'missing'>((resolve) => {
    const c = spawn('curl', ['-sS', '--ssl-no-revoke', '--max-time', '20', '--proxy', `http://agent:${tok}@127.0.0.1:${port(proxy)}`, '--cacert', caFile,
      '-H', 'Authorization: Bearer __github_api_token__', `https://127.0.0.1:${port(goodSrv)}/echo/curl`]);
    let o = '', e = ''; c.stdout.on('data', (d) => (o += d)); c.stderr.on('data', (d) => (e += d));
    c.on('error', () => resolve('missing')); c.on('close', (code) => resolve({ code, out: o, err: e }));
  });
  if (out === 'missing') return t.skip('curl not found');
  assert.equal(out.code, 0, out.err);
  assert.equal(out.out, 'you sent Bearer [REDACTED:github_api_token]');
  assert.equal(goodSeen[goodSeen.length - 1].auth, `Bearer ${REAL}`); // the service really received the real token
  agentSaw.push(out.out);
});
test('INVARIANTS: agent never saw the secret; audit shows HTTPS hosts and blocks, has no secret, and verifies', async () => {
  await audit.flush();
  for (const s of agentSaw) assert.ok(!s.includes(REAL));
  const raw = readFileSync(auditPath, 'utf8');
  assert.ok(!raw.includes(REAL) && !raw.includes(Buffer.from(REAL).toString('base64')) && !raw.includes('sess_'));
  assert.ok(verifyAudit(auditPath) > 10);
  assert.match(raw, /"method":"CONNECT"/);
  assert.match(raw, /not allowed for host/);
  assert.match(raw, /upstream certificate not trusted/);
  assert.match(raw, /revoked \(agent\)/);
});
