import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import type { IncomingHttpHeaders } from 'node:http';
import type { AuditSink } from './audit.ts';
import type { CertAuthority } from './ca.ts';
import { buildNeedles, scrubString, Scrubber } from './scrub.ts';
import { hostAllowed } from './hosts.ts';
import type { Policy } from './policy.ts';
import type { Revocation } from './revocation.ts';
import type { SecretStore } from './store.ts';
import { SessionStore, type Caller } from './sessions.ts';
import { findHandles, swapText, UnknownPlaceholderError } from './swap.ts';

const MAX_BODY = 1_000_000;
// x-http-method*: some APIs honor these to turn a POST into a DELETE, bypassing the method policy.
const HOP = new Set(['x-http-method-override', 'x-http-method', 'x-method-override', 'proxy-authorization', 'proxy-connection', 'connection', 'keep-alive', 'transfer-encoding', 'te', 'upgrade', 'content-length', 'host']);

function readBody(req: http.IncomingMessage): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let n = 0;
    req.on('data', (c: Buffer) => {
      n += c.length;
      if (n > MAX_BODY) { if (n - c.length <= MAX_BODY) { reject(new Error('body too large')); req.resume(); } return; }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

function reply(res: http.ServerResponse, code: number, msg: string, extra: Record<string, string> = {}) {
  res.writeHead(code, { 'content-type': 'text/plain', ...extra });
  res.end(msg + '\n');
}

// Session token from Proxy-Authorization. Bearer <token>, or Basic with the token as the password
// (that is what HTTPS_PROXY=http://agent:<token>@broker:port makes curl and most HTTP libraries send).
function sessionToken(h: string | undefined): string | undefined {
  const b = /^Bearer (\S+)$/.exec(h ?? '');
  if (b) return b[1];
  const m = /^Basic (\S+)$/.exec(h ?? '');
  if (!m) return undefined;
  const decoded = Buffer.from(m[1], 'base64').toString('utf8');
  const i = decoded.indexOf(':');
  return i === -1 ? undefined : decoded.slice(i + 1);
}

type Ctx = { caller: Caller; origin: string }; // set for requests that arrived through a CONNECT tunnel
export type ProxyDeps = {
  vault: SecretStore; sessions: SessionStore; policy: Policy; audit: AuditSink; revocation: Revocation;
  ca?: CertAuthority;          // enables HTTPS (CONNECT). Without it CONNECT returns 501.
  upstreamCa?: string;         // extra CA to trust for upstream HTTPS (tests / private services). Verification is never disabled.
};

// Agent side: plain-HTTP forward proxy. http:// targets arrive as absolute-URI requests; https://
// targets arrive as CONNECT, the broker terminates TLS with its own CA, then every request inside
// the tunnel goes through exactly the same pipeline (auth, revocation, policy, binding, swap, scrub, audit).
export function createProxy(deps: ProxyDeps): http.Server {
  const tunnels = new WeakMap<object, Ctx>();

  const handle = async (req: http.IncomingMessage, res: http.ServerResponse, ctx?: Ctx) => {
    const method = (req.method ?? 'GET').toUpperCase();
    let caller: Caller | undefined = ctx?.caller;
    let target: URL | undefined;
    let handles: string[] = [];
    // Fire-and-forget: audit.log() only queues; disk writes happen off the request path.
    const rec = (decision: 'allowed' | 'blocked', reason: string, status?: number) => deps.audit.log({
      user: caller?.userId ?? null, agent: caller?.agentId ?? null, handles,
      host: target?.host ?? null, method, path: target?.pathname ?? '-', decision, reason, status,
    });
    const block = (code: number, reason: string, extra: Record<string, string> = {}) => {
      rec('blocked', reason);
      reply(res, code, reason.startsWith('blocked') ? reason : `blocked: ${reason}`, extra);
    };

    try {
      if (!ctx) {
        const tok = sessionToken(req.headers['proxy-authorization']);
        caller = tok ? deps.sessions.lookup(tok) : undefined;
        try { target = new URL(req.url ?? ''); } catch { /* logged below */ }
      } else if (req.url?.startsWith('/')) {
        // Inside a tunnel the destination is the CONNECT target, never the Host header the agent sends.
        try { target = new URL(ctx.origin + req.url); } catch { /* logged below */ }
      }
      if (!caller) return block(407, 'proxy auth required', { 'proxy-authenticate': 'Bearer' });
      if (!target) return block(400, ctx ? 'bad request path' : 'absolute URL required');
      if (!ctx && target.protocol !== 'http:') return block(400, 'https targets must use CONNECT');
      const url = target;

      let body = await readBody(req);
      const bodyText = body.toString('utf8');
      const texts = [bodyText, ...Object.values(req.headers).flat().filter((v): v is string => typeof v === 'string')];
      handles = [...new Set(texts.flatMap(findHandles))];

      // Kill switch first, then policy. Both run BEFORE any secret is fetched or decrypted.
      let hit;
      try { hit = await deps.revocation.check(caller, handles); }
      catch { return block(503, 'blocked: revocation check unavailable (failing closed)'); }
      if (hit) return block(403, `blocked: revoked (${hit.kind})`);
      const decision = deps.policy.check(caller, method, url);
      if (!decision.allowed) return block(403, `policy: ${decision.reason}`);

      // Lookup is always scoped to THIS caller's user. Same placeholder text, different secret per user.
      const user = caller.userId;
      const secrets = new Map<string, string>();
      const wrongHost: string[] = [];
      await Promise.all(handles.map(async (h) => {
        const s = await deps.vault.get(user, h);
        if (!s) return;
        // Destination binding: this secret may only go to its bound hosts.
        if (!hostAllowed(s.hosts, url)) wrongHost.push(h);
        else secrets.set(h, s.value);
      }));
      if (wrongHost.length) return block(403, `blocked: secret "${wrongHost[0]}" is not allowed for host ${url.host}`);
      const resolve = (h: string) => secrets.get(h);

      const headers: IncomingHttpHeaders = {};
      for (const [k, v] of Object.entries(req.headers)) {
        if (HOP.has(k) || v === undefined) continue;
        headers[k] = Array.isArray(v)
          ? v.map((x) => swapText(x, resolve, true).text)
          : swapText(v, resolve, true).text;
      }

      if (body.length) body = Buffer.from(swapText(bodyText, resolve, false).text, 'utf8');
      headers['content-length'] = String(body.length);
      // Compressed responses cannot be scrubbed, so ask for plain bytes when secrets are in play.
      if (secrets.size) headers['accept-encoding'] = 'identity';
      const needles = buildNeedles(secrets);
      handles = [...secrets.keys()];

      const isHttps = url.protocol === 'https:';
      const opts: https.RequestOptions = { method, headers };
      if (isHttps) { // upstream certificate is always verified; extra CA is added to, never replaces, the system roots
        if (deps.upstreamCa) opts.ca = [...tls.rootCertificates, deps.upstreamCa];
        if (!net.isIP(url.hostname.replace(/^\[|\]$/g, ''))) opts.servername = url.hostname;
      }
      const up = (isHttps ? https : http).request(url, opts, (ur) => {
        const status = ur.statusCode ?? 502;
        if (!needles.length) { rec('allowed', 'ok', status); res.writeHead(status, ur.headers); ur.pipe(res); return; }
        const enc = String(ur.headers['content-encoding'] ?? 'identity').toLowerCase();
        if (enc !== 'identity') { ur.destroy(); return block(502, 'blocked: encoded response cannot be scrubbed'); }
        const out: Record<string, string | string[]> = {};
        for (const [k, v] of Object.entries(ur.headers)) {
          if (v === undefined || k === 'content-length' || k === 'transfer-encoding') continue;
          out[k] = Array.isArray(v) ? v.map((x) => scrubString(x, needles)) : scrubString(v, needles);
        }
        rec('allowed', 'ok', status);
        res.writeHead(status, out);
        ur.pipe(new Scrubber(needles)).pipe(res);
      });
      up.on('error', (e: NodeJS.ErrnoException) => {
        if (/CERT|SELF_SIGNED|UNABLE_TO_VERIFY|ERR_TLS|HOSTNAME_MISMATCH/.test(e.code ?? '')) return block(502, 'blocked: upstream certificate not trusted');
        rec('allowed', 'upstream error', 502); reply(res, 502, 'upstream error');
      });
      up.end(body);
    } catch (e) {
      if (e instanceof Error && e.message === 'body too large') return block(413, 'blocked: request body too large');
      if (e instanceof UnknownPlaceholderError) return block(403, `blocked: unknown placeholder: ${e.handle}`);
      rec('blocked', 'broker error');
      reply(res, 500, 'broker error'); // never echo internals
    }
  };

  // Requests that arrive decrypted from inside a tunnel.
  const inner = http.createServer((req, res) => {
    const ctx = tunnels.get(req.socket);
    if (!ctx) { res.destroy(); return; }
    void handle(req, res, ctx);
  });
  inner.on('upgrade', (_req, socket) => socket.destroy()); // no websockets through the broker (yet)

  const outer = http.createServer((req, res) => void handle(req, res));

  outer.on('connect', async (req, clientSocket: net.Socket, head: Buffer) => {
    clientSocket.on('error', () => {});
    const refuse = (line: string, reason: string, caller?: Caller, authority?: string) => {
      deps.audit.log({ user: caller?.userId ?? null, agent: caller?.agentId ?? null, handles: [], host: authority ?? null,
        method: 'CONNECT', path: '-', decision: 'blocked', reason });
      clientSocket.end(`HTTP/1.1 ${line}\r\nConnection: close\r\n\r\n`);
    };
    if (!deps.ca) return refuse('501 Not Implemented', 'blocked: HTTPS not enabled');
    const tok = sessionToken(req.headers['proxy-authorization']);
    const caller = tok ? deps.sessions.lookup(tok) : undefined;
    let authority: URL;
    try { authority = new URL('https://' + (req.url ?? '')); if (authority.pathname !== '/' || authority.username) throw new Error(); }
    catch { return refuse('400 Bad Request', 'blocked: bad CONNECT target', caller); }
    if (!caller) {
      deps.audit.log({ user: null, agent: null, handles: [], host: authority.host, method: 'CONNECT', path: '-', decision: 'blocked', reason: 'proxy auth required' });
      return void clientSocket.end('HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Bearer\r\nConnection: close\r\n\r\n');
    }
    try { // an already-revoked user or agent never even gets a tunnel
      const hit = await deps.revocation.check(caller, []);
      if (hit) return refuse('403 Forbidden', `blocked: revoked (${hit.kind})`, caller, authority.host);
    } catch { return refuse('503 Service Unavailable', 'blocked: revocation check unavailable (failing closed)', caller, authority.host); }
    let secureContext: tls.SecureContext;
    try { secureContext = await deps.ca.contextFor(authority.hostname); }
    catch { return refuse('502 Bad Gateway', 'blocked: could not issue a certificate for this host', caller, authority.host); }

    clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
    if (head.length) clientSocket.unshift(head);
    const secure = new tls.TLSSocket(clientSocket, { isServer: true, secureContext });
    secure.on('error', () => {});
    tunnels.set(secure, { caller, origin: `https://${authority.host}` });
    inner.emit('connection', secure);
  });
  return outer;
}
