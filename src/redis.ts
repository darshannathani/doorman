import net from 'node:net';

// Minimal Redis client (RESP2) so the project needs no npm dependency for Redis.
// One socket, commands answered in order. Reconnects on the next command after a drop.
// For real use, swap in ioredis: the only thing the rest of the code needs is command().
export type Reply = string | number | null | Reply[];

type Parsed = { val: Reply | Error; end: number } | null;

export function parseReply(b: Buffer, at = 0): Parsed {
  if (at >= b.length) return null;
  const nl = b.indexOf('\r\n', at);
  if (nl === -1) return null;
  const type = String.fromCharCode(b[at]);
  const line = b.toString('utf8', at + 1, nl);
  const next = nl + 2;
  switch (type) {
    case '+': return { val: line, end: next };
    case '-': return { val: new Error(line), end: next };
    case ':': return { val: Number(line), end: next };
    case '$': {
      const n = Number(line);
      if (n === -1) return { val: null, end: next };
      if (b.length < next + n + 2) return null;
      return { val: b.toString('utf8', next, next + n), end: next + n + 2 };
    }
    case '*': {
      const n = Number(line);
      if (n === -1) return { val: null, end: next };
      const items: Reply[] = [];
      let pos = next;
      for (let i = 0; i < n; i++) {
        const p = parseReply(b, pos);
        if (!p) return null;
        if (p.val instanceof Error) return { val: p.val, end: p.end };
        items.push(p.val);
        pos = p.end;
      }
      return { val: items, end: pos };
    }
    default: return { val: new Error(`bad RESP type ${type}`), end: next };
  }
}

const encode = (args: string[]) =>
  Buffer.concat([Buffer.from(`*${args.length}\r\n`), ...args.map((a) => {
    const d = Buffer.from(a, 'utf8');
    return Buffer.concat([Buffer.from(`$${d.length}\r\n`), d, Buffer.from('\r\n')]);
  })]);

type Pending = { resolve: (r: Reply) => void; reject: (e: Error) => void; timer: NodeJS.Timeout };

export class RedisClient {
  private host: string;
  private port: number;
  private password: string;
  private timeoutMs: number;
  private sock?: net.Socket;
  private connecting?: Promise<net.Socket>;
  private buf: Buffer = Buffer.alloc(0);
  private pending: Pending[] = [];

  constructor(url: string, opts: { timeoutMs?: number } = {}) {
    const u = new URL(url);
    this.host = u.hostname;
    this.port = Number(u.port || 6379);
    this.password = decodeURIComponent(u.password);
    this.timeoutMs = opts.timeoutMs ?? 1000;
  }

  private fail(err: Error): void {
    const p = this.pending.splice(0);
    this.sock?.destroy();
    this.sock = undefined;
    this.connecting = undefined;
    this.buf = Buffer.alloc(0);
    for (const x of p) { clearTimeout(x.timer); x.reject(err); }
  }

  private onData(chunk: Buffer): void {
    this.buf = Buffer.concat([this.buf, chunk]);
    for (;;) {
      const p = parseReply(this.buf);
      if (!p) return;
      this.buf = this.buf.subarray(p.end);
      const waiter = this.pending.shift();
      if (!waiter) continue;
      clearTimeout(waiter.timer);
      if (p.val instanceof Error) waiter.reject(p.val); else waiter.resolve(p.val);
    }
  }

  private send(sock: net.Socket, args: string[]): Promise<Reply> {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => this.fail(new Error('redis timeout')), this.timeoutMs);
      this.pending.push({ resolve, reject, timer });
      sock.write(encode(args));
    });
  }

  private connect(): Promise<net.Socket> {
    if (this.sock) return Promise.resolve(this.sock);
    this.connecting ??= new Promise<net.Socket>((resolve, reject) => {
      const s = net.connect({ host: this.host, port: this.port });
      const t = setTimeout(() => { s.destroy(); reject(new Error('redis connect timeout')); }, this.timeoutMs);
      s.once('error', (e) => { clearTimeout(t); this.connecting = undefined; reject(e); });
      s.once('connect', () => {
        clearTimeout(t);
        s.on('data', (c) => this.onData(c));
        s.on('error', (e) => this.fail(e));
        s.on('close', () => this.fail(new Error('redis connection closed')));
        this.sock = s;
        const ready = this.password ? this.send(s, ['AUTH', this.password]) : Promise.resolve('OK' as Reply);
        ready.then(() => resolve(s), (e) => { this.fail(e); reject(e); });
      });
    });
    return this.connecting;
  }

  async command(...args: string[]): Promise<Reply> {
    const s = await this.connect();
    return this.send(s, args);
  }

  close(): void { this.sock?.destroy(); this.sock = undefined; this.connecting = undefined; }
}
