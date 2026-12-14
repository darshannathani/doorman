import { createHash, randomUUID } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { appendFile, mkdir } from 'node:fs/promises';
import { dirname } from 'node:path';

// One line per proxied request. Only HANDLES (names) of secrets ever appear, never values.
// Path is logged without the query string (queries often carry tokens).
export type AuditEvent = {
  type: 'request' | 'audit_dropped';
  id: string;
  ts: string;
  user: string | null;      // null = caller could not be identified
  agent: string | null;
  handles: string[];        // secret handles referenced by the request
  host: string | null;
  method: string;
  path: string;
  decision: 'allowed' | 'blocked';
  reason: string;
  status?: number;          // upstream status, when the request was forwarded
};

export interface AuditSink { log(e: Omit<AuditEvent, 'id' | 'ts' | 'type'>): void }

export class NoAudit implements AuditSink { log(): void {} } // explicit opt-out, for tests only

const sha = (s: string) => createHash('sha256').update(s).digest('hex');
const GENESIS = '0'.repeat(64);

// Append-only JSON-lines file with a hash chain: each line carries the SHA-256 of the previous line,
// so editing, deleting or reordering lines is detectable by verifyAudit().
// log() never blocks and never throws: it queues; a background writer appends in batches.
export class FileAudit implements AuditSink {
  private path: string;
  private maxQueue: number;
  private queue: AuditEvent[] = [];
  private dropped = 0;
  private prev: string;
  private scheduled = false;
  private writing: Promise<void> = Promise.resolve();
  private retry?: NodeJS.Timeout;

  constructor(path: string, opts: { maxQueue?: number } = {}) {
    this.path = path;
    this.maxQueue = opts.maxQueue ?? 10_000;
    this.prev = GENESIS;
    if (existsSync(path)) { // continue the chain after a restart
      const lines = readFileSync(path, 'utf8').split('\n').filter(Boolean);
      if (lines.length) this.prev = sha(lines[lines.length - 1]);
    }
  }

  log(e: Omit<AuditEvent, 'id' | 'ts' | 'type'>): void {
    if (this.queue.length >= this.maxQueue) { this.dropped++; return; } // bounded memory; the loss is recorded later
    this.queue.push({ type: 'request', id: randomUUID(), ts: new Date().toISOString(), ...e,
      path: e.path.slice(0, 256), reason: e.reason.slice(0, 200) });
    this.schedule();
  }

  private schedule(): void {
    if (this.scheduled) return;
    this.scheduled = true;
    setImmediate(() => { this.scheduled = false; this.writing = this.writing.then(() => this.flushOnce()); });
  }

  private async flushOnce(): Promise<void> {
    if (this.dropped) {
      this.queue.unshift({ type: 'audit_dropped', id: randomUUID(), ts: new Date().toISOString(), user: null, agent: null,
        handles: [], host: null, method: '-', path: '-', decision: 'blocked', reason: `audit queue overflow: ${this.dropped} events lost` });
      this.dropped = 0;
    }
    if (!this.queue.length) return;
    const batch = this.queue.splice(0);
    let prev = this.prev;
    let text = '';
    for (const e of batch) {
      const line = JSON.stringify({ ...e, prev });
      text += line + '\n';
      prev = sha(line);
    }
    try {
      await mkdir(dirname(this.path), { recursive: true });
      await appendFile(this.path, text, { flag: 'a' });
      this.prev = prev;
    } catch {
      this.queue.unshift(...batch); // keep events, retry later; requests are never blocked by audit trouble
      clearTimeout(this.retry);
      this.retry = setTimeout(() => this.schedule(), 1000);
      this.retry.unref();
    }
  }

  // Resolves when everything logged so far is on disk (used by tests and graceful shutdown).
  async flush(): Promise<void> {
    do { await this.writing; this.writing = this.writing.then(() => this.flushOnce()); await this.writing; }
    while (this.queue.length && !this.retry);
  }
}

// Returns the number of valid lines, or throws with the 1-based line number where the chain breaks.
export function verifyAudit(path: string): number {
  const lines = existsSync(path) ? readFileSync(path, 'utf8').split('\n').filter(Boolean) : [];
  let prev = GENESIS;
  lines.forEach((line, i) => {
    let obj: { prev?: string };
    try { obj = JSON.parse(line); } catch { throw new Error(`audit line ${i + 1}: not valid JSON`); }
    if (obj.prev !== prev) throw new Error(`audit line ${i + 1}: chain broken (line edited, removed or reordered)`);
    prev = sha(line);
  });
  return lines.length;
}
