import { Transform, type TransformCallback } from 'node:stream';

// Response scrubbing: mask real secret values (and common encodings of them) before the agent sees them.
// Covered encodings: raw, URL-encoded, JSON-escaped, base64, base64url, hex (lower/upper).
// NOT covered: substrings of a base64 value at other alignments, or encodings we don't know about.
export const MIN_SECRET_LENGTH = 8; // shorter values would mask unrelated text; vault refuses them

export type Needle = { find: Buffer; label: Buffer };

export function buildNeedles(secrets: Map<string, string>): Needle[] {
  const out: Needle[] = [];
  for (const [handle, value] of secrets) {
    const label = Buffer.from(`[REDACTED:${handle}]`);
    const raw = Buffer.from(value, 'utf8');
    const variants = new Set<string>([
      value,
      encodeURIComponent(value),
      JSON.stringify(value).slice(1, -1),
      raw.toString('base64'),
      raw.toString('base64url'),
      raw.toString('hex'),
      raw.toString('hex').toUpperCase(),
    ]);
    for (const v of variants) if (v) out.push({ find: Buffer.from(v, 'utf8'), label });
  }
  return out.sort((a, b) => b.find.length - a.find.length); // longest first
}

export function scrubBuffer(data: Buffer, needles: Needle[]): Buffer {
  let cur = data;
  for (const n of needles) {
    if (cur.indexOf(n.find) === -1) continue;
    const parts: Buffer[] = [];
    let pos = 0, i: number;
    while ((i = cur.indexOf(n.find, pos)) !== -1) {
      parts.push(cur.subarray(pos, i), n.label);
      pos = i + n.find.length;
    }
    parts.push(cur.subarray(pos));
    cur = Buffer.concat(parts);
  }
  return cur;
}

export function scrubString(s: string, needles: Needle[]): string {
  return scrubBuffer(Buffer.from(s, 'utf8'), needles).toString('utf8');
}

// Streaming scrubber. Holds back the last (longest needle - 1) bytes between chunks so a secret
// split across two chunks is still found. Bounded memory; works for streaming responses.
export class Scrubber extends Transform {
  private tail: Buffer = Buffer.alloc(0);
  private keep: number;
  private needles: Needle[];

  constructor(needles: Needle[]) {
    super();
    this.needles = needles;
    this.keep = Math.max(0, ...needles.map((n) => n.find.length)) - 1;
  }

  override _transform(chunk: Buffer, _enc: BufferEncoding, cb: TransformCallback): void {
    const data = scrubBuffer(Buffer.concat([this.tail, chunk]), this.needles);
    const hold = Math.min(this.keep, data.length);
    this.push(data.subarray(0, data.length - hold));
    this.tail = data.subarray(data.length - hold);
    cb();
  }

  override _flush(cb: TransformCallback): void {
    this.push(scrubBuffer(this.tail, this.needles));
    cb();
  }
}
