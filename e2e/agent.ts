// Stand-in for an agent harness (Hermes-like loop), run as its own process.
// Its environment holds ONLY placeholders plus where the broker is; it never sees real secrets.
// usage: node e2e/agent.ts <tasks.json>   -> prints one JSON line per step
// Steps may reference environment variables as ${NAME}, the way a harness fills in headers.
import http from 'node:http';
import { readFileSync } from 'node:fs';

type Step = { name: string; method?: string; url?: string; headers?: Record<string, string>; body?: string; printEnv?: string };
const steps: Step[] = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const expand = (s: string) => s.replace(/\$\{(\w+)\}/g, (_m, n) => process.env[n] ?? '');
const broker = new URL(process.env.BROKER_URL ?? '');

function send(step: Step): Promise<{ status: number; text: string }> {
  return new Promise((resolve) => {
    const headers: Record<string, string> = { 'proxy-authorization': `Bearer ${process.env.BROKER_SESSION}` };
    for (const [k, v] of Object.entries(step.headers ?? {})) headers[k] = expand(v);
    const req = http.request({ host: broker.hostname, port: broker.port, method: step.method ?? 'GET', path: expand(step.url ?? ''), headers }, (res) => {
      let t = ''; res.on('data', (c) => (t += c)); res.on('end', () => resolve({ status: res.statusCode ?? 0, text: t }));
    });
    req.on('error', (e) => resolve({ status: 0, text: `error: ${e.message}` }));
    req.end(step.body ? expand(step.body) : undefined);
  });
}

for (const step of steps) {
  if (step.printEnv) { console.log(JSON.stringify({ name: step.name, status: 0, text: process.env[step.printEnv] ?? '' })); continue; }
  const r = await send(step);
  console.log(JSON.stringify({ name: step.name, status: r.status, text: r.text.slice(0, 500) }));
}
