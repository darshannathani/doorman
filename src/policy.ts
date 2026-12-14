import { existsSync, readFileSync } from 'node:fs';
import type { Caller } from './sessions.ts';

// A rule grants (user, agent) the listed methods on the listed path patterns.
// "*" for user/agent matches anyone. Default is DENY: no matching rule -> blocked.
export type Rule = { user: string; agent: string; methods: string[]; paths: string[] };
export type Decision = { allowed: true } | { allowed: false; reason: string };
export interface Policy { check(caller: Caller, method: string, url: URL): Decision }

// Pattern: "/repos/*/issues" -> "*" = exactly one segment; trailing "/**" = anything below.
export function pathMatches(pattern: string, path: string): boolean {
  const p = pattern.split('/'), s = path.split('/');
  for (let i = 0; i < p.length; i++) {
    if (p[i] === '**' && i === p.length - 1) return s.length >= i; // "/a/**" also matches "/a"
    if (i >= s.length) return false;
    if (p[i] !== '*' && p[i] !== s[i]) return false;
  }
  return p.length === s.length;
}

export class StaticPolicy implements Policy {
  private rules: () => Rule[];
  constructor(rules: Rule[] | (() => Rule[])) {
    this.rules = typeof rules === 'function' ? rules : () => rules;
  }

  check(caller: Caller, method: string, url: URL): Decision {
    const m = method.toUpperCase();
    // new URL() already resolved "." / ".." / %2e segments, so "/a/../b" cannot sneak past a pattern.
    const path = url.pathname;
    const mine = this.rules().filter((r) =>
      (r.user === '*' || r.user === caller.userId) && (r.agent === '*' || r.agent === caller.agentId));
    if (!mine.length) return { allowed: false, reason: 'no policy for this user/agent' };
    const byMethod = mine.filter((r) => r.methods.some((x) => x.toUpperCase() === m || x === '*'));
    if (!byMethod.length) return { allowed: false, reason: `method ${m} not allowed` };
    if (!byMethod.some((r) => r.paths.some((p) => pathMatches(p, path)))) return { allowed: false, reason: 'resource not allowed' };
    return { allowed: true };
  }
}

// Re-reads the JSON file on every check, so edits apply immediately. Missing/invalid file -> deny all.
export class FilePolicy extends StaticPolicy {
  constructor(path: string) {
    super(() => {
      if (!existsSync(path)) return [];
      try { return JSON.parse(readFileSync(path, 'utf8')) as Rule[]; } catch { return []; }
    });
  }
}
