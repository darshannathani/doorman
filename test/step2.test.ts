import { test } from 'node:test';
import assert from 'node:assert/strict';
import { StaticPolicy, pathMatches, type Rule } from '../src/policy.ts';

const rules: Rule[] = [
  { user: 'alice', agent: 'agent-1', methods: ['GET', 'POST'], paths: ['/user', '/repos/*/issues', '/repos/*/pulls/**'] },
  { user: 'bob', agent: '*', methods: ['GET'], paths: ['/**'] },
];
const p = new StaticPolicy(rules);
const alice = { userId: 'alice', agentId: 'agent-1' };
const u = (path: string) => new URL('http://api.example.test' + path);

test('allowed method + resource', () => {
  assert.equal(p.check(alice, 'GET', u('/user')).allowed, true);
  assert.equal(p.check(alice, 'post', u('/repos/x/issues')).allowed, true);
  assert.equal(p.check(alice, 'GET', u('/repos/x/pulls/12/files')).allowed, true);
});
test('forbidden method (DELETE) is blocked', () => {
  const d = p.check(alice, 'DELETE', u('/repos/x/issues'));
  assert.deepEqual(d, { allowed: false, reason: 'method DELETE not allowed' });
});
test('resource outside the allowed list is blocked', () => {
  assert.equal(p.check(alice, 'GET', u('/admin/keys')).allowed, false);
  assert.equal(p.check(alice, 'GET', u('/repos/x/issues/1')).allowed, false); // "*" is one segment only
});
test('path traversal cannot escape a pattern', () => {
  assert.equal(p.check(alice, 'GET', u('/repos/x/pulls/../../../admin')).allowed, false);
  assert.equal(p.check(alice, 'GET', u('/repos/x/pulls/%2e%2e/%2e%2e/admin')).allowed, false);
});
test('query string is ignored for matching', () => {
  assert.equal(p.check(alice, 'GET', u('/user?x=/admin')).allowed, true);
});
test('policy is per user AND per agent', () => {
  assert.equal(p.check({ userId: 'alice', agentId: 'agent-2' }, 'GET', u('/user')).allowed, false);
  assert.equal(p.check({ userId: 'bob', agentId: 'any' }, 'GET', u('/anything')).allowed, true);
  assert.equal(p.check({ userId: 'bob', agentId: 'any' }, 'POST', u('/anything')).allowed, false);
});
test('unknown user is denied by default', () => {
  assert.equal(p.check({ userId: 'mallory', agentId: 'agent-1' }, 'GET', u('/user')).allowed, false);
});
test('pathMatches basics', () => {
  assert.ok(pathMatches('/a/**', '/a'));
  assert.ok(!pathMatches('/a/*', '/a/b/c'));
});
