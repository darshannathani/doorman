import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { PgVault, type PgPool } from '../src/pgvault.ts';

// Runs only if `pg` is installed AND Postgres (docker compose up -d) is reachable.
let pool: PgPool | undefined, vault: PgVault, skip: string | false = false;

before(async () => {
  try {
    const { default: pg } = await import('pg');
    pool = new pg.Pool({ connectionString: process.env.DATABASE_URL, connectionTimeoutMillis: 2000 });
    await pool!.query('select 1');
    vault = new PgVault(pool!, 'dev-test-master-key');
    await vault.init();
    await pool!.query("delete from secrets where user_id like 'pgtest-%'");
  } catch (e) { skip = 'pg not installed or database unreachable'; pool = undefined; }
});
after(async () => { if (pool) { await pool.query("delete from secrets where user_id like 'pgtest-%'"); await pool.end(); } });

test('roundtrip + per-user isolation', async (t) => {
  if (skip) return t.skip(skip);
  await vault.put('pgtest-alice', 'gh', 'DEV_ALICE', ['api.github.com']);
  await vault.put('pgtest-bob', 'gh', 'DEV_BOB_VALUE', ['api.github.com']);
  assert.deepEqual(await vault.get('pgtest-alice', 'gh'), { value: 'DEV_ALICE', hosts: ['api.github.com'] });
  assert.equal((await vault.get('pgtest-bob', 'gh'))?.value, 'DEV_BOB_VALUE');
  assert.equal(await vault.get('pgtest-alice', 'nope'), undefined);
});

test('database holds only ciphertext', async (t) => {
  if (skip) return t.skip(skip);
  await vault.put('pgtest-alice', 'gh', 'DEV_PLAINTEXT_CHECK', ['api.github.com']);
  const { rows } = await pool!.query("select ciphertext from secrets where user_id='pgtest-alice'");
  assert.ok(!Buffer.from(rows[0].ciphertext).includes('DEV_PLAINTEXT_CHECK'));
});

test('row moved to another user fails to decrypt (AAD binding)', async (t) => {
  if (skip) return t.skip(skip);
  await vault.put('pgtest-alice', 'gh', 'DEV_ALICE', ['api.github.com']);
  await pool!.query("delete from secrets where user_id='pgtest-bob'");
  await pool!.query("insert into secrets select 'pgtest-bob', handle, salt, iv, tag, ciphertext, now() from secrets where user_id='pgtest-alice'");
  await assert.rejects(vault.get('pgtest-bob', 'gh'));
});

test('editing hosts directly in the database breaks decryption (tamper-evident)', async (t) => {
  if (skip) return t.skip(skip);
  await vault.put('pgtest-alice', 'gh', 'DEV_ALICE', ['api.github.com']);
  await pool!.query("update secrets set hosts='{evil.example}' where user_id='pgtest-alice'");
  await assert.rejects(vault.get('pgtest-alice', 'gh'));
});
