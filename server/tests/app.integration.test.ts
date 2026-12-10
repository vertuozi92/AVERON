import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';

process.env.NODE_ENV = 'test';
process.env.JWT_SECRET ??= 'averon-integration-test-secret-only-not-for-production';
if (!process.env.DATABASE_URL) {
  throw new Error('DATABASE_URL is required for API integration tests');
}

const { buildApp } = await import('../src/index.js');
const { db } = await import('../src/db.js');
const app = await buildApp();

before(async () => {
  await app.ready();
  const database = await db.query<{ ok: number }>('SELECT 1 AS ok');
  assert.equal(database.rows[0]?.ok, 1);
});

after(async () => {
  await app.close();
  await db.end();
});

test('the real Fastify API boots with PostgreSQL and exposes readiness', async () => {
  const response = await app.inject({ method: 'GET', url: '/health/ready' });

  assert.equal(response.statusCode, 200);
  assert.deepEqual(response.json(), {
    service: 'AVERON API',
    status: 'ready',
    database: 'connected'
  });
});

test('attachment download route is registered and rejects unauthenticated requests', async () => {
  const response = await app.inject({
    method: 'GET',
    url: '/api/attachments/not-a-valid-id'
  });

  assert.equal(response.statusCode, 401);
  assert.equal(response.json().error, 'unauthorized');
});
