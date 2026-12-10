import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import pg from 'pg';
import { after, before, test } from 'node:test';

const { Pool } = pg;
const databaseUrl = process.env.DATABASE_URL;
if (!databaseUrl) throw new Error('DATABASE_URL is required for PostgreSQL integration tests');

const pool = new Pool({ connectionString: databaseUrl, max: 5 });
const schema = `averon_attachment_test_${randomUUID().replaceAll('-', '')}`;
const members = `"${schema}".community_members`;
const bans = `"${schema}".community_bans`;
const channels = `"${schema}".community_channels`;
const attachments = `"${schema}".community_message_attachments`;

const membershipSql = `
  SELECT 1 FROM ${members} m
  JOIN ${channels} c ON c.server_id=m.server_id
  WHERE m.server_id=$1 AND m.user_id=$2 AND c.id=$3 AND c.kind='text'
    AND NOT EXISTS (
      SELECT 1 FROM ${bans} b
      WHERE b.server_id=m.server_id AND b.user_id=m.user_id
        AND (b.expires_at IS NULL OR b.expires_at>now())
    )
  FOR SHARE OF m
`;

async function seedMember() {
  const serverId = randomUUID();
  const channelId = randomUUID();
  const userId = randomUUID();
  await pool.query(`INSERT INTO ${members}(server_id,user_id) VALUES($1,$2)`, [serverId,userId]);
  await pool.query(`INSERT INTO ${channels}(id,server_id,kind) VALUES($1,$2,'text')`, [channelId,serverId]);
  return { serverId, channelId, userId };
}

before(async () => {
  await pool.query(`CREATE SCHEMA "${schema}"`);
  await pool.query(`CREATE TABLE ${members} (
    server_id uuid NOT NULL,
    user_id uuid NOT NULL,
    PRIMARY KEY(server_id,user_id)
  )`);
  await pool.query(`CREATE TABLE ${bans} (
    server_id uuid NOT NULL,
    user_id uuid NOT NULL,
    expires_at timestamptz,
    PRIMARY KEY(server_id,user_id)
  )`);
  await pool.query(`CREATE TABLE ${channels} (
    id uuid PRIMARY KEY,
    server_id uuid NOT NULL,
    kind text NOT NULL
  )`);
  await pool.query(`CREATE TABLE ${attachments} (
    id uuid PRIMARY KEY,
    uploader_id uuid NOT NULL,
    message_id uuid
  )`);
});

after(async () => {
  await pool.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`);
  await pool.end();
});

test('active bans deny attachment authorization even if a membership row remains', async () => {
  const { serverId, channelId, userId } = await seedMember();
  await pool.query(`INSERT INTO ${bans}(server_id,user_id,expires_at) VALUES($1,$2,now()+interval '1 hour')`, [serverId,userId]);
  const result = await pool.query(membershipSql, [serverId,userId,channelId]);
  assert.equal(result.rowCount, 0);
});

test('expired bans do not block a current member', async () => {
  const { serverId, channelId, userId } = await seedMember();
  await pool.query(`INSERT INTO ${bans}(server_id,user_id,expires_at) VALUES($1,$2,now()-interval '1 hour')`, [serverId,userId]);
  const result = await pool.query(membershipSql, [serverId,userId,channelId]);
  assert.equal(result.rowCount, 1);
});

test('an in-flight upload membership lock completes before a concurrent ban', async () => {
  const { serverId, channelId, userId } = await seedMember();
  const upload = await pool.connect();
  const ban = await pool.connect();
  let uploadInTransaction = false;
  let banInTransaction = false;
  try {
    await upload.query('BEGIN');
    uploadInTransaction = true;
    const authorized = await upload.query(membershipSql, [serverId,userId,channelId]);
    assert.equal(authorized.rowCount, 1);

    await ban.query('BEGIN');
    banInTransaction = true;
    await ban.query(`INSERT INTO ${bans}(server_id,user_id,expires_at) VALUES($1,$2,NULL)`, [serverId,userId]);
    let deletionFinished = false;
    const deletion = ban.query(`DELETE FROM ${members} WHERE server_id=$1 AND user_id=$2`, [serverId,userId])
      .then((result) => { deletionFinished = true; return result; });

    await new Promise((resolve) => setTimeout(resolve, 100));
    assert.equal(deletionFinished, false, 'ban must wait for the in-flight authorized upload');
    await upload.query('COMMIT');
    uploadInTransaction = false;
    const removed = await deletion;
    assert.equal(removed.rowCount, 1);
    await ban.query('COMMIT');
    banInTransaction = false;
  } finally {
    if (uploadInTransaction) await upload.query('ROLLBACK').catch(() => undefined);
    if (banInTransaction) await ban.query('ROLLBACK').catch(() => undefined);
    upload.release();
    ban.release();
  }
});

test('an upload authorization waiting behind a ban is denied after the ban commits', async () => {
  const { serverId, channelId, userId } = await seedMember();
  const ban = await pool.connect();
  const upload = await pool.connect();
  let banInTransaction = false;
  try {
    await ban.query('BEGIN');
    banInTransaction = true;
    await ban.query(`INSERT INTO ${bans}(server_id,user_id,expires_at) VALUES($1,$2,NULL)`, [serverId,userId]);
    await ban.query(`DELETE FROM ${members} WHERE server_id=$1 AND user_id=$2`, [serverId,userId]);

    const authorization = upload.query(membershipSql, [serverId,userId,channelId]);
    await new Promise((resolve) => setTimeout(resolve, 100));
    await ban.query('COMMIT');
    banInTransaction = false;

    const denied = await authorization;
    assert.equal(denied.rowCount, 0);
  } finally {
    if (banInTransaction) await ban.query('ROLLBACK').catch(() => undefined);
    ban.release();
    upload.release();
  }
});

test('a failed ban transaction restores membership and removes its uncommitted ban', async () => {
  const { serverId, channelId, userId } = await seedMember();
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query(`INSERT INTO ${bans}(server_id,user_id,expires_at) VALUES($1,$2,NULL)`, [serverId,userId]);
    await client.query(`DELETE FROM ${members} WHERE server_id=$1 AND user_id=$2`, [serverId,userId]);
    await client.query('ROLLBACK');

    const membership = await client.query(`SELECT 1 FROM ${members} WHERE server_id=$1 AND user_id=$2`, [serverId,userId]);
    const ban = await client.query(`SELECT 1 FROM ${bans} WHERE server_id=$1 AND user_id=$2`, [serverId,userId]);
    assert.equal(membership.rowCount, 1);
    assert.equal(ban.rowCount, 0);
  } finally {
    client.release();
  }
});
test('only the uploader can bind an attachment and it can be bound once', async () => {
  const attachmentId = randomUUID();
  const uploaderId = randomUUID();
  const otherUserId = randomUUID();
  const messageId = randomUUID();
  await pool.query(`INSERT INTO ${attachments}(id,uploader_id,message_id) VALUES($1,$2,NULL)`, [attachmentId,uploaderId]);

  const unauthorized = await pool.query(
    `UPDATE ${attachments} SET message_id=$1 WHERE id=$2 AND uploader_id=$3 AND message_id IS NULL RETURNING id`,
    [randomUUID(),attachmentId,otherUserId]
  );
  assert.equal(unauthorized.rowCount, 0);

  const first = await pool.query(
    `UPDATE ${attachments} SET message_id=$1 WHERE id=$2 AND uploader_id=$3 AND message_id IS NULL RETURNING id`,
    [messageId,attachmentId,uploaderId]
  );
  assert.equal(first.rowCount, 1);

  const replay = await pool.query(
    `UPDATE ${attachments} SET message_id=$1 WHERE id=$2 AND uploader_id=$3 AND message_id IS NULL RETURNING id`,
    [randomUUID(),attachmentId,uploaderId]
  );
  assert.equal(replay.rowCount, 0);
});

test('two concurrent messages cannot claim the same attachment', async () => {
  const attachmentId = randomUUID();
  const uploaderId = randomUUID();
  const firstMessageId = randomUUID();
  const secondMessageId = randomUUID();
  await pool.query(`INSERT INTO ${attachments}(id,uploader_id,message_id) VALUES($1,$2,NULL)`, [attachmentId,uploaderId]);

  const first = await pool.connect();
  const second = await pool.connect();
  let firstInTransaction = false;
  let secondInTransaction = false;
  try {
    await first.query('BEGIN');
    firstInTransaction = true;
    const claimed = await first.query(
      `UPDATE ${attachments} SET message_id=$1 WHERE id=$2 AND uploader_id=$3 AND message_id IS NULL RETURNING id`,
      [firstMessageId,attachmentId,uploaderId]
    );
    assert.equal(claimed.rowCount, 1);

    await second.query('BEGIN');
    secondInTransaction = true;
    let secondFinished = false;
    const replay = second.query(
      `UPDATE ${attachments} SET message_id=$1 WHERE id=$2 AND uploader_id=$3 AND message_id IS NULL RETURNING id`,
      [secondMessageId,attachmentId,uploaderId]
    ).then((result) => { secondFinished = true; return result; });

    await new Promise((resolve) => setTimeout(resolve, 100));
    assert.equal(secondFinished, false, 'the second claim must wait for the first transaction');
    await first.query('COMMIT');
    firstInTransaction = false;
    const rejected = await replay;
    assert.equal(rejected.rowCount, 0);
    await second.query('COMMIT');
    secondInTransaction = false;

    const stored = await pool.query(`SELECT message_id FROM ${attachments} WHERE id=$1`, [attachmentId]);
    assert.equal(stored.rows[0]?.message_id, firstMessageId);
  } finally {
    if (firstInTransaction) await first.query('ROLLBACK').catch(() => undefined);
    if (secondInTransaction) await second.query('ROLLBACK').catch(() => undefined);
    first.release();
    second.release();
  }
});
