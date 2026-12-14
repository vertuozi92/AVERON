import type { PoolClient } from 'pg';
import { db } from './db.js';

export async function withPlatformAdminTransaction<T>(
  actorId: string,
  operation: (client: PoolClient) => Promise<T>
): Promise<{ authorized: false } | { authorized: true; value: T }> {
  const client = await db.connect();
  try {
    await client.query('BEGIN');
    const actor = await client.query(
      'SELECT is_platform_admin FROM users WHERE id=$1 FOR UPDATE',
      [actorId]
    );
    if (!actor.rows[0]?.is_platform_admin) {
      await client.query('ROLLBACK');
      return { authorized: false };
    }
    const value = await operation(client);
    await client.query('COMMIT');
    return { authorized: true, value };
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
}
