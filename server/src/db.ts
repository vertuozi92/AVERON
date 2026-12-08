import pg from 'pg';
import { config } from './config.js';

const { Pool } = pg;

export const db = new Pool({
  connectionString: config.DATABASE_URL,
  max: 10,
  maxUses: 7_500,
  idleTimeoutMillis: 30_000,
  connectionTimeoutMillis: 3_000,
  // Enforce limits in PostgreSQL itself for every query path.
  options: '-c statement_timeout=15000 -c lock_timeout=5000 -c idle_in_transaction_session_timeout=20000',
  ssl: config.NODE_ENV === 'production' ? { rejectUnauthorized: true } : undefined
});

db.on('error', (error) => {
  console.error('Unexpected PostgreSQL pool error:', error.message);
});

export async function checkDatabase(): Promise<boolean> {
  const result = await db.query('SELECT 1 AS ok');
  return result.rows[0]?.ok === 1;
}
