import { db } from '../db.js';
import { decryptSecret, encryptSecret } from '../secret-crypto.js';

type UserSecrets = {
  id: string;
  two_factor_secret: string | null;
  two_factor_pending_secret: string | null;
};

async function main() {
  if (!process.env.ENCRYPTION_KEY) {
    throw new Error('Set ENCRYPTION_KEY to the new base64-encoded 32-byte key before running rotation');
  }

  const result = await db.query<UserSecrets>(
    'SELECT id,two_factor_secret,two_factor_pending_secret FROM users WHERE two_factor_secret IS NOT NULL OR two_factor_pending_secret IS NOT NULL ORDER BY id'
  );

  let updated = 0;
  for (const row of result.rows) {
    const currentSecret = row.two_factor_secret ? encryptSecret(decryptSecret(row.two_factor_secret)) : null;
    const pendingSecret = row.two_factor_pending_secret ? encryptSecret(decryptSecret(row.two_factor_pending_secret)) : null;
    const client = await db.connect();
    try {
      await client.query('BEGIN');
      const updateResult = await client.query(
        'UPDATE users SET two_factor_secret=$2,two_factor_pending_secret=$3 WHERE id=$1 AND two_factor_secret IS NOT DISTINCT FROM $4 AND two_factor_pending_secret IS NOT DISTINCT FROM $5',
        [row.id, currentSecret, pendingSecret, row.two_factor_secret, row.two_factor_pending_secret]
      );
      await client.query('COMMIT');
      if (updateResult.rowCount) updated += 1;
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally {
      client.release();
    }
  }

  process.stdout.write('Encryption key rotation completed. Updated ' + updated + ' account(s).\n');
}

main()
  .catch((error) => {
    process.stderr.write('Encryption key rotation failed: ' + (error instanceof Error ? error.message : 'unknown error') + '\n');
    process.exitCode = 1;
  })
  .finally(async () => {
    await db.end();
  });
