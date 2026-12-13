import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';

const serverDirectory = fileURLToPath(new URL('../', import.meta.url));
const encryptionKey = Buffer.alloc(32, 7).toString('base64');
const productionEnvironment = {
  ...process.env,
  NODE_ENV: 'production',
  DATABASE_URL: 'postgresql://averon:strong-test-password@localhost:5432/averon',
  JWT_SECRET: 'production-config-validation-secret-with-more-than-thirty-two-characters',
  ENCRYPTION_KEY: encryptionKey,
  ENCRYPTION_KEY_ID: 'production-test-key',
  RESEND_API_KEY: 're_config_validation',
  EMAIL_FROM: 'AVERON <security@example.com>',
  PUBLIC_API_URL: 'https://api.example.com',
  PUBLIC_APP_URL: 'https://app.example.com',
  CORS_ORIGINS: 'https://app.example.com'
};

function loadProductionConfig(scanEnabled: 'true' | 'false') {
  return spawnSync(
    process.execPath,
    ['--import', 'tsx', '--input-type=module', '-e', "await import('./src/config.ts')"],
    {
      cwd: serverDirectory,
      encoding: 'utf8',
      env: { ...productionEnvironment, AV_SCAN_ENABLED: scanEnabled }
    }
  );
}

test('production configuration refuses to start when antivirus scanning is disabled', () => {
  const result = loadProductionConfig('false');
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /AV_SCAN_ENABLED=true is required in production/);
});

test('production configuration starts when fail-closed antivirus scanning is enabled', () => {
  const result = loadProductionConfig('true');
  assert.equal(result.status, 0, result.stderr || result.stdout);
});
