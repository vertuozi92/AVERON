ALTER TABLE password_reset_tokens
  ADD COLUMN IF NOT EXISTS two_factor_attempts SMALLINT NOT NULL DEFAULT 0;

ALTER TABLE password_reset_tokens
  DROP CONSTRAINT IF EXISTS password_reset_tokens_two_factor_attempts_check;

ALTER TABLE password_reset_tokens
  ADD CONSTRAINT password_reset_tokens_two_factor_attempts_check
  CHECK (two_factor_attempts BETWEEN 0 AND 5);
