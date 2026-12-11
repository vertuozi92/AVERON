ALTER TABLE users
  ADD COLUMN IF NOT EXISTS two_factor_last_used_step BIGINT;
