-- Free deep-mode API keys for the hosted server, and the daily salt used to
-- count distinct callers without storing IP addresses.

CREATE TABLE IF NOT EXISTS signups_pending (
  token_hash TEXT PRIMARY KEY,
  email TEXT NOT NULL,
  domain TEXT NOT NULL,
  country TEXT NOT NULL,
  caller_hash TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  used_at INTEGER
);
CREATE INDEX IF NOT EXISTS signups_pending_email ON signups_pending (email, created_at);
CREATE INDEX IF NOT EXISTS signups_pending_caller ON signups_pending (caller_hash, created_at);

CREATE TABLE IF NOT EXISTS api_keys (
  id TEXT PRIMARY KEY,
  key_hash TEXT NOT NULL UNIQUE,
  email TEXT NOT NULL,
  domain TEXT NOT NULL,
  country TEXT NOT NULL,
  route TEXT NOT NULL CHECK (route IN ('essentials_trial', 'nurture')),
  created_at INTEGER NOT NULL,
  last_used_at INTEGER,
  revoked_at INTEGER
);
CREATE INDEX IF NOT EXISTS api_keys_created ON api_keys (created_at);

CREATE TABLE IF NOT EXISTS salts (
  day TEXT PRIMARY KEY,
  salt TEXT NOT NULL
);
