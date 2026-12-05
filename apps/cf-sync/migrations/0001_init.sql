-- AegisVault Zero-Knowledge D1 Schema
-- Strictly stores ONLY opaque 3-layer encrypted envelopes, public KDF salts,
-- and ephemeral zero-knowledge approval/X25519 relay requests.
-- Master passwords, Secret Keys, and plaintext credentials NEVER touch Cloudflare.

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  salt_b64 TEXT NOT NULL,
  kdf_params_json TEXT NOT NULL,
  auth_verifier TEXT NOT NULL,
  session_version INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_challenges (
  email TEXT PRIMARY KEY,
  challenge TEXT NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS replay_nonces (
  nonce TEXT PRIMARY KEY,
  expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS vault_items (
  user_id TEXT NOT NULL,
  item_id TEXT NOT NULL,
  envelope_json TEXT NOT NULL,
  revision INTEGER NOT NULL DEFAULT 1,
  deleted INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (user_id, item_id),
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_vault_items_user_updated
  ON vault_items (user_id, updated_at);

CREATE TABLE IF NOT EXISTS approval_requests (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  device_name TEXT NOT NULL,
  action_envelope_json TEXT NOT NULL,
  challenge_nonce TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  approver_signature TEXT,
  approver_payload TEXT,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_approval_user_status
  ON approval_requests (user_id, status, expires_at);

CREATE TABLE IF NOT EXISTS security_events (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  event_type TEXT NOT NULL,
  device_name TEXT NOT NULL,
  ip_country TEXT NOT NULL,
  ip_city TEXT NOT NULL,
  detail TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_sec_events_user_time
  ON security_events (user_id, created_at DESC);
