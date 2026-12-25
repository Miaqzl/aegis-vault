-- Active Defense: Server-side login lock on remote kill-switch or duress trigger.
-- Prevents revoked or coerced devices from re-authenticating with an unchanged auth_verifier
-- until the owner rotates credentials via /api/auth/rekey or explicitly unlocks from a trusted session.

ALTER TABLE users ADD COLUMN login_locked INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN auth_locked_at INTEGER;
