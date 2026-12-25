import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import path from 'node:path';

export interface UserRow {
  id: string;
  email: string;
  salt_b64: string;
  kdf_params_json: string;
  auth_verifier: string;
  created_at: number;
}

export interface VaultItemRow {
  user_id: string;
  item_id: string;
  envelope_json: string;
  revision: number;
  deleted: number;
  updated_at: number;
}

export function createDatabase(dbPath: string): DatabaseSync {
  if (dbPath !== ':memory:') {
    const dir = path.dirname(dbPath);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
  }

  const db = new DatabaseSync(dbPath);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;

    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      email TEXT NOT NULL UNIQUE,
      salt_b64 TEXT NOT NULL,
      kdf_params_json TEXT NOT NULL,
      auth_verifier TEXT NOT NULL,
      created_at INTEGER NOT NULL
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
  `);

  return db;
}
