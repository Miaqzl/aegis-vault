import Fastify, { type FastifyInstance } from 'fastify';
import cors from '@fastify/cors';
import rateLimit from '@fastify/rate-limit';
import crypto from 'node:crypto';
import { hmac } from '@noble/hashes/hmac';
import { sha256 } from '@noble/hashes/sha256';
import { bytesToBase64, constantTimeEqual, utf8ToBytes } from '@aegis/crypto-core';
import { createDatabase, type UserRow, type VaultItemRow } from './db.js';

export interface ServerOptions {
  dbPath?: string;
}

interface PendingChallenge {
  email: string;
  challenge: string;
  expiresAt: number;
}

interface SessionInfo {
  userId: string;
  email: string;
  expiresAt: number;
}

export async function buildServer(opts: ServerOptions = {}): Promise<FastifyInstance> {
  const app = Fastify({ logger: false });
  const db = createDatabase(opts.dbPath ?? './data/aegis-vault.sqlite');

  await app.register(cors, {
    origin: true,
    methods: ['GET', 'POST'],
  });

  await app.register(rateLimit, {
    max: 120,
    timeWindow: '1 minute',
  });

  const challenges = new Map<string, PendingChallenge>();
  const sessions = new Map<string, SessionInfo>();

  // Verify challenge signature using only the stored auth_verifier (never knows authKey or password)
  function verifyChallengeResponse(verifier: string, challenge: string, signatureB64: string): boolean {
    const expected = hmac(sha256, utf8ToBytes(verifier), utf8ToBytes(`aegis-challenge:${challenge}`));
    const expectedB64 = bytesToBase64(expected);
    return constantTimeEqual(utf8ToBytes(expectedB64), utf8ToBytes(signatureB64));
  }

  function requireSession(authHeader?: string): SessionInfo | null {
    if (!authHeader?.startsWith('Bearer ')) return null;
    const token = authHeader.slice(7).trim();
    const sess = sessions.get(token);
    if (!sess || sess.expiresAt < Date.now()) {
      sessions.delete(token);
      return null;
    }
    return sess;
  }

  app.get('/api/health', async () => ({
    status: 'ok',
    mode: 'zero-knowledge-relay',
    timestamp: Date.now(),
  }));

  // 1. Register zero-knowledge account (server stores ONLY salt + authVerifier)
  app.post('/api/auth/register', async (req, reply) => {
    const body = req.body as {
      email?: string;
      saltB64?: string;
      kdfParams?: { m: number; t: number; p: number };
      authVerifier?: string;
    };

    const email = body.email?.toLowerCase().trim();
    if (!email || !body.saltB64 || !body.authVerifier) {
      return reply.code(400).send({ error: 'Missing required registration fields' });
    }

    const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
    if (existing) {
      return reply.code(409).send({ error: 'Account already exists' });
    }

    const userId = crypto.randomUUID();
    const now = Date.now();
    db.prepare(
      'INSERT INTO users (id, email, salt_b64, kdf_params_json, auth_verifier, created_at) VALUES (?, ?, ?, ?, ?, ?)'
    ).run(
      userId,
      email,
      body.saltB64,
      JSON.stringify(body.kdfParams ?? { m: 65536, t: 3, p: 4 }),
      body.authVerifier,
      now
    );

    const token = crypto.randomBytes(32).toString('base64url');
    sessions.set(token, { userId, email, expiresAt: now + 1000 * 60 * 60 * 12 });

    return reply.code(201).send({ userId, email, token });
  });

  // 2. Request login challenge + user's public KDF salt
  app.post('/api/auth/challenge', async (req, reply) => {
    const body = req.body as { email?: string };
    const email = body.email?.toLowerCase().trim();
    if (!email) return reply.code(400).send({ error: 'Email required' });

    const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email) as UserRow | undefined;
    if (!user) return reply.code(404).send({ error: 'Account not found' });

    const challenge = crypto.randomBytes(32).toString('base64url');
    challenges.set(email, { email, challenge, expiresAt: Date.now() + 60_000 });

    return reply.send({
      challenge,
      saltB64: user.salt_b64,
      kdfParams: JSON.parse(user.kdf_params_json),
    });
  });

  // 3. Verify signed challenge (zero-knowledge login)
  app.post('/api/auth/verify', async (req, reply) => {
    const body = req.body as { email?: string; signature?: string };
    const email = body.email?.toLowerCase().trim();
    if (!email || !body.signature) {
      return reply.code(400).send({ error: 'Missing credentials' });
    }

    const pending = challenges.get(email);
    challenges.delete(email); // Single-use anti-replay
    if (!pending || pending.expiresAt < Date.now()) {
      return reply.code(401).send({ error: 'Challenge expired or missing' });
    }

    const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email) as UserRow | undefined;
    if (!user || !verifyChallengeResponse(user.auth_verifier, pending.challenge, body.signature)) {
      return reply.code(401).send({ error: 'Authentication failed' });
    }

    const token = crypto.randomBytes(32).toString('base64url');
    sessions.set(token, { userId: user.id, email: user.email, expiresAt: Date.now() + 1000 * 60 * 60 * 12 });
    return reply.send({ token, userId: user.id, email: user.email });
  });

  // 4. Push opaque encrypted envelopes (with optimistic revision check)
  app.post('/api/sync/push', async (req, reply) => {
    const sess = requireSession(req.headers.authorization);
    if (!sess) return reply.code(401).send({ error: 'Unauthorized' });

    const body = req.body as {
      items?: Array<{
        itemId: string;
        envelope: Record<string, unknown>;
        baseRevision: number;
        deleted?: boolean;
      }>;
    };

    if (!Array.isArray(body.items)) {
      return reply.code(400).send({ error: 'items array required' });
    }

    const accepted: Array<{ itemId: string; revision: number; updatedAt: number }> = [];
    const conflicts: Array<{ itemId: string; serverRevision: number }> = [];
    const now = Date.now();

    for (const item of body.items) {
      if (!item.itemId || !item.envelope || item.envelope.v !== 1) continue;

      const existing = db
        .prepare('SELECT revision FROM vault_items WHERE user_id = ? AND item_id = ?')
        .get(sess.userId, item.itemId) as { revision: number } | undefined;

      if (existing && existing.revision !== item.baseRevision) {
        conflicts.push({ itemId: item.itemId, serverRevision: existing.revision });
        continue;
      }

      const nextRev = existing ? existing.revision + 1 : 1;
      const envJson = JSON.stringify(item.envelope);
      const del = item.deleted ? 1 : 0;

      if (existing) {
        db.prepare(
          'UPDATE vault_items SET envelope_json = ?, revision = ?, deleted = ?, updated_at = ? WHERE user_id = ? AND item_id = ?'
        ).run(envJson, nextRev, del, now, sess.userId, item.itemId);
      } else {
        db.prepare(
          'INSERT INTO vault_items (user_id, item_id, envelope_json, revision, deleted, updated_at) VALUES (?, ?, ?, ?, ?, ?)'
        ).run(sess.userId, item.itemId, envJson, nextRev, del, now);
      }

      accepted.push({ itemId: item.itemId, revision: nextRev, updatedAt: now });
    }

    return reply.send({ accepted, conflicts, serverTime: now });
  });

  // 5. Pull encrypted envelopes since timestamp
  app.post('/api/sync/pull', async (req, reply) => {
    const sess = requireSession(req.headers.authorization);
    if (!sess) return reply.code(401).send({ error: 'Unauthorized' });

    const body = (req.body as { since?: number }) ?? {};
    const since = typeof body.since === 'number' ? body.since : 0;

    const rows = db
      .prepare('SELECT * FROM vault_items WHERE user_id = ? AND updated_at > ? ORDER BY updated_at ASC')
      .all(sess.userId, since) as unknown as VaultItemRow[];

    return reply.send({
      items: rows.map((r) => ({
        itemId: r.item_id,
        envelope: JSON.parse(r.envelope_json),
        revision: r.revision,
        deleted: r.deleted === 1,
        updatedAt: r.updated_at,
      })),
      serverTime: Date.now(),
    });
  });

  app.addHook('onClose', async () => {
    db.close();
  });

  return app;
}
