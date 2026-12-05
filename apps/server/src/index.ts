import { buildServer } from './app.js';

const PORT = Number(process.env.PORT ?? 8787);
const HOST = process.env.HOST ?? '127.0.0.1';

const app = await buildServer({
  dbPath: process.env.AEGIS_DB_PATH ?? './data/aegis-vault.sqlite',
});

await app.listen({ port: PORT, host: HOST });
console.log(`[AegisVault Sync Server] Zero-knowledge relay listening on http://${HOST}:${PORT}`);
