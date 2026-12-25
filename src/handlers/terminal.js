// Remote SSH terminal backend: per-server SSH config storage (admin
// actions) and the WebSocket entry point that forwards to the SshSession
// Durable Object (src/durable/SshSession.js).
//
// Integration points owned by other changes:
//  - admin dispatch: route ssh_config_get / ssh_config_save /
//    ssh_config_delete to handleTerminalAction({ request, env, sys, data })
//    after the normal admin auth check (consider also applying the MFA
//    gate there: these actions write stored SSH credentials).
//  - src/index.js: GET /api/terminal/ws -> handleTerminalWebSocket.
//  - MFA: the WebSocket entry requires a full+MFA session via
//    requireMfaGate from src/services/mfa.js.

import { requireMfaGate } from '../services/mfa.js';
import { encryptSecret, hasEncryptionKey, EncryptionKeyError } from '../utils/cryptoBox.js';
import { createSuccessResponse, createBadRequestResponse } from '../utils/errors.js';

export const TERMINAL_GLOBAL_LIMIT = 8;
export const TERMINAL_PER_SERVER_LIMIT = 2;
// A terminal_sessions row counts against the limits only while its DO
// heartbeats last_seen_at (every 30s); rows older than this are stale
// leftovers from a dead DO and are pruned on the next claim.
export const TERMINAL_SESSION_STALE_MS = 120_000;

const HOST_RE = /^(?=.{1,253}$)(?:[a-z\d_](?:[a-z\d_-]{0,61}[a-z\d_])?\.)*[a-z\d_](?:[a-z\d_-]{0,61}[a-z\d_])?$/i;
const IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;

export function normalizeAuthMethod(value) {
  if (value === 'password') return 'password';
  if (value === 'privatekey' || value === 'publickey' || value === 'private_key') return 'privatekey';
  return null;
}

export function isValidSshHost(host) {
  if (typeof host !== 'string') return false;
  const bare = host.trim().replace(/^\[|\]$/g, '');
  if (!bare || bare.length > 253 || /[\s/@]/.test(bare)) return false;
  if (bare.includes(':')) {
    try {
      return new URL(`http://[${bare}]`).hostname.length > 2;
    } catch {
      return false;
    }
  }
  if (/^[\d.]+$/.test(bare)) {
    if (!IPV4_RE.test(bare)) return false;
    return bare.split('.').every((part) => Number(part) <= 255 && (part === '0' || !part.startsWith('0')));
  }
  return HOST_RE.test(bare);
}

export function validateSshConfigInput(data = {}) {
  const serverId = typeof data.server_id === 'string' ? data.server_id.trim() : '';
  if (!serverId || serverId.length > 128) return { error: 'server_id is required' };
  const host = typeof data.host === 'string' ? data.host.trim().replace(/^\[|\]$/g, '') : '';
  if (!isValidSshHost(host)) return { error: 'Invalid SSH host' };
  const port = Number(data.port ?? 22);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return { error: 'Invalid SSH port' };
  if (port === 25) return { error: 'Cloudflare Workers cannot connect to outbound TCP port 25' };
  const username = typeof data.username === 'string' ? data.username.trim() : '';
  if (!username || username.length > 128 || /[\s\0-\x1f\x7f]/.test(username)) {
    return { error: 'Invalid SSH username' };
  }
  const authMethod = normalizeAuthMethod(data.auth_method);
  if (!authMethod) return { error: 'Invalid SSH auth_method (expected "password" or "privatekey")' };
  const password = typeof data.password === 'string' ? data.password : '';
  const privateKey = typeof data.private_key === 'string' ? data.private_key : '';
  if (password.length > 4096) return { error: 'SSH password is too long' };
  if (privateKey.length > 128 * 1024) return { error: 'SSH private key is too long' };
  if (privateKey && !privateKey.includes('PRIVATE KEY-----')) {
    return { error: 'SSH private key must be a PEM/OpenSSH private key' };
  }
  return { value: { serverId, host, port, username, authMethod, password, privateKey } };
}

export async function ensureTerminalTables(db) {
  await db.batch([
    db.prepare(`CREATE TABLE IF NOT EXISTS ssh_configs (
      server_id TEXT PRIMARY KEY,
      host TEXT NOT NULL,
      port INTEGER NOT NULL DEFAULT 22,
      username TEXT NOT NULL,
      auth_method TEXT NOT NULL DEFAULT 'password',
      password_enc TEXT,
      private_key_enc TEXT,
      host_fingerprint TEXT,
      created_at INTEGER NOT NULL DEFAULT 0,
      updated_at INTEGER NOT NULL DEFAULT 0
    )`),
    db.prepare(`CREATE TABLE IF NOT EXISTS terminal_sessions (
      id TEXT PRIMARY KEY,
      server_id TEXT NOT NULL,
      started_at INTEGER NOT NULL,
      last_seen_at INTEGER NOT NULL
    )`),
    db.prepare(`CREATE INDEX IF NOT EXISTS idx_terminal_sessions_server
      ON terminal_sessions (server_id, last_seen_at)`),
  ]);
}

export async function getSshConfigRow(db, serverId) {
  await ensureTerminalTables(db);
  return db.prepare('SELECT * FROM ssh_configs WHERE server_id = ?').bind(serverId).first();
}

function publicConfig(row) {
  if (!row) return null;
  // Never return plaintext or ciphertext credentials to the browser.
  return {
    server_id: row.server_id,
    host: row.host,
    port: row.port,
    username: row.username,
    auth_method: normalizeAuthMethod(row.auth_method) || 'password',
    has_password: Boolean(row.password_enc),
    has_private_key: Boolean(row.private_key_enc),
    host_fingerprint: row.host_fingerprint || null,
  };
}

async function serverExists(db, serverId) {
  const row = await db.prepare('SELECT id FROM servers WHERE id = ?').bind(serverId).first();
  return Boolean(row);
}

function jsonError(message, status = 400) {
  return new Response(JSON.stringify({ success: false, error: message, code: status }), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

// Admin actions: ssh_config_get / ssh_config_save / ssh_config_delete.
// The caller (admin dispatch) is responsible for admin authentication.
export async function handleTerminalAction({ env, data }) {
  const db = env.DB;
  try {
    if (data.action === 'ssh_config_get') {
      const serverId = typeof data.server_id === 'string' ? data.server_id.trim() : '';
      if (!serverId) return createBadRequestResponse('server_id is required');
      const row = await getSshConfigRow(db, serverId);
      return createSuccessResponse({ success: true, config: publicConfig(row) });
    }

    if (data.action === 'ssh_config_delete') {
      const serverId = typeof data.server_id === 'string' ? data.server_id.trim() : '';
      if (!serverId) return createBadRequestResponse('server_id is required');
      await ensureTerminalTables(db);
      await db.prepare('DELETE FROM ssh_configs WHERE server_id = ?').bind(serverId).run();
      return createSuccessResponse({ success: true });
    }

    if (data.action === 'ssh_config_save') {
      const { value, error } = validateSshConfigInput(data);
      if (error) return createBadRequestResponse(error);
      if (!hasEncryptionKey(env)) {
        return jsonError(
          'ENCRYPTION_KEY is not configured; set it as a Worker secret (e.g. `openssl rand -base64 32`) before storing SSH credentials',
          503,
        );
      }
      if (!await serverExists(db, value.serverId)) {
        return createBadRequestResponse('Server not found');
      }
      await ensureTerminalTables(db);
      const existing = await db.prepare('SELECT * FROM ssh_configs WHERE server_id = ?')
        .bind(value.serverId).first();

      // Empty credential fields mean "keep the stored one".
      let passwordEnc = existing?.password_enc || null;
      let privateKeyEnc = existing?.private_key_enc || null;
      if (value.password) {
        passwordEnc = await encryptSecret(env, value.password, `ssh_config:${value.serverId}:password`);
      }
      if (value.privateKey) {
        privateKeyEnc = await encryptSecret(env, value.privateKey, `ssh_config:${value.serverId}:private_key`);
      }
      if (value.authMethod === 'password' && !passwordEnc) {
        return createBadRequestResponse('SSH password is required');
      }
      if (value.authMethod === 'privatekey' && !privateKeyEnc) {
        return createBadRequestResponse('SSH private key is required');
      }

      // A different host/port is a different machine: forget the pinned
      // fingerprint so the next connect asks for confirmation again.
      const targetChanged = !existing || existing.host !== value.host || Number(existing.port) !== value.port;
      const fingerprint = targetChanged ? null : (existing.host_fingerprint || null);
      const now = Date.now();
      await db.prepare(`INSERT INTO ssh_configs
          (server_id, host, port, username, auth_method, password_enc, private_key_enc, host_fingerprint, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(server_id) DO UPDATE SET
          host = excluded.host, port = excluded.port, username = excluded.username,
          auth_method = excluded.auth_method, password_enc = excluded.password_enc,
          private_key_enc = excluded.private_key_enc, host_fingerprint = excluded.host_fingerprint,
          updated_at = excluded.updated_at`)
        .bind(
          value.serverId, value.host, value.port, value.username, value.authMethod,
          passwordEnc, privateKeyEnc, fingerprint,
          existing?.created_at || now, now,
        )
        .run();
      const row = await getSshConfigRow(db, value.serverId);
      return createSuccessResponse({ success: true, config: publicConfig(row) });
    }

    return createBadRequestResponse('Unknown terminal action');
  } catch (error) {
    if (error instanceof EncryptionKeyError) return jsonError(error.message, 503);
    console.error('[terminal] action failed:', error);
    return jsonError(error?.message || 'Terminal config operation failed', 500);
  }
}

// Conditional insert enforcing the concurrency limits atomically in one
// statement: global <= TERMINAL_GLOBAL_LIMIT, per-server <=
// TERMINAL_PER_SERVER_LIMIT, counting only rows with a fresh heartbeat.
// Returns true when the slot was claimed.
export async function claimTerminalSession(db, { id, serverId, now = Date.now() }) {
  await ensureTerminalTables(db);
  const freshAfter = now - TERMINAL_SESSION_STALE_MS;
  await db.prepare('DELETE FROM terminal_sessions WHERE last_seen_at <= ?').bind(freshAfter).run();
  const result = await db.prepare(`INSERT INTO terminal_sessions (id, server_id, started_at, last_seen_at)
    SELECT ?, ?, ?, ?
    WHERE (SELECT COUNT(*) FROM terminal_sessions WHERE last_seen_at > ?) < ?
      AND (SELECT COUNT(*) FROM terminal_sessions WHERE server_id = ? AND last_seen_at > ?) < ?`)
    .bind(id, serverId, now, now, freshAfter, TERMINAL_GLOBAL_LIMIT, serverId, freshAfter, TERMINAL_PER_SERVER_LIMIT)
    .run();
  return Number(result?.meta?.changes || 0) > 0;
}

export async function releaseTerminalSession(db, id) {
  try {
    await db.prepare('DELETE FROM terminal_sessions WHERE id = ?').bind(id).run();
  } catch { /* best effort; stale rows are pruned on the next claim */ }
}

function isSameOrigin(request, url) {
  const origin = request.headers.get('Origin');
  if (!origin) return false;
  try {
    return new URL(origin).host === url.host;
  } catch {
    return false;
  }
}

// GET /api/terminal/ws?server_id=...
export async function handleTerminalWebSocket(request, env, sys) {
  if (request.headers.get('Upgrade')?.toLowerCase() !== 'websocket') {
    return jsonError('Expected WebSocket upgrade', 426);
  }
  const url = new URL(request.url);
  if (!isSameOrigin(request, url)) {
    return jsonError('Cross-origin terminal connections are not allowed', 403);
  }
  const gate = await requireMfaGate(request, env, sys);
  if (!gate?.ok) {
    const error = gate?.error || 'unauthorized';
    return jsonError(error, error === 'unauthorized' ? 401 : 403);
  }

  const serverId = url.searchParams.get('server_id') || '';
  if (!serverId || serverId.length > 128) return jsonError('server_id is required', 400);
  if (!hasEncryptionKey(env)) {
    return jsonError('ENCRYPTION_KEY is not configured; terminal is unavailable', 503);
  }
  if (!env.SSH_SESSION) return jsonError('SSH_SESSION Durable Object is not bound', 503);

  const config = await getSshConfigRow(env.DB, serverId);
  if (!config) return jsonError('SSH is not configured for this server', 404);
  if (Number(config.port) === 25) {
    return jsonError('Cloudflare Workers cannot connect to outbound TCP port 25', 400);
  }

  const sessionId = crypto.randomUUID();
  const claimed = await claimTerminalSession(env.DB, { id: sessionId, serverId });
  if (!claimed) {
    return jsonError(
      `Too many concurrent terminal sessions (global limit ${TERMINAL_GLOBAL_LIMIT}, per-server limit ${TERMINAL_PER_SERVER_LIMIT})`,
      429,
    );
  }

  try {
    const stub = env.SSH_SESSION.get(env.SSH_SESSION.idFromName(sessionId));
    const headers = new Headers(request.headers);
    headers.set('X-Terminal-Server-Id', serverId);
    headers.set('X-Terminal-Session-Id', sessionId);
    const response = await stub.fetch(new Request(request.url, { method: 'GET', headers }));
    if (response.status !== 101) await releaseTerminalSession(env.DB, sessionId);
    return response;
  } catch (error) {
    await releaseTerminalSession(env.DB, sessionId);
    console.error('[terminal] DO forward failed:', error);
    return jsonError('Failed to start terminal session', 502);
  }
}
