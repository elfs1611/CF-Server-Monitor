// 后台 MFA（TOTP 强制绑定 + 登录两步验证）。
//
// 设计选择：
// - 待验证票据用「DB 存哈希」而非签名 JWT：随机票据只以 SHA-256 哈希落
//   mfa_pending_tickets，5 分钟过期，验证成功/登出即删，可主动吊销，
//   且不依赖 JWT secret 轮换语义。
// - TOTP secret（pending 与正式）一律 AES-256-GCM 加密落库（cryptoBox，
//   ENCRYPTION_KEY）；未配置/格式错时 enroll 直接报
//   encryptionKeyNotConfigured，绝不明文存。
// - 防重放：mfa_credentials.last_counter 记录已消费的最大 counter，
//   enroll_confirm / verify / unbind / reset / regenerate 共用同一记录。
//   confirm 时把绑定码的 counter 写为 last_counter，因此刚绑定的码不能
//   立刻再用于登录验证；reset 先消费旧 secret 的码、confirm 再以新
//   secret 的码覆盖 last_counter（不同 secret 的 counter 互不影响）。
//   消费用带条件的 UPDATE 原子完成，并发重放只有一个能成功。
// - 错码限流：按来源 IP（HMAC 哈希后存）+ 全局双计数存 D1 跨 isolate，
//   任一计数 5 次失败锁定 5 分钟；成功清零，15 分钟无失败自动衰减清零。

import {
  AUTH_COOKIE_MAX_AGE,
  ENROLL_TOKEN_TTL_SECONDS,
  MFA_PENDING_COOKIE_NAME,
  buildAuthCookie,
  buildClearMfaPendingCookie,
  buildMfaPendingCookie,
  buildUaCookie,
  generateToken,
  getAuthPayload,
  getCookieValue,
  isFullAuthPayload
} from '../middleware/auth.js';
import { decryptSecret, encryptSecret, isEncryptionConfigured } from '../utils/cryptoBox.js';
import { logAudit } from './audit.js';

export const MFA_ACTIONS = new Set([
  'mfa_status',
  'mfa_enroll_start',
  'mfa_enroll_confirm',
  'mfa_verify',
  'mfa_unbind',
  'mfa_reset_start',
  'mfa_recovery_regenerate'
]);

const PENDING_TICKET_TTL_MS = 5 * 60 * 1000;
const PENDING_ENROLLMENT_TTL_MS = 10 * 60 * 1000;
const RATE_LIMIT_MAX_FAILURES = 5;
const RATE_LIMIT_LOCK_MS = 5 * 60 * 1000;
const RATE_LIMIT_DECAY_MS = 15 * 60 * 1000;
const RECOVERY_CODE_COUNT = 8;
const TOTP_PERIOD_SECONDS = 30;
const TOTP_DIGITS = 6;
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

const encoder = new TextEncoder();

// ---------- 基础编码工具 ----------

function toBase64Url(bytes) {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function base32Encode(bytes) {
  let bits = 0;
  let value = 0;
  let output = '';
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  return output;
}

export function base32Decode(text) {
  const normalized = String(text || '').toUpperCase().replace(/[\s=-]/g, '');
  let bits = 0;
  let value = 0;
  const bytes = [];
  for (const char of normalized) {
    const index = BASE32_ALPHABET.indexOf(char);
    if (index === -1) throw new Error('invalidBase32');
    value = (value << 5) | index;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(bytes);
}

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest('SHA-256', encoder.encode(text));
  return [...new Uint8Array(digest)].map(b => b.toString(16).padStart(2, '0')).join('');
}

function constantTimeEquals(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

// ---------- TOTP（RFC 4226 / 6238，SHA1 / 6 位 / 30 秒） ----------

export async function hotpCode(secretBase32, counter) {
  const key = await crypto.subtle.importKey(
    'raw', base32Decode(secretBase32), { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']
  );
  const message = new ArrayBuffer(8);
  const view = new DataView(message);
  view.setUint32(0, Math.floor(counter / 0x100000000));
  view.setUint32(4, counter >>> 0);
  const signature = new Uint8Array(await crypto.subtle.sign('HMAC', key, message));
  const offset = signature[signature.length - 1] & 0x0f;
  const binary = ((signature[offset] & 0x7f) << 24)
    | (signature[offset + 1] << 16)
    | (signature[offset + 2] << 8)
    | signature[offset + 3];
  return String(binary % (10 ** TOTP_DIGITS)).padStart(TOTP_DIGITS, '0');
}

export function totpCounterAt(timestampMs = Date.now()) {
  return Math.floor(timestampMs / 1000 / TOTP_PERIOD_SECONDS);
}

export async function generateTotpCode(secretBase32, timestampMs = Date.now()) {
  return hotpCode(secretBase32, totpCounterAt(timestampMs));
}

// 窗口 ±1；返回命中的 counter（供防重放记录），未命中返回 null。
export async function matchTotpCounter(secretBase32, code, timestampMs = Date.now()) {
  const normalized = String(code || '').replace(/\s/g, '');
  if (!/^\d{6}$/.test(normalized)) return null;
  const current = totpCounterAt(timestampMs);
  let matched = null;
  for (const counter of [current - 1, current, current + 1]) {
    if (counter < 0) continue;
    const expected = await hotpCode(secretBase32, counter);
    if (constantTimeEquals(expected, normalized)) matched = counter;
  }
  return matched;
}

// ---------- D1 表（懒初始化，WeakSet 防重复，与 passkey 模式一致） ----------

const initializedDatabases = new WeakSet();

export async function ensureMfaTables(db) {
  if (initializedDatabases.has(db)) return;
  await db.batch([
    db.prepare(`
      CREATE TABLE IF NOT EXISTS mfa_credentials (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        secret_enc TEXT NOT NULL,
        last_counter INTEGER NOT NULL DEFAULT -1,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
      )
    `),
    db.prepare(`
      CREATE TABLE IF NOT EXISTS mfa_pending_enrollment (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        secret_enc TEXT NOT NULL,
        mode TEXT NOT NULL DEFAULT 'enroll',
        expires_at INTEGER NOT NULL,
        created_at INTEGER NOT NULL
      )
    `),
    db.prepare(`
      CREATE TABLE IF NOT EXISTS mfa_recovery_codes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        code_hash TEXT NOT NULL UNIQUE,
        used_at INTEGER,
        created_at INTEGER NOT NULL
      )
    `),
    db.prepare(`
      CREATE TABLE IF NOT EXISTS mfa_pending_tickets (
        ticket_hash TEXT PRIMARY KEY,
        expires_at INTEGER NOT NULL,
        created_at INTEGER NOT NULL
      )
    `),
    db.prepare(`
      CREATE TABLE IF NOT EXISTS mfa_rate_limits (
        scope TEXT PRIMARY KEY,
        failures INTEGER NOT NULL DEFAULT 0,
        locked_until INTEGER NOT NULL DEFAULT 0,
        updated_at INTEGER NOT NULL
      )
    `)
  ]);
  initializedDatabases.add(db);
}

function isMissingTableError(error) {
  return /no such table/i.test(error?.message || String(error));
}

// 只读查询不建表：表不存在即未绑定（gate/login 路径保持单次 SELECT，
// 不给只读请求加写）。其他 DB 错误向上抛，调用方 fail-closed。
export async function getMfaCredential(db) {
  try {
    return await db.prepare(
      'SELECT id, secret_enc, last_counter, created_at, updated_at FROM mfa_credentials WHERE id = 1'
    ).first();
  } catch (e) {
    if (isMissingTableError(e)) return null;
    throw e;
  }
}

export async function isMfaBound(db) {
  return Boolean(await getMfaCredential(db));
}

// ---------- 响应小工具 ----------

function jsonResponse(data, status = 200, cookies = []) {
  // MFA 响应含 secret/恢复码/token，禁止任何缓存。
  const headers = new Headers({ 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
  for (const cookie of cookies) {
    if (cookie) headers.append('Set-Cookie', cookie);
  }
  return new Response(JSON.stringify(data), { status, headers });
}

function errorResponse(error, status, extra = {}) {
  return jsonResponse({ error, code: status, ...extra }, status);
}

async function fullSessionCookies(request, env, sys) {
  const token = await generateToken(env, sys, { scope: 'full', mfa: true });
  return {
    token,
    cookies: [
      buildAuthCookie(request, token, AUTH_COOKIE_MAX_AGE),
      buildUaCookie(request, sys?.ua),
      buildClearMfaPendingCookie(request)
    ]
  };
}

async function enrollSessionCookies(request, env, sys) {
  const token = await generateToken(env, sys, { scope: 'enroll', mfa: false });
  return {
    token,
    cookies: [
      buildAuthCookie(request, token, ENROLL_TOKEN_TTL_SECONDS),
      buildUaCookie(request, sys?.ua),
      buildClearMfaPendingCookie(request)
    ]
  };
}

// ---------- 错码限流（IP + 全局，D1 存储） ----------

async function rateLimitScopes(request, env) {
  const candidate = (request.headers.get('CF-Connecting-IP') || '').trim();
  let ip = 'unknown';
  if (candidate.length <= 45 && /^[0-9a-fA-F:.]+$/.test(candidate)) {
    if (candidate.includes(':')) {
      try { ip = new URL(`http://[${candidate}]/`).hostname.slice(1, -1); } catch (_) { /* malformed */ }
    } else {
      const parts = candidate.split('.');
      if (parts.length === 4 && parts.every(part => /^\d{1,3}$/.test(part) && Number(part) <= 255)) {
        ip = parts.map(Number).join('.');
      }
    }
  }
  const keyMaterial = String(env.API_SECRET || env.ENCRYPTION_KEY || 'cfsm-mfa-rate-limit');
  const key = await crypto.subtle.importKey(
    'raw', encoder.encode(keyMaterial), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']
  );
  const digest = await crypto.subtle.sign('HMAC', key, encoder.encode(`mfa-rate:${ip}`));
  return [`ip:${toBase64Url(new Uint8Array(digest))}`, 'global'];
}

// 返回锁定的剩余秒数（0 = 未锁定）。
async function rateLimitRetryAfter(db, scopes) {
  const now = Date.now();
  let retryAfter = 0;
  for (const scope of scopes) {
    const row = await db.prepare(
      'SELECT locked_until FROM mfa_rate_limits WHERE scope = ?'
    ).bind(scope).first();
    if (row && row.locked_until > now) {
      retryAfter = Math.max(retryAfter, Math.ceil((row.locked_until - now) / 1000));
    }
  }
  return retryAfter;
}

async function recordRateFailure(db, scopes) {
  const now = Date.now();
  for (const scope of scopes) {
    const row = await db.prepare(
      'SELECT failures, locked_until, updated_at FROM mfa_rate_limits WHERE scope = ?'
    ).bind(scope).first();
    // 锁定已过期或长时间无失败：计数重新开始。
    const decayed = !row || now - row.updated_at > RATE_LIMIT_DECAY_MS;
    const failures = (decayed ? 0 : row.failures) + 1;
    const locked = failures >= RATE_LIMIT_MAX_FAILURES;
    await db.prepare(`
      INSERT INTO mfa_rate_limits (scope, failures, locked_until, updated_at)
      VALUES (?, ?, ?, ?)
      ON CONFLICT(scope) DO UPDATE SET
        failures = excluded.failures,
        locked_until = excluded.locked_until,
        updated_at = excluded.updated_at
    `).bind(scope, locked ? 0 : failures, locked ? now + RATE_LIMIT_LOCK_MS : 0, now).run();
  }
}

async function clearRateFailures(db, scopes) {
  for (const scope of scopes) {
    await db.prepare('DELETE FROM mfa_rate_limits WHERE scope = ?').bind(scope).run();
  }
}

// 校验类 action 的统一前置：限流检查。返回 Response 表示已被锁定。
async function checkRateLimit(db, scopes) {
  const retryAfter = await rateLimitRetryAfter(db, scopes);
  if (retryAfter > 0) {
    return errorResponse('mfaRateLimited', 429, { retry_after: retryAfter });
  }
  return null;
}

// ---------- 当前码校验（含防重放消费） ----------

// 用正式绑定的 secret 校验 TOTP 码；成功时原子消费 counter。
// 返回 'ok' | 'invalid' | 'replay'。
async function verifyCurrentTotp(env, credential, code) {
  let secret;
  try {
    secret = await decryptSecret(env, credential.secret_enc);
  } catch (_) {
    return 'invalid';
  }
  const counter = await matchTotpCounter(secret, code);
  if (counter === null) return 'invalid';
  const consumed = await env.DB.prepare(
    'UPDATE mfa_credentials SET last_counter = ?, updated_at = ? WHERE id = 1 AND last_counter < ?'
  ).bind(counter, Date.now(), counter).run();
  return consumed.meta?.changes ? 'ok' : 'replay';
}

// ---------- 恢复码 ----------

function generateRecoveryCodes() {
  const codes = [];
  for (let i = 0; i < RECOVERY_CODE_COUNT; i += 1) {
    const chars = [...crypto.getRandomValues(new Uint8Array(12))]
      .map(byte => BASE32_ALPHABET[byte & 31])
      .join('');
    codes.push(`${chars.slice(0, 4)}-${chars.slice(4, 8)}-${chars.slice(8, 12)}`);
  }
  return codes;
}

function normalizeRecoveryCode(code) {
  return String(code || '').toUpperCase().replace(/[^A-Z2-7]/g, '');
}

async function replaceRecoveryCodes(db, codes) {
  const now = Date.now();
  const statements = [db.prepare('DELETE FROM mfa_recovery_codes')];
  for (const code of codes) {
    statements.push(
      db.prepare('INSERT INTO mfa_recovery_codes (code_hash, used_at, created_at) VALUES (?, NULL, ?)')
        .bind(await sha256Hex(normalizeRecoveryCode(code)), now)
    );
  }
  await db.batch(statements);
}

// ---------- 登录分流（密码 / Passkey 共用） ----------

// 第一步凭据验证成功后调用：已绑定 -> 只发 pending 票据 cookie；
// 未绑定 -> 发 enroll scope 受限会话，强制先绑定。
export async function buildMfaLoginResponse({ request, env, sys }) {
  const credential = await getMfaCredential(env.DB);
  if (credential) {
    await ensureMfaTables(env.DB);
    const ticket = toBase64Url(crypto.getRandomValues(new Uint8Array(32)));
    const now = Date.now();
    await env.DB.batch([
      env.DB.prepare('DELETE FROM mfa_pending_tickets WHERE expires_at < ?').bind(now),
      env.DB.prepare(
        'INSERT INTO mfa_pending_tickets (ticket_hash, expires_at, created_at) VALUES (?, ?, ?)'
      ).bind(await sha256Hex(ticket), now + PENDING_TICKET_TTL_MS, now)
    ]);
    return jsonResponse(
      { success: true, mfa_required: true, message: 'loginSuccessful' },
      200,
      [buildMfaPendingCookie(request, ticket)]
    );
  }
  const { token, cookies } = await enrollSessionCookies(request, env, sys);
  return jsonResponse(
    { success: true, mfa_enrollment_required: true, token, message: 'loginSuccessful' },
    200,
    cookies
  );
}

// 登出时吊销 pending 票据（best-effort，表不存在/无 cookie 直接跳过）。
export async function revokeMfaPendingTicket(request, env) {
  const ticket = getCookieValue(request, MFA_PENDING_COOKIE_NAME);
  if (!ticket || !env?.DB) return;
  try {
    await env.DB.prepare('DELETE FROM mfa_pending_tickets WHERE ticket_hash = ?')
      .bind(await sha256Hex(ticket)).run();
  } catch (_) { /* 表未建或 DB 不可用时登出仍应成功 */ }
}

// ---------- Gate（供 admin dispatch 与终端路由复用） ----------

// 严格完整会话 gate：绑定存在 + scope='full' + mfa=true 才放行。
// 返回 { ok: true, payload } 或 { ok: false, error }，error 为
// 'unauthorized' | 'mfaEnrollmentRequired' | 'mfaVerificationRequired'。
export async function requireMfaGate(request, env, sys) {
  const payload = await getAuthPayload(request, env, sys);
  if (!payload) return { ok: false, error: 'unauthorized' };
  if (payload.scope === 'enroll') return { ok: false, error: 'mfaEnrollmentRequired' };
  let bound;
  try {
    bound = await isMfaBound(env.DB);
  } catch (_) {
    return { ok: false, error: 'mfaVerificationRequired' }; // DB 异常 fail-closed
  }
  if (!bound) return { ok: false, error: 'mfaEnrollmentRequired' };
  if (!isFullAuthPayload(payload)) return { ok: false, error: 'mfaVerificationRequired' };
  return { ok: true, payload };
}

// admin dispatch 的非 MFA action gate；返回 Response 表示拦截，null 表示放行。
export async function checkAdminMfaGate(request, env, sys, payload) {
  if (payload.scope === 'enroll') {
    return errorResponse('mfaEnrollmentRequired', 403);
  }
  let bound;
  try {
    bound = await isMfaBound(env.DB);
  } catch (e) {
    console.error('MFA gate DB check failed:', e);
    return errorResponse('mfaVerificationRequired', 403);
  }
  if (!bound) return errorResponse('mfaEnrollmentRequired', 403);
  if (!isFullAuthPayload(payload)) return errorResponse('mfaVerificationRequired', 403);
  return null;
}

// ---------- MFA actions ----------

function adminUsername(env, sys) {
  return sys?.username || env.API_USER_NAME || 'admin';
}

async function handleMfaStatus({ env, payload }) {
  if (payload.scope !== 'enroll' && payload.scope !== 'full') {
    return errorResponse('mfaVerificationRequired', 403);
  }
  const credential = await getMfaCredential(env.DB);
  let recoveryRemaining = 0;
  if (credential) {
    try {
      const row = await env.DB.prepare(
        'SELECT COUNT(*) AS total FROM mfa_recovery_codes WHERE used_at IS NULL'
      ).first();
      recoveryRemaining = Number(row?.total || 0);
    } catch (e) {
      if (!isMissingTableError(e)) throw e;
    }
  }
  return jsonResponse({
    success: true,
    bound: Boolean(credential),
    enrollment_required: !credential,
    encryption_configured: isEncryptionConfigured(env),
    recovery_remaining: recoveryRemaining
  });
}

async function startEnrollment({ request, env, sys, mode }) {
  if (!isEncryptionConfigured(env)) {
    return errorResponse('encryptionKeyNotConfigured', 400);
  }
  await ensureMfaTables(env.DB);
  const secret = base32Encode(crypto.getRandomValues(new Uint8Array(20)));
  let secretEnc;
  try {
    secretEnc = await encryptSecret(env, secret);
  } catch (_) {
    return errorResponse('encryptionKeyNotConfigured', 400);
  }
  const now = Date.now();
  const expiresAt = now + PENDING_ENROLLMENT_TTL_MS;
  await env.DB.prepare(`
    INSERT INTO mfa_pending_enrollment (id, secret_enc, mode, expires_at, created_at)
    VALUES (1, ?, ?, ?, ?)
    ON CONFLICT(id) DO UPDATE SET
      secret_enc = excluded.secret_enc,
      mode = excluded.mode,
      expires_at = excluded.expires_at,
      created_at = excluded.created_at
  `).bind(secretEnc, mode, expiresAt, now).run();

  const issuer = String(sys?.site_title || '').trim() || 'CF-Server-Monitor';
  const account = adminUsername(env, sys);
  const otpauthUrl = 'otpauth://totp/'
    + `${encodeURIComponent(issuer)}:${encodeURIComponent(account)}`
    + `?secret=${secret}&issuer=${encodeURIComponent(issuer)}`
    + `&algorithm=SHA1&digits=${TOTP_DIGITS}&period=${TOTP_PERIOD_SECONDS}`;
  return jsonResponse({
    success: true,
    secret,
    otpauth_url: otpauthUrl,
    expires_at: expiresAt
  });
}

// full 会话带当前码重置：先验当前码（消费 counter + 限流），再走 enroll 流程。
async function startReset({ request, env, sys, data, credential }) {
  if (!isEncryptionConfigured(env)) {
    return errorResponse('encryptionKeyNotConfigured', 400);
  }
  await ensureMfaTables(env.DB);
  const scopes = await rateLimitScopes(request, env);
  const limited = await checkRateLimit(env.DB, scopes);
  if (limited) return limited;
  const result = await verifyCurrentTotp(env, credential, data.code);
  if (result !== 'ok') {
    await recordRateFailure(env.DB, scopes);
    await logAudit(env.DB, 'mfa_verify_fail', { action: 'mfa_reset_start', reason: result });
    return errorResponse('mfaCodeInvalid', 400);
  }
  await clearRateFailures(env.DB, scopes);
  return startEnrollment({ request, env, sys, mode: 'reset' });
}

async function handleMfaEnrollStart({ request, env, sys, data, payload }) {
  const credential = await getMfaCredential(env.DB);
  if (payload.scope === 'enroll') {
    // 已绑定时 enroll 会话不能重新绑定（防绕过），须重新登录走 verify/reset。
    if (credential) return errorResponse('mfaVerificationRequired', 403);
    return startEnrollment({ request, env, sys, mode: 'enroll' });
  }
  if (payload.scope === 'full') {
    if (!credential) return startEnrollment({ request, env, sys, mode: 'enroll' });
    if (!isFullAuthPayload(payload)) return errorResponse('mfaVerificationRequired', 403);
    return startReset({ request, env, sys, data, credential });
  }
  return errorResponse('mfaVerificationRequired', 403);
}

async function handleMfaEnrollConfirm({ request, env, sys, data, payload }) {
  if (payload.scope !== 'enroll' && payload.scope !== 'full') {
    return errorResponse('mfaVerificationRequired', 403);
  }
  await ensureMfaTables(env.DB);
  const scopes = await rateLimitScopes(request, env);
  const limited = await checkRateLimit(env.DB, scopes);
  if (limited) return limited;

  const pending = await env.DB.prepare(
    'SELECT secret_enc, mode, expires_at FROM mfa_pending_enrollment WHERE id = 1'
  ).first();
  if (!pending || pending.expires_at < Date.now()) {
    return errorResponse('mfaEnrollmentExpired', 400);
  }
  const credential = await getMfaCredential(env.DB);
  if (credential && pending.mode !== 'reset') {
    return errorResponse('mfaVerificationRequired', 403);
  }
  if (credential && pending.mode === 'reset' && !isFullAuthPayload(payload)) {
    return errorResponse('mfaVerificationRequired', 403);
  }
  if (!isEncryptionConfigured(env)) {
    return errorResponse('encryptionKeyNotConfigured', 400);
  }

  let secret;
  try {
    secret = await decryptSecret(env, pending.secret_enc);
  } catch (_) {
    return errorResponse('encryptionKeyNotConfigured', 400);
  }
  const counter = await matchTotpCounter(secret, data.code);
  if (counter === null) {
    await recordRateFailure(env.DB, scopes);
    await logAudit(env.DB, 'mfa_verify_fail', { action: 'mfa_enroll_confirm' });
    return errorResponse('mfaCodeInvalid', 400);
  }

  const now = Date.now();
  const recoveryCodes = generateRecoveryCodes();
  // 正式绑定 + 清 pending + 旧恢复码失效 + 吊销全部待验证票据，一批完成。
  // last_counter 写入绑定码 counter，防该码立刻被重放登录。
  await env.DB.batch([
    env.DB.prepare(`
      INSERT INTO mfa_credentials (id, secret_enc, last_counter, created_at, updated_at)
      VALUES (1, ?, ?, ?, ?)
      ON CONFLICT(id) DO UPDATE SET
        secret_enc = excluded.secret_enc,
        last_counter = excluded.last_counter,
        updated_at = excluded.updated_at
    `).bind(pending.secret_enc, counter, credential?.created_at || now, now),
    env.DB.prepare('DELETE FROM mfa_pending_enrollment WHERE id = 1'),
    env.DB.prepare('DELETE FROM mfa_pending_tickets')
  ]);
  await replaceRecoveryCodes(env.DB, recoveryCodes);
  await clearRateFailures(env.DB, scopes);
  await logAudit(env.DB, pending.mode === 'reset' ? 'mfa_reset' : 'mfa_enroll', {});
  const { token, cookies } = await fullSessionCookies(request, env, sys);
  return jsonResponse({ success: true, token, recovery_codes: recoveryCodes }, 200, cookies);
}

async function handleMfaVerify({ request, env, sys, data }) {
  const ticket = getCookieValue(request, MFA_PENDING_COOKIE_NAME);
  if (!ticket) return errorResponse('mfaVerificationRequired', 403);
  await ensureMfaTables(env.DB);
  const ticketHash = await sha256Hex(ticket);
  const pending = await env.DB.prepare(
    'SELECT ticket_hash, expires_at FROM mfa_pending_tickets WHERE ticket_hash = ?'
  ).bind(ticketHash).first();
  if (!pending || pending.expires_at < Date.now()) {
    if (pending) {
      await env.DB.prepare('DELETE FROM mfa_pending_tickets WHERE ticket_hash = ?')
        .bind(ticketHash).run();
    }
    return errorResponse('mfaVerificationRequired', 403);
  }
  const credential = await getMfaCredential(env.DB);
  if (!credential) return errorResponse('mfaEnrollmentRequired', 403);

  const scopes = await rateLimitScopes(request, env);
  const limited = await checkRateLimit(env.DB, scopes);
  if (limited) return limited;

  const code = String(data.code || '').trim();
  let verified = false;
  let usedRecovery = false;
  if (/^\d{6}$/.test(code.replace(/\s/g, ''))) {
    verified = (await verifyCurrentTotp(env, credential, code)) === 'ok';
  } else {
    const normalized = normalizeRecoveryCode(code);
    if (normalized.length === 12) {
      const consumed = await env.DB.prepare(
        'UPDATE mfa_recovery_codes SET used_at = ? WHERE code_hash = ? AND used_at IS NULL'
      ).bind(Date.now(), await sha256Hex(normalized)).run();
      verified = Boolean(consumed.meta?.changes);
      usedRecovery = verified;
    }
  }

  if (!verified) {
    await recordRateFailure(env.DB, scopes);
    await logAudit(env.DB, 'mfa_verify_fail', { action: 'mfa_verify' });
    return errorResponse('mfaCodeInvalid', 400);
  }

  await env.DB.prepare('DELETE FROM mfa_pending_tickets WHERE ticket_hash = ?')
    .bind(ticketHash).run();
  await clearRateFailures(env.DB, scopes);
  await logAudit(env.DB, 'mfa_verify_success', { method: usedRecovery ? 'recovery' : 'totp' });
  if (usedRecovery) await logAudit(env.DB, 'mfa_recovery_used', {});
  const { token, cookies } = await fullSessionCookies(request, env, sys);
  return jsonResponse({ success: true, token }, 200, cookies);
}

// unbind / recovery_regenerate 共用：full 会话 + 当前 TOTP 码。
async function verifyFullSessionCode({ request, env, data, payload, action }) {
  if (!isFullAuthPayload(payload)) {
    return { response: errorResponse('mfaVerificationRequired', 403) };
  }
  await ensureMfaTables(env.DB);
  const credential = await getMfaCredential(env.DB);
  if (!credential) return { response: errorResponse('mfaEnrollmentRequired', 403) };
  const scopes = await rateLimitScopes(request, env);
  const limited = await checkRateLimit(env.DB, scopes);
  if (limited) return { response: limited };
  const result = await verifyCurrentTotp(env, credential, data.code);
  if (result !== 'ok') {
    await recordRateFailure(env.DB, scopes);
    await logAudit(env.DB, 'mfa_verify_fail', { action, reason: result });
    return { response: errorResponse('mfaCodeInvalid', 400) };
  }
  await clearRateFailures(env.DB, scopes);
  return { credential };
}

async function handleMfaUnbind(context) {
  const { request, env, sys } = context;
  const { response } = await verifyFullSessionCode({ ...context, action: 'mfa_unbind' });
  if (response) return response;
  await env.DB.batch([
    env.DB.prepare('DELETE FROM mfa_credentials WHERE id = 1'),
    env.DB.prepare('DELETE FROM mfa_recovery_codes'),
    env.DB.prepare('DELETE FROM mfa_pending_enrollment'),
    env.DB.prepare('DELETE FROM mfa_pending_tickets')
  ]);
  await logAudit(env.DB, 'mfa_unbind', {});
  const { token, cookies } = await enrollSessionCookies(request, env, sys);
  return jsonResponse(
    { success: true, token, mfa_enrollment_required: true },
    200,
    cookies
  );
}

async function handleMfaResetStart(context) {
  const { request, env, sys, data, payload } = context;
  if (!isFullAuthPayload(payload)) {
    return errorResponse('mfaVerificationRequired', 403);
  }
  const credential = await getMfaCredential(env.DB);
  if (!credential) return errorResponse('mfaEnrollmentRequired', 403);
  return startReset({ request, env, sys, data, credential });
}

async function handleMfaRecoveryRegenerate(context) {
  const { env } = context;
  const { response } = await verifyFullSessionCode({
    ...context,
    action: 'mfa_recovery_regenerate'
  });
  if (response) return response;
  const recoveryCodes = generateRecoveryCodes();
  await replaceRecoveryCodes(env.DB, recoveryCodes);
  await logAudit(env.DB, 'mfa_recovery_regenerate', {});
  return jsonResponse({ success: true, recovery_codes: recoveryCodes });
}

// payload 由 admin dispatch 预先验签传入（mfa_verify 为 public，payload 可为 null）。
export async function handleMfaAction(context) {
  const { data, payload } = context;
  switch (data.action) {
    case 'mfa_status': return handleMfaStatus(context);
    case 'mfa_enroll_start': return handleMfaEnrollStart(context);
    case 'mfa_enroll_confirm': return handleMfaEnrollConfirm(context);
    case 'mfa_verify': return handleMfaVerify(context);
    case 'mfa_unbind': return handleMfaUnbind(context);
    case 'mfa_reset_start': return handleMfaResetStart(context);
    case 'mfa_recovery_regenerate': return handleMfaRecoveryRegenerate(context);
    default: return errorResponse('unknownAction', 400);
  }
}
