const ALGORITHM = { name: 'HMAC', hash: 'SHA-256' };
import { verifyPasswordHash } from '../utils/common.js';
import { isValidJwtSecret } from '../utils/settings.js';

export const AUTH_COOKIE_NAME = 'cfsm_auth';
// MFA 待验证票据 cookie：密码/Passkey 第一步通过后下发，票据哈希存 D1，5 分钟有效。
export const MFA_PENDING_COOKIE_NAME = 'cfsm_mfa_pending';
export const MFA_PENDING_MAX_AGE = 300;
// enroll scope 受限会话（未绑定 MFA 时下发）的有效期，足够完成绑定流程。
export const ENROLL_TOKEN_TTL_SECONDS = 1800;
// 与登录态同步出现的标记 cookie，供 Cloudflare 安全规则放行已登录用户使用。
// 注意：它是全员共享的静态值，只能当作降噪标记，不能当作访问凭证。
export const UA_COOKIE_NAME = 'cfsm_ua';
export const AUTH_COOKIE_MAX_AGE = 604800;
const TOKEN_QUERY_KEYS = ['token', 'auth_token', 'ws_token'];

async function generateKeyFromSecret(secret) {
  const encoder = new TextEncoder();
  const keyData = encoder.encode(secret);
  return await crypto.subtle.importKey('raw', keyData, ALGORITHM, false, ['sign', 'verify']);
}

function base64UrlEncodeBytes(bytes) {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function base64UrlEncodeText(text) {
  return base64UrlEncodeBytes(new TextEncoder().encode(text));
}

// 兼容旧 token 的标准 base64（无 padding、可能含 +/）与新 token 的 base64url。
function base64UrlDecodeBytes(value) {
  const normalized = String(value).replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized + '='.repeat((4 - normalized.length % 4) % 4);
  return Uint8Array.from(atob(padded), c => c.charCodeAt(0));
}

async function signJwt(payload, secret) {
  const header = { alg: 'HS256', typ: 'JWT' };
  const encodedHeader = base64UrlEncodeText(JSON.stringify(header));
  const encodedPayload = base64UrlEncodeText(JSON.stringify(payload));

  const data = `${encodedHeader}.${encodedPayload}`;
  const key = await generateKeyFromSecret(secret);

  const encoder = new TextEncoder();
  const dataBytes = encoder.encode(data);
  const signature = await crypto.subtle.sign(ALGORITHM, key, dataBytes);

  const encodedSignature = base64UrlEncodeBytes(new Uint8Array(signature));

  return `${encodedHeader}.${encodedPayload}.${encodedSignature}`;
}

async function verifyJwt(token, secret) {
  try {
    const parts = token.split('.');
    if (parts.length !== 3) {
      return null;
    }
    
    const [encodedHeader, encodedPayload, encodedSignature] = parts;
    
    const key = await generateKeyFromSecret(secret);
    
    const data = `${encodedHeader}.${encodedPayload}`;
    const encoder = new TextEncoder();
    const dataBytes = encoder.encode(data);
    
    const signatureBytes = base64UrlDecodeBytes(encodedSignature);

    const isValid = await crypto.subtle.verify(ALGORITHM, key, signatureBytes, dataBytes);
    
    if (!isValid) {
      return null;
    }
    
    const payload = JSON.parse(new TextDecoder().decode(base64UrlDecodeBytes(encodedPayload)));
    
    if (payload.exp && Date.now() > payload.exp * 1000) {
      return null;
    }
    
    return payload;
  } catch (e) {
    console.error('JWT verification error:', e);
    return null;
  }
}

function getJwtSecret(env, sys) {
  if (isValidJwtSecret(sys?.jwt_secret)) {
    return sys.jwt_secret;
  }

  const fallback = env.API_SECRET || 'default_jwt_secret_for_server_monitor';
  return fallback.padEnd(32, 'x').substring(0, 64);
}

export function getCookieValue(request, name) {
  const cookie = request?.headers?.get('Cookie') || '';
  const prefix = `${name}=`;
  for (const part of cookie.split(';')) {
    const item = part.trim();
    if (!item.startsWith(prefix)) continue;
    try {
      return decodeURIComponent(item.slice(prefix.length));
    } catch (_) {
      return item.slice(prefix.length);
    }
  }
  return '';
}

function extractBearerToken(request) {
  const authHeader = request?.headers?.get('Authorization') || '';
  const parts = authHeader.trim().split(/\s+/);
  return parts[0] === 'Bearer' && parts[1] ? parts[1] : '';
}

async function verifyTokenPayload(token, env, sys) {
  if (!token) return null;
  const secret = getJwtSecret(env, sys);

  try {
    return await verifyJwt(token, secret);
  } catch (e) {
    console.error('Auth check error:', e);
    return null;
  }
}

// scope='full' 且 mfa=true 才是完成 MFA 的完整会话；enroll scope 只允许走
// 绑定流程。旧 token 没有 scope/mfa 字段，一律不算完整会话（强制重新登录）。
export function isFullAuthPayload(payload) {
  return payload?.scope === 'full' && payload?.mfa === true;
}

// options: { scope: 'full' | 'enroll', mfa: boolean, ttlSeconds: number }
// 默认签发完整会话（full + mfa=true），保持历史调用签名兼容；登录分流处
// 显式传 scope='enroll' 签发受限会话。
export async function generateToken(env, sys, options = {}) {
  const scope = options.scope === 'enroll' ? 'enroll' : 'full';
  const mfa = options.mfa !== undefined ? options.mfa === true : scope === 'full';
  const ttl = Number.isFinite(options.ttlSeconds) && options.ttlSeconds > 0
    ? Math.floor(options.ttlSeconds)
    : scope === 'enroll' ? ENROLL_TOKEN_TTL_SECONDS : AUTH_COOKIE_MAX_AGE;
  const now = Math.floor(Date.now() / 1000);
  const payload = {
    sub: 'admin',
    scope,
    mfa,
    jti: base64UrlEncodeBytes(crypto.getRandomValues(new Uint8Array(16))),
    iat: now,
    exp: now + ttl
  };

  const secret = getJwtSecret(env, sys);
  return signJwt(payload, secret);
}

// 返回请求携带的已验签 JWT payload（Bearer 优先，其次 auth cookie），
// 不做 scope 判断；MFA gate 用它区分 enroll/full/旧 token。
export async function getAuthPayload(request, env, sys) {
  for (const token of [extractBearerToken(request), getCookieValue(request, AUTH_COOKIE_NAME)]) {
    const payload = await verifyTokenPayload(token, env, sys);
    if (payload) return payload;
  }
  return null;
}

// Return the credential that actually authenticated the request so sensitive
// multi-step operations can bind to the same session across Cookie/Bearer use.
// 只认 full scope：enroll token 与旧 token 返回空串。
export async function getAuthenticatedToken(request, env, sys) {
  for (const token of [extractBearerToken(request), getCookieValue(request, AUTH_COOKIE_NAME)]) {
    const payload = await verifyTokenPayload(token, env, sys);
    if (payload && payload.scope === 'full') return token;
  }
  return '';
}

export async function checkAuth(request, env, sys) {
  return Boolean(await getAuthenticatedToken(request, env, sys));
}

export async function checkWebSocketAuth(request, env, sys) {
  if (await checkAuth(request, env, sys)) {
    return true;
  }

  let url;
  try {
    url = new URL(request.url);
  } catch (_) {
    return false;
  }

  for (const key of TOKEN_QUERY_KEYS) {
    const payload = await verifyTokenPayload(url.searchParams.get(key), env, sys);
    if (payload && payload.scope === 'full') {
      return true;
    }
  }
  return false;
}

export function buildAuthCookie(request, token, maxAge = AUTH_COOKIE_MAX_AGE) {
  const secure = new URL(request.url).protocol === 'https:' ? '; Secure' : '';
  return `${AUTH_COOKIE_NAME}=${encodeURIComponent(token || '')}; Max-Age=${maxAge}; Path=/; HttpOnly; SameSite=Lax${secure}`;
}

export function buildClearAuthCookie(request) {
  const secure = new URL(request.url).protocol === 'https:' ? '; Secure' : '';
  return `${AUTH_COOKIE_NAME}=; Max-Age=0; Path=/; HttpOnly; SameSite=Lax${secure}`;
}

export function buildMfaPendingCookie(request, ticket, maxAge = MFA_PENDING_MAX_AGE) {
  const secure = new URL(request.url).protocol === 'https:' ? '; Secure' : '';
  return `${MFA_PENDING_COOKIE_NAME}=${encodeURIComponent(ticket || '')}; Max-Age=${maxAge}; Path=/; HttpOnly; SameSite=Lax${secure}`;
}

export function buildClearMfaPendingCookie(request) {
  const secure = new URL(request.url).protocol === 'https:' ? '; Secure' : '';
  return `${MFA_PENDING_COOKIE_NAME}=; Max-Age=0; Path=/; HttpOnly; SameSite=Lax${secure}`;
}

// ua 允许分号、逗号、空格等字符，必须编码后再写入 Cookie 头。
export function buildUaCookie(request, ua, maxAge = AUTH_COOKIE_MAX_AGE) {
  const value = encodeURIComponent(String(ua ?? '').trim());
  if (!value) return '';
  const secure = new URL(request.url).protocol === 'https:' ? '; Secure' : '';
  return `${UA_COOKIE_NAME}=${value}; Max-Age=${maxAge}; Path=/; HttpOnly; SameSite=Lax${secure}`;
}

export function buildClearUaCookie(request) {
  const secure = new URL(request.url).protocol === 'https:' ? '; Secure' : '';
  return `${UA_COOKIE_NAME}=; Max-Age=0; Path=/; HttpOnly; SameSite=Lax${secure}`;
}

// 第三方 App / iOS 小组件的共享口令头。它只放宽只读可见范围（私有站点、隐藏服务器），
// 不参与后台管理鉴权，避免把「能看」变成「能改」。
export const APP_PASSWORD_HEADER = 'X-App-Password';

// 常量时间比较，避免通过响应耗时逐位试探口令。
function constantTimeEquals(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export function hasAppPasswordAccess(request, sys) {
  const expected = String(sys?.app_password ?? '');
  if (!expected) return false;
  const provided = String(request?.headers?.get(APP_PASSWORD_HEADER) ?? '').trim();
  if (!provided) return false;
  return constantTimeEquals(provided, expected);
}

export async function validateCredentials(username, password, env, sys) {
  try {
    const validUsername = (sys && sys.username && sys.username.length > 0)
      ? sys.username
      : (typeof env.API_USER_NAME === 'string' && env.API_USER_NAME.length > 0)
        ? env.API_USER_NAME
        : 'admin';

    if (sys && sys.password && sys.password.length > 0) {
      if (username !== validUsername) {
        return { valid: false, needsPasswordUpgrade: false };
      }

      const result = await verifyPasswordHash(password, sys.password);
      return {
        valid: result.valid,
        needsPasswordUpgrade: result.needsRehash === true
      };
    }

    const valid = (
      typeof env.API_SECRET === 'string' &&
      env.API_SECRET.length > 0 &&
      username === validUsername &&
      password === env.API_SECRET
    );
    return { valid, needsPasswordUpgrade: false };
  } catch (e) {
    console.error('Credential validation error:', e);
    return { valid: false, needsPasswordUpgrade: false };
  }
}

export function simpleAuthResponse() {
  return new Response(JSON.stringify({ error: 'Unauthorized', code: 401 }), {
    status: 401,
    headers: { 'Content-Type': 'application/json' }
  });
}
