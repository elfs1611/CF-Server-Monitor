import test from 'node:test';
import assert from 'node:assert/strict';
import { handleAdminAPI } from '../src/handlers/admin.js';
import { checkAuth, generateToken, getAuthPayload } from '../src/middleware/auth.js';
import {
  base32Decode,
  base32Encode,
  generateTotpCode,
  hotpCode,
  matchTotpCounter,
  requireMfaGate,
  totpCounterAt
} from '../src/services/mfa.js';
import { decryptSecret, encryptSecret, isEncryptionConfigured } from '../src/utils/cryptoBox.js';
import { createPasskeyTestDb } from './passkey-d1.js';

const [nodeMajor, nodeMinor] = process.versions.node.split('.').map(Number);
const sqliteAvailable = nodeMajor > 22 || (nodeMajor === 22 && nodeMinor >= 5);
const ENCRYPTION_KEY = Buffer.alloc(32, 7).toString('base64');

async function setup(t, envOverrides = {}) {
  const db = await createPasskeyTestDb();
  t.after(() => db.close());
  const env = {
    DB: db,
    API_SECRET: 'correct-horse-battery-staple-000000',
    ENCRYPTION_KEY,
    ...envOverrides
  };
  const sys = { jwt_secret: '0123456789abcdef0123456789abcdef', username: 'admin', password: '' };
  const jar = new Map();

  async function call(action, fields = {}, { token = '', ip = '198.51.100.10', cookies = true } = {}) {
    const cookieHeader = cookies
      ? [...jar.entries()].map(([name, value]) => `${name}=${value}`).join('; ')
      : '';
    const response = await handleAdminAPI(new Request('https://example.com/admin/api', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'CF-Connecting-IP': ip,
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
        ...(cookieHeader ? { Cookie: cookieHeader } : {})
      },
      body: JSON.stringify({ action, ...fields })
    }), env, sys);
    const setCookies = response.headers.getSetCookie();
    for (const header of setCookies) {
      const [pair, ...attrs] = header.split(';');
      const eq = pair.indexOf('=');
      const name = pair.slice(0, eq).trim();
      const value = pair.slice(eq + 1).trim();
      if (attrs.some(attr => /max-age=0/i.test(attr))) jar.delete(name);
      else jar.set(name, value);
    }
    return { status: response.status, body: await response.json(), setCookies };
  }

  const login = () => call('login', { username: 'admin', password: env.API_SECRET });

  async function bind() {
    const first = await login();
    assert.equal(first.body.mfa_enrollment_required, true, JSON.stringify(first));
    const start = await call('mfa_enroll_start', {}, { token: first.body.token });
    assert.equal(start.status, 200, JSON.stringify(start));
    const code = await generateTotpCode(start.body.secret);
    const confirm = await call('mfa_enroll_confirm', { code }, { token: first.body.token });
    assert.equal(confirm.status, 200, JSON.stringify(confirm));
    return { secret: start.body.secret, code, ...confirm.body };
  }

  // 绕过 counter 顺序的辅助：把已消费 counter 复位后取当前码。
  // 防重放本身在专门的断言里验证，这里只为测其他流程。
  async function freshCode(secret) {
    await db.prepare('UPDATE mfa_credentials SET last_counter = -1 WHERE id = 1').run();
    return generateTotpCode(secret);
  }

  async function wrongCode(secret) {
    const counter = totpCounterAt();
    const valid = new Set(await Promise.all(
      [counter - 1, counter, counter + 1].map(c => hotpCode(secret, c))
    ));
    for (let i = 0; i < 1000000; i += 1) {
      const candidate = String(i).padStart(6, '0');
      if (!valid.has(candidate)) return candidate;
    }
    throw new Error('unreachable');
  }

  return { db, env, sys, jar, call, login, bind, freshCode, wrongCode };
}

function decodePayload(token) {
  const part = token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/');
  return JSON.parse(Buffer.from(part, 'base64').toString('utf8'));
}

test('TOTP matches RFC 4226/6238 known vectors', async () => {
  // RFC 4226 附录 D：secret ASCII "12345678901234567890"
  const secret = base32Encode(new TextEncoder().encode('12345678901234567890'));
  assert.equal(secret, 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
  const expected = ['755224', '287082', '359152', '969429', '338314',
    '254676', '287922', '162583', '399871', '520489'];
  for (let counter = 0; counter < expected.length; counter += 1) {
    assert.equal(await hotpCode(secret, counter), expected[counter], `counter ${counter}`);
  }
  // RFC 6238：T=59s 时 SHA1 8 位码 94287082，6 位截断为 287082
  assert.equal(await generateTotpCode(secret, 59000), '287082');
  assert.equal(await matchTotpCounter(secret, '287082', 59000), 1);
  assert.equal(await matchTotpCounter(secret, '755224', 59000), 0, '窗口 -1 应命中');
  assert.equal(await matchTotpCounter(secret, '359152', 59000), 2, '窗口 +1 应命中');
  assert.equal(await matchTotpCounter(secret, '969429', 59000), null, '窗口外不命中');
  assert.equal(await matchTotpCounter(secret, '28708', 59000), null);
  assert.deepEqual([...base32Decode(secret)], [...new TextEncoder().encode('12345678901234567890')]);
});

test('cryptoBox encrypts with ENCRYPTION_KEY and rejects missing/malformed keys', async () => {
  const env = { ENCRYPTION_KEY };
  assert.equal(isEncryptionConfigured(env), true);
  assert.equal(isEncryptionConfigured({}), false);
  assert.equal(isEncryptionConfigured({ ENCRYPTION_KEY: 'short' }), false);
  const stored = await encryptSecret(env, 'JBSWY3DPEHPK3PXP');
  assert.notEqual(stored, 'JBSWY3DPEHPK3PXP');
  assert.equal(await decryptSecret(env, stored), 'JBSWY3DPEHPK3PXP');
  const tampered = `${stored.slice(0, -2)}AA`;
  await assert.rejects(() => decryptSecret(env, tampered));
  await assert.rejects(() => encryptSecret({}, 'x'));
});

test('enrollment, gate, two-step login, replay, recovery and unbind', { skip: !sqliteAvailable }, async t => {
  const { db, env, sys, jar, call, login, freshCode, wrongCode } = await setup(t);

  // 未绑定登录：enroll 受限会话
  const first = await login();
  assert.equal(first.status, 200);
  assert.equal(first.body.success, true);
  assert.equal(first.body.mfa_enrollment_required, true);
  assert.ok(first.body.token);
  const enrollPayload = decodePayload(first.body.token);
  assert.equal(enrollPayload.scope, 'enroll');
  assert.equal(enrollPayload.mfa, false);
  assert.ok(jar.has('cfsm_auth'), '应下发 enroll auth cookie');

  const enrollRequest = new Request('https://example.com/admin/api', {
    headers: { Authorization: `Bearer ${first.body.token}` }
  });
  assert.equal(await checkAuth(enrollRequest, env, sys), false, 'enroll token 不算登录态');
  assert.equal((await getAuthPayload(enrollRequest, env, sys)).scope, 'enroll');
  assert.deepEqual(await requireMfaGate(enrollRequest, env, sys),
    { ok: false, error: 'mfaEnrollmentRequired' });

  // enroll 会话被 gate 拦截在后台 API 之外
  const gated = await call('get_settings', {}, { token: first.body.token });
  assert.equal(gated.status, 403);
  assert.equal(gated.body.error, 'mfaEnrollmentRequired');
  const gatedList = await call('list', {}, { token: first.body.token });
  assert.equal(gatedList.status, 403);

  // 未绑定 + full token（内部签发）同样被强制绑定拦截，但 mfa 流程可用
  const internalFull = await generateToken(env, sys);
  assert.equal(decodePayload(internalFull).scope, 'full');
  assert.equal(decodePayload(internalFull).mfa, true);
  const internalGated = await call('get_settings', {}, { token: internalFull });
  assert.equal(internalGated.status, 403);
  assert.equal(internalGated.body.error, 'mfaEnrollmentRequired');

  const status0 = await call('mfa_status', {}, { token: first.body.token });
  assert.deepEqual(
    {
      bound: status0.body.bound,
      enrollment_required: status0.body.enrollment_required,
      encryption_configured: status0.body.encryption_configured,
      recovery_remaining: status0.body.recovery_remaining
    },
    { bound: false, enrollment_required: true, encryption_configured: true, recovery_remaining: 0 }
  );

  // 绑定流程
  const start = await call('mfa_enroll_start', {}, { token: first.body.token });
  assert.equal(start.status, 200, JSON.stringify(start));
  assert.match(start.body.secret, /^[A-Z2-7]{32}$/);
  assert.ok(start.body.otpauth_url.startsWith('otpauth://totp/'));
  assert.ok(start.body.otpauth_url.includes(encodeURIComponent('CF-Server-Monitor')));
  assert.ok(start.body.otpauth_url.includes(`secret=${start.body.secret}`));
  assert.ok(start.body.otpauth_url.includes('issuer=CF-Server-Monitor'));
  assert.ok(start.body.expires_at > Date.now());

  // pending secret 加密存储，不是明文
  const pendingRow = await db.prepare('SELECT secret_enc FROM mfa_pending_enrollment WHERE id = 1').first();
  assert.ok(pendingRow.secret_enc.startsWith('v1.'));
  assert.ok(!pendingRow.secret_enc.includes(start.body.secret));

  const badConfirm = await call('mfa_enroll_confirm',
    { code: await wrongCode(start.body.secret) }, { token: first.body.token });
  assert.equal(badConfirm.status, 400);
  assert.equal(badConfirm.body.error, 'mfaCodeInvalid');

  const confirmCounter = totpCounterAt();
  const confirmCode = await hotpCode(start.body.secret, confirmCounter);
  const confirm = await call('mfa_enroll_confirm', { code: confirmCode }, { token: first.body.token });
  assert.equal(confirm.status, 200, JSON.stringify(confirm));
  assert.equal(confirm.body.recovery_codes.length, 8);
  assert.equal(new Set(confirm.body.recovery_codes).size, 8);
  assert.equal(decodePayload(confirm.body.token).scope, 'full');
  assert.equal(decodePayload(confirm.body.token).mfa, true);

  const status1 = await call('mfa_status', {}, { token: confirm.body.token });
  assert.equal(status1.body.bound, true);
  assert.equal(status1.body.enrollment_required, false);
  assert.equal(status1.body.recovery_remaining, 8);

  const settings = await call('get_settings', {}, { token: confirm.body.token });
  assert.equal(settings.status, 200, 'full 会话应通过 gate');

  // 旧 token（mfa!==true）在已绑定时被拒
  const legacy = await generateToken(env, sys, { scope: 'full', mfa: false });
  const legacyGated = await call('get_settings', {}, { token: legacy });
  assert.equal(legacyGated.status, 403);
  assert.equal(legacyGated.body.error, 'mfaVerificationRequired');

  // enroll token 在已绑定时不能重新绑定
  const reEnroll = await call('mfa_enroll_start', {}, { token: first.body.token });
  assert.equal(reEnroll.status, 403);
  assert.equal(reEnroll.body.error, 'mfaVerificationRequired');

  // 登出同时清 pending cookie
  const logout = await call('logout');
  assert.ok(logout.setCookies.some(c => c.startsWith('cfsm_mfa_pending=') && /max-age=0/i.test(c)));
  assert.ok(logout.setCookies.some(c => c.startsWith('cfsm_auth=') && /max-age=0/i.test(c)));

  // 已绑定登录：只发 pending 票据，不发 token / auth cookie
  const second = await login();
  assert.equal(second.status, 200);
  assert.equal(second.body.mfa_required, true);
  assert.equal(second.body.token, undefined);
  assert.ok(jar.has('cfsm_mfa_pending'));
  assert.ok(!second.setCookies.some(c => c.startsWith('cfsm_auth=')));

  // 绑定码不可立刻重放登录
  const replay = await call('mfa_verify', { code: confirmCode });
  assert.equal(replay.status, 400);
  assert.equal(replay.body.error, 'mfaCodeInvalid');

  // 下一个 counter 的码验证成功
  const nextCode = await hotpCode(start.body.secret, confirmCounter + 1);
  const verified = await call('mfa_verify', { code: nextCode });
  assert.equal(verified.status, 200, JSON.stringify(verified));
  assert.ok(verified.body.token);
  assert.equal(decodePayload(verified.body.token).mfa, true);
  assert.ok(!jar.has('cfsm_mfa_pending'), '验证成功应清 pending cookie');

  // 同一码再次登录验证 = 重放，拒绝
  await login();
  const replay2 = await call('mfa_verify', { code: nextCode });
  assert.equal(replay2.status, 400);

  // 恢复码可用一次，第二次失效
  const recovery = confirm.body.recovery_codes[0];
  const recoveryLogin = await call('mfa_verify', { code: recovery });
  assert.equal(recoveryLogin.status, 200, JSON.stringify(recoveryLogin));
  await login();
  const recoveryReplay = await call('mfa_verify', { code: recovery });
  assert.equal(recoveryReplay.status, 400);
  const status2 = await call('mfa_status', {}, { token: recoveryLogin.body.token });
  assert.equal(status2.body.recovery_remaining, 7);

  // 无 pending 票据不能 verify
  jar.delete('cfsm_mfa_pending');
  const noTicket = await call('mfa_verify', { code: await freshCode(start.body.secret) });
  assert.equal(noTicket.status, 403);
  assert.equal(noTicket.body.error, 'mfaVerificationRequired');

  // 解绑：错码拒绝，对码回到 enroll
  const fullToken = recoveryLogin.body.token;
  const badUnbind = await call('mfa_unbind',
    { code: await wrongCode(start.body.secret) }, { token: fullToken });
  assert.equal(badUnbind.status, 400);
  const unbind = await call('mfa_unbind',
    { code: await freshCode(start.body.secret) }, { token: fullToken });
  assert.equal(unbind.status, 200, JSON.stringify(unbind));
  assert.equal(unbind.body.mfa_enrollment_required, true);
  assert.equal(decodePayload(unbind.body.token).scope, 'enroll');

  const status3 = await call('mfa_status', {}, { token: unbind.body.token });
  assert.equal(status3.body.bound, false);
  assert.equal(status3.body.recovery_remaining, 0);
  const gatedAfterUnbind = await call('get_settings', {}, { token: unbind.body.token });
  assert.equal(gatedAfterUnbind.status, 403);
  const relogin = await login();
  assert.equal(relogin.body.mfa_enrollment_required, true);

  // 审计事件齐全且不含码/secret
  const audits = (await db.prepare('SELECT event, detail FROM audit_logs ORDER BY id').all()).results;
  const events = audits.map(row => row.event);
  for (const event of ['mfa_enroll', 'mfa_verify_success', 'mfa_verify_fail', 'mfa_recovery_used', 'mfa_unbind']) {
    assert.ok(events.includes(event), `missing audit event ${event}: ${events.join(',')}`);
  }
  for (const row of audits) {
    assert.ok(!row.detail.includes(start.body.secret));
    assert.ok(!row.detail.includes(confirmCode));
  }
});

test('wrong codes are rate limited per IP and globally', { skip: !sqliteAvailable }, async t => {
  const { db, call, login, bind, wrongCode } = await setup(t);
  const { secret } = await bind();
  await login();
  const bad = await wrongCode(secret);
  for (let i = 0; i < 5; i += 1) {
    const attempt = await call('mfa_verify', { code: bad });
    assert.equal(attempt.status, 400, `attempt ${i}: ${JSON.stringify(attempt)}`);
  }
  // 第 6 次即使码正确也被锁定
  const locked = await call('mfa_verify', { code: await generateTotpCode(secret) });
  assert.equal(locked.status, 429);
  assert.equal(locked.body.error, 'mfaRateLimited');
  assert.ok(locked.body.retry_after > 0 && locked.body.retry_after <= 300);

  const rows = (await db.prepare('SELECT scope, locked_until FROM mfa_rate_limits').all()).results;
  assert.equal(rows.length, 2, 'IP + 全局两条计数');
  assert.ok(rows.every(row => row.locked_until > Date.now()));
  assert.ok(rows.some(row => row.scope === 'global'));
  assert.ok(rows.every(row => !row.scope.includes('198.51.100.10')), 'IP 不应明文存储');
});

test('enroll_start fails clearly when ENCRYPTION_KEY is not configured', { skip: !sqliteAvailable }, async t => {
  for (const overrides of [{ ENCRYPTION_KEY: undefined }, { ENCRYPTION_KEY: 'too-short' }]) {
    const { call, login } = await setup(t, overrides);
    const first = await login();
    assert.equal(first.body.mfa_enrollment_required, true);
    const status = await call('mfa_status', {}, { token: first.body.token });
    assert.equal(status.body.encryption_configured, false);
    const start = await call('mfa_enroll_start', {}, { token: first.body.token });
    assert.equal(start.status, 400);
    assert.equal(start.body.error, 'encryptionKeyNotConfigured');
  }
});

test('reset and recovery regeneration invalidate old secret and codes', { skip: !sqliteAvailable }, async t => {
  const { db, call, login, bind, freshCode, wrongCode } = await setup(t);
  const bound = await bind();
  const fullToken = bound.token;

  // 恢复码重置：旧码失效
  const regen = await call('mfa_recovery_regenerate',
    { code: await freshCode(bound.secret) }, { token: fullToken });
  assert.equal(regen.status, 200, JSON.stringify(regen));
  assert.equal(regen.body.recovery_codes.length, 8);
  await login();
  const oldRecovery = await call('mfa_verify', { code: bound.recovery_codes[0] });
  assert.equal(oldRecovery.status, 400);

  // 重置：错码拒绝，对码发新 secret，confirm 后旧 secret 失效
  const badReset = await call('mfa_reset_start',
    { code: await wrongCode(bound.secret) }, { token: fullToken });
  assert.equal(badReset.status, 400);
  const reset = await call('mfa_reset_start',
    { code: await freshCode(bound.secret) }, { token: fullToken });
  assert.equal(reset.status, 200, JSON.stringify(reset));
  assert.notEqual(reset.body.secret, bound.secret);

  const confirm = await call('mfa_enroll_confirm',
    { code: await generateTotpCode(reset.body.secret) }, { token: fullToken });
  assert.equal(confirm.status, 200, JSON.stringify(confirm));
  assert.equal(confirm.body.recovery_codes.length, 8);
  assert.notDeepEqual(confirm.body.recovery_codes, regen.body.recovery_codes);

  await login();
  const oldSecretCode = await call('mfa_verify', { code: await generateTotpCode(bound.secret) });
  assert.equal(oldSecretCode.status, 400, '旧 secret 的码应失效');
  const newSecretCode = await call('mfa_verify', { code: await freshCode(reset.body.secret) });
  assert.equal(newSecretCode.status, 200, JSON.stringify(newSecretCode));

  const events = (await db.prepare('SELECT event FROM audit_logs').all()).results.map(r => r.event);
  assert.ok(events.includes('mfa_reset'));
});
