// SSH terminal backend: config storage (never returns plaintext),
// cryptoBox round-trip, SSRF target rejection and terminal session
// concurrency limits. Uses real SQLite via the passkey D1 fixture.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createPasskeyTestDb } from './passkey-d1.js';
import {
  claimTerminalSession,
  handleTerminalAction,
  releaseTerminalSession,
  validateSshConfigInput,
  TERMINAL_GLOBAL_LIMIT,
  TERMINAL_PER_SERVER_LIMIT,
} from '../src/handlers/terminal.js';
import {
  encryptSecret,
  decryptSecret,
  isEncryptionConfigured,
  EncryptionKeyError,
} from '../src/utils/cryptoBox.js';
import { isPrivateAddress, assertPublicTarget } from '../src/ssh/security.ts';

const TEST_KEY = Buffer.alloc(32, 7).toString('base64');

async function createDb() {
  const db = await createPasskeyTestDb();
  await db.prepare('CREATE TABLE servers (id TEXT PRIMARY KEY, name TEXT)').run();
  await db.prepare('INSERT INTO servers (id, name) VALUES (?, ?)').bind('srv-1', 'one').run();
  await db.prepare('INSERT INTO servers (id, name) VALUES (?, ?)').bind('srv-2', 'two').run();
  return db;
}

function env(db, extra = {}) {
  return { DB: db, ENCRYPTION_KEY: TEST_KEY, ...extra };
}

async function action(db, data, extraEnv = {}) {
  const response = await handleTerminalAction({ env: env(db, extraEnv), data });
  return { status: response.status, body: await response.json() };
}

test('cryptoBox encrypt/decrypt round-trip with context binding', async () => {
  const e = { ENCRYPTION_KEY: TEST_KEY };
  const stored = await encryptSecret(e, 'hunter2', 'ssh_config:srv-1:password');
  assert.match(stored, /^v1\./);
  assert.ok(!stored.includes('hunter2'));
  assert.equal(await decryptSecret(e, stored, 'ssh_config:srv-1:password'), 'hunter2');
  // Ciphertext cannot be transplanted to another row/field.
  await assert.rejects(decryptSecret(e, stored, 'ssh_config:srv-2:password'));
  // A different key cannot decrypt.
  await assert.rejects(decryptSecret({ ENCRYPTION_KEY: Buffer.alloc(32, 9).toString('base64') }, stored, 'ssh_config:srv-1:password'));
  // Random IV: same plaintext encrypts differently.
  assert.notEqual(await encryptSecret(e, 'hunter2'), await encryptSecret(e, 'hunter2'));
});

test('cryptoBox refuses to operate without a usable ENCRYPTION_KEY', async () => {
  assert.equal(isEncryptionConfigured({}), false);
  assert.equal(isEncryptionConfigured({ ENCRYPTION_KEY: 'short' }), false);
  assert.equal(isEncryptionConfigured({ ENCRYPTION_KEY: TEST_KEY }), true);
  await assert.rejects(encryptSecret({}, 'x'), EncryptionKeyError);
  await assert.rejects(encryptSecret({ ENCRYPTION_KEY: 'short' }, 'x'), EncryptionKeyError);
});

test('ssh_config_save/get never returns plaintext or ciphertext', async () => {
  const db = await createDb();
  const saved = await action(db, {
    action: 'ssh_config_save', server_id: 'srv-1', host: '203.0.113.10', port: 2222,
    username: 'root', auth_method: 'password', password: 's3cret-password',
  });
  assert.equal(saved.status, 200);
  assert.equal(saved.body.success, true);
  assert.equal(saved.body.config.has_password, true);
  assert.equal(saved.body.config.has_private_key, false);
  assert.equal(saved.body.config.host_fingerprint, null);
  const serialized = JSON.stringify(saved.body);
  assert.ok(!serialized.includes('s3cret-password'));
  assert.ok(!serialized.includes('password_enc'));

  const got = await action(db, { action: 'ssh_config_get', server_id: 'srv-1' });
  assert.equal(got.body.config.host, '203.0.113.10');
  assert.equal(got.body.config.port, 2222);
  assert.ok(!JSON.stringify(got.body).includes('s3cret-password'));

  // The stored value is ciphertext that decrypts back.
  const row = await db.prepare('SELECT * FROM ssh_configs WHERE server_id = ?').bind('srv-1').first();
  assert.ok(row.password_enc.startsWith('v1.'));
  assert.equal(
    await decryptSecret(env(db), row.password_enc, 'ssh_config:srv-1:password'),
    's3cret-password',
  );

  const missing = await action(db, { action: 'ssh_config_get', server_id: 'srv-2' });
  assert.equal(missing.body.config, null);
  db.close();
});

test('empty credential on save keeps the stored one; host change clears fingerprint', async () => {
  const db = await createDb();
  await action(db, {
    action: 'ssh_config_save', server_id: 'srv-1', host: 'host.example.com', port: 22,
    username: 'root', auth_method: 'password', password: 'first-password',
  });
  await db.prepare("UPDATE ssh_configs SET host_fingerprint = 'SHA256:abc' WHERE server_id = 'srv-1'").run();

  // Same target, no password field: credential and fingerprint survive.
  const kept = await action(db, {
    action: 'ssh_config_save', server_id: 'srv-1', host: 'host.example.com', port: 22,
    username: 'admin', auth_method: 'password',
  });
  assert.equal(kept.body.config.username, 'admin');
  assert.equal(kept.body.config.has_password, true);
  assert.equal(kept.body.config.host_fingerprint, 'SHA256:abc');

  // New host: fingerprint forgotten, password still kept.
  const moved = await action(db, {
    action: 'ssh_config_save', server_id: 'srv-1', host: 'other.example.com', port: 22,
    username: 'admin', auth_method: 'password',
  });
  assert.equal(moved.body.config.host_fingerprint, null);
  assert.equal(moved.body.config.has_password, true);
  db.close();
});

test('ssh_config_save validation and error paths', async () => {
  const db = await createDb();
  const base = {
    action: 'ssh_config_save', server_id: 'srv-1', host: 'host.example.com', port: 22,
    username: 'root', auth_method: 'password', password: 'pw',
  };
  assert.equal((await action(db, { ...base, server_id: 'nope' })).status, 400);
  assert.equal((await action(db, { ...base, host: 'bad host!' })).status, 400);
  assert.equal((await action(db, { ...base, port: 0 })).status, 400);
  assert.equal((await action(db, { ...base, port: 70000 })).status, 400);
  assert.equal((await action(db, { ...base, port: 25 })).status, 400);
  assert.equal((await action(db, { ...base, username: 'a b' })).status, 400);
  assert.equal((await action(db, { ...base, auth_method: 'agent' })).status, 400);
  assert.equal((await action(db, { ...base, password: '' })).status, 400);
  assert.equal((await action(db, {
    ...base, auth_method: 'privatekey', password: '', private_key: 'not-a-key',
  })).status, 400);

  // Missing ENCRYPTION_KEY: explicit 503, nothing stored.
  const noKey = await handleTerminalAction({
    env: { DB: db },
    data: base,
  });
  assert.equal(noKey.status, 503);
  assert.match((await noKey.json()).error, /ENCRYPTION_KEY/);
  db.close();
});

test('private key config stores encrypted and reports has_private_key', async () => {
  const db = await createDb();
  const key = '-----BEGIN OPENSSH PRIVATE KEY-----\nfake\n-----END OPENSSH PRIVATE KEY-----\n';
  const saved = await action(db, {
    action: 'ssh_config_save', server_id: 'srv-1', host: 'host.example.com', port: 22,
    username: 'root', auth_method: 'privatekey', private_key: key,
  });
  assert.equal(saved.status, 200);
  assert.equal(saved.body.config.auth_method, 'privatekey');
  assert.equal(saved.body.config.has_private_key, true);
  assert.ok(!JSON.stringify(saved.body).includes('OPENSSH'));
  const deleted = await action(db, { action: 'ssh_config_delete', server_id: 'srv-1' });
  assert.equal(deleted.body.success, true);
  const got = await action(db, { action: 'ssh_config_get', server_id: 'srv-1' });
  assert.equal(got.body.config, null);
  db.close();
});

test('validateSshConfigInput normalizes auth method aliases', () => {
  const { value } = validateSshConfigInput({
    server_id: 'srv-1', host: '[2001:db8::1]', port: '22', username: 'root',
    auth_method: 'publickey', private_key: '-----BEGIN OPENSSH PRIVATE KEY-----',
  });
  assert.equal(value.host, '2001:db8::1');
  assert.equal(value.authMethod, 'privatekey');
  assert.equal(value.port, 22);
});

test('SSRF guard rejects private and reserved addresses', async () => {
  for (const host of [
    '127.0.0.1', '10.0.0.5', '172.16.1.1', '192.168.1.1', '169.254.169.254',
    '100.64.0.1', '0.0.0.0', '224.0.0.1', 'localhost', 'foo.localhost',
    'metadata.google.internal', '::1', 'fe80::1', 'fd00::1', '::ffff:127.0.0.1',
    '198.51.100.7', '203.0.113.9',
  ]) {
    assert.equal(isPrivateAddress(host), true, host);
    await assert.rejects(assertPublicTarget(host), /Private|private/, host);
  }
  assert.equal(isPrivateAddress('8.8.8.8'), false);
  assert.deepEqual(await assertPublicTarget('8.8.8.8'), ['8.8.8.8']);
});

test('terminal session concurrency limits are enforced atomically', async () => {
  const db = await createDb();
  const now = Date.now();
  // Per-server limit.
  for (let i = 0; i < TERMINAL_PER_SERVER_LIMIT; i += 1) {
    assert.equal(await claimTerminalSession(db, { id: `a-${i}`, serverId: 'srv-1', now }), true);
  }
  assert.equal(await claimTerminalSession(db, { id: 'a-over', serverId: 'srv-1', now }), false);
  // Other servers still have room until the global limit.
  let claimed = TERMINAL_PER_SERVER_LIMIT;
  for (let i = 0; claimed < TERMINAL_GLOBAL_LIMIT; i += 1, claimed += 1) {
    assert.equal(await claimTerminalSession(db, { id: `b-${i}`, serverId: `srv-x-${i}`, now }), true);
  }
  assert.equal(await claimTerminalSession(db, { id: 'global-over', serverId: 'srv-2', now }), false);
  // Releasing frees a slot.
  await releaseTerminalSession(db, 'a-0');
  assert.equal(await claimTerminalSession(db, { id: 'a-again', serverId: 'srv-1', now }), true);
  // Stale rows (dead DO, no heartbeat) do not block new sessions.
  const later = now + 10 * 60 * 1000;
  assert.equal(await claimTerminalSession(db, { id: 'fresh', serverId: 'srv-1', now: later }), true);
  db.close();
});
