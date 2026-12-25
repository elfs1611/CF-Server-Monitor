// Durable Object hosting one SSH terminal session: browser WebSocket on
// one side, SshShellSession (src/ssh/session.ts) on the other. One DO
// instance per terminal session (idFromName(random session id)); the
// concurrency slot in D1 terminal_sessions is claimed by
// handleTerminalWebSocket before forwarding here and released on close.
//
// Browser protocol (JSON text frames):
//   in : {type:'input', data:<base64>} {type:'resize', cols, rows}
//        {type:'hostkey_confirm', accept:<bool>} {type:'ping'}
//   out: {type:'output', data:<base64>}
//        {type:'status', stage, message}
//        {type:'hostkey', fingerprint, host_key_type, changed}
//        {type:'exit', reason} {type:'error', message}
//
// Host-key flow: when the stored fingerprint is missing or differs, the
// SSH layer parks in its host-confirm phase (no credential sent) while we
// emit a hostkey frame and wait up to 60s for hostkey_confirm. Accepting
// stores the fingerprint in ssh_configs before authentication proceeds;
// rejecting (or timing out) disconnects without sending credentials.
//
// Limits: 64 KiB per inbound frame, 30 minutes without input disconnects.

import { SshShellSession } from '../ssh/session.ts';
import { assertPublicTarget } from '../ssh/security.ts';
import { decryptSecret } from '../utils/cryptoBox.js';
import { logAudit } from '../services/audit.js';
import {
  ensureTerminalTables,
  getSshConfigRow,
  normalizeAuthMethod,
  releaseTerminalSession,
} from '../handlers/terminal.js';

const MAX_FRAME_BYTES = 64 * 1024;
const IDLE_TIMEOUT_MS = 30 * 60 * 1000;
const HOSTKEY_CONFIRM_TIMEOUT_MS = 60 * 1000;
const HEARTBEAT_MS = 30 * 1000;

function bytesToBase64(bytes) {
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

function base64ToBytes(value) {
  if (typeof value !== 'string' || value.length > MAX_FRAME_BYTES) {
    throw new Error('Invalid base64 input');
  }
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

export class SshSession {
  constructor(state, env) {
    this.state = state;
    this.env = env;
    this.ws = null;
    this.ssh = null;
    this.serverId = '';
    this.sessionRecordId = '';
    this.startedAt = 0;
    this.cols = 120;
    this.rows = 40;
    this.pendingHostKey = null; // { fingerprint, resolve, timer }
    this.idleTimer = null;
    this.heartbeatTimer = null;
    this.closed = false;
    this.auditOpened = false;
  }

  async fetch(request) {
    if (request.headers.get('Upgrade')?.toLowerCase() !== 'websocket') {
      return new Response('Expected WebSocket upgrade', { status: 426 });
    }
    this.serverId = request.headers.get('X-Terminal-Server-Id') || '';
    this.sessionRecordId = request.headers.get('X-Terminal-Session-Id') || '';
    if (!this.serverId || !this.sessionRecordId) {
      return new Response('Missing terminal session headers', { status: 400 });
    }
    // eslint-disable-next-line no-undef
    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    server.accept();
    this.ws = server;
    this.startedAt = Date.now();
    server.addEventListener('message', (event) => { void this.onMessage(event); });
    server.addEventListener('close', () => { void this.shutdown('client_disconnected'); });
    server.addEventListener('error', () => { void this.shutdown('client_error'); });
    this.armIdleTimer();
    this.heartbeatTimer = setInterval(() => { void this.heartbeat(); }, HEARTBEAT_MS);
    // Connect in the background; status/output frames stream as they come.
    void this.connectSsh();
    return new Response(null, { status: 101, webSocket: client });
  }

  send(frame) {
    if (this.closed || !this.ws) return;
    try {
      this.ws.send(JSON.stringify(frame));
    } catch { /* socket already gone */ }
  }

  status(stage, message) {
    this.send({ type: 'status', stage, message });
  }

  async connectSsh() {
    const db = this.env.DB;
    try {
      await ensureTerminalTables(db);
      const config = await getSshConfigRow(db, this.serverId);
      if (!config) throw new Error('SSH is not configured for this server');
      const authMethod = normalizeAuthMethod(config.auth_method) || 'password';

      let password;
      let privateKey;
      if (authMethod === 'password') {
        if (!config.password_enc) throw new Error('No SSH password is stored for this server');
        password = await decryptSecret(this.env, config.password_enc, `ssh_config:${this.serverId}:password`);
      } else {
        if (!config.private_key_enc) throw new Error('No SSH private key is stored for this server');
        privateKey = await decryptSecret(this.env, config.private_key_enc, `ssh_config:${this.serverId}:private_key`);
      }

      // SSRF guard: resolve and reject private/reserved targets, then
      // connect to a validated address (no second DNS lookup to rebind).
      // SSH_ALLOW_PRIVATE_TARGETS=1 is an explicit test-only escape hatch
      // for smoke tests against a local sshd; never set it in production,
      // it re-opens the door to private-network targets.
      let connectAddresses;
      if (this.env.SSH_ALLOW_PRIVATE_TARGETS === '1') {
        connectAddresses = [config.host];
      } else {
        this.status('resolving', `Resolving ${config.host}`);
        connectAddresses = await assertPublicTarget(config.host);
      }
      if (this.closed) return;

      this.auditOpened = true;
      await logAudit(db, 'terminal_open', {
        server_id: this.serverId,
        host: config.host,
        port: Number(config.port),
        username: config.username,
        auth_method: authMethod,
      });

      const storedFingerprint = config.host_fingerprint || undefined;
      this.ssh = new SshShellSession({
        host: config.host,
        port: Number(config.port),
        username: config.username,
        authMethod: authMethod === 'privatekey' ? 'publickey' : 'password',
        password,
        privateKey,
        cols: this.cols,
        rows: this.rows,
        expectedFingerprint: storedFingerprint,
        connectAddresses,
        hostKeyTimeoutMs: HOSTKEY_CONFIRM_TIMEOUT_MS,
        onData: (bytes) => this.send({ type: 'output', data: bytesToBase64(bytes) }),
        onStatus: ({ stage, message }) => this.status(stage, message),
        onHostKey: (fingerprint, hostKeyType) => this.confirmHostKey(
          fingerprint,
          hostKeyType,
          Boolean(storedFingerprint && storedFingerprint !== fingerprint),
        ),
        onClose: (reason) => { void this.shutdown(reason); },
      });
      password = undefined;
      privateKey = undefined;
      await this.ssh.connect();
    } catch (error) {
      if (this.closed) return;
      const message = error?.message || String(error);
      this.send({ type: 'error', message });
      await this.shutdown(message);
    }
  }

  confirmHostKey(fingerprint, hostKeyType, changed) {
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        this.pendingHostKey = null;
        resolve(false);
      }, HOSTKEY_CONFIRM_TIMEOUT_MS);
      this.pendingHostKey = {
        fingerprint,
        timer,
        resolve: async (accept) => {
          clearTimeout(timer);
          this.pendingHostKey = null;
          if (accept) {
            try {
              // Persist trust before authentication proceeds; if this
              // write fails the session must not continue on an
              // unrecorded fingerprint.
              await this.env.DB.prepare(
                'UPDATE ssh_configs SET host_fingerprint = ?, updated_at = ? WHERE server_id = ?',
              ).bind(fingerprint, Date.now(), this.serverId).run();
            } catch (error) {
              console.error('[terminal] failed to store host fingerprint:', error);
              resolve(false);
              return;
            }
          }
          resolve(accept);
        },
      };
      this.send({
        type: 'hostkey',
        fingerprint,
        host_key_type: hostKeyType,
        changed,
      });
    });
  }

  async onMessage(event) {
    if (this.closed) return;
    const raw = event.data;
    if (typeof raw !== 'string' || raw.length > MAX_FRAME_BYTES) {
      this.send({ type: 'error', message: 'Terminal frame exceeds 64 KiB' });
      await this.shutdown('frame_too_large');
      return;
    }
    let frame;
    try {
      frame = JSON.parse(raw);
    } catch {
      this.send({ type: 'error', message: 'Invalid terminal frame JSON' });
      return;
    }
    try {
      switch (frame?.type) {
        case 'input': {
          this.armIdleTimer();
          const bytes = base64ToBytes(frame.data);
          this.ssh?.sendInput(bytes);
          break;
        }
        case 'resize': {
          const cols = Number(frame.cols);
          const rows = Number(frame.rows);
          if (Number.isFinite(cols) && Number.isFinite(rows)) {
            this.cols = Math.floor(cols);
            this.rows = Math.floor(rows);
            await this.ssh?.resize(this.cols, this.rows);
          }
          break;
        }
        case 'hostkey_confirm': {
          const pending = this.pendingHostKey;
          if (pending) await pending.resolve(frame.accept === true);
          break;
        }
        case 'ping': {
          this.send({ type: 'status', stage: 'pong', message: '' });
          break;
        }
        default:
          this.send({ type: 'error', message: `Unsupported terminal frame: ${String(frame?.type || '')}` });
      }
    } catch (error) {
      this.send({ type: 'error', message: error?.message || String(error) });
    }
  }

  armIdleTimer() {
    if (this.idleTimer) clearTimeout(this.idleTimer);
    this.idleTimer = setTimeout(() => {
      this.send({ type: 'error', message: 'Terminal closed after 30 minutes without input' });
      void this.shutdown('idle_timeout');
    }, IDLE_TIMEOUT_MS);
  }

  async heartbeat() {
    if (this.closed || !this.sessionRecordId) return;
    try {
      await this.env.DB.prepare('UPDATE terminal_sessions SET last_seen_at = ? WHERE id = ?')
        .bind(Date.now(), this.sessionRecordId).run();
    } catch { /* stale-row pruning is the backstop */ }
  }

  async shutdown(reason) {
    if (this.closed) return;
    this.closed = true;
    if (this.idleTimer) clearTimeout(this.idleTimer);
    if (this.heartbeatTimer) clearInterval(this.heartbeatTimer);
    this.idleTimer = null;
    this.heartbeatTimer = null;
    if (this.pendingHostKey) {
      clearTimeout(this.pendingHostKey.timer);
      const pending = this.pendingHostKey;
      this.pendingHostKey = null;
      // Rejecting trust also unblocks the parked SSH handshake.
      void pending.resolve(false);
    }
    const ssh = this.ssh;
    this.ssh = null;
    try { ssh?.close(reason); } catch { /* already closed */ }
    try { this.ws?.send(JSON.stringify({ type: 'exit', reason })); } catch { /* already closed */ }
    try { this.ws?.close(1000, 'Terminal session closed'); } catch { /* already closed */ }
    this.ws = null;
    const db = this.env.DB;
    if (this.sessionRecordId) await releaseTerminalSession(db, this.sessionRecordId);
    if (this.auditOpened) {
      await logAudit(db, 'terminal_close', {
        server_id: this.serverId,
        duration_ms: this.startedAt ? Date.now() - this.startedAt : 0,
        reason,
      });
    }
  }
}
