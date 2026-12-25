// Shell-only SSH session, extracted and adapted from aozorae/EdgeSSH
// (https://github.com/aozorae/EdgeSSH) src/backend/session.ts, licensed
// under the Apache License 2.0. See LICENSE-EdgeSSH in this directory.
//
// What was kept: version exchange, KEX (curve25519 / ecdh-nistp256 /
// mlkem768x25519), host-key signature verification and the host-confirm
// phase (credentials are only sent after the host key is trusted),
// password + keyboard-interactive fallback and public-key auth, a single
// PTY shell channel, window management, input queueing and keepalives.
// What was removed: SFTP, port forwarding, exec mode, process monitor,
// system-info probe and every WebSocket coupling. The caller drives the
// session through callbacks instead:
//
//   const session = new SshShellSession({
//     host, port, username, authMethod: 'password', password,
//     cols, rows, expectedFingerprint,
//     onData: (bytes) => { ... },              // shell output
//     onStatus: ({ stage, message }) => { ... },
//     onHostKey: async (fingerprint, hostKeyType) => true, // trust?
//     onClose: (reason) => { ... },
//   });
//   await session.connect();   // resolves once the shell is ready
//   session.sendInput(bytes);
//   await session.resize(cols, rows);
//   session.close();

import {
  SSH_MSG_CHANNEL_CLOSE,
  SSH_MSG_CHANNEL_DATA,
  SSH_MSG_CHANNEL_EOF,
  SSH_MSG_CHANNEL_EXTENDED_DATA,
  SSH_MSG_CHANNEL_FAILURE,
  SSH_MSG_CHANNEL_OPEN,
  SSH_MSG_CHANNEL_OPEN_CONFIRMATION,
  SSH_MSG_CHANNEL_OPEN_FAILURE,
  SSH_MSG_CHANNEL_REQUEST,
  SSH_MSG_CHANNEL_SUCCESS,
  SSH_MSG_CHANNEL_WINDOW_ADJUST,
  SSH_MSG_DEBUG,
  SSH_MSG_DISCONNECT,
  SSH_MSG_EXT_INFO,
  SSH_MSG_GLOBAL_REQUEST,
  SSH_MSG_IGNORE,
  SSH_MSG_KEXINIT,
  SSH_MSG_KEX_ECDH_REPLY,
  SSH_MSG_NEWKEYS,
  SSH_MSG_REQUEST_FAILURE,
  SSH_MSG_REQUEST_SUCCESS,
  SSH_MSG_SERVICE_ACCEPT,
  SSH_MSG_SERVICE_REQUEST,
  SSH_MSG_UNIMPLEMENTED,
  SSH_MSG_USERAUTH_FAILURE,
  SSH_MSG_USERAUTH_INFO_REQUEST,
  SSH_MSG_USERAUTH_SUCCESS,
  normalizeTerminalSize,
  type SSHPacket,
  type SessionKeys,
} from './types.ts';
import { isSSH2Identification, SSHTransport } from './transport.ts';
import { SSHPacketBuilder, SSHPacketParser, nextSequenceNumber } from './packet.ts';
import { KEXInitBuilder, filterExtInfo, negotiate, parseKEXInit, parseServerSigAlgs } from './kex.ts';
import {
  KEX_ALGORITHM_ECDH_NISTP256,
  KEX_ALGORITHM_MLKEM768X25519_SHA256,
  getCipherSpec,
  getMacSpec,
  isCurve25519KEXAlgorithm,
} from './algorithms.ts';
import { ECDHKeyExchange } from './kex-ecdh.ts';
import { Curve25519KeyExchange, type Curve25519KeyPair } from './kex-curve25519.ts';
import { MlKem768X25519KeyExchange, type MlKem768X25519KeyPair } from './kex-mlkem768x25519.ts';
import { KeyDerivation } from './keys.ts';
import { SSHAESCTRCipher, SSHAESGCMCipher, SSHHMAC } from './crypto.ts';
import { SSHAuth } from './auth.ts';
import { SSHChannel, type ChannelDataChunk } from './channel.ts';
import { classifyHostKey } from './host-key.ts';
import { COMPOSITE_HOST_KEY, verifyCompositeHostSignature } from './host-key-composite.ts';
import { concat, encodeString, encodeUint32, readUint32, toBufferSource } from './utils.ts';
import { toSocketHostname } from './security.ts';

type Cipher = SSHAESGCMCipher | SSHAESCTRCipher;

// 凭据或主机信任已被拒绝时，重复连接不能解决问题，还可能触发远端账户锁定。
export class SSHAuthDefectError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SSHAuthDefectError';
  }
}

export class SSHKeyExchangeError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SSHKeyExchangeError';
  }
}

// Minimal socket shape: a Cloudflare `cloudflare:sockets` Socket, or an
// adapter with the same readable/writable/close surface (tests inject a
// node:net adapter). `opened`, when present, is awaited with a timeout.
export interface SshSocketLike {
  readable: ReadableStream<Uint8Array>;
  writable: WritableStream<Uint8Array>;
  close(): void;
  opened?: Promise<unknown>;
}

export interface SshStatusEvent {
  stage: string;
  message: string;
}

export interface SshShellSessionOptions {
  host: string;
  port: number;
  username: string;
  authMethod: 'password' | 'publickey';
  password?: string;
  privateKey?: string;
  // Passphrase for an encrypted OpenSSH private key, if any.
  keyPassphrase?: string;
  cols?: number;
  rows?: number;
  term?: string;
  // Pinned host key fingerprint ("SHA256:..."). When it matches, onHostKey
  // is not called; when absent or different, onHostKey decides trust and
  // no credential is sent before it resolves true.
  expectedFingerprint?: string;
  // Addresses that already passed SSRF validation; the TCP connection is
  // opened to one of these instead of re-resolving `host` (DNS rebinding
  // protection). Defaults to [host].
  connectAddresses?: string[];
  // Injectable TCP connector for tests. Defaults to cloudflare:sockets.
  connectSocket?: (host: string, port: number) => Promise<SshSocketLike> | SshSocketLike;
  connectTimeoutMs?: number;
  // Budget from connect() until the shell is ready (host-key confirmation
  // included). Defaults to 90s.
  handshakeTimeoutMs?: number;
  // How long onHostKey may take before the key is treated as rejected.
  hostKeyTimeoutMs?: number;
  onData?: (bytes: Uint8Array) => void;
  onStatus?: (event: SshStatusEvent) => void;
  onHostKey?: (fingerprint: string, hostKeyType: string) => Promise<boolean> | boolean;
  onClose?: (reason: string) => void;
}

type Phase = 'idle' | 'version' | 'kex' | 'host-confirm' | 'auth' | 'pty' | 'shell' | 'ready' | 'closed';

const LOCAL_WINDOW_THRESHOLD = 512 * 1024;
const MAX_VERSION_BYTES = 8192;
const MAX_QUEUED_INPUT = 1024 * 1024;
const KEEPALIVE_NAME = new TextEncoder().encode('keepalive@openssh.com');

export class SshShellSession {
  private readonly options: SshShellSessionOptions;
  private readonly decoder = new TextDecoder();
  private readonly transport = new SSHTransport();
  private readonly parser = new SSHPacketParser();
  private readonly shellChannel = new SSHChannel();
  private phase: Phase = 'idle';
  private socket: SshSocketLike | null = null;
  private versionBuffer = new Uint8Array();
  private writer: WritableStreamDefaultWriter<Uint8Array> | null = null;
  private sendSequence = 0;
  private sendChain: Promise<void> = Promise.resolve();
  private localKex: Uint8Array | null = null;
  private remoteKex: Uint8Array | null = null;
  private kexName: string | null = null;
  private hostKeyAlgorithm: string | null = null;
  private ecdhPair: CryptoKeyPair | null = null;
  private curvePair: Curve25519KeyPair | null = null;
  private hybridPair: MlKem768X25519KeyPair | null = null;
  private clientPublic: Uint8Array | null = null;
  private sessionId: Uint8Array | null = null;
  private keys: SessionKeys | null = null;
  private cipherC2S = 'aes128-gcm@openssh.com';
  private cipherS2C = 'aes128-gcm@openssh.com';
  private macC2S = 'none';
  private macS2C = 'none';
  private encryptor: Cipher | null = null;
  private decryptor: Cipher | null = null;
  private signer: SSHHMAC | null = null;
  private verifier: SSHHMAC | null = null;
  private serverSigAlgs: string[] = [];
  private authRequestSent = false;
  private passwordAuthMethod: 'password' | 'keyboard-interactive' = 'password';
  private keyboardInteractiveRounds = 0;
  private keyboardInteractivePasswordSent = false;
  private pendingChannelRequest: 'pty' | 'shell' | null = null;
  private ignoreNextKexPacket = false;
  private inputQueue: Uint8Array[] = [];
  private queueHeadOffset = 0;
  private queuedBytes = 0;
  private flushingInput = false;
  private cols: number;
  private rows: number;
  private keepaliveTimer: ReturnType<typeof setInterval> | null = null;
  private keepalivePending = 0;
  private shellTimer: ReturnType<typeof setTimeout> | null = null;
  private handshakeTimer: ReturnType<typeof setTimeout> | null = null;
  private pendingHostConfirmation: { fingerprint: string; resolve: (accepted: boolean) => void } | null = null;
  private readyResolve: (() => void) | null = null;
  private readyReject: ((error: Error) => void) | null = null;
  private closeNotified = false;

  constructor(options: SshShellSessionOptions) {
    this.options = options;
    const size = normalizeTerminalSize(options.cols ?? 120, options.rows ?? 40);
    this.cols = size?.cols ?? 120;
    this.rows = size?.rows ?? 40;
  }

  // Opens TCP, runs KEX + host-key confirmation + auth + PTY + shell.
  // Resolves when the shell is ready for input; rejects on any failure
  // before that (onClose also fires). Failures after ready surface only
  // through onClose.
  async connect(): Promise<void> {
    if (this.phase !== 'idle') throw new Error('SSH session already started');
    this.phase = 'version';
    const ready = new Promise<void>((resolve, reject) => {
      this.readyResolve = resolve;
      this.readyReject = reject;
    });
    const handshakeMs = this.options.handshakeTimeoutMs ?? 90_000;
    this.handshakeTimer = setTimeout(
      () => this.fail(new Error('SSH handshake timed out')),
      handshakeMs,
    );
    try {
      this.socket = await this.openSocket();
      if (this.phase === 'closed') throw new Error('SSH session closed during connect');
      this.status('version_exchange', 'Exchanging SSH protocol versions');
      await this.write(this.transport.getLocalIdentification());
    } catch (error) {
      this.fail(error);
      throw error instanceof Error ? error : new Error(String(error));
    }
    void this.readLoop();
    return ready;
  }

  sendInput(bytes: Uint8Array): void {
    if (this.phase === 'closed' || bytes.length === 0) return;
    if (this.queuedBytes + bytes.length > MAX_QUEUED_INPUT) {
      throw new Error('Terminal input queue limit exceeded');
    }
    // Copy: callers may reuse their buffer.
    this.inputQueue.push(bytes.slice());
    this.queuedBytes += bytes.length;
    void this.flushInput();
  }

  async resize(cols: number, rows: number): Promise<void> {
    const size = normalizeTerminalSize(cols, rows);
    if (!size) throw new Error('Invalid terminal size');
    this.cols = size.cols;
    this.rows = size.rows;
    if (this.phase === 'ready') {
      await this.sendEncrypted(this.shellChannel.buildWindowChange(size.cols, size.rows));
    }
    // Before ready the stored size is used for the PTY request.
  }

  close(reason = 'closed_by_client'): void {
    this.teardown(reason);
  }

  get isReady(): boolean {
    return this.phase === 'ready';
  }

  private async openSocket(): Promise<SshSocketLike> {
    const addresses = this.options.connectAddresses?.length
      ? this.options.connectAddresses
      : [this.options.host];
    const timeoutMs = this.options.connectTimeoutMs ?? 15_000;
    let lastError: unknown = new Error('No SSH target address is available');
    for (const address of addresses) {
      let socket: SshSocketLike | null = null;
      try {
        socket = this.options.connectSocket
          ? await this.options.connectSocket(address, this.options.port)
          : await this.defaultConnect(address, this.options.port);
        if (socket.opened) {
          let timer: ReturnType<typeof setTimeout> | undefined;
          try {
            await Promise.race([
              socket.opened,
              new Promise<never>((_, reject) => {
                timer = setTimeout(() => reject(new Error('TCP connection timed out')), timeoutMs);
              }),
            ]);
          } finally {
            if (timer) clearTimeout(timer);
          }
        }
        this.status('tcp_connected', `Connected to ${address}:${this.options.port}`);
        return socket;
      } catch (error) {
        lastError = error;
        try { socket?.close(); } catch { /* already closed */ }
      }
    }
    throw lastError;
  }

  private async defaultConnect(host: string, port: number): Promise<SshSocketLike> {
    // Dynamic import so this module also loads under Node (tests inject
    // connectSocket instead). In Workers, wrangler externalizes
    // cloudflare:sockets.
    const mod = await import('cloudflare:sockets' as string) as {
      connect: (address: { hostname: string; port: number }, options: unknown) => SshSocketLike;
    };
    return mod.connect(
      { hostname: toSocketHostname(host), port },
      { secureTransport: 'off', allowHalfOpen: false },
    );
  }

  private async readLoop(): Promise<void> {
    if (!this.socket) return;
    const reader = this.socket.readable.getReader();
    try {
      while (this.phase !== 'closed') {
        const { value, done } = await reader.read();
        if (done) {
          if (this.phase !== 'closed') {
            this.status('remote_closed', 'The SSH server closed the connection');
            this.teardown('remote_closed');
          }
          return;
        }
        if (value && value.length > 0) await this.consume(value);
      }
    } catch (error) {
      if (this.phase !== 'closed') this.fail(error);
    } finally {
      try { reader.releaseLock(); } catch { /* ignored */ }
    }
  }

  private async consume(data: Uint8Array): Promise<void> {
    if (this.phase === 'version') {
      const merged = new Uint8Array(this.versionBuffer.length + data.length);
      merged.set(this.versionBuffer);
      merged.set(data, this.versionBuffer.length);
      if (merged.length > MAX_VERSION_BYTES) throw new Error('SSH identification banner is too large');
      this.versionBuffer = merged;
      let start = 0;
      while (true) {
        const newline = this.versionBuffer.indexOf(0x0a, start);
        if (newline < 0) return;
        const bytes = this.versionBuffer.subarray(start, newline + 1);
        start = newline + 1;
        const line = this.decoder.decode(bytes).replace(/\r?\n$/, '');
        if (!line.startsWith('SSH-')) continue;
        if (!isSSH2Identification(line)) throw new Error('The server does not support SSH 2.0');
        this.transport.setRemoteVersion(line);
        const remaining = this.versionBuffer.subarray(start);
        this.versionBuffer = new Uint8Array();
        this.phase = 'kex';
        this.status('version_ready', 'Version exchange complete; negotiating keys');
        this.localKex = KEXInitBuilder.build();
        await this.sendPlain(this.localKex);
        if (remaining.length > 0) {
          this.parser.feed(remaining);
          await this.processPackets();
        }
        return;
      }
    }
    this.parser.feed(data);
    await this.processPackets();
  }

  private async processPackets(): Promise<void> {
    while (this.phase !== 'closed') {
      // NEWKEYS may enable inbound encryption while this same TCP chunk still
      // contains encrypted packets, so recompute framing on every iteration.
      const spec = this.decryptor ? getCipherSpec(this.cipherS2C) : null;
      const mac = this.decryptor ? getMacSpec(this.macS2C) : null;
      const packet = await this.parser.nextPacket(
        spec?.blockSize ?? 8,
        this.decryptor ? (data, sequence, aad, commit) => this.decryptor!.decrypt(data, sequence, aad, commit) : (data) => data,
        spec?.aead ? 'gcm' : mac?.etm ? 'etm' : 'standard',
        mac?.length ?? 0,
        this.verifier ? (data, macBytes, sequence) => this.verifier!.verify(data, sequence, macBytes) : undefined,
      );
      if (!packet) return;
      await this.handlePacket(packet);
    }
  }

  private async handlePacket(packet: SSHPacket): Promise<void> {
    const type = packet.payload[0];
    if (type === SSH_MSG_DISCONNECT) {
      this.validateDisconnect(packet.payload);
      this.status('remote_closed', 'The SSH server closed the connection');
      this.teardown('remote_closed');
      return;
    }
    if (type === SSH_MSG_IGNORE) {
      const data = this.readBytes(packet.payload, 1);
      if (data.next !== packet.payload.length) throw new Error('Malformed SSH ignore message');
      return;
    }
    if (type === SSH_MSG_DEBUG) {
      this.validateDebug(packet.payload);
      return;
    }
    if (type === SSH_MSG_UNIMPLEMENTED) {
      if (packet.payload.length !== 5) throw new Error('Malformed SSH unimplemented message');
      return;
    }
    if (type === SSH_MSG_GLOBAL_REQUEST) {
      await this.handleGlobalRequest(packet.payload);
      return;
    }
    if (type === SSH_MSG_REQUEST_SUCCESS || type === SSH_MSG_REQUEST_FAILURE) {
      this.keepalivePending = 0;
      return;
    }
    if (type === SSH_MSG_CHANNEL_OPEN) {
      // Server-initiated channels (agent/X11 forwarding) are not supported.
      await this.rejectServerChannelOpen(packet.payload);
      return;
    }
    if (type === SSH_MSG_KEXINIT && this.phase !== 'kex' && this.phase !== 'host-confirm') {
      throw new Error('Server-initiated SSH rekey is not supported');
    }
    if (this.phase === 'kex' || this.phase === 'host-confirm') await this.handleKex(type, packet.payload);
    else if (this.phase === 'auth') await this.handleAuth(type, packet.payload);
    else if (this.phase === 'pty' || this.phase === 'shell' || this.phase === 'ready') {
      if (type === SSH_MSG_EXT_INFO) return; // post-auth extension info: ignore
      await this.handleChannel(type, packet.payload);
    }
  }

  private async handleKex(type: number, payload: Uint8Array): Promise<void> {
    if (this.ignoreNextKexPacket) {
      this.ignoreNextKexPacket = false;
      return;
    }
    if (type === SSH_MSG_KEXINIT) {
      if (this.encryptor) throw new Error('SSH rekey is not supported by this terminal session');
      if (this.remoteKex) throw new SSHKeyExchangeError('Duplicate SSH KEXINIT');
      this.remoteKex = payload;
      const client = parseKEXInit(this.localKex!);
      const server = parseKEXInit(payload);
      this.kexName = negotiate(filterExtInfo(client.kexAlgorithms), filterExtInfo(server.kexAlgorithms), 'key exchange algorithm');
      this.hostKeyAlgorithm = negotiate(client.hostKeyAlgorithms, server.hostKeyAlgorithms, 'host key algorithm');
      this.ignoreNextKexPacket = server.firstKexPacketFollows
        && (filterExtInfo(server.kexAlgorithms)[0] !== this.kexName || server.hostKeyAlgorithms[0] !== this.hostKeyAlgorithm);
      this.cipherC2S = negotiate(client.encryptionC2S, server.encryptionC2S, 'client cipher');
      this.cipherS2C = negotiate(client.encryptionS2C, server.encryptionS2C, 'server cipher');
      // OpenSSH AEAD ciphers authenticate packets internally, independently per direction.
      this.macC2S = getCipherSpec(this.cipherC2S).aead
        ? 'none' : negotiate(client.macC2S, server.macC2S, 'client MAC');
      this.macS2C = getCipherSpec(this.cipherS2C).aead
        ? 'none' : negotiate(client.macC2S, server.macS2C, 'server MAC');
      if (negotiate(client.compressionC2S, server.compressionC2S, 'client compression') !== 'none'
        || negotiate(client.compressionS2C, server.compressionS2C, 'server compression') !== 'none') {
        throw new Error('SSH compression is not supported');
      }
      this.status('kex_negotiated', this.kexName);
    }
    if (type === SSH_MSG_KEXINIT || type === SSH_MSG_KEX_ECDH_REPLY) {
      try {
        if (type === SSH_MSG_KEXINIT) await this.sendEcdhInit();
        else await this.handleEcdhReply(payload);
      } catch (error) {
        if (this.kexName === KEX_ALGORITHM_MLKEM768X25519_SHA256) {
          // RFC 4253 / RFC 10042: SSH_DISCONNECT_KEY_EXCHANGE_FAILED (3).
          const disconnect = concat(new Uint8Array([SSH_MSG_DISCONNECT]), encodeUint32(3),
            encodeString('SSH key exchange failed'), encodeString(''));
          try {
            if (this.encryptor) await this.sendEncrypted(disconnect);
            else await this.sendPlain(disconnect);
          } catch { /* The transport may already be closed. */ }
          // A failed negotiated hybrid exchange is terminal; never reconnect
          // repeatedly or silently renegotiate a weaker algorithm.
          if (!(error instanceof SSHAuthDefectError)) {
            throw new SSHKeyExchangeError(error instanceof Error ? error.message : 'SSH key exchange failed');
          }
        }
        throw error;
      } finally {
        if (type === SSH_MSG_KEX_ECDH_REPLY) this.clearEphemeralKeys();
      }
      return;
    }
    if (type === SSH_MSG_NEWKEYS) {
      if (!this.keys || !this.encryptor) throw new Error('Received NEWKEYS before completing key exchange');
      // The server's new keys apply only to subsequent inbound packets.
      await this.enableInboundEncryption();
      this.phase = 'auth';
      this.status('authenticating', 'Encrypted transport established; authenticating');
      await this.sendEncrypted(new Uint8Array([SSH_MSG_SERVICE_REQUEST, ...encodeString('ssh-userauth')]));
    }
  }

  private async sendEcdhInit(): Promise<void> {
    if (this.kexName === KEX_ALGORITHM_MLKEM768X25519_SHA256) {
      this.hybridPair = await MlKem768X25519KeyExchange.generateKeyPair();
      this.clientPublic = this.hybridPair.publicKey;
      await this.sendPlain(MlKem768X25519KeyExchange.buildInit(this.clientPublic));
      return;
    }
    if (this.kexName && isCurve25519KEXAlgorithm(this.kexName)) {
      this.curvePair = await Curve25519KeyExchange.generateKeyPair();
      this.clientPublic = await Curve25519KeyExchange.exportRawPublicKey(this.curvePair);
      await this.sendPlain(Curve25519KeyExchange.buildInit(this.clientPublic));
      return;
    }
    if (this.kexName === KEX_ALGORITHM_ECDH_NISTP256) {
      this.ecdhPair = await ECDHKeyExchange.generateKeyPair();
      this.clientPublic = await ECDHKeyExchange.exportRawPublicKey(this.ecdhPair);
      await this.sendPlain(ECDHKeyExchange.buildInit(this.clientPublic));
      return;
    }
    throw new Error(`Unsupported key exchange algorithm: ${this.kexName ?? 'none'}`);
  }

  private async handleEcdhReply(payload: Uint8Array): Promise<void> {
    if (!this.kexName || !this.clientPublic || !this.localKex || !this.remoteKex) throw new Error('Unexpected key exchange reply');
    const { hostKey, serverRawPublicKey, signature } = this.kexName === KEX_ALGORITHM_MLKEM768X25519_SHA256
      ? MlKem768X25519KeyExchange.parseReply(payload)
      : ECDHKeyExchange.parseReply(payload);
    let sharedSecret: Uint8Array;
    let hash: Uint8Array;
    if (this.kexName === KEX_ALGORITHM_MLKEM768X25519_SHA256) {
      const pair = this.hybridPair;
      this.hybridPair = null;
      if (!pair) throw new Error('Missing hybrid key exchange key');
      sharedSecret = await MlKem768X25519KeyExchange.computeSharedSecret(pair, serverRawPublicKey);
      // Same SHA-256 transcript as X25519, but with the hybrid SSH string K.
      hash = await Curve25519KeyExchange.computeExchangeHash(this.transport.getLocalVersion(), this.transport.getRemoteVersion(), this.localKex, this.remoteKex, hostKey, this.clientPublic, serverRawPublicKey, sharedSecret);
    } else if (isCurve25519KEXAlgorithm(this.kexName)) {
      if (!this.curvePair) throw new Error('Missing Curve25519 key');
      sharedSecret = await Curve25519KeyExchange.computeSharedSecret(this.curvePair.privateKey, serverRawPublicKey);
      hash = await Curve25519KeyExchange.computeExchangeHash(this.transport.getLocalVersion(), this.transport.getRemoteVersion(), this.localKex, this.remoteKex, hostKey, this.clientPublic, serverRawPublicKey, sharedSecret);
    } else {
      if (!this.ecdhPair) throw new Error('Missing ECDH key');
      sharedSecret = await ECDHKeyExchange.computeSharedSecret(this.ecdhPair.privateKey, serverRawPublicKey);
      hash = await ECDHKeyExchange.computeExchangeHash(this.transport.getLocalVersion(), this.transport.getRemoteVersion(), this.localKex, this.remoteKex, hostKey, this.clientPublic, serverRawPublicKey, sharedSecret);
    }
    const keyTypeLength = readUint32(hostKey, 0);
    if (keyTypeLength > 128 || keyTypeLength + 4 > hostKey.length) throw new Error('Malformed SSH host key');
    const keyType = this.decoder.decode(hostKey.subarray(4, 4 + keyTypeLength));
    if (!this.isHostKeyAlgorithmCompatible(this.hostKeyAlgorithm, keyType)) throw new Error(`Server used ${keyType}, but negotiated ${this.hostKeyAlgorithm ?? 'no host key algorithm'}`);
    const fingerprint = `SHA256:${this.base64(new Uint8Array(await crypto.subtle.digest('SHA-256', toBufferSource(hostKey))))}`;
    if (!await this.verifyHostSignature(hostKey, signature, hash)) throw new SSHAuthDefectError('SSH host key signature verification failed');
    const trust = classifyHostKey(this.options.expectedFingerprint, fingerprint);
    if (trust !== 'trusted') {
      // Host-confirm phase: the read loop is parked here, so no further
      // packet (and no credential) is processed until the caller decides.
      const accepted = await this.confirmHostKey(fingerprint, keyType);
      if (!accepted) throw new SSHAuthDefectError('Host key was not accepted');
    }
    this.status('host_key_verified', `Host key verified (${keyType})`);

    this.sessionId ??= hash;
    const c2s = getCipherSpec(this.cipherC2S);
    const s2c = getCipherSpec(this.cipherS2C);
    this.keys = await KeyDerivation.deriveKeys(
      sharedSecret,
      hash,
      this.sessionId,
      c2s.ivLength,
      s2c.ivLength,
      getMacSpec(this.macC2S).keyLength,
      getMacSpec(this.macS2C).keyLength,
      c2s.keyLength,
      s2c.keyLength,
    );
    // Each direction switches independently at its NEWKEYS boundary. Sending
    // ours now also works with servers that wait before sending their NEWKEYS.
    await this.sendPlain(new Uint8Array([SSH_MSG_NEWKEYS]));
    await this.enableOutboundEncryption();
  }

  private clearEphemeralKeys(): void {
    this.hybridPair = null;
    this.curvePair = null;
    this.ecdhPair = null;
    this.clientPublic = null;
  }

  private async confirmHostKey(fingerprint: string, keyType: string): Promise<boolean> {
    this.phase = 'host-confirm';
    this.status('host_key_confirmation', 'Confirm this host key before credentials are sent');
    const timeoutMs = this.options.hostKeyTimeoutMs ?? 60_000;
    const accepted = await new Promise<boolean>((resolve) => {
      let settled = false;
      const finish = (value: boolean): void => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (this.pendingHostConfirmation?.fingerprint === fingerprint) this.pendingHostConfirmation = null;
        resolve(value);
      };
      const timer = setTimeout(() => finish(false), timeoutMs);
      this.pendingHostConfirmation = { fingerprint, resolve: finish };
      // The decision handler is registered before the caller is notified.
      Promise.resolve()
        .then(() => this.options.onHostKey ? this.options.onHostKey(fingerprint, keyType) : false)
        .then((value) => finish(value === true), () => finish(false));
    });
    if (accepted && this.phase === 'host-confirm') this.phase = 'kex';
    return accepted;
  }

  private async verifyHostSignature(hostKey: Uint8Array, signature: Uint8Array, hash: Uint8Array): Promise<boolean> {
    let offset = 0;
    const keyType = this.readString(hostKey, offset); offset = keyType.next;
    let sigOffset = 0;
    const signatureType = this.readString(signature, sigOffset); sigOffset = signatureType.next;
    const signatureField = this.readBytes(signature, sigOffset);
    if (signatureField.next !== signature.length) throw new Error('Malformed SSH host signature');
    const rawSignature = signatureField.value;
    if (keyType.value === COMPOSITE_HOST_KEY) {
      if (this.hostKeyAlgorithm !== COMPOSITE_HOST_KEY || signatureType.value !== COMPOSITE_HOST_KEY) {
        throw new Error('Composite host key or signature does not match the negotiated algorithm');
      }
      return verifyCompositeHostSignature(hostKey, offset, rawSignature, hash);
    }
    if (keyType.value === 'ssh-ed25519') {
      if (this.hostKeyAlgorithm !== 'ssh-ed25519' || signatureType.value !== 'ssh-ed25519') throw new Error('Ed25519 host key or signature does not match the negotiated algorithm');
      const keyField = this.readBytes(hostKey, offset);
      if (keyField.next !== hostKey.length || keyField.value.length !== 32 || rawSignature.length !== 64) throw new Error('Malformed Ed25519 host key or signature');
      const rawKey = keyField.value;
      const key = await crypto.subtle.importKey('raw', toBufferSource(rawKey), { name: 'Ed25519' }, false, ['verify']);
      return crypto.subtle.verify('Ed25519', key, toBufferSource(rawSignature), toBufferSource(hash));
    }
    if (keyType.value.startsWith('ecdsa-sha2-nistp')) {
      if (this.hostKeyAlgorithm !== keyType.value || signatureType.value !== keyType.value) throw new Error('ECDSA host key or signature does not match the negotiated algorithm');
      const curveName = this.readString(hostKey, offset); offset = curveName.next;
      const keyField = this.readBytes(hostKey, offset);
      if (keyField.next !== hostKey.length) throw new Error('Malformed ECDSA host key');
      const rawKey = keyField.value;
      const curve = keyType.value.endsWith('256') ? 'P-256' : keyType.value.endsWith('384') ? 'P-384' : 'P-521';
      if (curveName.value !== keyType.value.replace('ecdsa-sha2-', '')) throw new Error('ECDSA curve name does not match the host key type');
      const digest = curve === 'P-256' ? 'SHA-256' : curve === 'P-384' ? 'SHA-384' : 'SHA-512';
      const coordinateBytes = curve === 'P-256' ? 32 : curve === 'P-384' ? 48 : 66;
      const key = await crypto.subtle.importKey('raw', toBufferSource(rawKey), { name: 'ECDSA', namedCurve: curve }, false, ['verify']);
      return crypto.subtle.verify({ name: 'ECDSA', hash: digest }, key, toBufferSource(this.sshEcdsaToRaw(rawSignature, coordinateBytes)), toBufferSource(hash));
    }
    if (keyType.value === 'ssh-rsa') {
      if (signatureType.value !== 'rsa-sha2-256' && signatureType.value !== 'rsa-sha2-512') throw new Error(`Unsupported RSA host signature type: ${signatureType.value}`);
      if (signatureType.value !== this.hostKeyAlgorithm) throw new Error(`RSA signature ${signatureType.value} does not match negotiated ${this.hostKeyAlgorithm}`);
      const exponent = this.readBytes(hostKey, offset); offset = exponent.next;
      const modulusField = this.readBytes(hostKey, offset);
      if (modulusField.next !== hostKey.length || exponent.value.length === 0 || modulusField.value.length === 0) throw new Error('Malformed RSA host key');
      const modulus = modulusField.value;
      const digest = signatureType.value === 'rsa-sha2-512' ? 'SHA-512' : 'SHA-256';
      const key = await crypto.subtle.importKey('jwk', { kty: 'RSA', e: this.base64UrlUnsigned(exponent.value), n: this.base64UrlUnsigned(modulus), ext: true }, { name: 'RSASSA-PKCS1-v1_5', hash: digest }, false, ['verify']);
      return crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, toBufferSource(rawSignature), toBufferSource(hash));
    }
    throw new Error(`Unsupported host key type: ${keyType.value}`);
  }

  private async enableOutboundEncryption(): Promise<void> {
    if (!this.keys) throw new Error('Session keys are not available');
    const c2s = getCipherSpec(this.cipherC2S);
    this.encryptor = c2s.mode === 'gcm'
      ? new SSHAESGCMCipher(this.keys.encKeyClientToServer.subarray(0, c2s.keyLength), this.keys.ivClientToServer)
      : new SSHAESCTRCipher(this.keys.encKeyClientToServer.subarray(0, c2s.keyLength), this.keys.ivClientToServer);
    await this.encryptor.init();
    if (!c2s.aead) { this.signer = new SSHHMAC(this.macC2S, this.keys.integrityKeyC2S); await this.signer.init(); }
  }

  private async enableInboundEncryption(): Promise<void> {
    if (!this.keys) throw new Error('Session keys are not available');
    const s2c = getCipherSpec(this.cipherS2C);
    this.decryptor = s2c.mode === 'gcm'
      ? new SSHAESGCMCipher(this.keys.encKeyServerToClient.subarray(0, s2c.keyLength), this.keys.ivServerToClient)
      : new SSHAESCTRCipher(this.keys.encKeyServerToClient.subarray(0, s2c.keyLength), this.keys.ivServerToClient);
    await this.decryptor.init();
    if (!s2c.aead) { this.verifier = new SSHHMAC(this.macS2C, this.keys.integrityKeyS2C); await this.verifier.init(); }
  }

  private async handleAuth(type: number, payload: Uint8Array): Promise<void> {
    if (type === SSH_MSG_EXT_INFO) {
      if (this.authRequestSent) throw new Error('Unexpected SSH extension information after authentication started');
      this.serverSigAlgs = parseServerSigAlgs(payload);
      return;
    }
    if (type === SSH_MSG_SERVICE_ACCEPT) {
      const service = this.readString(payload, 1);
      if (service.next !== payload.length || service.value !== 'ssh-userauth') throw new Error('Invalid SSH user authentication service acceptance');
      if (this.authRequestSent) throw new Error('Duplicate SSH user authentication service acceptance');
      const request = this.options.authMethod === 'publickey'
        ? await SSHAuth.buildPublicKeyAuthRequest(this.options.username, this.options.privateKey!, this.sessionId!, this.serverSigAlgs, this.options.keyPassphrase)
        : SSHAuth.buildPasswordAuthRequest(this.options.username, this.options.password!);
      this.authRequestSent = true;
      // 私钥与口令一经使用即从内存清除，避免后续交互期间泄漏。
      if (this.options.authMethod === 'publickey') { this.options.privateKey = undefined; this.options.keyPassphrase = undefined; }
      await this.sendEncrypted(request);
      return;
    }
    if (type === SSH_MSG_USERAUTH_INFO_REQUEST) {
      if (this.options.authMethod !== 'password' || this.passwordAuthMethod !== 'keyboard-interactive' || !this.authRequestSent) {
        throw new Error('Unexpected SSH keyboard-interactive challenge');
      }
      this.keyboardInteractiveRounds++;
      if (this.keyboardInteractiveRounds > 16) throw new Error('Too many SSH keyboard-interactive challenge rounds');
      const challenge = SSHAuth.parseKeyboardInteractiveChallenge(payload);
      let responses: string[];
      if (challenge.prompts.length === 0) {
        responses = [];
      } else {
        if (this.keyboardInteractivePasswordSent || this.options.password === undefined) {
          throw new Error('SSH keyboard-interactive requested credentials more than once');
        }
        responses = SSHAuth.passwordResponsesForChallenge(challenge, this.options.password, {
          username: this.options.username,
          host: this.options.host,
        });
      }
      const response = SSHAuth.buildKeyboardInteractiveResponse(responses);
      if (responses.length > 0) {
        this.keyboardInteractivePasswordSent = true;
        this.options.password = undefined;
      }
      await this.sendEncrypted(response);
      return;
    }
    if (type === SSH_MSG_USERAUTH_SUCCESS) {
      if (payload.length !== 1) throw new Error('Malformed SSH authentication success');
      if (!this.authRequestSent) throw new Error('SSH authentication completed before credentials were sent');
      this.options.password = undefined;
      this.options.privateKey = undefined;
      this.status('auth_success', 'SSH authentication succeeded; opening terminal');
      this.phase = 'pty';
      this.startKeepalive();
      await this.sendEncrypted(this.shellChannel.buildOpenSession(0));
      return;
    }
    if (type === SSH_MSG_USERAUTH_FAILURE) {
      if (!this.authRequestSent) throw new Error('SSH authentication failed before credentials were sent');
      const methods = this.validateAuthFailure(payload);
      if (this.options.authMethod === 'password'
        && this.passwordAuthMethod === 'password'
        && this.options.password !== undefined
        && methods.includes('keyboard-interactive')) {
        this.passwordAuthMethod = 'keyboard-interactive';
        await this.sendEncrypted(SSHAuth.buildKeyboardInteractiveAuthRequest(this.options.username));
        return;
      }
      this.options.password = undefined;
      throw new SSHAuthDefectError('SSH authentication failed');
    }
    // USERAUTH_BANNER (53) and anything else during auth is ignored.
  }

  private async handleChannel(type: number, payload: Uint8Array): Promise<void> {
    if (payload.length < 5) throw new Error('Malformed SSH channel message');
    const channelID = readUint32(payload, 1);
    if (channelID !== 0) throw new Error('SSH channel message has an unknown recipient');
    const channel = this.shellChannel;
    if (type === SSH_MSG_CHANNEL_OPEN_CONFIRMATION) {
      channel.handleOpenConfirmation(payload);
      if (this.phase !== 'pty') throw new Error('Unexpected shell channel open confirmation');
      this.pendingChannelRequest = 'pty';
      await this.sendEncrypted(channel.buildPTYRequest(this.cols, this.rows, this.options.term ?? 'xterm-256color'));
      return;
    }
    if (type === SSH_MSG_CHANNEL_OPEN_FAILURE) {
      channel.handleOpenFailure(payload);
      throw new Error('SSH server rejected the session channel');
    }
    if (type === SSH_MSG_CHANNEL_SUCCESS || type === SSH_MSG_CHANNEL_FAILURE) {
      channel.handleRequestResult(payload);
      const pending = this.pendingChannelRequest;
      if (!pending || pending !== this.phase) throw new Error('Unexpected SSH channel request result');
      this.pendingChannelRequest = null;
      if (type === SSH_MSG_CHANNEL_FAILURE) throw new Error(`SSH server rejected the ${pending === 'pty' ? 'PTY' : pending} request`);
      if (pending === 'pty') {
        this.phase = 'shell';
        this.pendingChannelRequest = 'shell';
        await this.sendEncrypted(channel.buildShellRequest());
        // Some servers never answer the shell request; first output (or
        // this timer) also marks the shell ready.
        this.shellTimer = setTimeout(() => this.markReady(), 3000);
      } else this.markReady();
      return;
    }
    if (type === SSH_MSG_CHANNEL_DATA) {
      const output = channel.handleChannelData(payload);
      if (this.phase === 'shell') this.markReady();
      this.options.onData?.(output.slice());
      await this.adjustLocalWindow(channel);
      return;
    }
    if (type === SSH_MSG_CHANNEL_EXTENDED_DATA) {
      const output = channel.handleExtendedData(payload);
      if (this.phase === 'shell') this.markReady();
      this.options.onData?.(output.slice());
      await this.adjustLocalWindow(channel);
      return;
    }
    if (type === SSH_MSG_CHANNEL_REQUEST) {
      // exit-status / exit-signal and friends: acknowledge refusal only
      // when the server asked for a reply.
      const request = this.readString(payload, 5);
      const offset = request.next;
      if (offset >= payload.length || payload[offset] > 1) throw new Error('Malformed channel request');
      if (payload[offset]) {
        const reply = new Uint8Array(5);
        reply[0] = SSH_MSG_CHANNEL_FAILURE;
        new DataView(reply.buffer).setUint32(1, channel.getRemoteChannelID());
        await this.sendEncrypted(reply);
      }
      return;
    }
    if (type === SSH_MSG_CHANNEL_WINDOW_ADJUST) {
      channel.handleWindowAdjust(payload);
      void this.flushInput();
      return;
    }
    if (type === SSH_MSG_CHANNEL_EOF) {
      channel.handleEof(payload);
      this.status('remote_eof', 'SSH server finished sending output');
      return;
    }
    if (type === SSH_MSG_CHANNEL_CLOSE) {
      channel.handleClose(payload);
      if (!channel.hasSentClose()) {
        try { await this.sendEncrypted(channel.buildClose()); } catch { /* closing anyway */ }
      }
      this.status('session_ended', 'SSH session ended');
      this.teardown('session_ended');
    }
  }

  private async rejectServerChannelOpen(payload: Uint8Array): Promise<void> {
    const channelType = this.readString(payload, 1);
    const offset = channelType.next;
    if (offset + 12 > payload.length) throw new Error('Malformed channel open request');
    const senderChannel = readUint32(payload, offset);
    if (!this.encryptor) return;
    const reply = concat(
      new Uint8Array([SSH_MSG_CHANNEL_OPEN_FAILURE]),
      encodeUint32(senderChannel),
      encodeUint32(1), // SSH_OPEN_ADMINISTRATIVELY_PROHIBITED
      encodeString('Channel type not supported'),
      encodeString(''),
    );
    await this.sendEncrypted(reply);
  }

  private markReady(): void {
    if (this.phase === 'ready' || this.phase === 'closed') return;
    if (this.shellTimer) clearTimeout(this.shellTimer);
    this.shellTimer = null;
    if (this.handshakeTimer) clearTimeout(this.handshakeTimer);
    this.handshakeTimer = null;
    this.pendingChannelRequest = null;
    this.phase = 'ready';
    this.status('shell_ready', 'Shell is ready');
    const resolve = this.readyResolve;
    this.readyResolve = null;
    this.readyReject = null;
    resolve?.();
    void this.flushInput();
  }

  private async flushInput(): Promise<void> {
    if (this.flushingInput || this.phase !== 'ready') return;
    this.flushingInput = true;
    try {
      while (this.inputQueue.length > 0 && this.phase === 'ready') {
        const first = this.inputQueue[0];
        const chunk = this.shellChannel.takeChannelDataChunk(first, this.queueHeadOffset);
        if (!chunk) return;
        await this.sendChannelData(this.shellChannel, chunk);
        this.queueHeadOffset += chunk.bytesConsumed;
        this.queuedBytes -= chunk.bytesConsumed;
        if (this.queueHeadOffset === first.length) {
          this.inputQueue.shift();
          this.queueHeadOffset = 0;
        }
      }
    } catch (error) {
      if (this.phase !== 'closed') this.fail(error);
    } finally {
      this.flushingInput = false;
    }
  }

  private async adjustLocalWindow(channel: SSHChannel): Promise<void> {
    const amount = channel.takeLocalWindowAdjustment(LOCAL_WINDOW_THRESHOLD);
    if (amount !== null) await this.sendEncrypted(channel.buildWindowAdjust(amount));
  }

  private async handleGlobalRequest(payload: Uint8Array): Promise<void> {
    if (payload.length < 6) throw new Error('Malformed global request');
    const nameLength = readUint32(payload, 1);
    if (5 + nameLength >= payload.length) throw new Error('Malformed global request');
    try { new TextDecoder('utf-8', { fatal: true }).decode(payload.subarray(5, 5 + nameLength)); }
    catch { throw new Error('Malformed global request name'); }
    if (payload[5 + nameLength] > 1) throw new Error('Malformed global request reply flag');
    const wantsReply = payload[5 + nameLength] === 1;
    if (wantsReply && this.encryptor) await this.sendEncrypted(new Uint8Array([SSH_MSG_REQUEST_FAILURE]));
  }

  private startKeepalive(): void {
    this.keepaliveTimer = setInterval(() => {
      if (this.phase === 'closed') return;
      if (this.keepalivePending >= 3) {
        this.fail(new Error('SSH keepalive timed out'));
        return;
      }
      this.keepalivePending++;
      const payload = new Uint8Array(1 + 4 + KEEPALIVE_NAME.length + 1);
      payload[0] = SSH_MSG_GLOBAL_REQUEST;
      new DataView(payload.buffer).setUint32(1, KEEPALIVE_NAME.length, false);
      payload.set(KEEPALIVE_NAME, 5);
      payload[payload.length - 1] = 1;
      void this.sendEncrypted(payload).catch((error) => {
        if (this.phase !== 'closed') this.fail(error);
      });
    }, 25_000);
  }

  private async sendPlain(payload: Uint8Array): Promise<void> {
    await this.serialSend(async () => {
      const packet = await SSHPacketBuilder.build(payload, 8, null, this.sendSequence);
      this.sendSequence = nextSequenceNumber(this.sendSequence);
      await this.write(packet);
    });
  }

  private outboundPacketMode(): 'gcm' | 'etm' | 'standard' {
    if (getCipherSpec(this.cipherC2S).aead) return 'gcm';
    return getMacSpec(this.macC2S).etm ? 'etm' : 'standard';
  }

  private async sendEncrypted(payload: Uint8Array): Promise<void> {
    await this.serialSend(async () => {
      if (!this.encryptor) throw new Error('SSH encryption is not initialized');
      const spec = getCipherSpec(this.cipherC2S);
      const packet = await SSHPacketBuilder.build(payload, spec.blockSize, (data, sequence, aad) => this.encryptor!.encrypt(data, sequence, aad), this.sendSequence,
        this.outboundPacketMode(),
        this.signer ? (data, sequence) => this.signer!.sign(data, sequence) : undefined);
      this.sendSequence = nextSequenceNumber(this.sendSequence);
      await this.write(packet);
    });
  }

  private async sendChannelData(channel: SSHChannel, chunk: ChannelDataChunk): Promise<void> {
    await this.serialSend(async () => {
      if (!this.encryptor) throw new Error('SSH encryption is not initialized');
      const spec = getCipherSpec(this.cipherC2S);
      const packet = await SSHPacketBuilder.buildWithPayloadWriter(chunk.payloadLength, (target, offset) => channel.writeChannelDataPayload(target, offset, chunk.source, chunk.sourceOffset, chunk.bytesConsumed), spec.blockSize, (data, sequence, aad) => this.encryptor!.encrypt(data, sequence, aad), this.sendSequence,
        this.outboundPacketMode(),
        this.signer ? (data, sequence) => this.signer!.sign(data, sequence) : undefined);
      this.sendSequence = nextSequenceNumber(this.sendSequence);
      await this.write(packet);
    });
  }

  private async serialSend(operation: () => Promise<void>): Promise<void> {
    const next = this.sendChain.then(operation);
    this.sendChain = next.catch(() => undefined);
    await next;
  }

  private async write(data: Uint8Array): Promise<void> {
    if (!this.socket) throw new Error('SSH socket is not connected');
    const writer = this.writer ?? this.socket.writable.getWriter();
    this.writer = writer;
    await writer.write(data);
  }

  private readBytes(bytes: Uint8Array, offset: number): { value: Uint8Array; next: number } {
    if (offset + 4 > bytes.length) throw new Error('Malformed SSH key data');
    const length = readUint32(bytes, offset);
    if (length > bytes.length - offset - 4) throw new Error('Malformed SSH key data');
    return { value: bytes.subarray(offset + 4, offset + 4 + length), next: offset + 4 + length };
  }

  private readString(bytes: Uint8Array, offset: number): { value: string; next: number } {
    const field = this.readBytes(bytes, offset);
    try {
      return { value: new TextDecoder('utf-8', { fatal: true }).decode(field.value), next: field.next };
    } catch {
      throw new Error('Malformed SSH text field');
    }
  }

  private sshEcdsaToRaw(signature: Uint8Array, coordinateBytes: number): Uint8Array {
    const rField = this.readBytes(signature, 0);
    const sField = this.readBytes(signature, rField.next);
    if (sField.next !== signature.length) throw new Error('Malformed ECDSA signature trailing data');
    const trim = (value: Uint8Array): Uint8Array => {
      if (value.length === 0 || (value[0] & 0x80) !== 0) throw new Error('ECDSA signature integers must be positive');
      if (value.length > 1 && value[0] === 0 && (value[1] & 0x80) === 0) throw new Error('ECDSA signature integer is not minimally encoded');
      const normalized = value.length > 1 && value[0] === 0 ? value.subarray(1) : value;
      if (normalized.every((byte) => byte === 0)) throw new Error('ECDSA signature integers must be non-zero');
      return normalized;
    };
    const r = trim(rField.value); const s = trim(sField.value);
    if (r.length > coordinateBytes || s.length > coordinateBytes) throw new Error('Invalid ECDSA signature');
    const result = new Uint8Array(coordinateBytes * 2);
    result.set(r, coordinateBytes - r.length);
    result.set(s, coordinateBytes * 2 - s.length);
    return result;
  }

  private base64(bytes: Uint8Array): string {
    let binary = '';
    for (const byte of bytes) binary += String.fromCharCode(byte);
    return btoa(binary).replace(/=+$/, '');
  }

  private base64UrlUnsigned(bytes: Uint8Array): string {
    let start = 0;
    while (start < bytes.length - 1 && bytes[start] === 0) start++;
    return this.base64(bytes.subarray(start)).replace(/\+/g, '-').replace(/\//g, '_');
  }

  private validateDisconnect(payload: Uint8Array): void {
    if (payload.length < 13) throw new Error('Malformed SSH disconnect message');
    let offset = 5;
    offset = this.readBytes(payload, offset).next;
    offset = this.readBytes(payload, offset).next;
    if (offset !== payload.length) throw new Error('Malformed SSH disconnect message');
  }

  private validateDebug(payload: Uint8Array): void {
    if (payload.length < 10 || payload[1] > 1) throw new Error('Malformed SSH debug message');
    let offset = 2;
    offset = this.readBytes(payload, offset).next;
    offset = this.readBytes(payload, offset).next;
    if (offset !== payload.length) throw new Error('Malformed SSH debug message');
  }

  private validateAuthFailure(payload: Uint8Array): string[] {
    if (payload.length < 6) throw new Error('Malformed SSH authentication failure');
    const methodsLength = readUint32(payload, 1);
    if (methodsLength > payload.length - 6 || methodsLength + 6 !== payload.length) {
      throw new Error('Malformed SSH authentication failure');
    }
    const partialSuccess = payload[payload.length - 1];
    if (partialSuccess > 1) throw new Error('Malformed SSH authentication partial-success flag');
    if (partialSuccess === 1) throw new Error('Multi-factor SSH authentication is not supported');
    let methods: string;
    try { methods = new TextDecoder('utf-8', { fatal: true }).decode(payload.subarray(5, 5 + methodsLength)); }
    catch { throw new Error('Malformed SSH authentication methods'); }
    if (methods && methods.split(',').some((method) => method.length === 0 || !/^[A-Za-z0-9@._+-]+$/.test(method))) {
      throw new Error('Malformed SSH authentication methods');
    }
    return methods ? methods.split(',') : [];
  }

  private isHostKeyAlgorithmCompatible(negotiated: string | null, keyType: string): boolean {
    if (!negotiated) return false;
    if (negotiated === keyType) return true;
    return keyType === 'ssh-rsa' && (negotiated === 'rsa-sha2-256' || negotiated === 'rsa-sha2-512');
  }

  private status(stage: string, message: string): void {
    try { this.options.onStatus?.({ stage, message }); } catch { /* caller bug must not kill the session */ }
  }

  private fail(error: unknown): void {
    const message = error instanceof Error ? error.message : String(error);
    this.status('error', message);
    const reject = this.readyReject;
    this.readyResolve = null;
    this.readyReject = null;
    this.teardown(message);
    reject?.(error instanceof Error ? error : new Error(message));
  }

  private teardown(reason: string): void {
    if (this.phase === 'closed') return;
    const wasReady = this.phase === 'ready';
    this.phase = 'closed';
    this.clearEphemeralKeys();
    if (this.keepaliveTimer) clearInterval(this.keepaliveTimer);
    if (this.shellTimer) clearTimeout(this.shellTimer);
    if (this.handshakeTimer) clearTimeout(this.handshakeTimer);
    this.keepaliveTimer = null;
    this.shellTimer = null;
    this.handshakeTimer = null;
    this.inputQueue = [];
    this.queuedBytes = 0;
    this.pendingHostConfirmation?.resolve(false);
    this.pendingHostConfirmation = null;
    this.options.password = undefined;
    this.options.privateKey = undefined;
    this.options.keyPassphrase = undefined;
    try { this.writer?.releaseLock(); } catch { /* already released */ }
    this.writer = null;
    try { this.socket?.close(); } catch { /* already closed */ }
    this.socket = null;
    if (!wasReady && this.readyReject) {
      const reject = this.readyReject;
      this.readyResolve = null;
      this.readyReject = null;
      reject(new Error(reason));
    }
    if (!this.closeNotified) {
      this.closeNotified = true;
      try { this.options.onClose?.(reason); } catch { /* ignore caller errors */ }
    }
  }
}
