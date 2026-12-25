# SSH layer (ported from EdgeSSH)

Pure-TypeScript SSH client used by the Web Terminal
(`src/handlers/terminal.js` + `src/durable/SshSession.js`).

## Provenance

Ported from [aozorae/EdgeSSH](https://github.com/aozorae/EdgeSSH)
`src/ssh/*.ts`, `src/backend/session.ts` (shell path only),
`src/backend/security.ts` (SSRF target validation only) and a trimmed
`src/types.ts`, under the Apache License 2.0 — see `LICENSE-EdgeSSH`.
Every ported file carries a header noting its origin. The only local
changes to the protocol files are import-path adjustments
(`../types.ts` → `./types.ts`).

Not ported: SFTP (`sftp.ts`, `sftp-types.ts`), port forwarding, exec
mode, process monitor, system-info probe, accounts/keychain.

## Layout

- `packet.ts`, `kex*.ts`, `algorithms.ts`, `keys.ts`, `crypto.ts`,
  `aes.ts`, `auth*.ts`, `channel.ts`, `transport.ts`, `utils.ts`,
  `host-key*.ts`, `bcrypt-pbkdf.ts` — protocol implementation.
  KEX: mlkem768x25519-sha256 (feature-detected), curve25519-sha256,
  ecdh-sha2-nistp256. Ciphers: AES-GCM / AES-CTR + HMAC-SHA2 (incl. ETM).
  Host keys: Ed25519, ECDSA, RSA-SHA2, composite ML-DSA+Ed25519
  (feature-detected). Auth: password, keyboard-interactive fallback,
  public key (Ed25519 / ECDSA / RSA OpenSSH keys, passphrase supported
  by the session API but not stored by the terminal config).
- `types.ts` — trimmed message constants and packet/KEX types.
- `security.ts` — SSRF guard: `isPrivateAddress`,
  `resolvePublicAddresses` (DNS-over-HTTPS), `assertPublicTarget`.
  Callers must connect to a validated address, not re-resolve the host.
- `session.ts` — `SshShellSession`, callback-driven shell-only session
  extracted from EdgeSSH's `SSHSession`. Host-key confirmation parks
  the handshake in a host-confirm phase: no credential is sent until
  `onHostKey` resolves true (60s default timeout). The TCP connector is
  injectable (`connectSocket`) for tests; by default it dynamically
  imports `cloudflare:sockets`.

## Known limits

- No SSH rekey, compression, agent/X11 forwarding, or multi-factor
  (partial-success) auth.
- One shell channel per session; server-initiated channels are refused.
