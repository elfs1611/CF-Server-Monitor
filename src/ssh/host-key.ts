// Ported from aozorae/EdgeSSH (https://github.com/aozorae/EdgeSSH),
// src/ssh/host-key.ts, licensed under the Apache License 2.0.
// See LICENSE-EdgeSSH in this directory for the full license text.
// Local change: import paths adjusted ('../types.ts' -> './types.ts').
export type HostKeyTrust = 'trusted' | 'first-seen' | 'changed';

export function classifyHostKey(
  expectedFingerprint: string | undefined,
  fingerprint: string,
): HostKeyTrust {
  if (!expectedFingerprint) return 'first-seen';
  return expectedFingerprint === fingerprint ? 'trusted' : 'changed';
}

