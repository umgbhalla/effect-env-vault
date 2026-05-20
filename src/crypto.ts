/**
 * Cryptographic primitives for effect-env-vault.
 *
 * Stack:
 * - Key encoding: base58 (@scure/base), 32 bytes CSPRNG
 * - KDF: argon2id (@noble/hashes) — memory-hard, ~200ms intentional
 * - AEAD: xchacha20poly1305 (@noble/ciphers) — 192-bit nonce, no collision risk
 */

import { xchacha20poly1305 } from "@noble/ciphers/chacha.js"
import { argon2id } from "@noble/hashes/argon2.js"
import { randomBytes } from "@noble/hashes/utils.js"
import { base58 } from "@scure/base"
import { Effect } from "effect"
import {
  VaultDecryptError,
  VaultInvalidKeyError,
} from "./errors.js"

// ---------------------------------------------------------------------------
// Key format: evk_<env>_<base58(32 bytes)>
// e.g.  evk_production_8x4Kz9mQrL2vN5wXp...
// ---------------------------------------------------------------------------

export type VaultEnv = string

export interface VaultKey {
  env: VaultEnv
  raw: Uint8Array // 32 bytes
  encoded: string // full evk_... string
}

const KEY_PREFIX = "evk"
const KEY_REGEX = /^evk_([a-z0-9]+)_([1-9A-HJ-NP-Za-km-z]{40,50})$/

export const generateKey = (env: VaultEnv): VaultKey => {
  const raw = randomBytes(32)
  const encoded = `${KEY_PREFIX}_${env}_${base58.encode(raw)}`
  return { env, raw, encoded }
}

export const parseKey = (
  encoded: string
): Effect.Effect<VaultKey, VaultInvalidKeyError> => {
  const match = KEY_REGEX.exec(encoded)
  if (!match || !match[1] || !match[2]) {
    return Effect.fail(new VaultInvalidKeyError({ key: encoded }))
  }
  const env = match[1]
  const raw = base58.decode(match[2])
  return Effect.succeed({ env, raw, encoded })
}

// ---------------------------------------------------------------------------
// KDF: argon2id
// Salt is stored in the vault file (16 bytes, fixed per vault on init).
// Same key on two different vaults → different derived keys → no rainbow attack.
// ---------------------------------------------------------------------------

export const KDF_PARAMS = {
  t: 3,      // iterations
  m: 65536,  // 64 MB memory
  p: 4,      // parallel lanes
  dkLen: 32, // 32-byte output (xchacha20poly1305 key size)
} as const

export const deriveKey = (rawKey: Uint8Array, salt: Uint8Array): Uint8Array =>
  argon2id(rawKey, salt, KDF_PARAMS)

// ---------------------------------------------------------------------------
// AEAD: xchacha20poly1305
// Nonce: 24 bytes random per encryption → no collision risk even at scale.
// Wire format: nonce(24) || ciphertext || mac(16)
// ---------------------------------------------------------------------------

export const NONCE_SIZE = 24

export const encrypt = (
  derivedKey: Uint8Array,
  plaintext: string
): Uint8Array => {
  const nonce = randomBytes(NONCE_SIZE)
  const cipher = xchacha20poly1305(derivedKey, nonce)
  const encoded = new TextEncoder().encode(plaintext)
  const ciphertext = cipher.encrypt(encoded)
  // prepend nonce: nonce || ciphertext+tag
  const out = new Uint8Array(NONCE_SIZE + ciphertext.length)
  out.set(nonce, 0)
  out.set(ciphertext, NONCE_SIZE)
  return out
}

export const decrypt = (
  derivedKey: Uint8Array,
  blob: Uint8Array,
  env: string
): Effect.Effect<string, VaultDecryptError> =>
  Effect.try({
    try: () => {
      const nonce = blob.slice(0, NONCE_SIZE)
      const ciphertext = blob.slice(NONCE_SIZE)
      const cipher = xchacha20poly1305(derivedKey, nonce)
      const plaintext = cipher.decrypt(ciphertext)
      return new TextDecoder().decode(plaintext)
    },
    catch: () => new VaultDecryptError({ env }),
  })

export const generateSalt = (): Uint8Array => randomBytes(16)
