/**
 * Vault file format parser/writer and main Vault operations.
 *
 * File format (.env.vault):
 *   VAULT_VERSION=1
 *   VAULT_CIPHER=xchacha20poly1305
 *   VAULT_KDF=argon2id-3-65536-4
 *   VAULT_SALT=<base64>
 *   VAULT_PRODUCTION=<base64(nonce+ciphertext+tag)>
 *   VAULT_DEVELOPMENT=<base64(...)>
 */

import * as fs from "node:fs/promises"
import { Effect } from "effect"
import { base64 } from "@scure/base"
import {
  VaultDecryptError,
  VaultEnvNotFoundError,
  VaultParseError,
  VaultReadError,
  VaultWriteError,
  type VaultError,
} from "./errors.js"
import * as Crypto from "./crypto.js"

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export interface VaultFile {
  version: number
  cipher: string
  kdf: string
  salt: Uint8Array
  blobs: Map<string, Uint8Array> // env (lowercase) → encrypted blob
}

export type EnvMap = Record<string, string>

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

export const parse = (raw: string): Effect.Effect<VaultFile, VaultParseError> =>
  Effect.try({
    try: () => {
      const lines = raw.split(/\r?\n/).filter(l => l.trim() && !l.startsWith("#"))
      const kv: Record<string, string> = {}
      for (const line of lines) {
        const eq = line.indexOf("=")
        if (eq === -1) continue
        const key = line.slice(0, eq).trim()
        const val = line.slice(eq + 1).trim()
        kv[key] = val
      }

      const version = parseInt(kv["VAULT_VERSION"] ?? "0", 10)
      if (version !== 1) throw new Error(`Unsupported vault version: ${version}`)
      if (!kv["VAULT_SALT"]) throw new Error("Missing VAULT_SALT")

      const salt = base64.decode(kv["VAULT_SALT"])
      const blobs = new Map<string, Uint8Array>()

      for (const [key, val] of Object.entries(kv)) {
        if (key.startsWith("VAULT_") && !["VAULT_VERSION", "VAULT_CIPHER", "VAULT_KDF", "VAULT_SALT"].includes(key)) {
          const env = key.slice("VAULT_".length).toLowerCase()
          blobs.set(env, base64.decode(val))
        }
      }

      return {
        version,
        cipher: kv["VAULT_CIPHER"] ?? "xchacha20poly1305",
        kdf: kv["VAULT_KDF"] ?? "argon2id-3-65536-4",
        salt,
        blobs,
      }
    },
    catch: (e) => new VaultParseError({ message: String(e) }),
  })

// ---------------------------------------------------------------------------
// Writer
// ---------------------------------------------------------------------------

export const serialize = (vault: VaultFile): string => {
  const lines: string[] = [
    "# effect-env-vault — safe to commit",
    `VAULT_VERSION=${vault.version}`,
    `VAULT_CIPHER=${vault.cipher}`,
    `VAULT_KDF=${vault.kdf}`,
    `VAULT_SALT=${base64.encode(vault.salt)}`,
    "",
  ]
  for (const [env, blob] of vault.blobs.entries()) {
    lines.push(`VAULT_${env.toUpperCase()}=${base64.encode(blob)}`)
  }
  return lines.join("\n") + "\n"
}

// ---------------------------------------------------------------------------
// File I/O
// ---------------------------------------------------------------------------

export const read = (
  path: string
): Effect.Effect<VaultFile, VaultReadError | VaultParseError> =>
  Effect.tryPromise({
    try: () => fs.readFile(path, "utf8"),
    catch: (e) => new VaultReadError({ path, cause: e }),
  }).pipe(Effect.flatMap(parse))

export const write = (
  path: string,
  vault: VaultFile
): Effect.Effect<void, VaultWriteError> =>
  Effect.tryPromise({
    try: () => fs.writeFile(path, serialize(vault), "utf8"),
    catch: (e) => new VaultWriteError({ path, cause: e }),
  })

// ---------------------------------------------------------------------------
// Create new empty vault
// ---------------------------------------------------------------------------

export const createEmpty = (envs: string[]): VaultFile => ({
  version: 1,
  cipher: "xchacha20poly1305",
  kdf: "argon2id-3-65536-4",
  salt: Crypto.generateSalt(),
  blobs: new Map(),
})

// ---------------------------------------------------------------------------
// Encrypt an env map into the vault for a given env
// ---------------------------------------------------------------------------

export const seal = (
  vault: VaultFile,
  env: string,
  envMap: EnvMap,
  keyRaw: Uint8Array
): VaultFile => {
  const derivedKey = Crypto.deriveKey(keyRaw, vault.salt)
  const plaintext = JSON.stringify(envMap)
  const blob = Crypto.encrypt(derivedKey, plaintext)
  const newBlobs = new Map(vault.blobs)
  newBlobs.set(env.toLowerCase(), blob)
  return { ...vault, blobs: newBlobs }
}

// ---------------------------------------------------------------------------
// Decrypt a vault env blob
// ---------------------------------------------------------------------------

export const unseal = (
  vault: VaultFile,
  env: string,
  keyRaw: Uint8Array
): Effect.Effect<EnvMap, VaultDecryptError | VaultEnvNotFoundError | VaultParseError> => {
  const normalEnv = env.toLowerCase()
  const blob = vault.blobs.get(normalEnv)
  if (!blob) {
    return Effect.fail(
      new VaultEnvNotFoundError({
        env,
        available: Array.from(vault.blobs.keys()),
      })
    )
  }
  const derivedKey = Crypto.deriveKey(keyRaw, vault.salt)
  return Crypto.decrypt(derivedKey, blob, env).pipe(
    Effect.flatMap(plaintext =>
      Effect.try({
        try: () => JSON.parse(plaintext) as EnvMap,
        catch: (e) => new VaultParseError({ message: `Failed to parse decrypted JSON: ${e}` }),
      })
    )
  )
}

// ---------------------------------------------------------------------------
// Mutate: set/unset a value in a vault env
// ---------------------------------------------------------------------------

export const setValue = (
  vault: VaultFile,
  env: string,
  key: string,
  value: string,
  keyRaw: Uint8Array
): Effect.Effect<VaultFile, VaultError> =>
  unseal(vault, env, keyRaw).pipe(
    Effect.map(envMap => {
      const updated = { ...envMap, [key]: value }
      return seal(vault, env, updated, keyRaw)
    })
  )

export const unsetValue = (
  vault: VaultFile,
  env: string,
  key: string,
  keyRaw: Uint8Array
): Effect.Effect<VaultFile, VaultError> =>
  unseal(vault, env, keyRaw).pipe(
    Effect.map(envMap => {
      const updated = { ...envMap }
      delete updated[key]
      return seal(vault, env, updated, keyRaw)
    })
  )
