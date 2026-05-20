/**
 * Effect v4 ConfigProvider integration.
 *
 * Provides a ConfigProvider that decrypts .env.vault on first yield*,
 * then serves all Config.string/number/redacted/etc. lookups from the
 * decrypted map — fully lazy, never at import time.
 */

import { ConfigProvider, Effect, Layer } from "effect"
import * as V from "./vault.js"
import * as Crypto from "./crypto.js"
import {
  VaultMissingKeyError,
  type VaultError,
} from "./errors.js"

export interface VaultProviderOptions {
  /**
   * Path to the .env.vault file.
   * @default ".env.vault"
   */
  vaultPath?: string
  /**
   * Environment to decrypt (e.g. "production", "development").
   * @default process.env.NODE_ENV ?? "development"
   */
  env?: string
  /**
   * Name of the environment variable holding the vault key.
   * @default "ENV_VAULT_KEY"
   */
  keyEnvVar?: string
}

const resolveEnv = (env?: string): string =>
  env ?? process.env["NODE_ENV"] ?? "development"

/**
 * Build a ConfigProvider backed by the vault.
 * Decryption happens here — call this inside a Layer.effect, not at module load.
 */
export const makeVaultProvider = (
  options: VaultProviderOptions = {}
): Effect.Effect<ConfigProvider.ConfigProvider, VaultError> => {
  const vaultPath = options.vaultPath ?? ".env.vault"
  const env = resolveEnv(options.env)
  const keyEnvVar = options.keyEnvVar ?? "ENV_VAULT_KEY"

  return Effect.gen(function* () {
    // 1. Get the vault key from the environment
    const rawKey = process.env[keyEnvVar]
    if (!rawKey) {
      yield* Effect.fail(new VaultMissingKeyError({ envVar: keyEnvVar }))
    }

    // 2. Parse the vault key
    const vaultKey = yield* Crypto.parseKey(rawKey!)

    // 3. Read + parse vault file
    const vault = yield* V.read(vaultPath)

    // 4. Decrypt the target env blob
    const envMap = yield* V.unseal(vault, env, vaultKey.raw)

    // 5. Return a ConfigProvider backed by the decrypted map
    // ConfigProvider.fromUnknown accepts a plain object and serves its string values
    return ConfigProvider.fromUnknown(envMap)
  })
}

/**
 * Layer that adds the vault ConfigProvider alongside the default env provider.
 * Decryption is deferred until the layer is built (i.e. when the Effect runtime starts).
 *
 * Usage:
 *   program.pipe(Effect.provide(VaultLayer()))
 */
export const VaultLayer = (
  options: VaultProviderOptions = {}
): Layer.Layer<never, VaultError> =>
  // ConfigProvider.layerAdd merges vault provider with the existing one (fallback chain)
  Layer.unwrap(
    makeVaultProvider(options).pipe(
      Effect.map(provider => ConfigProvider.layerAdd(provider))
    )
  )

/**
 * Alternative: wrap a program to use the vault ConfigProvider directly.
 *
 * Usage:
 *   Effect.runPromise(withVault()(program))
 */
export const withVault =
  (options: VaultProviderOptions = {}) =>
  <A, E, R>(effect: Effect.Effect<A, E, R>): Effect.Effect<A, E | VaultError, R> =>
    makeVaultProvider(options).pipe(
      Effect.flatMap(provider =>
        effect.pipe(
          Effect.provide(ConfigProvider.layer(provider))
        )
      )
    )
