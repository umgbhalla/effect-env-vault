/**
 * effect-env-vault
 *
 * Encrypted env committed to your repo. One key to decrypt.
 * Native Effect v4 ConfigProvider — lazy, typed, Redacted by default.
 */

// Core crypto
export * as Crypto from "./crypto.js"

// Vault file operations
export * as Vault from "./vault.js"

// Effect integration
export { VaultLayer, withVault, makeVaultProvider } from "./provider.js"
export type { VaultProviderOptions } from "./provider.js"

// Errors
export {
  VaultMissingKeyError,
  VaultReadError,
  VaultParseError,
  VaultDecryptError,
  VaultEnvNotFoundError,
  VaultWriteError,
  VaultInvalidKeyError,
} from "./errors.js"
export type { VaultError } from "./errors.js"
