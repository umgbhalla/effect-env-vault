import { Schema } from "effect"

export class VaultMissingKeyError extends Schema.TaggedErrorClass<VaultMissingKeyError>()(
  "VaultMissingKeyError",
  {
    envVar: Schema.String
  }
) {
  override get message() {
    return `ENV_VAULT_KEY not found. Set the \`${this.envVar}\` environment variable.`
  }
}

export class VaultReadError extends Schema.TaggedErrorClass<VaultReadError>()(
  "VaultReadError",
  {
    path: Schema.String,
    cause: Schema.Defect
  }
) {
  override get message() {
    return `Failed to read vault file at ${this.path}`
  }
}

export class VaultParseError extends Schema.TaggedErrorClass<VaultParseError>()(
  "VaultParseError",
  {
    message: Schema.String
  }
) {}

export class VaultDecryptError extends Schema.TaggedErrorClass<VaultDecryptError>()(
  "VaultDecryptError",
  {
    env: Schema.String
  }
) {
  override get message() {
    return `Failed to decrypt vault for env "${this.env}". Wrong key or tampered file.`
  }
}

export class VaultEnvNotFoundError extends Schema.TaggedErrorClass<VaultEnvNotFoundError>()(
  "VaultEnvNotFoundError",
  {
    env: Schema.String,
    available: Schema.Array(Schema.String)
  }
) {
  override get message() {
    return `Env "${this.env}" not found in vault. Available: ${this.available.join(", ")}`
  }
}

export class VaultWriteError extends Schema.TaggedErrorClass<VaultWriteError>()(
  "VaultWriteError",
  {
    path: Schema.String,
    cause: Schema.Defect
  }
) {}

export class VaultInvalidKeyError extends Schema.TaggedErrorClass<VaultInvalidKeyError>()(
  "VaultInvalidKeyError",
  {
    key: Schema.String
  }
) {
  override get message() {
    return `Invalid vault key format: "${this.key}". Expected evk_<env>_<base58>`
  }
}

export type VaultError =
  | VaultMissingKeyError
  | VaultReadError
  | VaultParseError
  | VaultDecryptError
  | VaultEnvNotFoundError
  | VaultWriteError
  | VaultInvalidKeyError
