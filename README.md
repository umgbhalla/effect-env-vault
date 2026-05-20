# effect-env-vault

> Encrypted env committed to your repo. One key to decrypt. Native Effect v4 ConfigProvider.

```bash
npm install effect-env-vault
```

## The idea

- `.env.vault` lives in git — encrypted, safe to commit  
- `ENV_VAULT_KEY` is the only secret you need (CI/platform/keychain)  
- Decryption is **lazy** — happens on first `yield*`, not at import time  
- All secrets surface as `Redacted<string>` — no accidental logging  
- Native Effect v4 `ConfigProvider` + `Layer` — composes with everything

## Quickstart

```bash
# 1. Initialize vault + generate keys
npx effect-env-vault init

# 2. Set your local dev key
export ENV_VAULT_KEY=evk_development_<base58>

# 3. Import existing .env
npx effect-env-vault seal --in .env --env development

# 4. Commit the vault
git add .env.vault && git commit -m "chore: add env vault"
```

## Effect v4 integration

```typescript
import { Config, Redacted, Effect } from "effect"
import { VaultLayer } from "effect-env-vault"

// Describe what you need — pure, zero I/O at this point
const AppConfig = Config.all({
  databaseUrl: Config.redacted("DATABASE_URL"),
  port: Config.integer("PORT").pipe(Config.withDefault(3000)),
  apiKey: Config.redacted("API_KEY"),
})

const program = Effect.gen(function* () {
  // Decryption happens HERE on first yield — lazy, typed
  const config = yield* AppConfig
  console.log(Redacted.value(config.databaseUrl)) // access explicitly
})

// Wire the vault as a Layer
Effect.runPromise(
  program.pipe(Effect.provide(VaultLayer()))
)
```

### Schema-typed config (compile-time validation)

```typescript
import { Schema, Config } from "effect"

const DbUrl = Schema.Config("DATABASE_URL",
  Schema.String.pipe(Schema.pattern(/^postgres:\/\//))
)
// → Config<string> that validates + types at parse time
```

### Fallback chain

```typescript
import { ConfigProvider } from "effect"
import { makeVaultProvider } from "effect-env-vault"

// vault → process.env → hardcoded defaults
const provider = await Effect.runPromise(
  makeVaultProvider({ env: "production" })
)
// then use ConfigProvider.orElse for fallback
```

## CLI

```bash
# Generate keys + empty vault
effect-env-vault init [production development test]

# Import .env into vault
effect-env-vault seal --in .env.production --env production

# Decrypt and print (inspection only)
effect-env-vault reveal --env production

# Add or update a value
effect-env-vault set DATABASE_URL=postgres://... --env production
effect-env-vault set API_KEY=sk-... PORT=3000 --env production

# Remove a value
effect-env-vault unset OLD_KEY --env production

# Rotate the key (generates new key, re-encrypts)
effect-env-vault rotate --env production

# List environments in vault
effect-env-vault list
```

## Vault file format

```
# .env.vault — safe to commit
VAULT_VERSION=1
VAULT_CIPHER=xchacha20poly1305
VAULT_KDF=argon2id-3-65536-4
VAULT_SALT=<base64 salt>

VAULT_PRODUCTION=<base64(nonce || ciphertext || mac)>
VAULT_DEVELOPMENT=<base64(nonce || ciphertext || mac)>
VAULT_TEST=<base64(nonce || ciphertext || mac)>
```

Each blob is `xchacha20poly1305(argon2id(ENV_VAULT_KEY, salt), random_nonce)` over `JSON.stringify(envMap)`.

## Key format

```
evk_production_8x4Kz9mQrL2vN5wXp...
└── prefix ┘└── env ──┘└── base58(32 bytes CSPRNG) ──────────────────┘
```

- `base58` — no `+/=` chars, safe in shell/CI/env vars without quoting  
- env prefix — cross-env usage rejected at parse time  
- 32 bytes = 256-bit entropy — matches xchacha20poly1305 key size exactly

## Crypto stack

| Layer | Algorithm | Why |
|-------|-----------|-----|
| KDF | argon2id (t=3, m=64MB, p=4) | Memory-hard → brute-force resistant, salt-per-vault |
| AEAD | xchacha20poly1305 | 192-bit nonce → no collision risk, built-in MAC |
| Encoding | base58 (@scure/base) | No special chars, safe everywhere |
| Entropy | CSPRNG via @noble/hashes | Cryptographically random |

**No native modules.** Works in Node.js, Bun, Deno, and Cloudflare Workers.

## Where to store ENV_VAULT_KEY

| Surface | Where |
|---------|-------|
| Local dev | `~/.env-vault-keys` (gitignored) or 1Password CLI |
| GitHub Actions | Repository secret |
| Vercel | Environment variable (dashboard or `vercel env add`) |
| Fly.io | `fly secrets set ENV_VAULT_KEY=...` |
| Cloudflare Workers | `wrangler secret put ENV_VAULT_KEY` |
| Kubernetes | Mounted secret or external-secrets operator |

## vs. alternatives

| | sops | dotenv-vault | **effect-env-vault** |
|--|------|-------------|----------------------|
| Git-safe | ✅ value-level | ✅ file-level | ✅ file-level |
| Single key | ❌ | ✅ | ✅ |
| Effect native | ❌ | ❌ | ✅ |
| Lazy eval | ❌ | ❌ | ✅ |
| Redacted<T> | ❌ | ❌ | ✅ |
| Schema typed | ❌ | ❌ | ✅ |
| No native deps | ✅ | ❌ | ✅ |

## License

MIT
