#!/usr/bin/env node
/**
 * effect-env-vault CLI
 *
 * Commands:
 *   init    — generate keys + empty vault
 *   seal    — import .env file into vault
 *   reveal  — decrypt and print to stdout
 *   set     — add/update a value
 *   unset   — remove a value
 *   rotate  — generate new key, re-encrypt
 *   list    — list available envs in vault
 */

import * as fs from "node:fs/promises"
import * as path from "node:path"
import { Effect } from "effect"
import * as Crypto from "../crypto.js"
import * as Vault from "../vault.js"
import { parseEnvFile } from "./parse-env.js"

const DEFAULT_VAULT = ".env.vault"

const die = (msg: string): never => {
  console.error(`\n✗ ${msg}\n`)
  process.exit(1)
}

const ok = (msg: string) => console.log(`✓ ${msg}`)
const info = (msg: string) => console.log(`  ${msg}`)
const warn = (msg: string) => console.log(`⚠ ${msg}`)

const resolveVaultPath = (args: string[]): string => {
  const idx = args.indexOf("--vault")
  const val = idx !== -1 ? args[idx + 1] : undefined
  return path.resolve(val ?? DEFAULT_VAULT)
}

const resolveEnvFlag = (args: string[]): string => {
  const idx = args.indexOf("--env")
  const val = idx !== -1 ? args[idx + 1] : undefined
  return val ?? "development"
}

const loadKey = async (keyEnvVar = "ENV_VAULT_KEY"): Promise<Crypto.VaultKey> => {
  const encoded = process.env[keyEnvVar]
  if (!encoded) die(`${keyEnvVar} is not set. Export your vault key first.`)
  return runEffect(Crypto.parseKey(encoded!))
}

const runEffect = async <A>(eff: Effect.Effect<A, unknown, never>): Promise<A> => {
  try {
    return await Effect.runPromise(eff as Effect.Effect<A, never, never>)
  } catch (e: unknown) {
    const msg = e instanceof Error ? e.message : String(e)
    die(msg)
    throw e
  }
}

const readVaultFile = (vaultPath: string): Promise<Vault.VaultFile> =>
  runEffect(Vault.read(vaultPath))

const writeVaultFile = (vaultPath: string, vault: Vault.VaultFile): Promise<void> =>
  runEffect(Vault.write(vaultPath, vault))

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

async function cmdInit(args: string[]) {
  const rawEnvs = args.filter(a => !a.startsWith("-"))
  const envs = rawEnvs.length > 0 ? rawEnvs : ["production", "development", "test"]
  const vaultPath = resolveVaultPath(args)
  const force = args.includes("--force")

  try {
    await fs.access(vaultPath)
    if (!force) {
      warn(`${vaultPath} already exists. Use --force to overwrite.`)
      process.exit(1)
    }
  } catch { /* doesn't exist — good */ }

  console.log("\n🔐 effect-env-vault init\n")

  const generatedKeys: Array<{ env: string; key: string }> = []
  for (const env of envs) {
    const k = Crypto.generateKey(env)
    generatedKeys.push({ env, key: k.encoded })
  }

  const vault = Vault.createEmpty(envs)
  await writeVaultFile(vaultPath, vault)
  ok(`Created ${vaultPath}`)

  console.log("\nGenerated keys — SAVE THESE NOW:\n")
  for (const { env, key } of generatedKeys) {
    console.log(`  ${env.padEnd(16)} ${key}`)
  }

  console.log("\nNext steps:")
  info("export ENV_VAULT_KEY=<your development key>")
  info("effect-env-vault seal --in .env --env development")
  console.log()
}

async function cmdSeal(args: string[]) {
  const envFlag = resolveEnvFlag(args)
  const inIdx = args.indexOf("--in")
  const inFile = (inIdx !== -1 && args[inIdx + 1]) ? args[inIdx + 1]! : ".env"
  const vaultPath = resolveVaultPath(args)

  const key = await loadKey()

  const rawEnv = await fs.readFile(path.resolve(inFile), "utf8")
    .catch(() => die(`Cannot read ${inFile}`))
  const envMap = parseEnvFile(rawEnv)

  let vault: Vault.VaultFile
  try {
    vault = await readVaultFile(vaultPath)
  } catch {
    vault = Vault.createEmpty([envFlag])
  }

  const updated = Vault.seal(vault, envFlag, envMap, key.raw)
  await writeVaultFile(vaultPath, updated)
  ok(`Sealed ${Object.keys(envMap).length} values into ${envFlag} → ${vaultPath}`)
  info(`Keys: ${Object.keys(envMap).join(", ")}`)
}

async function cmdReveal(args: string[]) {
  const envFlag = resolveEnvFlag(args)
  const vaultPath = resolveVaultPath(args)

  const key = await loadKey()
  const vault = await readVaultFile(vaultPath)

  const envMap = await runEffect(Vault.unseal(vault, envFlag, key.raw))

  console.log(`\n# Decrypted: ${envFlag} (${Object.keys(envMap).length} values)\n`)
  for (const [k, v] of Object.entries(envMap)) {
    console.log(`${k}=${v}`)
  }
  console.log()
}

async function cmdSet(args: string[]) {
  const envFlag = resolveEnvFlag(args)
  const vaultPath = resolveVaultPath(args)

  const skipValues = new Set<string | undefined>([
    args.indexOf("--env") !== -1 ? args[args.indexOf("--env") + 1] : undefined,
    args.indexOf("--vault") !== -1 ? args[args.indexOf("--vault") + 1] : undefined,
  ])
  const pairs = args.filter(a => !a.startsWith("--") && !skipValues.has(a) && a.includes("="))

  if (pairs.length === 0) {
    die("Usage: effect-env-vault set KEY=value [KEY=value...] --env <env>")
  }

  const key = await loadKey()
  let vault = await readVaultFile(vaultPath)

  for (const pair of pairs) {
    const eqIdx = pair.indexOf("=")
    const k = pair.slice(0, eqIdx)
    const v = pair.slice(eqIdx + 1)
    vault = await runEffect(Vault.setValue(vault, envFlag, k, v, key.raw))
    ok(`Set ${k} in ${envFlag}`)
  }

  await writeVaultFile(vaultPath, vault)
}

async function cmdUnset(args: string[]) {
  const envFlag = resolveEnvFlag(args)
  const vaultPath = resolveVaultPath(args)

  const skipValues = new Set<string | undefined>([
    args.indexOf("--env") !== -1 ? args[args.indexOf("--env") + 1] : undefined,
    args.indexOf("--vault") !== -1 ? args[args.indexOf("--vault") + 1] : undefined,
  ])
  const keys = args.filter(a => !a.startsWith("--") && !skipValues.has(a))

  if (keys.length === 0) die("Usage: effect-env-vault unset KEY [KEY...] --env <env>")

  const key = await loadKey()
  let vault = await readVaultFile(vaultPath)

  for (const k of keys) {
    vault = await runEffect(Vault.unsetValue(vault, envFlag, k, key.raw))
    ok(`Unset ${k} from ${envFlag}`)
  }

  await writeVaultFile(vaultPath, vault)
}

async function cmdRotate(args: string[]) {
  const envFlag = resolveEnvFlag(args)
  const vaultPath = resolveVaultPath(args)

  console.log(`\n🔄 Rotating key for ${envFlag}\n`)

  const oldKey = await loadKey()
  const vault = await readVaultFile(vaultPath)

  const envMap = await runEffect(Vault.unseal(vault, envFlag, oldKey.raw))

  const newKey = Crypto.generateKey(envFlag)
  const updated = Vault.seal(vault, envFlag, envMap, newKey.raw)
  await writeVaultFile(vaultPath, updated)

  ok(`Rotated ${envFlag}`)
  console.log(`\nNew key:\n  ${newKey.encoded}\n`)
  warn("Update ENV_VAULT_KEY everywhere this env key is used.")
  console.log()
}

async function cmdList(args: string[]) {
  const vaultPath = resolveVaultPath(args)
  const vault = await readVaultFile(vaultPath)
  console.log(`\nEnvironments in ${vaultPath}:`)
  for (const env of vault.blobs.keys()) {
    console.log(`  ${env}`)
  }
  console.log()
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

const USAGE = `
effect-env-vault — encrypted env committed to your repo

Commands:
  init [envs...]                   generate keys + empty vault
  seal --in <file> --env <env>     import .env into vault
  reveal --env <env>               decrypt and print to stdout
  set KEY=value --env <env>        add/update a value
  unset KEY --env <env>            remove a value
  rotate --env <env>               generate new key, re-encrypt
  list                             list available environments

Global options:
  --vault <path>    path to vault file (default: .env.vault)

ENV:
  ENV_VAULT_KEY     your vault key (evk_<env>_<base58>)
`

const argv = process.argv.slice(2)
const command = argv[0]
const rest = argv.slice(1)

switch (command) {
  case "init":   await cmdInit(rest);   break
  case "seal":   await cmdSeal(rest);   break
  case "reveal": await cmdReveal(rest); break
  case "set":    await cmdSet(rest);    break
  case "unset":  await cmdUnset(rest);  break
  case "rotate": await cmdRotate(rest); break
  case "list":   await cmdList(rest);   break
  default:       console.log(USAGE);   process.exit(command ? 1 : 0)
}
