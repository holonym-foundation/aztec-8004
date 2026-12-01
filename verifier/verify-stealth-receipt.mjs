#!/usr/bin/env node
// Zero-dependency Aztec Confidential Season Stealth Receipt & TEE Attestation Verifier (Node 22/24+ ESM).
//
// Verifies a combined Confidential AEX Execution Bundle (`aex-stealth-bundle-v1`):
//   1. `aztec8004`        — Aztec-8004 identity anchor (AexAgentIdentity.nr) + SHA-256 parity
//                           against an AEX `/identity` and/or EIP-8004 `/registration` payload.
//   2. `shieldTopup`      — Shield v6 Aztec `cUSDC` credit top-up receipt matching AEX
//                           `lib/shield-cusdc.ts` byte-for-byte, plus note commitment/nullifier
//                           format and replay-protection invariants.
//   3. `piTeeAttestation` — Private Inference (`Pi`) TEE attestation receipt matching AEX
//                           `lib/inference/private-inference.ts` byte-for-byte, plus prompt/response
//                           SHA-256 commitments, timestamp freshness bounds, and secret-hygiene checks.
//
// Examples:
//   node verifier/verify-stealth-receipt.mjs --fixture
//   node verifier/verify-stealth-receipt.mjs --bundle fixtures/valid-stealth-bundle.json --now 2026-11-30T22:05:00.000Z
//   node verifier/verify-stealth-receipt.mjs --bundle ./bundle.json --seen-nullifiers ./nullifiers.json --json

import { createHash } from 'node:crypto'
import { realpathSync } from 'node:fs'
import { readFile } from 'node:fs/promises'
import { dirname, join, resolve } from 'node:path'
import process from 'node:process'
import { fileURLToPath } from 'node:url'
import {
  MAX_TRUST_TIER,
  TRUST_TIERS,
  canonicalizeJson,
  computeAgentIdHash,
  joinAztecFieldsToSha256,
  normalizeSha256Hex,
  splitSha256ToAztecFields,
  verifyAexUrl,
  verifyRegistrationDocument,
} from './hash-bridge.mjs'

export const STEALTH_BUNDLE_SCHEMA_VERSION = 'aex-stealth-bundle-v1'

// Exact constants mirrored from holonym-foundation/aex `lib/shield-cusdc.ts`.
export const SHIELD_CUSDC_ASSET = 'cUSDC'
export const CUSDC_DECIMALS = 6
export const CUSDC_MICROS_PER_USD = 1_000_000n
export const DEFAULT_USD_PER_CREDIT = 0.001
export const DEFAULT_SHIELD_MIN_USD = 1
export const DEFAULT_SHIELD_MAX_USD = 10_000
export const DEFAULT_SHIELD_VERIFIER_ALLOWED_HOSTS = Object.freeze([
  'shield.human.tech',
  'api.shield.human.tech',
  'verifier.shield.human.tech',
  'shield-verifier.human.tech',
  'api.human.tech',
  'shield.holonym.id',
  'api.holonym.id',
])

// Exact constants mirrored from holonym-foundation/aex `lib/inference/private-inference.ts`.
export const PRIVATE_INFERENCE_PROVIDER_ID = 'private-inference'
export const PRIVATE_INFERENCE_ALLOWED_HOSTS = Object.freeze([
  'api.privateinference.ai',
  'tee.privateinference.ai',
  'eu.api.privateinference.ai',
  'us.api.privateinference.ai',
  'staging.api.privateinference.ai',
])

export const DEFAULT_ATTESTATION_MAX_AGE_MS = 24 * 60 * 60 * 1000
export const DEFAULT_ATTESTATION_MAX_FUTURE_SKEW_MS = 5 * 60 * 1000

const HEX_32_RE = /^0x[0-9a-fA-F]{64}$/
const ZERO_HEX_32_RE = /^0x0{64}$/i
const EVM_ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/
const ZERO_EVM_ADDRESS_RE = /^0x0{40}$/i
const NETWORK_ID_RE = /^[a-z0-9][a-z0-9:_-]{0,63}$/
const UNSIGNED_INT_RE = /^[0-9]+$/
const SHA256_64_RE = /^(?:0x)?([0-9a-fA-F]{64})$/
const ZERO_SHA256_RE = /^0{64}$/
const ENCLAVE_MEASUREMENT_RE = /^(?:0x)?[0-9a-fA-F]{32,128}$/
const MAX_HEADER_VALUE_LEN = 16_384
const MAX_SHORT_HEADER_LEN = 512
const CONTROL_CHAR_RE = /[\r\n\0]/
const ISO_TIMESTAMP_RE =
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/

// Fields that MUST never appear in a confidential TEE attestation receipt.
const FORBIDDEN_SECRET_OR_PLAINTEXT_KEYS = Object.freeze([
  'prompt',
  'prompts',
  'messages',
  'completion',
  'response',
  'responseText',
  'apiKey',
  'api_key',
  'authorization',
  'Authorization',
  'secretKey',
  'privateKey',
  'bearerToken',
])

const HERE = dirname(fileURLToPath(import.meta.url))
export const DEFAULT_VALID_FIXTURE_PATH = resolve(HERE, '..', 'fixtures', 'valid-stealth-bundle.json')

function asRecord(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value) ? value : null
}

function isNonEmptySafeString(value, maxLen = MAX_SHORT_HEADER_LEN) {
  if (typeof value !== 'string') return false
  const trimmed = value.trim()
  return trimmed.length > 0 && trimmed.length <= maxLen && !CONTROL_CHAR_RE.test(trimmed)
}

/** Validate 0x-prefixed 64-hex non-zero 32-byte value (Aztec txHash, commitment, nullifier, address). */
export function isValidHex32(value) {
  return typeof value === 'string' && HEX_32_RE.test(value) && !ZERO_HEX_32_RE.test(value)
}

/** Validate 0x-prefixed 64-hex non-zero Aztec transaction hash (matches `lib/shield-cusdc.ts`). */
export function isValidAztecTxHash(value) {
  return isValidHex32(value)
}

export function normalizeHex32(value) {
  return value.toLowerCase()
}

/** Validate non-zero EVM recipient wallet address (matches `lib/shield-cusdc.ts`). */
export function isValidRecipientWallet(value) {
  return (
    typeof value === 'string' && EVM_ADDRESS_RE.test(value) && !ZERO_EVM_ADDRESS_RE.test(value)
  )
}

/** Canonical idempotency ledger reference written into `credits_ledger` (matches `lib/shield-cusdc.ts`). */
export function shieldLedgerRef(txHash) {
  return `shield:cusdc:${normalizeHex32(txHash)}`
}

/** Parse a strict positive integer cUSDC micro-unit quantity (6 decimals, matches `lib/shield-cusdc.ts`). */
export function parseCusdcMicros(raw) {
  if (typeof raw === 'bigint') {
    return raw > 0n ? raw : null
  }
  if (typeof raw === 'number') {
    if (!Number.isSafeInteger(raw) || raw <= 0) return null
    return BigInt(raw)
  }
  if (typeof raw === 'string') {
    const trimmed = raw.trim()
    if (!trimmed || !UNSIGNED_INT_RE.test(trimmed)) return null
    const parsed = BigInt(trimmed)
    return parsed > 0n ? parsed : null
  }
  return null
}

/**
 * Convert cUSDC micro-units (6 decimals) to integer credits using exact BigInt floor division
 * (matches `cusdcMicrosToCredits` in `lib/shield-cusdc.ts` byte-for-byte).
 */
export function cusdcMicrosToCredits(amountMicros, usdPerCredit = DEFAULT_USD_PER_CREDIT) {
  const micros = parseCusdcMicros(amountMicros)
  if (micros === null) return 0

  const microsPerCreditNum = Math.round(usdPerCredit * Number(CUSDC_MICROS_PER_USD))
  if (
    !Number.isFinite(usdPerCredit) ||
    usdPerCredit <= 0 ||
    !Number.isSafeInteger(microsPerCreditNum) ||
    microsPerCreditNum < 1 ||
    Math.abs(microsPerCreditNum / Number(CUSDC_MICROS_PER_USD) - usdPerCredit) > 1e-12
  ) {
    throw new RangeError('Invalid usdPerCredit rate')
  }

  const credits = micros / BigInt(microsPerCreditNum)
  if (credits <= 0n) return 0
  if (credits > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new RangeError('Credit conversion overflow')
  }
  return Number(credits)
}

function usdToMicrosBigInt(usd) {
  return BigInt(Math.round(usd * Number(CUSDC_MICROS_PER_USD)))
}

function normalizeNonZeroSha256(value) {
  if (typeof value !== 'string') return null
  const match = SHA256_64_RE.exec(value.trim())
  if (!match) return null
  const hex = match[1].toLowerCase()
  return ZERO_SHA256_RE.test(hex) ? null : hex
}

function normalizeSeenSet(input) {
  const set = new Set()
  if (!input) return set
  for (const item of input) {
    if (typeof item === 'string' && item.trim()) {
      set.add(item.trim().toLowerCase())
    }
  }
  return set
}

/**
 * Stateful in-memory replay guard for verifying streams of Shield cUSDC receipts.
 */
export function createNullifierReplayGuard(initialNullifiers = [], initialTxHashes = []) {
  const nullifiers = normalizeSeenSet(initialNullifiers)
  const txHashes = normalizeSeenSet(initialTxHashes)
  return {
    nullifiers,
    txHashes,
    hasNullifier(value) {
      return typeof value === 'string' && nullifiers.has(value.trim().toLowerCase())
    },
    hasTxHash(value) {
      return typeof value === 'string' && txHashes.has(value.trim().toLowerCase())
    },
    record(nullifier, txHash = null) {
      if (isValidHex32(nullifier)) nullifiers.add(normalizeHex32(nullifier))
      if (txHash && isValidAztecTxHash(txHash)) txHashes.add(normalizeHex32(txHash))
    },
  }
}

/**
 * Verify the `aztec8004` identity anchor section of a Confidential AEX Execution Bundle.
 *
 * Enforces:
 *   - Non-empty `agentId` + deterministic `agent_id_hash` parity with `computeAgentIdHash`
 *   - Non-zero 32-byte Aztec `contractAddress` (`AexAgentIdentity.nr`)
 *   - Active, non-revoked status (`revoked === false`, `isActive !== false`)
 *   - Lossless `(metadataSha256Hi, metadataSha256Lo)` <-> 256-bit `metadataSha256` bijection
 *   - SHA-256 parity against at least one AEX source (`aexIdentity`, `registration`, or live `identityUrl`)
 */
export async function verifyAztec8004Anchor(
  anchor,
  {
    identityUrl = null,
    fetchImpl = globalThis.fetch,
    expectedNetwork = null,
    minTrustTier = null,
    currentBlock = null,
  } = {}
) {
  const errors = []
  const checks = {}
  const record = asRecord(anchor)
  if (!record) {
    return { ok: false, errors: ['missing_or_malformed_aztec8004'], checks, derived: null }
  }

  // 1. Agent ID and deterministic BN254 Field derivation
  const agentId = isNonEmptySafeString(record.agentId, 80) ? record.agentId.trim() : null
  if (!agentId) {
    errors.push('invalid_agent_id')
    checks.agentIdValid = false
  } else {
    checks.agentIdValid = true
  }

  const derivedAgentId = agentId ? computeAgentIdHash(agentId) : null
  if (record.agentIdHash !== undefined && record.agentIdHash !== null) {
    const matchesDerived =
      derivedAgentId !== null &&
      typeof record.agentIdHash === 'string' &&
      record.agentIdHash.trim().toLowerCase() === derivedAgentId.agent_id_hash.toLowerCase()
    checks.agentIdHashMatches = matchesDerived
    if (!matchesDerived) errors.push('agent_id_hash_mismatch')
  } else {
    checks.agentIdHashMatches = null
  }

  // 2. Contract address (`AexAgentIdentity.nr` AztecAddress)
  const contractAddressValid = isValidHex32(record.contractAddress)
  checks.contractAddressValid = contractAddressValid
  if (!contractAddressValid) errors.push('invalid_contract_address')

  // 3. Network invariant (optional unless expectedNetwork passed)
  let aztecNetwork = null
  if (record.aztecNetwork !== undefined && record.aztecNetwork !== null) {
    const rawNet = typeof record.aztecNetwork === 'string' ? record.aztecNetwork.trim().toLowerCase() : ''
    if (!rawNet || !NETWORK_ID_RE.test(rawNet) || !rawNet.startsWith('aztec:')) {
      checks.networkValid = false
      errors.push('invalid_aztec_network')
    } else {
      aztecNetwork = rawNet
      checks.networkValid = true
    }
  } else {
    checks.networkValid = null
  }

  if (expectedNetwork) {
    const exp = expectedNetwork.trim().toLowerCase()
    if (aztecNetwork !== null && aztecNetwork !== exp) {
      checks.networkMatchesExpected = false
      errors.push('aztec_network_mismatch')
    } else if (aztecNetwork !== null) {
      checks.networkMatchesExpected = true
    }
  }

  // 4. Revocation / active state (fail-closed if revoked or inactive)
  if (record.revoked !== false) {
    checks.notRevoked = false
    errors.push(record.revoked === true ? 'agent_revoked' : 'missing_revoked_status')
  } else {
    checks.notRevoked = true
  }
  if (record.isActive === false) {
    checks.isActive = false
    errors.push('agent_inactive')
  } else {
    checks.isActive = record.isActive === true ? true : null
  }

  // 4b. Optional v0.2 Trust Tier (0..=3) & Attestation Expiry Block checks
  let trustTier = null
  const rawTrustTier = record.trustTier ?? record.trust_tier
  if (rawTrustTier !== undefined && rawTrustTier !== null) {
    const validTier =
      typeof rawTrustTier === 'number' &&
      Number.isInteger(rawTrustTier) &&
      rawTrustTier >= 0 &&
      rawTrustTier <= MAX_TRUST_TIER
    checks.trustTierValid = validTier
    if (!validTier) {
      errors.push('invalid_trust_tier')
    } else {
      trustTier = rawTrustTier
      if (record.humanityVerified === true && trustTier === 0) {
        checks.trustTierMatchesHumanity = false
        errors.push('trust_tier_humanity_mismatch')
      } else if (record.humanityVerified === false && trustTier >= 1) {
        checks.trustTierMatchesHumanity = false
        errors.push('trust_tier_humanity_mismatch')
      } else {
        checks.trustTierMatchesHumanity = true
      }
      if (minTrustTier !== null && trustTier < minTrustTier) {
        checks.trustTierMeetsMinimum = false
        errors.push('insufficient_trust_tier')
      } else if (minTrustTier !== null) {
        checks.trustTierMeetsMinimum = true
      }
    }
  } else {
    checks.trustTierValid = null
    if (minTrustTier !== null) {
      checks.trustTierMeetsMinimum = false
      errors.push('missing_trust_tier')
    }
  }

  let attestationExpiryBlock = null
  const rawExpiryBlock = record.attestationExpiryBlock ?? record.attestation_expiry_block
  if (rawExpiryBlock !== undefined && rawExpiryBlock !== null) {
    const validExpiry =
      typeof rawExpiryBlock === 'number' &&
      Number.isInteger(rawExpiryBlock) &&
      rawExpiryBlock >= 0 &&
      rawExpiryBlock <= 0xffffffff
    checks.attestationExpiryBlockValid = validExpiry
    if (!validExpiry) {
      errors.push('invalid_attestation_expiry_block')
    } else {
      attestationExpiryBlock = rawExpiryBlock
      if (
        currentBlock !== null &&
        Number.isInteger(currentBlock) &&
        attestationExpiryBlock > 0 &&
        currentBlock >= attestationExpiryBlock
      ) {
        checks.attestationNotExpired = false
        errors.push('attestation_expired')
      } else if (currentBlock !== null) {
        checks.attestationNotExpired = true
      }
    }
  } else {
    checks.attestationExpiryBlockValid = null
  }

  // 5. Metadata SHA-256 & Aztec (hi, lo) 128-bit Field parity
  let metadataSha256 = null
  try {
    if (typeof record.metadataSha256 === 'string') {
      metadataSha256 = normalizeSha256Hex(record.metadataSha256)
    } else if (typeof record.metadataHash === 'string') {
      metadataSha256 = normalizeSha256Hex(record.metadataHash)
    }
  } catch {
    metadataSha256 = null
  }

  if (!metadataSha256 || ZERO_SHA256_RE.test(metadataSha256)) {
    checks.metadataSha256Valid = false
    errors.push('invalid_metadata_sha256')
    metadataSha256 = null
  } else {
    checks.metadataSha256Valid = true
  }

  const splitFields = metadataSha256 ? splitSha256ToAztecFields(metadataSha256) : null
  const rawHi = record.metadataSha256Hi ?? record.metadata_sha256_hi
  const rawLo = record.metadataSha256Lo ?? record.metadata_sha256_lo
  if (rawHi !== undefined || rawLo !== undefined) {
    try {
      const rejoined = joinAztecFieldsToSha256(rawHi, rawLo)
      const hiLoMatches = metadataSha256 !== null && rejoined === metadataSha256
      checks.aztecFieldsMatchSha256 = hiLoMatches
      if (!hiLoMatches) errors.push('metadata_hi_lo_mismatch')
    } catch {
      checks.aztecFieldsMatchSha256 = false
      errors.push('invalid_metadata_hi_lo')
    }
  } else {
    checks.aztecFieldsMatchSha256 = null
  }

  // 6. Parity against AEX `/identity` payload, EIP-8004 `/registration` document, and/or live URL
  let verifiedParitySources = 0

  if (record.aexIdentity !== undefined && record.aexIdentity !== null) {
    const idPayload = asRecord(record.aexIdentity)
    if (!idPayload) {
      checks.aexIdentityParity = false
      errors.push('invalid_aex_identity_payload')
    } else {
      const payloadAgentId =
        typeof idPayload.agentId === 'string' ? idPayload.agentId.trim() : null
      let payloadSha = null
      try {
        if (typeof idPayload.metadataSha256 === 'string') {
          payloadSha = normalizeSha256Hex(idPayload.metadataSha256)
        }
      } catch {
        payloadSha = null
      }
      let headerSha = null
      if (idPayload.headerMetadataSha256 !== undefined && idPayload.headerMetadataSha256 !== null) {
        try {
          headerSha = normalizeSha256Hex(idPayload.headerMetadataSha256)
        } catch {
          headerSha = '__invalid__'
        }
      }

      const agentMatches = agentId !== null && payloadAgentId === agentId
      const shaMatches = metadataSha256 !== null && payloadSha === metadataSha256
      const headerMatches = headerSha === null || headerSha === metadataSha256

      checks.aexIdentityParity = agentMatches && shaMatches && headerMatches
      if (!agentMatches) errors.push('aex_identity_agent_id_mismatch')
      if (!shaMatches) errors.push('aex_identity_metadata_sha256_mismatch')
      if (!headerMatches) errors.push('aex_identity_header_sha256_mismatch')
      if (checks.aexIdentityParity) verifiedParitySources += 1
    }
  } else {
    checks.aexIdentityParity = null
  }

  if (record.registration !== undefined && record.registration !== null) {
    const regDoc = asRecord(record.registration)
    if (!regDoc || !metadataSha256) {
      checks.registrationDocumentParity = false
      errors.push('invalid_registration_document')
    } else {
      try {
        const regReport = verifyRegistrationDocument(regDoc, {
          expectedHeaderSha256: metadataSha256,
          agentId,
        })
        const matches =
          regReport.ok &&
          regReport.checks.isEip8004Type &&
          regReport.computedMetadataSha256 === metadataSha256
        checks.registrationDocumentParity = matches
        if (!matches) errors.push('registration_metadata_sha256_mismatch')
        if (matches) verifiedParitySources += 1
      } catch {
        checks.registrationDocumentParity = false
        errors.push('invalid_registration_document')
      }
    }
  } else {
    checks.registrationDocumentParity = null
  }

  const liveUrl = identityUrl ?? (typeof record.liveIdentityUrl === 'string' ? record.liveIdentityUrl : null)
  if (liveUrl) {
    try {
      const liveReport = await verifyAexUrl(liveUrl, {
        fetchImpl,
        followRegistration: true,
        strictCrossEndpoint: true,
        expectedSha256: metadataSha256,
        agentIdOverride: agentId,
      })
      const liveDigest =
        liveReport.registration?.computedMetadataSha256 ?? liveReport.identity?.bodyMetadataSha256 ?? null
      const liveMatches =
        liveReport.ok === true &&
        metadataSha256 !== null &&
        liveDigest === metadataSha256 &&
        (liveReport.agentId === null || liveReport.agentId === agentId)
      checks.liveAexIdentityParity = liveMatches
      if (!liveMatches) errors.push('live_aex_identity_parity_failed')
      if (liveMatches) verifiedParitySources += 1
    } catch {
      checks.liveAexIdentityParity = false
      errors.push('live_aex_identity_fetch_failed')
    }
  } else {
    checks.liveAexIdentityParity = null
  }

  if (verifiedParitySources === 0 && errors.length === 0) {
    checks.hasParityEvidence = false
    errors.push('missing_aex_identity_parity_evidence')
  } else {
    checks.hasParityEvidence = verifiedParitySources > 0
  }

  return {
    ok: errors.length === 0,
    errors,
    checks,
    derived:
      derivedAgentId && splitFields
        ? {
            agentId,
            agent_id_hash: derivedAgentId.agent_id_hash,
            contractAddress: contractAddressValid ? normalizeHex32(record.contractAddress) : null,
            aztecNetwork,
            metadataSha256,
            metadata_sha256_hi: splitFields.metadata_sha256_hi,
            metadata_sha256_lo: splitFields.metadata_sha256_lo,
            trustTier,
            trustTierLabel: trustTier !== null ? TRUST_TIERS[trustTier].name : null,
            attestationExpiryBlock,
          }
        : null,
  }
}

/**
 * Verify the `shieldTopup` Shield `cUSDC` credit top-up receipt section of a Confidential AEX Execution Bundle.
 *
 * Matches AEX `lib/shield-cusdc.ts` invariants byte-for-byte:
 *   - Non-zero 32-byte `txHash`, `noteCommitment` (or `commitment`), and `nullifier` (with `nullifier !== commitment` and `nullifier !== txHash`)
 *   - Replay protection via `seenNullifiers` and `seenTxHashes`
 *   - Non-zero EVM `recipientWallet`
 *   - Strict asset (`cUSDC`) and Aztec network (`aztec:...`) invariants
 *   - Exact positive integer micro-USDC accounting (`1 cUSDC = 1_000_000 micros`) within bounds
 *   - Exact BigInt floor credit calculation (`creditsGranted === floor(micros / (usdPerCredit * 1e6))`)
 *   - Allowlisted `verifiedVia` verifier host and canonical `shield:cusdc:<txHash>` ledger ref
 */
export function verifyShieldTopupReceipt(
  receipt,
  {
    seenNullifiers = null,
    seenTxHashes = null,
    expectedNetwork = null,
    allowedHosts = DEFAULT_SHIELD_VERIFIER_ALLOWED_HOSTS,
    minUsd = DEFAULT_SHIELD_MIN_USD,
    maxUsd = DEFAULT_SHIELD_MAX_USD,
    usdPerCredit = DEFAULT_USD_PER_CREDIT,
  } = {}
) {
  const errors = []
  const checks = {}
  const record = asRecord(receipt)
  if (!record) {
    return { ok: false, errors: ['missing_or_malformed_shield_topup'], checks, normalized: null }
  }

  // 1. Aztec txHash
  const txHashValid = isValidAztecTxHash(record.txHash)
  const txHash = txHashValid ? normalizeHex32(record.txHash) : null
  checks.txHashValid = txHashValid
  if (!txHashValid) errors.push('invalid_tx_hash')

  // 2. Shield note commitment & nullifier hex format + distinctness
  const rawCommitment = record.noteCommitment ?? record.commitment
  const commitmentValid = isValidHex32(rawCommitment)
  const noteCommitment = commitmentValid ? normalizeHex32(rawCommitment) : null
  checks.commitmentValid = commitmentValid
  if (!commitmentValid) errors.push('invalid_commitment')

  const nullifierValid = isValidHex32(record.nullifier)
  const nullifier = nullifierValid ? normalizeHex32(record.nullifier) : null
  checks.nullifierValid = nullifierValid
  if (!nullifierValid) errors.push('invalid_nullifier')

  if (nullifier && noteCommitment && nullifier === noteCommitment) {
    checks.nullifierDistinctFromCommitment = false
    errors.push('nullifier_equals_commitment')
  } else if (nullifier && noteCommitment) {
    checks.nullifierDistinctFromCommitment = true
  }

  if (nullifier && txHash && nullifier === txHash) {
    checks.nullifierDistinctFromTxHash = false
    errors.push('nullifier_equals_tx_hash')
  } else if (nullifier && txHash) {
    checks.nullifierDistinctFromTxHash = true
  }

  // 3. Replay detection (duplicate nullifier or duplicate txHash)
  const seenNullifierSet = normalizeSeenSet(seenNullifiers)
  const seenTxSet = normalizeSeenSet(seenTxHashes)
  if (nullifier && seenNullifierSet.has(nullifier)) {
    checks.nullifierNotReplayed = false
    errors.push('duplicate_nullifier')
  } else {
    checks.nullifierNotReplayed = nullifier !== null
  }
  if (txHash && seenTxSet.has(txHash)) {
    checks.txHashNotReplayed = false
    errors.push('duplicate_tx_hash')
  } else {
    checks.txHashNotReplayed = txHash !== null
  }

  // 4. Recipient EVM wallet
  const walletValid = isValidRecipientWallet(record.recipientWallet)
  const recipientWallet = walletValid ? record.recipientWallet.toLowerCase() : null
  checks.recipientWalletValid = walletValid
  if (!walletValid) errors.push('invalid_wallet')

  // 5. Asset invariant (`cUSDC` exact match)
  const assetValid = record.asset === SHIELD_CUSDC_ASSET
  checks.assetValid = assetValid
  if (!assetValid) errors.push('asset_mismatch')

  // 6. Aztec network invariant
  const rawNetwork =
    typeof record.aztecNetwork === 'string'
      ? record.aztecNetwork.trim().toLowerCase()
      : typeof record.network === 'string'
        ? record.network.trim().toLowerCase()
        : null
  const networkValid =
    rawNetwork !== null && NETWORK_ID_RE.test(rawNetwork) && rawNetwork.startsWith('aztec:')
  checks.networkValid = networkValid
  if (!networkValid) {
    errors.push('invalid_network')
  } else if (expectedNetwork && rawNetwork !== expectedNetwork.trim().toLowerCase()) {
    checks.networkMatchesExpected = false
    errors.push('network_mismatch')
  } else if (expectedNetwork) {
    checks.networkMatchesExpected = true
  }

  // 7. Exact integer micro-USDC accounting & bounds
  const amountMicros = parseCusdcMicros(record.amountCusdcMicros)
  checks.amountMicrosValid = amountMicros !== null
  if (amountMicros === null) {
    errors.push('invalid_amount')
  }

  let expectedCredits = null
  let expectedUsd = null
  if (amountMicros !== null) {
    const minMicros = usdToMicrosBigInt(minUsd)
    const maxMicros = usdToMicrosBigInt(maxUsd)
    const inBounds = amountMicros >= minMicros && amountMicros <= maxMicros
    checks.amountWithinBounds = inBounds
    if (!inBounds) errors.push('amount_out_of_bounds')

    expectedUsd = Number(amountMicros) / Number(CUSDC_MICROS_PER_USD)
    try {
      expectedCredits = cusdcMicrosToCredits(amountMicros, usdPerCredit)
    } catch {
      expectedCredits = null
      errors.push('invalid_usd_per_credit')
    }

    if (expectedCredits !== null) {
      if (expectedCredits <= 0) {
        checks.creditsGrantedValid = false
        errors.push('amount_out_of_bounds')
      } else if (
        typeof record.creditsGranted !== 'number' ||
        !Number.isSafeInteger(record.creditsGranted) ||
        record.creditsGranted !== expectedCredits
      ) {
        checks.creditsGrantedValid = false
        errors.push('credits_granted_mismatch')
      } else {
        checks.creditsGrantedValid = true
      }
    }

    if (record.amountUsd !== undefined && record.amountUsd !== null) {
      const usdMatches =
        typeof record.amountUsd === 'number' &&
        Number.isFinite(record.amountUsd) &&
        Math.abs(record.amountUsd - expectedUsd) <= 1e-9
      checks.amountUsdMatches = usdMatches
      if (!usdMatches) errors.push('amount_usd_mismatch')
    } else {
      checks.amountUsdMatches = null
    }
  }

  // 8. Allowlisted Shield verifier host
  const allowSet = new Set(allowedHosts.map((h) => h.trim().toLowerCase()).filter(Boolean))
  const verifiedVia =
    typeof record.verifiedVia === 'string' ? record.verifiedVia.trim().toLowerCase() : null
  const verifiedViaAllowed = verifiedVia !== null && allowSet.has(verifiedVia)
  checks.verifiedViaAllowed = verifiedViaAllowed
  if (!verifiedViaAllowed) errors.push('untrusted_shield_verifier')

  // 9. Canonical ledger ref (`shield:cusdc:<txHash>`) if present
  const expectedRef = txHash ? shieldLedgerRef(txHash) : null
  if (record.ref !== undefined && record.ref !== null) {
    const refMatches = expectedRef !== null && record.ref === expectedRef
    checks.ledgerRefMatches = refMatches
    if (!refMatches) errors.push('ledger_ref_mismatch')
  } else {
    checks.ledgerRefMatches = null
  }

  return {
    ok: errors.length === 0,
    errors,
    checks,
    normalized:
      txHash && noteCommitment && nullifier && recipientWallet && amountMicros !== null
        ? {
            txHash,
            noteCommitment,
            nullifier,
            recipientWallet,
            asset: SHIELD_CUSDC_ASSET,
            aztecNetwork: rawNetwork,
            amountCusdcMicros: amountMicros.toString(),
            amountUsd: expectedUsd,
            creditsGranted: expectedCredits,
            verifiedVia,
            ref: expectedRef,
          }
        : null,
  }
}

/**
 * Verify the `piTeeAttestation` Private Inference (`Pi` TEE) receipt section of a Confidential AEX Execution Bundle.
 *
 * Matches AEX `lib/inference/private-inference.ts` (`ConfidentialExecutionReceipt`) byte-for-byte:
 *   - `providerId === 'private-inference'`
 *   - Allowlisted `endpointHost` in `PRIVATE_INFERENCE_ALLOWED_HOSTS`
 *   - Non-empty `model`, `requestId`, `enclaveMeasurement`, `teeAttestation`
 *   - Exact SHA-256 parity: `attestationSha256 === sha256(teeAttestation)`
 *   - `attested === true`, 2xx `httpStatus`
 *   - Valid commercial markup (`>= 1`) and `billedCostUsd === baseCostUsd * markup`
 *   - Non-zero 64-hex `promptSha256` & `responseSha256` commitments
 *   - Strict timestamp freshness bounds (`observedAt` within `[nowMs - maxAgeMs, nowMs + maxFutureSkewMs]`)
 *   - Fail-closed if any plaintext prompt/completion or secret/credential keys are leaked in the receipt
 */
export function verifyPiTeeAttestation(
  receipt,
  {
    nowMs = Date.now(),
    maxAgeMs = DEFAULT_ATTESTATION_MAX_AGE_MS,
    maxFutureSkewMs = DEFAULT_ATTESTATION_MAX_FUTURE_SKEW_MS,
    allowedHosts = PRIVATE_INFERENCE_ALLOWED_HOSTS,
    expectedEnclaveMeasurements = null,
    expectedPromptSha256 = null,
    expectedResponseSha256 = null,
  } = {}
) {
  const errors = []
  const checks = {}
  const record = asRecord(receipt)
  if (!record) {
    return { ok: false, errors: ['missing_or_malformed_pi_tee_attestation'], checks, normalized: null }
  }

  // 0. Fail closed if plaintext prompt/completion or credentials leaked into receipt
  const leakedKeys = FORBIDDEN_SECRET_OR_PLAINTEXT_KEYS.filter((k) =>
    Object.prototype.hasOwnProperty.call(record, k)
  )
  checks.noPlaintextOrSecretLeak = leakedKeys.length === 0
  if (leakedKeys.length > 0) {
    errors.push('plaintext_or_secret_field_forbidden')
  }

  // 1. Provider ID
  const providerValid = record.providerId === PRIVATE_INFERENCE_PROVIDER_ID
  checks.providerIdValid = providerValid
  if (!providerValid) errors.push('invalid_provider_id')

  // 2. Endpoint host allowlist
  const allowSet = new Set(allowedHosts.map((h) => h.trim().toLowerCase()).filter(Boolean))
  const endpointHost =
    typeof record.endpointHost === 'string' ? record.endpointHost.trim().toLowerCase() : null
  const hostAllowed = endpointHost !== null && allowSet.has(endpointHost)
  checks.endpointHostAllowed = hostAllowed
  if (!hostAllowed) errors.push('untrusted_inference_host')

  // 3. Model & request ID
  const modelValid = isNonEmptySafeString(record.model, MAX_SHORT_HEADER_LEN)
  checks.modelValid = modelValid
  if (!modelValid) errors.push('invalid_model')

  const requestIdValid = isNonEmptySafeString(record.requestId, MAX_SHORT_HEADER_LEN)
  checks.requestIdValid = requestIdValid
  if (!requestIdValid) errors.push('invalid_request_id')

  // 4. Enclave measurement format & optional allowlist
  const enclaveMeasurement = isNonEmptySafeString(record.enclaveMeasurement, MAX_SHORT_HEADER_LEN)
    ? record.enclaveMeasurement.trim()
    : null
  const measurementValid =
    enclaveMeasurement !== null && ENCLAVE_MEASUREMENT_RE.test(enclaveMeasurement)
  checks.enclaveMeasurementValid = measurementValid
  if (!measurementValid) errors.push('invalid_enclave_measurement')

  if (expectedEnclaveMeasurements && expectedEnclaveMeasurements.length > 0) {
    const allowedMeasurements = new Set(
      expectedEnclaveMeasurements.map((m) => m.trim().toLowerCase())
    )
    const measurementAllowed =
      enclaveMeasurement !== null && allowedMeasurements.has(enclaveMeasurement.toLowerCase())
    checks.enclaveMeasurementAllowed = measurementAllowed
    if (!measurementAllowed) errors.push('enclave_measurement_not_allowlisted')
  } else {
    checks.enclaveMeasurementAllowed = null
  }

  // 5. TEE attestation payload & exact SHA-256 digest (`lib/inference/private-inference.ts`)
  const teeAttestation = isNonEmptySafeString(record.teeAttestation, MAX_HEADER_VALUE_LEN)
    ? record.teeAttestation.trim()
    : null
  checks.teeAttestationPresent = teeAttestation !== null
  if (!teeAttestation) errors.push('missing_tee_attestation')

  const declaredAttestationSha = normalizeNonZeroSha256(record.attestationSha256)
  const computedAttestationSha = teeAttestation
    ? createHash('sha256').update(teeAttestation, 'utf8').digest('hex')
    : null
  const attestationDigestMatches =
    declaredAttestationSha !== null &&
    computedAttestationSha !== null &&
    declaredAttestationSha === computedAttestationSha
  checks.attestationSha256Matches = attestationDigestMatches
  if (!attestationDigestMatches) errors.push('attestation_sha256_mismatch')

  // 6. Explicit attested boolean & HTTP 2xx status
  const attestedTrue = record.attested === true
  checks.attestedFlagTrue = attestedTrue
  if (!attestedTrue) errors.push('not_attested')

  const httpStatusOk =
    typeof record.httpStatus === 'number' &&
    Number.isSafeInteger(record.httpStatus) &&
    record.httpStatus >= 200 &&
    record.httpStatus < 300
  checks.httpStatusOk = httpStatusOk
  if (!httpStatusOk) errors.push('invalid_http_status')

  // 7. Commercial markup & billed cost consistency
  const markupValid =
    typeof record.markup === 'number' && Number.isFinite(record.markup) && record.markup >= 1
  checks.markupValid = markupValid
  if (!markupValid) errors.push('invalid_markup')

  if (record.baseCostUsd !== null && record.baseCostUsd !== undefined) {
    const baseValid =
      typeof record.baseCostUsd === 'number' &&
      Number.isFinite(record.baseCostUsd) &&
      record.baseCostUsd >= 0
    const expectedBilled = baseValid && markupValid ? record.baseCostUsd * record.markup : null
    const billedValid =
      expectedBilled !== null &&
      typeof record.billedCostUsd === 'number' &&
      Number.isFinite(record.billedCostUsd) &&
      Math.abs(record.billedCostUsd - expectedBilled) <= 1e-9
    checks.billingMathMatches = baseValid && billedValid
    if (!checks.billingMathMatches) errors.push('billing_cost_mismatch')
  } else if (record.billedCostUsd !== null && record.billedCostUsd !== undefined) {
    checks.billingMathMatches = false
    errors.push('billing_cost_mismatch')
  } else {
    checks.billingMathMatches = null
  }

  // 8. Prompt & response digest hashes (confidential commitments without raw payloads)
  const promptSha256 = normalizeNonZeroSha256(record.promptSha256)
  checks.promptSha256Valid = promptSha256 !== null
  if (!promptSha256) errors.push('invalid_prompt_sha256')
  if (expectedPromptSha256 && promptSha256 !== normalizeNonZeroSha256(expectedPromptSha256)) {
    checks.promptSha256MatchesExpected = false
    errors.push('prompt_sha256_mismatch')
  }

  const responseSha256 = normalizeNonZeroSha256(record.responseSha256)
  checks.responseSha256Valid = responseSha256 !== null
  if (!responseSha256) errors.push('invalid_response_sha256')
  if (expectedResponseSha256 && responseSha256 !== normalizeNonZeroSha256(expectedResponseSha256)) {
    checks.responseSha256MatchesExpected = false
    errors.push('response_sha256_mismatch')
  }

  // 9. Timestamp freshness bounds
  const observedRaw = typeof record.observedAt === 'string' ? record.observedAt.trim() : null
  const observedIsoValid = observedRaw !== null && ISO_TIMESTAMP_RE.test(observedRaw)
  const observedMs = observedIsoValid ? Date.parse(observedRaw) : Number.NaN
  let ageMs = null

  if (!observedIsoValid || !Number.isFinite(observedMs)) {
    checks.timestampValid = false
    checks.timestampFresh = false
    errors.push('invalid_observed_at')
  } else {
    checks.timestampValid = true
    ageMs = nowMs - observedMs
    if (observedMs > nowMs + maxFutureSkewMs) {
      checks.timestampFresh = false
      errors.push('attestation_from_future')
    } else if (ageMs > maxAgeMs) {
      checks.timestampFresh = false
      errors.push('attestation_expired')
    } else {
      checks.timestampFresh = true
    }
  }

  return {
    ok: errors.length === 0,
    errors,
    checks,
    normalized:
      providerValid && computedAttestationSha && promptSha256 && responseSha256 && Number.isFinite(observedMs)
        ? {
            providerId: PRIVATE_INFERENCE_PROVIDER_ID,
            endpointHost,
            model: modelValid ? record.model.trim() : null,
            requestId: requestIdValid ? record.requestId.trim() : null,
            enclaveMeasurement,
            attestationSha256: computedAttestationSha,
            promptSha256,
            responseSha256,
            observedAt: new Date(observedMs).toISOString(),
            ageMs,
          }
        : null,
  }
}

/**
 * Compute deterministic SHA-256 digest over a Confidential AEX Execution Bundle
 * (excluding top-level `bundleIntegrity`).
 */
export function computeStealthBundleDigest(bundle) {
  const record = asRecord(bundle)
  if (!record) {
    throw new TypeError('Stealth bundle must be a JSON object.')
  }
  const withoutIntegrity = {}
  for (const [k, v] of Object.entries(record)) {
    if (k === 'bundleIntegrity') continue
    withoutIntegrity[k] = v
  }
  return createHash('sha256').update(canonicalizeJson(withoutIntegrity), 'utf8').digest('hex')
}

/**
 * Verify a complete Confidential AEX Execution Bundle (`aex-stealth-bundle-v1`).
 * Fail-closed across `aztec8004`, `shieldTopup`, `piTeeAttestation`, optional `bundleIntegrity`,
 * and cross-section binding invariants.
 */
export async function verifyStealthBundle(
  bundle,
  {
    identityUrl = null,
    fetchImpl = globalThis.fetch,
    seenNullifiers = null,
    seenTxHashes = null,
    expectedNetwork = null,
    nowMs = Date.now(),
    maxAgeMs = DEFAULT_ATTESTATION_MAX_AGE_MS,
    maxFutureSkewMs = DEFAULT_ATTESTATION_MAX_FUTURE_SKEW_MS,
    allowedShieldHosts = DEFAULT_SHIELD_VERIFIER_ALLOWED_HOSTS,
    allowedInferenceHosts = PRIVATE_INFERENCE_ALLOWED_HOSTS,
    expectedEnclaveMeasurements = null,
    minUsd = DEFAULT_SHIELD_MIN_USD,
    maxUsd = DEFAULT_SHIELD_MAX_USD,
    usdPerCredit = DEFAULT_USD_PER_CREDIT,
  } = {}
) {
  const topErrors = []
  const record = asRecord(bundle)
  if (!record) {
    return {
      ok: false,
      schemaVersion: null,
      errors: ['bundle_not_an_object'],
      crossChecks: {},
      aztec8004: { ok: false, errors: ['missing_or_malformed_aztec8004'], checks: {}, derived: null },
      shieldTopup: { ok: false, errors: ['missing_or_malformed_shield_topup'], checks: {}, normalized: null },
      piTeeAttestation: {
        ok: false,
        errors: ['missing_or_malformed_pi_tee_attestation'],
        checks: {},
        normalized: null,
      },
    }
  }

  if (record.schemaVersion !== STEALTH_BUNDLE_SCHEMA_VERSION) {
    topErrors.push('invalid_schema_version')
  }

  // Optional bundle-level canonical integrity hash
  let bundleIntegrityMatches = null
  const computedBundleSha256 = computeStealthBundleDigest(record)
  if (record.bundleIntegrity !== undefined && record.bundleIntegrity !== null) {
    const integ = asRecord(record.bundleIntegrity)
    const declared = integ ? normalizeNonZeroSha256(integ.bundleSha256) : null
    bundleIntegrityMatches = declared !== null && declared === computedBundleSha256
    if (!bundleIntegrityMatches) {
      topErrors.push('bundle_integrity_sha256_mismatch')
    }
  }

  const aztec8004 = await verifyAztec8004Anchor(record.aztec8004, {
    identityUrl,
    fetchImpl,
    expectedNetwork,
  })
  const shieldTopup = verifyShieldTopupReceipt(record.shieldTopup, {
    seenNullifiers,
    seenTxHashes,
    expectedNetwork,
    allowedHosts: allowedShieldHosts,
    minUsd,
    maxUsd,
    usdPerCredit,
  })
  const piTeeAttestation = verifyPiTeeAttestation(record.piTeeAttestation, {
    nowMs,
    maxAgeMs,
    maxFutureSkewMs,
    allowedHosts: allowedInferenceHosts,
    expectedEnclaveMeasurements,
  })

  // Cross-section binding invariants
  const crossChecks = {
    bundleIntegrityMatches,
    networkConsistent: null,
    walletConsistent: null,
    agentIdConsistent: null,
  }

  const aztecNet = aztec8004.derived?.aztecNetwork ?? null
  const shieldNet = shieldTopup.normalized?.aztecNetwork ?? null
  if (aztecNet && shieldNet) {
    crossChecks.networkConsistent = aztecNet === shieldNet
    if (!crossChecks.networkConsistent) topErrors.push('cross_section_network_mismatch')
  }

  const aztecWallet =
    typeof record.aztec8004?.recipientWallet === 'string'
      ? record.aztec8004.recipientWallet.trim().toLowerCase()
      : null
  const shieldWallet = shieldTopup.normalized?.recipientWallet ?? null
  if (aztecWallet && shieldWallet) {
    crossChecks.walletConsistent = aztecWallet === shieldWallet
    if (!crossChecks.walletConsistent) topErrors.push('cross_section_wallet_mismatch')
  }

  const piAgentId =
    typeof record.piTeeAttestation?.agentId === 'string'
      ? record.piTeeAttestation.agentId.trim()
      : null
  const aztecAgentId = aztec8004.derived?.agentId ?? null
  if (piAgentId && aztecAgentId) {
    crossChecks.agentIdConsistent = piAgentId === aztecAgentId
    if (!crossChecks.agentIdConsistent) topErrors.push('cross_section_agent_id_mismatch')
  }

  const allErrors = [
    ...topErrors,
    ...aztec8004.errors.map((e) => `aztec8004:${e}`),
    ...shieldTopup.errors.map((e) => `shieldTopup:${e}`),
    ...piTeeAttestation.errors.map((e) => `piTeeAttestation:${e}`),
  ]

  return {
    ok: allErrors.length === 0,
    schemaVersion: typeof record.schemaVersion === 'string' ? record.schemaVersion : null,
    bundleSha256: computedBundleSha256,
    referenceNow: new Date(nowMs).toISOString(),
    errors: allErrors,
    crossChecks,
    aztec8004,
    shieldTopup,
    piTeeAttestation,
  }
}

function printUsage() {
  console.log(`Aztec Confidential Season — Stealth Receipt & TEE Attestation Verifier

Usage:
  verify-stealth-receipt.mjs --bundle <path/to/bundle.json> [options]
  verify-stealth-receipt.mjs --fixture [options]

Options:
  --bundle <file>            Path to a Confidential AEX Execution Bundle JSON file
  --fixture                  Verify the bundled valid fixture (fixtures/valid-stealth-bundle.json)
  --identity-url <url>       Optional live AEX /identity or /registration URL for SHA-256 parity
  --seen-nullifiers <file>   Optional JSON array or newline-delimited list of spent nullifiers
  --expected-network <id>    Require matching Aztec network id (e.g. aztec:testnet, aztec:mainnet)
  --now <iso-timestamp>      Reference UTC ISO-8601 timestamp for freshness checks
  --max-age-seconds <n>      Maximum TEE attestation age in seconds (default: 86400)
  --json                     Output machine-readable JSON
  -h, --help                 Show this help message`)
}

function parseArgs(argv) {
  const opts = {
    bundlePath: null,
    fixture: false,
    identityUrl: null,
    seenNullifiersPath: null,
    expectedNetwork: null,
    nowIso: null,
    maxAgeSeconds: null,
    json: false,
    help: false,
  }

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]
    switch (arg) {
      case '-h':
      case '--help':
        opts.help = true
        break
      case '--bundle':
        opts.bundlePath = argv[++i] ?? null
        break
      case '--fixture':
        opts.fixture = true
        break
      case '--identity-url':
        opts.identityUrl = argv[++i] ?? null
        break
      case '--seen-nullifiers':
        opts.seenNullifiersPath = argv[++i] ?? null
        break
      case '--expected-network':
        opts.expectedNetwork = argv[++i] ?? null
        break
      case '--now':
        opts.nowIso = argv[++i] ?? null
        break
      case '--max-age-seconds':
        opts.maxAgeSeconds = argv[++i] ?? null
        break
      case '--json':
        opts.json = true
        break
      default:
        throw new Error(`Unknown argument: ${arg}`)
    }
  }
  return opts
}

async function loadSeenNullifiers(filePath) {
  const raw = (await readFile(filePath, 'utf8')).trim()
  if (!raw) return []
  if (raw.startsWith('[') || raw.startsWith('{')) {
    const parsed = JSON.parse(raw)
    if (Array.isArray(parsed)) return parsed
    if (parsed && Array.isArray(parsed.nullifiers)) return parsed.nullifiers
    throw new Error('seen-nullifiers JSON must be an array or { "nullifiers": [...] }.')
  }
  return raw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith('#'))
}

function statusTag(ok) {
  return ok ? 'PASS' : 'FAIL'
}

function printHumanReport(report, sourceLabel, fixtureClockUsed) {
  console.log('=== Aztec Confidential Season — Stealth Execution Bundle Report ===')
  console.log(`Source          : ${sourceLabel}`)
  console.log(`Schema Version  : ${report.schemaVersion ?? '(missing)'}`)
  console.log(`Bundle SHA-256  : ${report.bundleSha256 ?? '(n/a)'}`)
  console.log(
    `Reference Clock : ${report.referenceNow}${fixtureClockUsed ? ' (fixture snapshot +60s)' : ''}`
  )
  console.log(`Overall Status  : ${report.ok ? 'VERIFIED' : 'FAILED'}`)

  console.log(`\n[1] Aztec-8004 Identity Anchor         : ${statusTag(report.aztec8004.ok)}`)
  if (report.aztec8004.derived) {
    console.log(`  Agent ID        : ${report.aztec8004.derived.agentId}`)
    console.log(`  agent_id_hash   : ${report.aztec8004.derived.agent_id_hash}`)
    console.log(`  Contract        : ${report.aztec8004.derived.contractAddress}`)
    console.log(`  Metadata SHA256 : ${report.aztec8004.derived.metadataSha256}`)
  }
  if (report.aztec8004.errors.length > 0) {
    console.log(`  Errors          : ${report.aztec8004.errors.join(', ')}`)
  }

  console.log(`\n[2] Shield cUSDC Private Credit Top-Up : ${statusTag(report.shieldTopup.ok)}`)
  if (report.shieldTopup.normalized) {
    console.log(`  Aztec TxHash    : ${report.shieldTopup.normalized.txHash}`)
    console.log(`  Nullifier       : ${report.shieldTopup.normalized.nullifier}`)
    console.log(
      `  Amount          : ${report.shieldTopup.normalized.amountCusdcMicros} micro-cUSDC ($${report.shieldTopup.normalized.amountUsd}) -> ${report.shieldTopup.normalized.creditsGranted} credits`
    )
    console.log(
      `  Network / Host  : ${report.shieldTopup.normalized.aztecNetwork} via ${report.shieldTopup.normalized.verifiedVia}`
    )
  }
  if (report.shieldTopup.errors.length > 0) {
    console.log(`  Errors          : ${report.shieldTopup.errors.join(', ')}`)
  }

  console.log(`\n[3] Private Inference (Pi) TEE Receipt : ${statusTag(report.piTeeAttestation.ok)}`)
  if (report.piTeeAttestation.normalized) {
    console.log(`  Provider / Host : ${report.piTeeAttestation.normalized.providerId} @ ${report.piTeeAttestation.normalized.endpointHost}`)
    console.log(`  Model           : ${report.piTeeAttestation.normalized.model}`)
    console.log(`  Enclave Meas.   : ${report.piTeeAttestation.normalized.enclaveMeasurement}`)
    console.log(`  Attest. SHA256  : ${report.piTeeAttestation.normalized.attestationSha256}`)
    console.log(`  Observed At     : ${report.piTeeAttestation.normalized.observedAt}`)
  }
  if (report.piTeeAttestation.errors.length > 0) {
    console.log(`  Errors          : ${report.piTeeAttestation.errors.join(', ')}`)
  }

  if (report.errors.length > 0) {
    console.log(`\nFailure Summary (${report.errors.length}):`)
    for (const err of report.errors) {
      console.log(`  - ${err}`)
    }
  }
}

async function main() {
  const opts = parseArgs(process.argv.slice(2))
  if (opts.help || (!opts.bundlePath && !opts.fixture)) {
    printUsage()
    process.exit(opts.help ? 0 : 2)
  }
  if (opts.bundlePath && opts.fixture) {
    throw new Error('Specify either --bundle <file> or --fixture, not both.')
  }

  const targetPath = opts.fixture ? DEFAULT_VALID_FIXTURE_PATH : opts.bundlePath
  const rawBundle = JSON.parse(await readFile(targetPath, 'utf8'))
  const seenNullifiers = opts.seenNullifiersPath
    ? await loadSeenNullifiers(opts.seenNullifiersPath)
    : null

  let nowMs = Date.now()
  let fixtureClockUsed = false
  if (opts.nowIso) {
    if (!ISO_TIMESTAMP_RE.test(opts.nowIso.trim())) {
      throw new Error(`Invalid --now ISO-8601 timestamp: ${opts.nowIso}`)
    }
    nowMs = Date.parse(opts.nowIso.trim())
    if (!Number.isFinite(nowMs)) {
      throw new Error(`Unparseable --now timestamp: ${opts.nowIso}`)
    }
  } else if (opts.fixture && typeof rawBundle?.piTeeAttestation?.observedAt === 'string') {
    const parsedFixtureTime = Date.parse(rawBundle.piTeeAttestation.observedAt)
    if (Number.isFinite(parsedFixtureTime)) {
      nowMs = parsedFixtureTime + 60_000
      fixtureClockUsed = true
    }
  }

  let maxAgeMs = DEFAULT_ATTESTATION_MAX_AGE_MS
  if (opts.maxAgeSeconds !== null) {
    const secs = Number(opts.maxAgeSeconds)
    if (!Number.isFinite(secs) || secs <= 0) {
      throw new Error(`Invalid --max-age-seconds value: ${opts.maxAgeSeconds}`)
    }
    maxAgeMs = Math.round(secs * 1000)
  }

  const report = await verifyStealthBundle(rawBundle, {
    identityUrl: opts.identityUrl,
    seenNullifiers,
    expectedNetwork: opts.expectedNetwork,
    nowMs,
    maxAgeMs,
  })

  if (opts.json) {
    console.log(
      JSON.stringify(
        {
          source: opts.fixture ? 'fixture:valid-stealth-bundle.json' : targetPath,
          fixtureClockUsed,
          ...report,
        },
        null,
        2
      )
    )
  } else {
    printHumanReport(
      report,
      opts.fixture ? `${targetPath} (--fixture)` : targetPath,
      fixtureClockUsed
    )
  }

  process.exit(report.ok ? 0 : 1)
}

function isDirectExecution() {
  if (!process.argv[1]) return false
  try {
    return realpathSync(fileURLToPath(import.meta.url)) === realpathSync(process.argv[1])
  } catch {
    return fileURLToPath(import.meta.url) === resolve(process.argv[1])
  }
}

if (isDirectExecution()) {
  main().catch((err) => {
    console.error(`Error: ${err instanceof Error ? err.message : String(err)}`)
    process.exit(1)
  })
}
