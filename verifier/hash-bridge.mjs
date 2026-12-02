// Zero-dependency AEX <-> Aztec-8004 canonical hash bridge (Node 22/24+ ESM).
//
// Byte-for-byte compatible with AEX `lib/registration.ts` (`canonicalizeRegistrationDocument`
// and `hashRegistrationDocument`) and `contracts/aex_agent_identity/src/types.nr`
// (`sha256_bytes_to_hi_lo`, `sha256_bytes_to_field`).

import { createHash } from 'node:crypto'

export const EIP8004_TYPE = 'https://eips.ethereum.org/EIPS/eip-8004#registration-v1'
export const AGENT_ID_DOMAIN_PREFIX = 'aztec-8004:agent-id:v1:'
export const CAPABILITY_DOMAIN_PREFIX = 'aztec-8004:capabilities:v1:'
export const APP_SCOPE_DOMAIN_PREFIX = 'aztec-8004:app-scope:v2:'
export const ISSUER_ID_DOMAIN_PREFIX = 'aztec-8004:issuer:v2:'

// v0.2 Trust Tiers matching `contracts/aex_agent_identity/src/types.nr`.
export const MAX_TRUST_TIER = 3
export const TRUST_TIERS = Object.freeze({
  0: Object.freeze({ id: 0, code: 'T0', name: 'Sandbox', requiresPassport: false }),
  1: Object.freeze({ id: 1, code: 'T1', name: 'Unique Human', requiresPassport: true }),
  2: Object.freeze({ id: 2, code: 'T2', name: 'Compliance/Stealth', requiresPassport: true }),
  3: Object.freeze({ id: 3, code: 'T3', name: 'Institutional/Sovereign', requiresPassport: true }),
})

// Exact ASCII-encoded BN254 Field domain separators matching `contracts/aex_agent_identity/src/types.nr`.
export const AZTEC_8004_DOMAINS = Object.freeze({
  DOMAIN_REGISTER: '0x414558383030345f52454749535445525f5631',
  DOMAIN_REVOKE: '0x414558383030345f5245564f4b455f5631',
  DOMAIN_PASSPORT_NULLIFIER: '0x414558383030345f50415353504f52545f5631',
  DOMAIN_AUDITOR_DISCLOSURE: '0x414558383030345f41554449544f525f5631',
  DOMAIN_UNIQUE_SCOPE: '0x414558383030345f554e495155455f53434f50455f5632',
  DOMAIN_AGENT_SLOT: '0x414558383030345f4147454e545f534c4f545f5632',
  DOMAIN_EPOCH_RATE_LIMIT: '0x414558383030345f524154455f4c494d49545f5632',
  DOMAIN_ISSUER_ATTESTATION: '0x414558383030345f4953535545525f4154545f5632',
  DOMAIN_SIGNED_ATTESTATION: '0x414558383030345f5349475f4154545f5633',
})

// BN254 scalar field modulus Fr used by Noir & Aztec circuits.
export const BN254_FR_MODULUS =
  0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001n
export const MAX_U128 = (1n << 128n) - 1n

const SHA256_HEX_RE = /^(?:0x)?([0-9a-fA-F]{64})$/
const HEX_FIELD_RE = /^0x[0-9a-fA-F]{1,64}$/
const AEX_AGENT_ID_RE = /^[a-z0-9-]{1,80}$/

/**
 * Recursive deterministic JSON canonicalization matching AEX `lib/registration.ts` byte-for-byte:
 * - Object keys sorted lexicographically (UTF-16 code unit order via `Array.prototype.sort()`).
 * - Top-level `integrity` object excluded so verifiers can hash the fetched registration JSON
 *   directly and reproduce `integrity.metadataSha256` and `X-AEX-Metadata-SHA256`.
 * - `undefined` object entries omitted; `undefined` array elements normalized to `null`.
 * - Non-finite numbers (`NaN`, `Infinity`) normalized to `null`.
 */
function canonicalizeValue(value, isRoot = false, excludeRootIntegrity = true) {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') {
    return value
  }
  if (typeof value === 'number') {
    return Number.isFinite(value) ? value : null
  }
  if (Array.isArray(value)) {
    return value.map((item) =>
      item === undefined ? null : canonicalizeValue(item, false, excludeRootIntegrity)
    )
  }
  if (typeof value === 'object') {
    const sorted = {}
    for (const key of Object.keys(value).sort()) {
      if (isRoot && excludeRootIntegrity && key === 'integrity') continue
      const entry = value[key]
      if (entry === undefined) continue
      sorted[key] = canonicalizeValue(entry, false, excludeRootIntegrity)
    }
    return sorted
  }
  return null
}

/**
 * Produce the exact canonical JSON byte string hashed by AEX `lib/registration.ts`.
 */
export function canonicalizeRegistrationDocument(doc) {
  return JSON.stringify(canonicalizeValue(doc, true, true))
}

/**
 * Produce deterministic recursive-key-sorted canonical JSON for arbitrary objects (e.g.,
 * `capabilities.json`) without dropping any top-level keys.
 */
export function canonicalizeJson(doc) {
  return JSON.stringify(canonicalizeValue(doc, true, false))
}

/**
 * Compute AEX's lowercase 64-hex SHA-256 content digest (`X-AEX-Metadata-SHA256`).
 */
export function hashRegistrationDocument(doc) {
  return createHash('sha256').update(canonicalizeRegistrationDocument(doc), 'utf8').digest('hex')
}

/**
 * Normalize and validate a 64-hex SHA-256 string (with or without `0x` prefix).
 */
export function normalizeSha256Hex(value) {
  if (typeof value !== 'string') {
    throw new TypeError('SHA-256 digest must be a string.')
  }
  const match = SHA256_HEX_RE.exec(value.trim())
  if (!match) {
    throw new RangeError(`Invalid 64-hex SHA-256 digest: ${JSON.stringify(value)}`)
  }
  return match[1].toLowerCase()
}

/**
 * Losslessly split a 256-bit SHA-256 hex digest into two 128-bit Aztec/Noir `Field` halves:
 * `(metadata_sha256_hi, metadata_sha256_lo)`.
 *
 * Matches `sha256_bytes_to_hi_lo` in `contracts/aex_agent_identity/src/types.nr` byte-for-byte.
 */
export function splitSha256ToAztecFields(sha256Hex) {
  const normalized = normalizeSha256Hex(sha256Hex)
  const hiHexBody = normalized.slice(0, 32)
  const loHexBody = normalized.slice(32, 64)
  const metadata_sha256_hi = `0x${hiHexBody}`
  const metadata_sha256_lo = `0x${loHexBody}`
  const hiBigInt = BigInt(metadata_sha256_hi)
  const loBigInt = BigInt(metadata_sha256_lo)

  return {
    metadataSha256: normalized,
    metadata_sha256_hi,
    metadata_sha256_lo,
    hiBigInt,
    loBigInt,
    hiDec: hiBigInt.toString(10),
    loDec: loBigInt.toString(10),
  }
}

/**
 * Inverse bijection: reconstruct the lowercase 64-hex SHA-256 digest from Aztec
 * `(metadata_sha256_hi, metadata_sha256_lo)` 128-bit `Field` values.
 */
export function joinAztecFieldsToSha256(hi, lo) {
  const hiBig = parseUnsigned128Field(hi, 'metadata_sha256_hi')
  const loBig = parseUnsigned128Field(lo, 'metadata_sha256_lo')
  return `${hiBig.toString(16).padStart(32, '0')}${loBig.toString(16).padStart(32, '0')}`
}

function parseUnsigned128Field(value, label) {
  let n
  if (typeof value === 'bigint') {
    n = value
  } else if (typeof value === 'string' && HEX_FIELD_RE.test(value.trim())) {
    n = BigInt(value.trim())
  } else if (typeof value === 'string' && /^(0|[1-9][0-9]*)$/.test(value.trim())) {
    n = BigInt(value.trim())
  } else {
    throw new TypeError(`${label} must be a bigint, 0x-hex string, or unsigned decimal string.`)
  }
  if (n < 0n || n > MAX_U128) {
    throw new RangeError(`${label} must satisfy 0 <= value < 2^128.`)
  }
  return n
}

/**
 * Convert a 32-byte SHA-256 buffer to a canonical BN254 `Field` by taking the first 31 bytes
 * (248 bits big-endian), matching `sha256_bytes_to_field` in `src/types.nr`.
 */
export function sha256BufferToFieldHex(digestBuf) {
  if (!Buffer.isBuffer(digestBuf) || digestBuf.length !== 32) {
    throw new TypeError('digestBuf must be a 32-byte Buffer.')
  }
  const fieldHex = `0x00${digestBuf.subarray(0, 31).toString('hex')}`
  const asBigInt = BigInt(fieldHex)
  if (asBigInt >= BN254_FR_MODULUS) {
    throw new RangeError('Derived field exceeded BN254 Fr modulus.')
  }
  return {
    fieldHex,
    fieldBigInt: asBigInt,
    fieldDec: asBigInt.toString(10),
    sha256Hex: digestBuf.toString('hex'),
  }
}

/**
 * Pack UTF-8 bytes into big-endian 31-byte BN254 `Field` chunks (for Aztec SDK `poseidon2Hash`
 * interop when callers also want Poseidon2 preimage inputs).
 */
export function utf8ToPackedFieldChunks(text) {
  if (typeof text !== 'string' || text.length === 0) {
    throw new TypeError('Input string must be non-empty.')
  }
  const bytes = Buffer.from(text, 'utf8')
  const chunks = []
  for (let offset = 0; offset < bytes.length; offset += 31) {
    const slice = bytes.subarray(offset, Math.min(offset + 31, bytes.length))
    chunks.push(`0x${slice.toString('hex').padStart(64, '0')}`)
  }
  return chunks
}

/**
 * Deterministically derive `agent_id_hash: Field` for `AexAgentIdentity.nr`:
 *   be_bytes_31(sha256("aztec-8004:agent-id:v1:" || utf8(agentId)))
 *
 * Strictly `< BN254 Fr` and identical across Node.js, Noir (`sha256_bytes_to_field`), and EVM.
 */
export function computeAgentIdHash(agentId) {
  if (typeof agentId !== 'string' || agentId.trim().length === 0) {
    throw new TypeError('agentId must be a non-empty string.')
  }
  const trimmed = agentId.trim()
  const digest = createHash('sha256')
    .update(`${AGENT_ID_DOMAIN_PREFIX}${trimmed}`, 'utf8')
    .digest()
  const derived = sha256BufferToFieldHex(digest)

  return {
    agentId: trimmed,
    validAexSlug: AEX_AGENT_ID_RE.test(trimmed),
    derivation: 'sha256_be31_field',
    domainPrefix: AGENT_ID_DOMAIN_PREFIX,
    agent_id_hash: derived.fieldHex,
    agentIdHashBigInt: derived.fieldBigInt,
    agentIdHashDec: derived.fieldDec,
    preimageSha256: derived.sha256Hex,
    utf8FieldChunks: utf8ToPackedFieldChunks(trimmed),
  }
}

/**
 * Deterministically derive `capability_hash: Field` from a `capabilities.json` object:
 *   be_bytes_31(sha256("aztec-8004:capabilities:v1:" || canonicalJson(capabilitiesDoc)))
 */
export function computeCapabilityHash(capabilitiesDoc) {
  if (!capabilitiesDoc || typeof capabilitiesDoc !== 'object' || Array.isArray(capabilitiesDoc)) {
    throw new TypeError('capabilitiesDoc must be a JSON object.')
  }
  const canonical = canonicalizeJson(capabilitiesDoc)
  const digest = createHash('sha256')
    .update(`${CAPABILITY_DOMAIN_PREFIX}${canonical}`, 'utf8')
    .digest()
  const derived = sha256BufferToFieldHex(digest)
  return {
    derivation: 'sha256_be31_field',
    domainPrefix: CAPABILITY_DOMAIN_PREFIX,
    capability_hash: derived.fieldHex,
    capabilityHashBigInt: derived.fieldBigInt,
    capabilityHashDec: derived.fieldDec,
    preimageSha256: derived.sha256Hex,
  }
}

/**
 * Deterministically derive an Aztec-8004 v0.2 `app_scope: Field` from a human-readable scope name:
 *   be_bytes_31(sha256("aztec-8004:app-scope:v2:" || utf8(appScope)))
 */
export function computeAppScopeHash(appScope) {
  if (typeof appScope !== 'string' || appScope.trim().length === 0) {
    throw new TypeError('appScope must be a non-empty string.')
  }
  const trimmed = appScope.trim()
  const digest = createHash('sha256')
    .update(`${APP_SCOPE_DOMAIN_PREFIX}${trimmed}`, 'utf8')
    .digest()
  const derived = sha256BufferToFieldHex(digest)
  return {
    appScope: trimmed,
    derivation: 'sha256_be31_field',
    domainPrefix: APP_SCOPE_DOMAIN_PREFIX,
    app_scope: derived.fieldHex,
    appScopeBigInt: derived.fieldBigInt,
    appScopeDec: derived.fieldDec,
    preimageSha256: derived.sha256Hex,
  }
}

/**
 * Deterministically derive an Aztec-8004 v0.2 `issuer_id: Field` from a canonical issuer identifier:
 *   be_bytes_31(sha256("aztec-8004:issuer:v2:" || utf8(issuerId)))
 */
export function computeIssuerIdHash(issuerId) {
  if (typeof issuerId !== 'string' || issuerId.trim().length === 0) {
    throw new TypeError('issuerId must be a non-empty string.')
  }
  const trimmed = issuerId.trim()
  const digest = createHash('sha256')
    .update(`${ISSUER_ID_DOMAIN_PREFIX}${trimmed}`, 'utf8')
    .digest()
  const derived = sha256BufferToFieldHex(digest)
  return {
    issuerId: trimmed,
    derivation: 'sha256_be31_field',
    domainPrefix: ISSUER_ID_DOMAIN_PREFIX,
    issuer_id: derived.fieldHex,
    issuerIdBigInt: derived.fieldBigInt,
    issuerIdDec: derived.fieldDec,
    preimageSha256: derived.sha256Hex,
  }
}

/**
 * Client-side parity validator mirroring `AexAgentIdentity.register_agent_with_tier_and_slot`
 * v0.2 constraints (trust tier `0..=3`, `maxSlots >= 1`, `0 <= slotIndex < maxSlots`,
 * optional `attestationExpiryBlock` liveness, and `T1-T3` passport/issuer requirements).
 */
export function validateTrustTierAndSlot({
  trustTier,
  slotIndex = 0,
  maxSlots = 1,
  attestationExpiryBlock = 0,
  currentBlock = null,
  hasPassportNullifier = null,
  hasIssuerAttestation = null,
} = {}) {
  const errors = []
  const MAX_U32 = 0xffffffff

  const tierValid = Number.isInteger(trustTier) && trustTier >= 0 && trustTier <= MAX_TRUST_TIER
  if (!tierValid) errors.push('invalid_trust_tier')

  const maxSlotsValid = Number.isInteger(maxSlots) && maxSlots >= 1 && maxSlots <= MAX_U32
  if (!maxSlotsValid) errors.push('invalid_max_slots')

  const slotIndexValid = Number.isInteger(slotIndex) && slotIndex >= 0 && slotIndex <= MAX_U32
  if (!slotIndexValid) {
    errors.push('invalid_slot_index')
  } else if (maxSlotsValid && slotIndex >= maxSlots) {
    errors.push('slot_index_exceeds_max_slots')
  }

  const expiryValid =
    Number.isInteger(attestationExpiryBlock) &&
    attestationExpiryBlock >= 0 &&
    attestationExpiryBlock <= MAX_U32
  if (!expiryValid) {
    errors.push('invalid_attestation_expiry_block')
  } else if (
    currentBlock !== null &&
    Number.isInteger(currentBlock) &&
    attestationExpiryBlock > 0 &&
    currentBlock >= attestationExpiryBlock
  ) {
    errors.push('attestation_expired')
  }

  if (tierValid && trustTier >= 1) {
    if (hasPassportNullifier === false) errors.push('missing_passport_nullifier')
    if (hasIssuerAttestation === false) errors.push('missing_issuer_attestation')
  }

  return {
    ok: errors.length === 0,
    errors,
    tier: tierValid ? TRUST_TIERS[trustTier] : null,
  }
}

/**
 * Verify a standalone EIP-8004 / AEX registration JSON object against its embedded
 * `integrity.metadataSha256` and an optional `X-AEX-Metadata-SHA256` header, then convert
 * it into ready-to-submit `AexAgentIdentity.nr` inputs.
 */
export function verifyRegistrationDocument(
  doc,
  { expectedHeaderSha256 = null, agentId = null, capabilities = null } = {}
) {
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
    throw new TypeError('Registration document must be a JSON object.')
  }

  const canonicalJson = canonicalizeRegistrationDocument(doc)
  const computedSha256 = createHash('sha256').update(canonicalJson, 'utf8').digest('hex')
  const embeddedSha256 =
    typeof doc.integrity?.metadataSha256 === 'string'
      ? normalizeSha256Hex(doc.integrity.metadataSha256)
      : null
  const normalizedHeaderSha256 = expectedHeaderSha256
    ? normalizeSha256Hex(expectedHeaderSha256)
    : null

  const embeddedMatches = embeddedSha256 === null ? null : embeddedSha256 === computedSha256
  const headerMatches =
    normalizedHeaderSha256 === null ? null : normalizedHeaderSha256 === computedSha256

  const checks = {
    isEip8004Type: doc.type === EIP8004_TYPE,
    embeddedIntegrityMatches: embeddedMatches,
    headerMatches,
  }
  const ok =
    (embeddedMatches === null || embeddedMatches === true) &&
    (headerMatches === null || headerMatches === true)

  const aztecFields = splitSha256ToAztecFields(computedSha256)
  const resolvedAgentId =
    agentId ||
    (typeof doc.provenance?.recipeSlug === 'string' ? doc.provenance.recipeSlug : null) ||
    (typeof doc.name === 'string' && doc.name.trim()
      ? doc.name
          .trim()
          .toLowerCase()
          .replace(/[^a-z0-9]+/g, '-')
          .replace(/^-|-$/g, '')
      : null)

  const agentIdBridge = resolvedAgentId ? computeAgentIdHash(resolvedAgentId) : null
  const capabilityBridge = capabilities ? computeCapabilityHash(capabilities) : null

  return {
    ok,
    kind: 'registration',
    agentId: resolvedAgentId,
    name: typeof doc.name === 'string' ? doc.name : null,
    recipeSlug: typeof doc.provenance?.recipeSlug === 'string' ? doc.provenance.recipeSlug : null,
    recipeVersion:
      typeof doc.provenance?.recipeVersion === 'string' ? doc.provenance.recipeVersion : null,
    computedMetadataSha256: computedSha256,
    embeddedMetadataSha256: embeddedSha256,
    headerMetadataSha256: normalizedHeaderSha256,
    canonicalByteLength: Buffer.byteLength(canonicalJson, 'utf8'),
    checks,
    aztec: {
      agent_id_hash: agentIdBridge?.agent_id_hash ?? null,
      metadata_sha256_hi: aztecFields.metadata_sha256_hi,
      metadata_sha256_lo: aztecFields.metadata_sha256_lo,
      capability_hash: capabilityBridge?.capability_hash ?? '0x0',
      agentIdDerivation: agentIdBridge,
      capabilityDerivation: capabilityBridge,
    },
  }
}

/**
 * Fetch and verify an AEX `/api/agent/<id>/identity` OR `/api/agent/<id>/registration` URL.
 *
 * When given an `/identity` URL:
 *   1. Verifies `X-AEX-Metadata-SHA256` matches the response body's `metadataSha256`.
 *   2. Follows `registrationUrl` (by default) to fetch the full EIP-8004 registration JSON,
 *      recomputes its canonical SHA-256 locally, and verifies both its `X-AEX-Metadata-SHA256`
 *      header and `integrity.metadataSha256`.
 *   3. Checks cross-endpoint parity between `/identity` and `/registration` and reports any
 *      drift explicitly (failing when `strictCrossEndpoint: true`).
 */
export async function verifyAexUrl(
  url,
  {
    fetchImpl = globalThis.fetch,
    followRegistration = true,
    strictCrossEndpoint = false,
    expectedSha256 = null,
    agentIdOverride = null,
    capabilities = null,
  } = {}
) {
  if (typeof fetchImpl !== 'function') {
    throw new Error('A fetch implementation is required.')
  }
  const parsedUrl = new URL(url)
  if (parsedUrl.protocol !== 'https:' && parsedUrl.protocol !== 'http:') {
    throw new RangeError(`Unsupported URL protocol: ${parsedUrl.protocol}`)
  }

  const res = await fetchImpl(parsedUrl.toString(), {
    headers: { Accept: 'application/json' },
  })
  if (!res.ok) {
    throw new Error(`HTTP ${res.status} fetching ${parsedUrl.toString()}`)
  }

  const rawHeader = res.headers.get('x-aex-metadata-sha256')
  const headerSha256 = rawHeader ? normalizeSha256Hex(rawHeader) : null
  const body = await res.json()

  // Case 1: Direct EIP-8004 registration document (`/api/agent/<id>/registration`)
  if (body && typeof body === 'object' && typeof body.type === 'string' && Array.isArray(body.registrations)) {
    const inferredAgentId = agentIdOverride ?? extractAgentIdFromUrl(parsedUrl)
    const regVerification = verifyRegistrationDocument(body, {
      expectedHeaderSha256: headerSha256,
      agentId: inferredAgentId,
      capabilities,
    })
    const expectedMatch =
      expectedSha256 === null
        ? null
        : normalizeSha256Hex(expectedSha256) === regVerification.computedMetadataSha256

    return {
      ok: regVerification.ok && (expectedMatch === null || expectedMatch),
      sourceUrl: parsedUrl.toString(),
      endpointKind: 'registration',
      expectedSha256Matches: expectedMatch,
      registration: regVerification,
      aztec: regVerification.aztec,
    }
  }

  // Case 2: AEX identity envelope (`/api/agent/<id>/identity`)
  if (body && typeof body === 'object' && typeof body.agentId === 'string') {
    const agentId = agentIdOverride ?? body.agentId
    const bodySha256 =
      typeof body.metadataSha256 === 'string' ? normalizeSha256Hex(body.metadataSha256) : null
    const identityHeaderMatchesBody =
      headerSha256 !== null && bodySha256 !== null ? headerSha256 === bodySha256 : null
    const identityExpectedMatches =
      expectedSha256 !== null && bodySha256 !== null
        ? normalizeSha256Hex(expectedSha256) === bodySha256
        : null

    const identityAztecFields = bodySha256 ? splitSha256ToAztecFields(bodySha256) : null
    const agentIdBridge = computeAgentIdHash(agentId)
    const capabilityBridge = capabilities ? computeCapabilityHash(capabilities) : null

    let registrationReport = null
    let registrationUrl = null
    let identityMatchesRegistration = null
    let crossEndpointWarning = null

    if (followRegistration && typeof body.registrationUrl === 'string' && body.registrationUrl) {
      registrationUrl = new URL(body.registrationUrl, parsedUrl.origin).toString()
      const regRes = await fetchImpl(registrationUrl, {
        headers: { Accept: 'application/json' },
      })
      if (!regRes.ok) {
        throw new Error(`HTTP ${regRes.status} fetching registrationUrl ${registrationUrl}`)
      }
      const regHeaderRaw = regRes.headers.get('x-aex-metadata-sha256')
      const regHeaderSha256 = regHeaderRaw ? normalizeSha256Hex(regHeaderRaw) : null
      const regDoc = await regRes.json()
      registrationReport = verifyRegistrationDocument(regDoc, {
        expectedHeaderSha256: regHeaderSha256,
        agentId,
        capabilities,
      })

      if (bodySha256 !== null) {
        identityMatchesRegistration = bodySha256 === registrationReport.computedMetadataSha256
        if (!identityMatchesRegistration) {
          crossEndpointWarning =
            'Cross-endpoint digest drift detected: /identity X-AEX-Metadata-SHA256 differs from ' +
            'the canonical SHA-256 of /registration (typically caused by an unpersisted default ' +
            'registry address differing between the /identity and /registration routes). Both ' +
            'endpoints matched their own X-AEX-Metadata-SHA256 headers independently.'
        }
      }
    }

    const identityOk =
      identityHeaderMatchesBody !== false &&
      (identityExpectedMatches === null || identityExpectedMatches)
    const regOk = registrationReport === null ? true : registrationReport.ok
    const crossOk = !strictCrossEndpoint || identityMatchesRegistration !== false

    // Prefer the canonical registration document's recomputed digest when available, while
    // also exposing the /identity digest conversion explicitly if they differ.
    const primaryFields = registrationReport
      ? {
          metadata_sha256_hi: registrationReport.aztec.metadata_sha256_hi,
          metadata_sha256_lo: registrationReport.aztec.metadata_sha256_lo,
          source: 'registration_document',
        }
      : identityAztecFields
        ? {
            metadata_sha256_hi: identityAztecFields.metadata_sha256_hi,
            metadata_sha256_lo: identityAztecFields.metadata_sha256_lo,
            source: 'identity_endpoint',
          }
        : null

    return {
      ok: identityOk && regOk && crossOk,
      sourceUrl: parsedUrl.toString(),
      endpointKind: 'identity',
      agentId,
      persisted: Boolean(body.persisted),
      identity: {
        headerMetadataSha256: headerSha256,
        bodyMetadataSha256: bodySha256,
        headerMatchesBody: identityHeaderMatchesBody,
        expectedSha256Matches: identityExpectedMatches,
        aztecFields: identityAztecFields
          ? {
              metadata_sha256_hi: identityAztecFields.metadata_sha256_hi,
              metadata_sha256_lo: identityAztecFields.metadata_sha256_lo,
            }
          : null,
      },
      registrationUrl,
      registration: registrationReport,
      identityMatchesRegistration,
      crossEndpointWarning,
      aztec: {
        agent_id_hash: agentIdBridge.agent_id_hash,
        metadata_sha256_hi: primaryFields?.metadata_sha256_hi ?? null,
        metadata_sha256_lo: primaryFields?.metadata_sha256_lo ?? null,
        metadataSource: primaryFields?.source ?? null,
        capability_hash: capabilityBridge?.capability_hash ?? '0x0',
        agentIdDerivation: agentIdBridge,
        capabilityDerivation: capabilityBridge,
      },
    }
  }

  throw new Error('Unrecognized JSON payload: expected an AEX /identity or EIP-8004 /registration response.')
}

function extractAgentIdFromUrl(parsedUrl) {
  const match = /\/api\/agent\/([a-z0-9-]{1,80})\/(?:identity|registration)\/?$/i.exec(
    parsedUrl.pathname
  )
  return match ? match[1] : null
}
