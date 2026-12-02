// Comprehensive test suite for the Aztec-8004 <-> AEX hash bridge and verifier CLI.
// Run: node --test verifier/hash-bridge.test.mjs

import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  AZTEC_8004_DOMAINS,
  BN254_FR_MODULUS,
  MAX_TRUST_TIER,
  MAX_U128,
  TRUST_TIERS,
  canonicalizeRegistrationDocument,
  computeAgentIdHash,
  computeAppScopeHash,
  computeCapabilityHash,
  computeIssuerIdHash,
  hashRegistrationDocument,
  joinAztecFieldsToSha256,
  splitSha256ToAztecFields,
  utf8ToPackedFieldChunks,
  validateTrustTierAndSlot,
  verifyAexUrl,
  verifyRegistrationDocument,
} from './hash-bridge.mjs'

const HERE = dirname(fileURLToPath(import.meta.url))
const REPO_ROOT = resolve(HERE, '..')
const CLI_PATH = join(HERE, 'verify-aex-identity.mjs')

// Exact live registration fixture captured from:
//   GET https://staging.aex.human.tech/api/agent/staging-privacy-guard/registration
//   X-AEX-Metadata-SHA256: b37027f6a6b65833bcb2f23bf50b8712c0856a39d6a4ed16d84cc1aca92ae21d
const STAGING_PRIVACY_GUARD_REGISTRATION = {
  type: 'https://eips.ethereum.org/EIPS/eip-8004#registration-v1',
  name: 'Privacy Guard',
  description:
    "Clustering-style signals applied in the owner's interest: checks whether configured wallets are linkable through named on-chain evidence, returns a scope-limited privacy score, flags observed privacy threats, and gives concrete remediation. Analysis-only: the scheduled runtime never moves funds. Any future Shield executor is a separate product, security and authorization boundary.",
  image: '',
  services: [],
  x402Support: false,
  active: true,
  registrations: [
    {
      agentId: '__TODO_AFTER_ON_CHAIN_REGISTRATION__',
      agentRegistry: 'eip155:84532:__TODO_IDENTITY_REGISTRY_ADDRESS__',
    },
  ],
  supportedTrust: ['tee-attestation', 'reputation'],
  author: 'holonym-foundation',
  provenance: {
    recipeSlug: 'privacy-guard',
    recipeVersion: '0.4.2',
  },
  integrity: {
    algorithm: 'sha256',
    metadataSha256: 'b37027f6a6b65833bcb2f23bf50b8712c0856a39d6a4ed16d84cc1aca92ae21d',
    canonical: true,
  },
}

const EXPECTED_STAGING_REG_SHA256 =
  'b37027f6a6b65833bcb2f23bf50b8712c0856a39d6a4ed16d84cc1aca92ae21d'
const EXPECTED_STAGING_HI = '0xb37027f6a6b65833bcb2f23bf50b8712'
const EXPECTED_STAGING_LO = '0xc0856a39d6a4ed16d84cc1aca92ae21d'
const EXPECTED_STAGING_AGENT_ID_HASH =
  '0x00bf15481a85927107935050b4c1ed2a429e418f8fe19050d6bad36f34ce4c7d'

test('canonicalizeRegistrationDocument matches AEX lib/registration.ts edge cases', () => {
  const doc = {
    z: 1,
    a: {
      nestedB: undefined,
      nestedA: [1, undefined, Number.NaN, Number.POSITIVE_INFINITY, { b: 2, a: 1 }],
      integrity: { keepNestedIntegrity: true },
    },
    integrity: {
      algorithm: 'sha256',
      metadataSha256: '0'.repeat(64),
      canonical: true,
    },
    omittedRoot: undefined,
  }

  const canonical = canonicalizeRegistrationDocument(doc)
  assert.equal(
    canonical,
    '{"a":{"integrity":{"keepNestedIntegrity":true},"nestedA":[1,null,null,null,{"a":1,"b":2}]},"z":1}'
  )
})

test('hashRegistrationDocument reproduces live staging-privacy-guard X-AEX-Metadata-SHA256 byte-for-byte', () => {
  const sha = hashRegistrationDocument(STAGING_PRIVACY_GUARD_REGISTRATION)
  assert.equal(sha, EXPECTED_STAGING_REG_SHA256)

  // Key insertion order must not change the digest.
  const reordered = {
    provenance: { recipeVersion: '0.4.2', recipeSlug: 'privacy-guard' },
    supportedTrust: ['tee-attestation', 'reputation'],
    registrations: [
      {
        agentRegistry: 'eip155:84532:__TODO_IDENTITY_REGISTRY_ADDRESS__',
        agentId: '__TODO_AFTER_ON_CHAIN_REGISTRATION__',
      },
    ],
    active: true,
    x402Support: false,
    services: [],
    image: '',
    description: STAGING_PRIVACY_GUARD_REGISTRATION.description,
    name: 'Privacy Guard',
    type: STAGING_PRIVACY_GUARD_REGISTRATION.type,
    author: 'holonym-foundation',
  }
  assert.equal(hashRegistrationDocument(reordered), EXPECTED_STAGING_REG_SHA256)
})

test('splitSha256ToAztecFields and joinAztecFieldsToSha256 form an exact lossless bijection', () => {
  const split = splitSha256ToAztecFields(EXPECTED_STAGING_REG_SHA256.toUpperCase())
  assert.equal(split.metadataSha256, EXPECTED_STAGING_REG_SHA256)
  assert.equal(split.metadata_sha256_hi, EXPECTED_STAGING_HI)
  assert.equal(split.metadata_sha256_lo, EXPECTED_STAGING_LO)
  assert.ok(split.hiBigInt <= MAX_U128)
  assert.ok(split.loBigInt <= MAX_U128)
  assert.equal(
    joinAztecFieldsToSha256(split.metadata_sha256_hi, split.metadata_sha256_lo),
    EXPECTED_STAGING_REG_SHA256
  )

  // Boundary digests: all zeros & all 0xff
  const zeros = splitSha256ToAztecFields('0'.repeat(64))
  assert.equal(zeros.hiBigInt, 0n)
  assert.equal(zeros.loBigInt, 0n)
  assert.equal(joinAztecFieldsToSha256(zeros.metadata_sha256_hi, zeros.metadata_sha256_lo), '0'.repeat(64))

  const ones = splitSha256ToAztecFields('f'.repeat(64))
  assert.equal(ones.hiBigInt, MAX_U128)
  assert.equal(ones.loBigInt, MAX_U128)
  assert.equal(joinAztecFieldsToSha256(ones.metadata_sha256_hi, ones.metadata_sha256_lo), 'f'.repeat(64))

  // Reject > 128-bit overflow and malformed hex
  assert.throws(() => joinAztecFieldsToSha256(1n << 128n, 0n), RangeError)
  assert.throws(() => splitSha256ToAztecFields('deadbeef'), RangeError)
})

test('computeAgentIdHash matches Noir test vector and fits strictly below BN254 Fr', () => {
  const res = computeAgentIdHash('staging-privacy-guard')
  assert.equal(res.agent_id_hash, EXPECTED_STAGING_AGENT_ID_HASH)
  assert.equal(res.validAexSlug, true)
  assert.ok(res.agentIdHashBigInt > 0n && res.agentIdHashBigInt < BN254_FR_MODULUS)
  assert.equal(res.utf8FieldChunks.length, 1)

  // Long (>31 byte) agent ID packs cleanly into multiple 31-byte chunks
  const longChunks = utf8ToPackedFieldChunks('a'.repeat(65))
  assert.equal(longChunks.length, 3)

  // Different agent IDs produce distinct hashes
  const other = computeAgentIdHash('shield-agent')
  assert.notEqual(other.agent_id_hash, res.agent_id_hash)
})

test('computeCapabilityHash hashes starter recipes deterministically regardless of key order', () => {
  const shieldCaps = JSON.parse(
    readFileSync(join(REPO_ROOT, 'recipes/shield-agent/capabilities.json'), 'utf8')
  )
  const cleanCaps = JSON.parse(
    readFileSync(join(REPO_ROOT, 'recipes/cleansdk-agent/capabilities.json'), 'utf8')
  )

  const shieldHashA = computeCapabilityHash(shieldCaps)
  const shieldReordered = Object.fromEntries(Object.entries(shieldCaps).reverse())
  const shieldHashB = computeCapabilityHash(shieldReordered)
  assert.equal(shieldHashA.capability_hash, shieldHashB.capability_hash)
  assert.ok(shieldHashA.capabilityHashBigInt < BN254_FR_MODULUS)

  const cleanHash = computeCapabilityHash(cleanCaps)
  assert.ok(cleanHash.capabilityHashBigInt < BN254_FR_MODULUS)
  assert.notEqual(shieldHashA.capability_hash, cleanHash.capability_hash)
})

test('verifyRegistrationDocument passes valid docs and catches tampered metadata or headers', () => {
  const valid = verifyRegistrationDocument(STAGING_PRIVACY_GUARD_REGISTRATION, {
    expectedHeaderSha256: EXPECTED_STAGING_REG_SHA256,
    agentId: 'staging-privacy-guard',
  })
  assert.equal(valid.ok, true)
  assert.equal(valid.checks.isEip8004Type, true)
  assert.equal(valid.checks.embeddedIntegrityMatches, true)
  assert.equal(valid.checks.headerMatches, true)
  assert.equal(valid.aztec.agent_id_hash, EXPECTED_STAGING_AGENT_ID_HASH)
  assert.equal(valid.aztec.metadata_sha256_hi, EXPECTED_STAGING_HI)
  assert.equal(valid.aztec.metadata_sha256_lo, EXPECTED_STAGING_LO)

  // Tamper with description while keeping old integrity hash
  const tampered = {
    ...STAGING_PRIVACY_GUARD_REGISTRATION,
    description: 'Tampered description',
  }
  const tamperedRes = verifyRegistrationDocument(tampered, {
    expectedHeaderSha256: EXPECTED_STAGING_REG_SHA256,
  })
  assert.equal(tamperedRes.ok, false)
  assert.equal(tamperedRes.checks.embeddedIntegrityMatches, false)
  assert.equal(tamperedRes.checks.headerMatches, false)
})

test('verifyAexUrl handles /registration, matching /identity, drifting /identity, and header tamper', async () => {
  const mockJsonResponse = (body, shaHeader) => ({
    ok: true,
    status: 200,
    headers: new Headers(shaHeader ? { 'X-AEX-Metadata-SHA256': shaHeader } : {}),
    json: async () => body,
  })

  // 1) Direct /registration URL
  const regResult = await verifyAexUrl(
    'https://staging.aex.human.tech/api/agent/staging-privacy-guard/registration',
    {
      fetchImpl: async () =>
        mockJsonResponse(STAGING_PRIVACY_GUARD_REGISTRATION, EXPECTED_STAGING_REG_SHA256),
    }
  )
  assert.equal(regResult.ok, true)
  assert.equal(regResult.endpointKind, 'registration')
  assert.equal(regResult.aztec.agent_id_hash, EXPECTED_STAGING_AGENT_ID_HASH)
  assert.equal(regResult.aztec.metadata_sha256_hi, EXPECTED_STAGING_HI)
  assert.equal(regResult.aztec.metadata_sha256_lo, EXPECTED_STAGING_LO)

  // 2) /identity URL matching /registration
  const matchingIdentityPayload = {
    ok: true,
    agentId: 'staging-privacy-guard',
    identity: null,
    metadataSha256: EXPECTED_STAGING_REG_SHA256,
    registrationUrl:
      'https://staging.aex.human.tech/api/agent/staging-privacy-guard/registration',
    persisted: false,
  }
  const matchingRes = await verifyAexUrl(
    'https://staging.aex.human.tech/api/agent/staging-privacy-guard/identity',
    {
      fetchImpl: async (url) =>
        url.endsWith('/identity')
          ? mockJsonResponse(matchingIdentityPayload, EXPECTED_STAGING_REG_SHA256)
          : mockJsonResponse(STAGING_PRIVACY_GUARD_REGISTRATION, EXPECTED_STAGING_REG_SHA256),
    }
  )
  assert.equal(matchingRes.ok, true)
  assert.equal(matchingRes.identityMatchesRegistration, true)
  assert.equal(matchingRes.crossEndpointWarning, null)

  // 3) /identity URL with cross-endpoint drift (default warns, --strict fails)
  const driftedIdentitySha =
    'd156173ed0da6b0651a72e335eec03fa7bdc78eb16265cf0b0733d34559f9bbc'
  const driftedIdentityPayload = {
    ...matchingIdentityPayload,
    metadataSha256: driftedIdentitySha,
  }
  const driftFetch = async (url) =>
    url.endsWith('/identity')
      ? mockJsonResponse(driftedIdentityPayload, driftedIdentitySha)
      : mockJsonResponse(STAGING_PRIVACY_GUARD_REGISTRATION, EXPECTED_STAGING_REG_SHA256)

  const defaultDrift = await verifyAexUrl(
    'https://staging.aex.human.tech/api/agent/staging-privacy-guard/identity',
    { fetchImpl: driftFetch, strictCrossEndpoint: false }
  )
  assert.equal(defaultDrift.ok, true)
  assert.equal(defaultDrift.identityMatchesRegistration, false)
  assert.match(defaultDrift.crossEndpointWarning, /Cross-endpoint digest drift/)

  const strictDrift = await verifyAexUrl(
    'https://staging.aex.human.tech/api/agent/staging-privacy-guard/identity',
    { fetchImpl: driftFetch, strictCrossEndpoint: true }
  )
  assert.equal(strictDrift.ok, false)
  assert.equal(strictDrift.identityMatchesRegistration, false)

  // 4) Tampered X-AEX-Metadata-SHA256 header fails verification
  const tamperedHeader = await verifyAexUrl(
    'https://staging.aex.human.tech/api/agent/staging-privacy-guard/identity',
    {
      fetchImpl: async () => mockJsonResponse(matchingIdentityPayload, '0'.repeat(64)),
      followRegistration: false,
    }
  )
  assert.equal(tamperedHeader.ok, false)
  assert.equal(tamperedHeader.identity.headerMatchesBody, false)
})

test('CLI verifies local registration JSON + capabilities.json and outputs valid JSON', () => {
  const dir = mkdtempSync(join(tmpdir(), 'aztec-8004-test-'))
  try {
    const regFile = join(dir, 'registration.json')
    writeFileSync(regFile, JSON.stringify(STAGING_PRIVACY_GUARD_REGISTRATION, null, 2))
    const stdout = execFileSync(
      process.execPath,
      [
        CLI_PATH,
        '--file',
        regFile,
        '--agent-id',
        'staging-privacy-guard',
        '--capabilities',
        join(REPO_ROOT, 'recipes/shield-agent/capabilities.json'),
        '--expect-sha256',
        EXPECTED_STAGING_REG_SHA256,
        '--json',
      ],
      { encoding: 'utf8' }
    )
    const parsed = JSON.parse(stdout)
    assert.equal(parsed.ok, true)
    assert.equal(parsed.aztec.agent_id_hash, EXPECTED_STAGING_AGENT_ID_HASH)
    assert.equal(parsed.aztec.metadata_sha256_hi, EXPECTED_STAGING_HI)
    assert.equal(parsed.aztec.metadata_sha256_lo, EXPECTED_STAGING_LO)
    assert.ok(parsed.aztec.capability_hash.startsWith('0x00'))
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('Aztec-8004 v0.2/v0.3 domain separators match contracts/aex_agent_identity/src/types.nr byte-for-byte', () => {
  const typesNr = readFileSync(
    join(REPO_ROOT, 'contracts/aex_agent_identity/src/types.nr'),
    'utf8'
  )
  const expectedDomains = Object.entries(AZTEC_8004_DOMAINS)
  assert.equal(expectedDomains.length, 9)
  const seen = new Set()
  for (const [name, hexValue] of expectedDomains) {
    assert.ok(!seen.has(hexValue), `duplicate domain separator value for ${name}`)
    seen.add(hexValue)
    assert.ok(BigInt(hexValue) < BN254_FR_MODULUS, `${name} must fit below BN254 Fr`)
    const pattern = new RegExp(`pub global ${name}: Field = ${hexValue};`)
    assert.match(typesNr, pattern, `${name} mismatch with contracts/aex_agent_identity/src/types.nr`)
  }
})

test('Aztec-8004 v0.2 computeAppScopeHash, computeIssuerIdHash, and validateTrustTierAndSlot parity', () => {
  const scopeA = computeAppScopeHash('aex-season-grants')
  const scopeB = computeAppScopeHash('aex-governance-vote')
  assert.ok(scopeA.appScopeBigInt > 0n && scopeA.appScopeBigInt < BN254_FR_MODULUS)
  assert.notEqual(scopeA.app_scope, scopeB.app_scope)

  const issuerA = computeIssuerIdHash('human-passport-v2')
  const issuerB = computeIssuerIdHash('cleansdk-attestor-v2')
  assert.ok(issuerA.issuerIdBigInt > 0n && issuerA.issuerIdBigInt < BN254_FR_MODULUS)
  assert.notEqual(issuerA.issuer_id, issuerB.issuer_id)

  assert.equal(MAX_TRUST_TIER, 3)
  assert.equal(TRUST_TIERS[2].name, 'Compliance/Stealth')

  // Valid T2 Compliance/Stealth with slot 1 of 3 and future expiry
  const ok = validateTrustTierAndSlot({
    trustTier: 2,
    slotIndex: 1,
    maxSlots: 3,
    attestationExpiryBlock: 5000,
    currentBlock: 1200,
    hasPassportNullifier: true,
    hasIssuerAttestation: true,
  })
  assert.equal(ok.ok, true)
  assert.equal(ok.tier.code, 'T2')

  // Invalid tier (4), slot overflow (slot 2 >= max 2), expired block, missing passport
  const bad = validateTrustTierAndSlot({
    trustTier: 4,
    slotIndex: 2,
    maxSlots: 2,
    attestationExpiryBlock: 1000,
    currentBlock: 1000,
  })
  assert.equal(bad.ok, false)
  assert.ok(bad.errors.includes('invalid_trust_tier'))
  assert.ok(bad.errors.includes('slot_index_exceeds_max_slots'))
  assert.ok(bad.errors.includes('attestation_expired'))

  // T1 missing passport or issuer attestation fails closed
  const missingAtt = validateTrustTierAndSlot({
    trustTier: 1,
    slotIndex: 0,
    maxSlots: 2,
    hasPassportNullifier: false,
    hasIssuerAttestation: false,
  })
  assert.equal(missingAtt.ok, false)
  assert.ok(missingAtt.errors.includes('missing_passport_nullifier'))
  assert.ok(missingAtt.errors.includes('missing_issuer_attestation'))
})
