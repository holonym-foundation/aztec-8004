// Comprehensive test suite for Aztec-8004 v0.3 secp256k1 ECDSA issuer attestation verification,
// canonical 137-byte SHA-256 preimage parity with Noir, BIP-0062 low-S enforcement, and Pythia
// Abuse Oracle quarantine policy checks.
// Run: node --test verifier/issuer-attestation.test.mjs

import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  DOMAIN_SIGNED_ATTESTATION,
  MAX_PYTHIA_RISK_WEIGHT_BPS,
  SECP256K1_HALF_ORDER,
  SECP256K1_ORDER,
  SIGNED_ATTESTATION_PREIMAGE_LEN,
  computeSignedAttestationMessageHash,
  createTestOnlyIssuerKeypair,
  encodeSignedAttestationPreimage,
  signAttestationSecp256k1,
  verifySignedAttestation,
} from './issuer-attestation.mjs'

const HERE = dirname(fileURLToPath(import.meta.url))
const REPO_ROOT = resolve(HERE, '..')

const HUMAN_PASSPORT_ISSUER_ID = '0x48554d414e5f50415353504f52545f495353554552'

// Clearly labeled TEST_ONLY_VECTOR deterministic secp256k1 test keypairs (NEVER for production).
const TEST_TRUSTED_ISSUER = createTestOnlyIssuerKeypair(
  'TEST_ONLY_VECTOR:aztec-8004:v0.3:human-passport-issuer'
)
const TEST_ROGUE_ATTACKER = createTestOnlyIssuerKeypair(
  'TEST_ONLY_VECTOR:aztec-8004:v0.3:rogue-attacker-issuer'
)

// Parity vector shared byte-for-byte with `contracts/aex_agent_identity/src/test.nr`.
const UNIT_PARITY_PARAMS = Object.freeze({
  issuerId: HUMAN_PASSPORT_ISSUER_ID,
  controller: '0x1234',
  passportNullifier: '0x9988776655443322',
  trustTier: 2,
  maxSlots: 3,
  attestationExpiryBlock: 100000,
})
const EXPECTED_UNIT_MSG_HASH_HEX =
  '0xf9a40e13866bf739da8606430e158b824520fb9b8db758f509b2781899cd93af'
const EXPECTED_TRUSTED_PUB_X_HEX =
  '0x7dc244c4a341fbf4b433388c389e6ff8cb08a603c2262e4697906bb29695fa0e'
const EXPECTED_TRUSTED_PUB_Y_HEX =
  '0x25f0acd01652c7525d0d352dcdd7cec083af740d5549fd5c5451e0a9cefb799c'
const EXPECTED_UNIT_SIG_HEX =
  '0x0f9fa4f1eec932fc06fbe9b7e345e84ae8e367811979a5248b5c8b8b15e5279c20244ad46f5503cfd0d28ca6cb6715384b680ead017d44de8a5fa9b619ef3bc9'

test('canonical 137-byte preimage and SHA-256 message hash match Noir test vector byte-for-byte', () => {
  const preimage = encodeSignedAttestationPreimage(UNIT_PARITY_PARAMS)
  assert.equal(preimage.length, SIGNED_ATTESTATION_PREIMAGE_LEN)
  assert.equal(preimage.length, 137)
  assert.equal(preimage[128], 2)
  assert.equal(preimage.readUInt32BE(129), 3)
  assert.equal(preimage.readUInt32BE(133), 100000)

  const { messageHashHex } = computeSignedAttestationMessageHash(UNIT_PARITY_PARAMS)
  assert.equal(messageHashHex, EXPECTED_UNIT_MSG_HASH_HEX)
  assert.equal(TEST_TRUSTED_ISSUER.pubKeyXHex, EXPECTED_TRUSTED_PUB_X_HEX)
  assert.equal(TEST_TRUSTED_ISSUER.pubKeyYHex, EXPECTED_TRUSTED_PUB_Y_HEX)

  // Confirm Noir contract source pins the exact same DOMAIN_SIGNED_ATTESTATION constant.
  const typesNr = readFileSync(
    join(REPO_ROOT, 'contracts/aex_agent_identity/src/types.nr'),
    'utf8'
  )
  assert.match(
    typesNr,
    new RegExp(`pub global DOMAIN_SIGNED_ATTESTATION: Field = ${DOMAIN_SIGNED_ATTESTATION};`)
  )
})

test('committed TEST_ONLY_VECTOR secp256k1 signature verifies cleanly with BIP-0062 low-S', () => {
  const activeIssuerRecord = {
    pubKeyX: TEST_TRUSTED_ISSUER.pubKeyX,
    pubKeyY: TEST_TRUSTED_ISSUER.pubKeyY,
    active: true,
    maxGrantableTier: 2,
    pythiaRiskWeightBps: MAX_PYTHIA_RISK_WEIGHT_BPS,
  }

  const res = verifySignedAttestation({
    ...UNIT_PARITY_PARAMS,
    issuerPubKeyX: TEST_TRUSTED_ISSUER.pubKeyX,
    issuerPubKeyY: TEST_TRUSTED_ISSUER.pubKeyY,
    issuerSignature: EXPECTED_UNIT_SIG_HEX,
    issuerRecord: activeIssuerRecord,
    currentBlock: 100,
  })
  assert.equal(res.ok, true)
  assert.equal(res.signatureValid, true)
  assert.equal(res.signatureLowS, true)
  assert.equal(res.messageHashHex, EXPECTED_UNIT_MSG_HASH_HEX)
  assert.deepEqual(res.errors, [])
})

test('v0.3 security scenarios: tampered sig, high-S malleability, attacker pubkey, tier escalation, and Pythia quarantine all fail closed', () => {
  const activeIssuerRecord = {
    pubKeyX: TEST_TRUSTED_ISSUER.pubKeyX,
    pubKeyY: TEST_TRUSTED_ISSUER.pubKeyY,
    active: true,
    maxGrantableTier: 2,
    pythiaRiskWeightBps: MAX_PYTHIA_RISK_WEIGHT_BPS,
  }

  // 1. Freshly signed valid attestation succeeds end-to-end.
  const signed = signAttestationSecp256k1(UNIT_PARITY_PARAMS, TEST_TRUSTED_ISSUER.privateKey)
  const validRes = verifySignedAttestation({
    ...UNIT_PARITY_PARAMS,
    issuerPubKeyX: signed.pubKeyX,
    issuerPubKeyY: signed.pubKeyY,
    issuerSignature: signed.signature,
    issuerRecord: activeIssuerRecord,
    currentBlock: 500,
  })
  assert.equal(validRes.ok, true)

  // 2. Tampered signature (1 bit flipped) fails closed.
  const tamperedSig = Buffer.from(signed.signature)
  tamperedSig[0] ^= 0x01
  const tamperedRes = verifySignedAttestation({
    ...UNIT_PARITY_PARAMS,
    issuerPubKeyX: signed.pubKeyX,
    issuerPubKeyY: signed.pubKeyY,
    issuerSignature: tamperedSig,
    issuerRecord: activeIssuerRecord,
  })
  assert.equal(tamperedRes.ok, false)
  assert.ok(tamperedRes.errors.includes('invalid_secp256k1_signature'))

  // 2b. Malleated high-S signature (N - s > N/2) fails closed (matches Noir BIP-0062 rule).
  const rBuf = signed.signature.subarray(0, 32)
  const sBig = BigInt(`0x${signed.signature.subarray(32, 64).toString('hex')}`)
  const highS = SECP256K1_ORDER - sBig
  assert.ok(highS > SECP256K1_HALF_ORDER)
  const highSSig = Buffer.concat([rBuf, Buffer.from(highS.toString(16).padStart(64, '0'), 'hex')])
  const highSRes = verifySignedAttestation({
    ...UNIT_PARITY_PARAMS,
    issuerPubKeyX: signed.pubKeyX,
    issuerPubKeyY: signed.pubKeyY,
    issuerSignature: highSSig,
    issuerRecord: activeIssuerRecord,
  })
  assert.equal(highSRes.ok, false)
  assert.equal(highSRes.signatureLowS, false)
  assert.ok(highSRes.errors.includes('non_canonical_or_high_s_signature'))

  // 3. Self-signed rogue attacker key fails closed on authorized-issuer pubkey check.
  const attackerSigned = signAttestationSecp256k1(
    UNIT_PARITY_PARAMS,
    TEST_ROGUE_ATTACKER.privateKey
  )
  const attackerRes = verifySignedAttestation({
    ...UNIT_PARITY_PARAMS,
    issuerPubKeyX: attackerSigned.pubKeyX,
    issuerPubKeyY: attackerSigned.pubKeyY,
    issuerSignature: attackerSigned.signature,
    issuerRecord: activeIssuerRecord,
  })
  assert.equal(attackerRes.ok, false)
  assert.equal(attackerRes.signatureValid, true) // Private ECDSA passes, public registry blocks!
  assert.ok(attackerRes.errors.includes('unauthorized_issuer_public_key'))

  // 4. Tier escalation (T3 signed by an issuer capped at maxGrantableTier = 2) fails closed.
  const escalatedParams = { ...UNIT_PARITY_PARAMS, trustTier: 3 }
  const escalatedSigned = signAttestationSecp256k1(
    escalatedParams,
    TEST_TRUSTED_ISSUER.privateKey
  )
  const escalatedRes = verifySignedAttestation({
    ...escalatedParams,
    issuerPubKeyX: escalatedSigned.pubKeyX,
    issuerPubKeyY: escalatedSigned.pubKeyY,
    issuerSignature: escalatedSigned.signature,
    issuerRecord: activeIssuerRecord,
  })
  assert.equal(escalatedRes.ok, false)
  assert.equal(escalatedRes.signatureValid, true)
  assert.ok(escalatedRes.errors.includes('trust_tier_exceeds_issuer_max'))

  // 5. Pythia Abuse Oracle quarantine (`active = false, pythiaRiskWeightBps = 0`) blocks previously valid signature!
  const quarantinedIssuerRecord = {
    ...activeIssuerRecord,
    active: false,
    pythiaRiskWeightBps: 0,
  }
  const quarantinedRes = verifySignedAttestation({
    ...UNIT_PARITY_PARAMS,
    issuerPubKeyX: signed.pubKeyX,
    issuerPubKeyY: signed.pubKeyY,
    issuerSignature: signed.signature,
    issuerRecord: quarantinedIssuerRecord,
  })
  assert.equal(quarantinedRes.ok, false)
  assert.equal(quarantinedRes.signatureValid, true)
  assert.ok(quarantinedRes.errors.includes('issuer_not_active'))
  assert.ok(quarantinedRes.errors.includes('issuer_quarantined_by_pythia'))

  // 6. Expired attestation fails closed against currentBlock.
  const expiredRes = verifySignedAttestation({
    ...UNIT_PARITY_PARAMS,
    issuerPubKeyX: signed.pubKeyX,
    issuerPubKeyY: signed.pubKeyY,
    issuerSignature: signed.signature,
    issuerRecord: activeIssuerRecord,
    currentBlock: 100000,
  })
  assert.equal(expiredRes.ok, false)
  assert.ok(expiredRes.errors.includes('attestation_expired'))
})

test('createTestOnlyIssuerKeypair enforces explicit TEST_ONLY_VECTOR prefix guard', () => {
  assert.throws(() => createTestOnlyIssuerKeypair('prod-key'), TypeError)
  assert.throws(() => createTestOnlyIssuerKeypair(''), TypeError)
})
