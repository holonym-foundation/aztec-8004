// Zero-dependency Aztec-8004 v0.3 secp256k1 ECDSA Issuer Attestation Helper & Verifier (Node 22/24+ ESM).
//
// Byte-for-byte compatible with `contracts/aex_agent_identity/src/types.nr`:
//   - `DOMAIN_SIGNED_ATTESTATION` = 0x414558383030345f5349475f4154545f5633 ("AEX8004_SIG_ATT_V3")
//   - `compute_signed_attestation_message_hash(...)` (canonical 137-byte BE preimage -> SHA-256)
//   - `std::ecdsa_secp256k1::verify_signature(pub_key_x, pub_key_y, signature, msg_hash)` (BIP-0062 low-S)
//   - `AexAgentIdentity._publish_signed_registration(...)` (authorized issuer + Pythia quarantine gate)

import {
  createECDH,
  createHash,
  createPrivateKey,
  createPublicKey,
  sign as cryptoSign,
  verify as cryptoVerify,
} from 'node:crypto'
import { AZTEC_8004_DOMAINS, BN254_FR_MODULUS, MAX_TRUST_TIER } from './hash-bridge.mjs'

export const DOMAIN_SIGNED_ATTESTATION = AZTEC_8004_DOMAINS.DOMAIN_SIGNED_ATTESTATION
export const SIGNED_ATTESTATION_PREIMAGE_LEN = 137
export const MAX_PYTHIA_RISK_WEIGHT_BPS = 10000

// secp256k1 curve order N and BIP-0062 low-S ceiling floor(N / 2) enforced by Noir stdlib.
export const SECP256K1_ORDER =
  0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n
export const SECP256K1_HALF_ORDER = SECP256K1_ORDER >> 1n

// Fixed ASN.1 DER prefixes for uncompressed secp256k1 SPKI public keys & PKCS#8 private keys.
const SPKI_SECP256K1_UNCOMPRESSED_PREFIX = Buffer.from(
  '3056301006072a8648ce3d020106052b8104000a03420004',
  'hex'
)
const PKCS8_SECP256K1_PREFIX = Buffer.from(
  '303e020100301006072a8648ce3d020106052b8104000a042730250201010420',
  'hex'
)

const MAX_U32 = 0xffffffff

function parseFieldBigInt(value, label) {
  let n
  if (typeof value === 'bigint') {
    n = value
  } else if (typeof value === 'number' && Number.isInteger(value) && value >= 0) {
    n = BigInt(value)
  } else if (typeof value === 'string') {
    const trimmed = value.trim()
    if (/^0x[0-9a-fA-F]{1,64}$/.test(trimmed) || /^(0|[1-9][0-9]*)$/.test(trimmed)) {
      n = BigInt(trimmed)
    } else {
      throw new TypeError(`${label} must be a valid BN254 Field hex or decimal value.`)
    }
  } else {
    throw new TypeError(`${label} must be a bigint, non-negative integer, or hex/decimal string.`)
  }
  if (n < 0n || n >= BN254_FR_MODULUS) {
    throw new RangeError(`${label} must satisfy 0 <= value < BN254 Fr modulus.`)
  }
  return n
}

function fieldToBe32Bytes(value, label) {
  const n = parseFieldBigInt(value, label)
  return Buffer.from(n.toString(16).padStart(64, '0'), 'hex')
}

export function normalizeFixedBytes(input, expectedLen, label) {
  let buf
  if (Buffer.isBuffer(input)) {
    buf = input
  } else if (input instanceof Uint8Array) {
    buf = Buffer.from(input)
  } else if (Array.isArray(input)) {
    if (!input.every((b) => Number.isInteger(b) && b >= 0 && b <= 255)) {
      throw new TypeError(`${label} byte array elements must be integers in 0..=255.`)
    }
    buf = Buffer.from(input)
  } else if (typeof input === 'string') {
    const trimmed = input.trim().replace(/^0x/i, '')
    if (!/^[0-9a-fA-F]+$/.test(trimmed) || trimmed.length !== expectedLen * 2) {
      throw new RangeError(`${label} hex string must be exactly ${expectedLen} bytes (${expectedLen * 2} hex chars).`)
    }
    buf = Buffer.from(trimmed, 'hex')
  } else {
    throw new TypeError(`${label} must be a Buffer, Uint8Array, byte array, or hex string.`)
  }
  if (buf.length !== expectedLen) {
    throw new RangeError(`${label} must be exactly ${expectedLen} bytes (got ${buf.length}).`)
  }
  return buf
}

export function isNonZeroBytes(buf) {
  for (let i = 0; i < buf.length; i += 1) {
    if (buf[i] !== 0) return true
  }
  return false
}

/**
 * Encodes the exact canonical 137-byte big-endian attestation preimage matching
 * `compute_signed_attestation_message_hash` in `contracts/aex_agent_identity/src/types.nr`:
 *
 *   [0..32]    DOMAIN_SIGNED_ATTESTATION (32B BE Field)
 *   [32..64]   issuer_id (32B BE Field)
 *   [64..96]   controller.to_field() (32B BE Field)
 *   [96..128]  passport_nullifier (32B BE Field)
 *   [128]      trust_tier (1B u8)
 *   [129..133] max_slots (4B BE u32)
 *   [133..137] attestation_expiry_block (4B BE u32)
 */
export function encodeSignedAttestationPreimage({
  issuerId,
  controller,
  passportNullifier,
  trustTier,
  maxSlots,
  attestationExpiryBlock = 0,
}) {
  if (!Number.isInteger(trustTier) || trustTier < 0 || trustTier > 255) {
    throw new RangeError('trustTier must be an integer in 0..=255.')
  }
  if (!Number.isInteger(maxSlots) || maxSlots < 0 || maxSlots > MAX_U32) {
    throw new RangeError('maxSlots must be a u32 integer.')
  }
  if (
    !Number.isInteger(attestationExpiryBlock) ||
    attestationExpiryBlock < 0 ||
    attestationExpiryBlock > MAX_U32
  ) {
    throw new RangeError('attestationExpiryBlock must be a u32 integer.')
  }

  const out = Buffer.alloc(SIGNED_ATTESTATION_PREIMAGE_LEN)
  fieldToBe32Bytes(DOMAIN_SIGNED_ATTESTATION, 'DOMAIN_SIGNED_ATTESTATION').copy(out, 0)
  fieldToBe32Bytes(issuerId, 'issuerId').copy(out, 32)
  fieldToBe32Bytes(controller, 'controller').copy(out, 64)
  fieldToBe32Bytes(passportNullifier, 'passportNullifier').copy(out, 96)
  out.writeUInt8(trustTier, 128)
  out.writeUInt32BE(maxSlots, 129)
  out.writeUInt32BE(attestationExpiryBlock, 133)
  return out
}

/**
 * Computes the canonical 32-byte SHA-256 attestation message hash matching Noir
 * `compute_signed_attestation_message_hash(...)` byte-for-byte.
 */
export function computeSignedAttestationMessageHash(params) {
  const preimage = encodeSignedAttestationPreimage(params)
  const messageHash = createHash('sha256').update(preimage).digest()
  return {
    preimage,
    preimageHex: `0x${preimage.toString('hex')}`,
    messageHash,
    messageHashBytes: Array.from(messageHash),
    messageHashHex: `0x${messageHash.toString('hex')}`,
  }
}

/**
 * Derives the uncompressed secp256k1 public key coordinates `(pubKeyX, pubKeyY)` from a
 * 32-byte private scalar. Intended for test-vector generation and issuer signing tooling.
 */
export function deriveSecp256k1PublicKey(privateKey) {
  const privBuf = normalizeFixedBytes(privateKey, 32, 'privateKey')
  const scalar = BigInt(`0x${privBuf.toString('hex')}`)
  if (scalar <= 0n || scalar >= SECP256K1_ORDER) {
    throw new RangeError('secp256k1 private key scalar must satisfy 1 <= d < SECP256K1_ORDER.')
  }
  const ecdh = createECDH('secp256k1')
  ecdh.setPrivateKey(privBuf)
  const uncompressed = ecdh.getPublicKey()
  const pubKeyX = Buffer.from(uncompressed.subarray(1, 33))
  const pubKeyY = Buffer.from(uncompressed.subarray(33, 65))
  return {
    pubKeyX,
    pubKeyY,
    pubKeyXBytes: Array.from(pubKeyX),
    pubKeyYBytes: Array.from(pubKeyY),
    pubKeyXHex: `0x${pubKeyX.toString('hex')}`,
    pubKeyYHex: `0x${pubKeyY.toString('hex')}`,
  }
}

/**
 * Deterministically derives a TEST-ONLY secp256k1 keypair for unit & Aztec TXE test vectors.
 * NEVER use in production; enforces an explicit `TEST_ONLY_VECTOR:` label prefix.
 */
export function createTestOnlyIssuerKeypair(label) {
  if (typeof label !== 'string' || !label.startsWith('TEST_ONLY_VECTOR:')) {
    throw new TypeError('Test-only keypair label must start with "TEST_ONLY_VECTOR:".')
  }
  const privateKey = createHash('sha256').update(label, 'utf8').digest()
  return {
    label,
    privateKey,
    ...deriveSecp256k1PublicKey(privateKey),
  }
}

/**
 * Signs an Aztec-8004 v0.3 attestation using secp256k1 ECDSA over SHA-256(preimage),
 * returning a 64-byte `(r || s)` signature normalized to BIP-0062 low-`s` so it passes
 * Noir `std::ecdsa_secp256k1::verify_signature` without malleability rejection.
 */
export function signAttestationSecp256k1(params, privateKey) {
  const privBuf = normalizeFixedBytes(privateKey, 32, 'privateKey')
  const { pubKeyX, pubKeyY, pubKeyXBytes, pubKeyYBytes, pubKeyXHex, pubKeyYHex } =
    deriveSecp256k1PublicKey(privBuf)
  const { preimage, messageHash, messageHashBytes, messageHashHex } =
    computeSignedAttestationMessageHash(params)

  const privKeyObj = createPrivateKey({
    key: Buffer.concat([PKCS8_SECP256K1_PREFIX, privBuf]),
    format: 'der',
    type: 'pkcs8',
  })

  const rawSig = cryptoSign('sha256', preimage, {
    key: privKeyObj,
    dsaEncoding: 'ieee-p1363',
  })

  const r = BigInt(`0x${rawSig.subarray(0, 32).toString('hex')}`)
  let s = BigInt(`0x${rawSig.subarray(32, 64).toString('hex')}`)
  if (s > SECP256K1_HALF_ORDER) {
    s = SECP256K1_ORDER - s
  }

  const signature = Buffer.concat([
    Buffer.from(r.toString(16).padStart(64, '0'), 'hex'),
    Buffer.from(s.toString(16).padStart(64, '0'), 'hex'),
  ])

  return {
    preimage,
    messageHash,
    messageHashBytes,
    messageHashHex,
    pubKeyX,
    pubKeyY,
    pubKeyXBytes,
    pubKeyYBytes,
    pubKeyXHex,
    pubKeyYHex,
    signature,
    signatureBytes: Array.from(signature),
    signatureHex: `0x${signature.toString('hex')}`,
  }
}

/**
 * Verifies an Aztec-8004 v0.3 secp256k1 ECDSA issuer attestation with exact parity to
 * `AexAgentIdentity.register_agent_with_signed_attestation` + `_publish_signed_registration`:
 *
 *  1. Enforces non-zero `issuerId`, `passportNullifier`, `trustTier` in `1..=3`, `maxSlots >= 1`.
 *  2. Enforces BIP-0062 low-`s` (`0 < s <= floor(N / 2)`) matching Noir `std::ecdsa_secp256k1`.
 *  3. Verifies secp256k1 ECDSA signature over `SHA-256(canonical_137B_preimage)`.
 *  4. When `issuerRecord` (mirroring on-chain `IssuerKeyRecord`) is supplied, enforces:
 *       - `issuerRecord.active === true`
 *       - `issuerRecord.pythiaRiskWeightBps > 0` (Pythia Abuse Oracle quarantine check)
 *       - `trustTier <= issuerRecord.maxGrantableTier` (no tier escalation)
 *       - exact `(pubKeyX, pubKeyY)` match against the registered authorized issuer key
 *       - optional `attestationExpiryBlock` liveness against `currentBlock`
 */
export function verifySignedAttestation({
  issuerId,
  controller,
  passportNullifier,
  trustTier,
  maxSlots,
  attestationExpiryBlock = 0,
  issuerPubKeyX,
  issuerPubKeyY,
  issuerSignature,
  issuerRecord = null,
  currentBlock = null,
}) {
  const errors = []

  let issuerIdBig = null
  let passportBig = null
  try {
    issuerIdBig = parseFieldBigInt(issuerId, 'issuerId')
    if (issuerIdBig === 0n) errors.push('zero_issuer_id')
  } catch {
    errors.push('invalid_issuer_id')
  }

  try {
    parseFieldBigInt(controller, 'controller')
  } catch {
    errors.push('invalid_controller')
  }

  try {
    passportBig = parseFieldBigInt(passportNullifier, 'passportNullifier')
    if (passportBig === 0n) errors.push('zero_passport_nullifier')
  } catch {
    errors.push('invalid_passport_nullifier')
  }

  if (!Number.isInteger(trustTier) || trustTier < 1 || trustTier > MAX_TRUST_TIER) {
    errors.push('invalid_trust_tier')
  }
  if (!Number.isInteger(maxSlots) || maxSlots < 1 || maxSlots > MAX_U32) {
    errors.push('invalid_max_slots')
  }
  if (
    !Number.isInteger(attestationExpiryBlock) ||
    attestationExpiryBlock < 0 ||
    attestationExpiryBlock > MAX_U32
  ) {
    errors.push('invalid_attestation_expiry_block')
  } else if (
    currentBlock !== null &&
    Number.isInteger(currentBlock) &&
    attestationExpiryBlock > 0 &&
    currentBlock >= attestationExpiryBlock
  ) {
    errors.push('attestation_expired')
  }

  let pubX = null
  let pubY = null
  let sig = null
  try {
    pubX = normalizeFixedBytes(issuerPubKeyX, 32, 'issuerPubKeyX')
    pubY = normalizeFixedBytes(issuerPubKeyY, 32, 'issuerPubKeyY')
    if (!isNonZeroBytes(pubX) || !isNonZeroBytes(pubY)) {
      errors.push('zero_issuer_public_key')
    }
  } catch {
    errors.push('invalid_issuer_public_key')
  }

  try {
    sig = normalizeFixedBytes(issuerSignature, 64, 'issuerSignature')
  } catch {
    errors.push('invalid_issuer_signature_length')
  }

  let preimage = null
  let messageHashHex = null
  let signatureLowS = false
  let signatureValid = false

  if (
    errors.length === 0 ||
    (pubX && pubY && sig && !errors.includes('invalid_issuer_id') && !errors.includes('invalid_controller') && !errors.includes('invalid_passport_nullifier') && !errors.includes('invalid_trust_tier') && !errors.includes('invalid_max_slots') && !errors.includes('invalid_attestation_expiry_block'))
  ) {
    const computed = computeSignedAttestationMessageHash({
      issuerId,
      controller,
      passportNullifier,
      trustTier,
      maxSlots,
      attestationExpiryBlock,
    })
    preimage = computed.preimage
    messageHashHex = computed.messageHashHex

    const r = BigInt(`0x${sig.subarray(0, 32).toString('hex')}`)
    const s = BigInt(`0x${sig.subarray(32, 64).toString('hex')}`)
    signatureLowS = r > 0n && r < SECP256K1_ORDER && s > 0n && s <= SECP256K1_HALF_ORDER
    if (!signatureLowS) {
      errors.push('non_canonical_or_high_s_signature')
    }

    try {
      const pubKeyObj = createPublicKey({
        key: Buffer.concat([SPKI_SECP256K1_UNCOMPRESSED_PREFIX, pubX, pubY]),
        format: 'der',
        type: 'spki',
      })
      const verified = cryptoVerify(
        'sha256',
        preimage,
        { key: pubKeyObj, dsaEncoding: 'ieee-p1363' },
        sig
      )
      signatureValid = Boolean(verified && signatureLowS)
      if (!verified) {
        errors.push('invalid_secp256k1_signature')
      }
    } catch {
      errors.push('invalid_secp256k1_public_key_point')
    }
  }

  // Mirror `_publish_signed_registration` authorized-issuer + Pythia Abuse Oracle checks.
  if (issuerRecord !== null) {
    if (!issuerRecord || typeof issuerRecord !== 'object') {
      errors.push('invalid_issuer_record')
    } else {
      if (issuerRecord.active !== true) {
        errors.push('issuer_not_active')
      }
      if (
        !Number.isInteger(issuerRecord.pythiaRiskWeightBps) ||
        issuerRecord.pythiaRiskWeightBps <= 0 ||
        issuerRecord.pythiaRiskWeightBps > MAX_PYTHIA_RISK_WEIGHT_BPS
      ) {
        errors.push('issuer_quarantined_by_pythia')
      }
      if (
        !Number.isInteger(issuerRecord.maxGrantableTier) ||
        issuerRecord.maxGrantableTier < 0 ||
        issuerRecord.maxGrantableTier > MAX_TRUST_TIER
      ) {
        errors.push('invalid_issuer_max_grantable_tier')
      } else if (Number.isInteger(trustTier) && trustTier > issuerRecord.maxGrantableTier) {
        errors.push('trust_tier_exceeds_issuer_max')
      }

      try {
        const regX = normalizeFixedBytes(issuerRecord.pubKeyX, 32, 'issuerRecord.pubKeyX')
        const regY = normalizeFixedBytes(issuerRecord.pubKeyY, 32, 'issuerRecord.pubKeyY')
        if (!isNonZeroBytes(regX) || !isNonZeroBytes(regY)) {
          errors.push('issuer_not_registered')
        } else if (pubX && pubY && (!pubX.equals(regX) || !pubY.equals(regY))) {
          errors.push('unauthorized_issuer_public_key')
        }
      } catch {
        errors.push('invalid_issuer_record_public_key')
      }
    }
  }

  return {
    ok: errors.length === 0 && signatureValid,
    signatureValid,
    signatureLowS,
    messageHashHex,
    errors: [...new Set(errors)],
  }
}
