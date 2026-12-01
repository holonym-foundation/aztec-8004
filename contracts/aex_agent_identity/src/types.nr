// Aztec-8004 v0.2 public record types, trust tiers, domain separators, and AEX <-> Noir digest helpers.
//
// Byte-for-byte parity with AEX `lib/registration.ts` (`X-AEX-Metadata-SHA256`):
//   - AEX computes a 256-bit canonical recursive-key-sorted SHA-256 digest of the agent's
//     EIP-8004 registration-v1 JSON (excluding the top-level `integrity` object).
//   - Because BN254 Fr is ~254 bits, the 256-bit digest is stored losslessly as two
//     128-bit unsigned Field halves: `(metadata_sha256_hi, metadata_sha256_lo)`.
//   - `agent_id_hash` is derived deterministically as the big-endian 248-bit (31-byte)
//     prefix of `sha256("aztec-8004:agent-id:v1:" || utf8(agent_id))`, which is strictly
//     less than BN254 Fr and identical across Noir, Node.js (`verifier/hash-bridge.mjs`),
//     and EVM/Solidity verifiers.
//
// v0.2 additions:
//   - Trust tiers T0-T3 (`0 = Sandbox`, `1 = Unique Human`, `2 = Compliance/Stealth`,
//     `3 = Institutional/Sovereign`) and optional L2 block attestation expiry (`0 = no expiry`).
//   - Domain-separated Poseidon2 nullifiers for 1:1 unique human actions, 1:K bounded
//     unlinkable agent slots, per-human swarm epoch rate-limiting, and structured issuer
//     attestation digest commitments (v0.3 adds full in-circuit ECDSA/Schnorr verification).

use aztec::protocol::{
    address::AztecAddress,
    hash::poseidon2_hash,
    traits::{Deserialize, Packable, Serialize, ToField},
};

/// v0.2 Trust Tier constants.
pub global TRUST_TIER_SANDBOX: u8 = 0;
pub global TRUST_TIER_UNIQUE_HUMAN: u8 = 1;
pub global TRUST_TIER_COMPLIANCE_STEALTH: u8 = 2;
pub global TRUST_TIER_INSTITUTIONAL_SOVEREIGN: u8 = 3;
pub global MAX_TRUST_TIER: u8 = 3;

/// Domain separator for one-time `agent_id_hash` registration nullifiers.
/// ascii("AEX8004_REGISTER_V1") = 0x414558383030345f52454749535445525f5631
pub global DOMAIN_REGISTER: Field = 0x414558383030345f52454749535445525f5631;

/// Domain separator for irreversible controller revocation nullifiers.
/// ascii("AEX8004_REVOKE_V1") = 0x414558383030345f5245564f4b455f5631
pub global DOMAIN_REVOKE: Field = 0x414558383030345f5245564f4b455f5631;

/// Domain separator binding a Human Passport uniqueness nullifier to a controller & agent.
/// ascii("AEX8004_PASSPORT_V1") = 0x414558383030345f50415353504f52545f5631
pub global DOMAIN_PASSPORT_NULLIFIER: Field = 0x414558383030345f50415353504f52545f5631;

/// Domain separator for scoped, non-transferable auditor selective-disclosure commitments.
/// ascii("AEX8004_AUDITOR_V1") = 0x414558383030345f41554449544f525f5631
pub global DOMAIN_AUDITOR_DISCLOSURE: Field = 0x414558383030345f41554449544f525f5631;

/// Domain separator for 1:1 per-human unique action nullifiers across all of a human's agents.
/// ascii("AEX8004_UNIQUE_SCOPE_V2") = 0x414558383030345f554e495155455f53434f50455f5632
pub global DOMAIN_UNIQUE_SCOPE: Field = 0x414558383030345f554e495155455f53434f50455f5632;

/// Domain separator for 1:K bounded unlinkable agent registration slots per human.
/// ascii("AEX8004_AGENT_SLOT_V2") = 0x414558383030345f4147454e545f534c4f545f5632
pub global DOMAIN_AGENT_SLOT: Field = 0x414558383030345f4147454e545f534c4f545f5632;

/// Domain separator for per-human swarm epoch rate-limiting nullifiers.
/// ascii("AEX8004_RATE_LIMIT_V2") = 0x414558383030345f524154455f4c494d49545f5632
pub global DOMAIN_EPOCH_RATE_LIMIT: Field = 0x414558383030345f524154455f4c494d49545f5632;

/// Domain separator for structured issuer attestation digests (hook for v0.3 signature verification).
/// ascii("AEX8004_ISSUER_ATT_V2") = 0x414558383030345f4953535545525f4154545f5632
pub global DOMAIN_ISSUER_ATTESTATION: Field = 0x414558383030345f4953535545525f4154545f5632;

/// Public accountability record stored per `agent_id_hash`.
///
/// Readable in O(1) by any counterparty, marketplace, TAP broker, or B2G Cyber Port Authority
/// without revealing the human controller's AztecAddress, Human Passport nullifier, or slot index.
#[derive(Eq, Packable, Serialize, Deserialize)]
pub struct PublicAgentRecord {
    /// Upper 128 bits of canonical `X-AEX-Metadata-SHA256` (`0 <= hi < 2^128`).
    pub metadata_sha256_hi: Field,
    /// Lower 128 bits of canonical `X-AEX-Metadata-SHA256` (`0 <= lo < 2^128`).
    pub metadata_sha256_lo: Field,
    /// Canonical hash of allowed TAP read/write capability scopes (`capabilities.json`).
    pub capability_hash: Field,
    /// True when registration proved a bound Human Passport uniqueness nullifier (`trust_tier >= 1`).
    pub humanity_verified: bool,
    /// v0.2 trust tier: 0 = Sandbox, 1 = Unique Human, 2 = Compliance/Stealth, 3 = Institutional/Sovereign.
    pub trust_tier: u8,
    /// v0.2 L2 block expiry for the bound issuer attestation (0 = no expiry; non-zero = epoch TTL).
    pub attestation_expiry_block: u32,
    /// L2 block number when this `agent_id_hash` was first registered (0 if unregistered).
    pub registered_block: u32,
    /// L2 block number of the most recent metadata update or revocation.
    pub updated_block: u32,
}

impl PublicAgentRecord {
    pub fn empty() -> Self {
        Self {
            metadata_sha256_hi: 0,
            metadata_sha256_lo: 0,
            capability_hash: 0,
            humanity_verified: false,
            trust_tier: TRUST_TIER_SANDBOX,
            attestation_expiry_block: 0,
            registered_block: 0,
            updated_block: 0,
        }
    }

    pub fn is_registered(self) -> bool {
        self.registered_block != 0
    }

    /// Returns true if a non-zero `attestation_expiry_block` has been reached (`current_block >= expiry`).
    pub fn is_expired_at(self, current_block: u32) -> bool {
        (self.attestation_expiry_block != 0) & (current_block >= self.attestation_expiry_block)
    }
}

/// Constrains both SHA-256 halves to fit strictly in unsigned 128-bit integers (`< 2^128`),
/// ensuring an exact lossless bijection with AEX's 256-bit `X-AEX-Metadata-SHA256` hex string.
pub fn assert_u128_digest_halves(hi: Field, lo: Field) {
    hi.assert_max_bit_size::<128>();
    lo.assert_max_bit_size::<128>();
}

/// Converts a 32-byte big-endian SHA-256 digest into `(metadata_sha256_hi, metadata_sha256_lo)`.
/// Matches `splitSha256ToAztecFields` in `verifier/hash-bridge.mjs` byte-for-byte.
pub fn sha256_bytes_to_hi_lo(digest: [u8; 32]) -> (Field, Field) {
    let mut hi: Field = 0;
    let mut lo: Field = 0;
    for i in 0..16 {
        hi = hi * 256 + (digest[i] as Field);
        lo = lo * 256 + (digest[i + 16] as Field);
    }
    (hi, lo)
}

/// Converts a 32-byte SHA-256 digest into a canonical BN254 `Field` by taking its first
/// 31 big-endian bytes (248 bits, guaranteed strictly `< BN254 Fr`).
/// Matches `computeAgentIdHash` and `computeCapabilityHash` in `verifier/hash-bridge.mjs`.
pub fn sha256_bytes_to_field(digest: [u8; 32]) -> Field {
    let mut acc: Field = 0;
    for i in 0..31 {
        acc = acc * 256 + (digest[i] as Field);
    }
    acc
}

/// Deterministic one-time registration nullifier preventing duplicate claiming of `agent_id_hash`.
pub fn compute_registration_nullifier(agent_id_hash: Field) -> Field {
    poseidon2_hash([DOMAIN_REGISTER, agent_id_hash])
}

/// Deterministic revocation nullifier ensuring an agent kill switch cannot be replayed.
pub fn compute_revocation_nullifier(agent_id_hash: Field, controller: AztecAddress) -> Field {
    poseidon2_hash([DOMAIN_REVOKE, agent_id_hash, controller.to_field()])
}

/// Domain-separated commitment binding a controller's Human Passport uniqueness nullifier
/// to `(agent_id_hash, controller)` without revealing the Passport identity publicly.
pub fn compute_passport_binding(
    agent_id_hash: Field,
    controller: AztecAddress,
    passport_nullifier: Field,
) -> Field {
    poseidon2_hash([
        DOMAIN_PASSPORT_NULLIFIER,
        agent_id_hash,
        controller.to_field(),
        passport_nullifier,
    ])
}

/// Scoped, non-transferable disclosure commitment generated privately by the controller for a
/// specific auditor challenge (`auditor_nonce`). Public chain state is never modified.
pub fn compute_auditor_disclosure_commitment(
    agent_id_hash: Field,
    controller: AztecAddress,
    passport_nullifier: Field,
    auditor_ovpk_hash: Field,
    auditor_nonce: Field,
) -> Field {
    poseidon2_hash([
        DOMAIN_AUDITOR_DISCLOSURE,
        agent_id_hash,
        controller.to_field(),
        passport_nullifier,
        auditor_ovpk_hash,
        auditor_nonce,
    ])
}

/// Deterministic 1:1 unique-human nullifier per application or grant scope (`app_scope`).
///
/// Keyed exclusively on `(DOMAIN_UNIQUE_SCOPE, app_scope, passport_nullifier)` so even if a human
/// operates `K` unlinkable agents across distinct Aztec accounts, at most ONE claim per scope succeeds.
pub fn compute_unique_scope_nullifier(app_scope: Field, passport_nullifier: Field) -> Field {
    poseidon2_hash([DOMAIN_UNIQUE_SCOPE, app_scope, passport_nullifier])
}

/// Deterministic 1:Many (`1:K`) bounded unlinkable agent slot nullifier.
///
/// Together with the in-circuit range constraint `slot_index < max_slots`, emitting this nullifier
/// lets a human register up to `max_slots` unlinkable agents and cryptographically blocks slot `max_slots`.
pub fn compute_agent_slot_nullifier(
    app_scope: Field,
    passport_nullifier: Field,
    slot_index: u32,
) -> Field {
    poseidon2_hash([
        DOMAIN_AGENT_SLOT,
        app_scope,
        passport_nullifier,
        slot_index as Field,
    ])
}

/// Deterministic swarm rate-limiting nullifier enforcing at most `max_per_epoch` actions
/// (`0 <= counter < max_per_epoch`) across ALL agents controlled by the same human in `epoch_id`.
pub fn compute_epoch_rate_limit_nullifier(
    app_scope: Field,
    epoch_id: Field,
    passport_nullifier: Field,
    counter: u32,
) -> Field {
    poseidon2_hash([
        DOMAIN_EPOCH_RATE_LIMIT,
        app_scope,
        epoch_id,
        passport_nullifier,
        counter as Field,
    ])
}

/// Structured Poseidon2 issuer attestation commitment binding issuer identity, controller address,
/// Human Passport uniqueness nullifier, trust tier, bounded slot allowance, and expiry block.
///
/// v0.2 binds this structured digest hook in-circuit; v0.3 upgrades this boundary to verify a full
/// ECDSA/Schnorr issuer signature over the exact same digest inside the Noir circuit.
pub fn compute_issuer_attestation_digest(
    issuer_id: Field,
    controller: AztecAddress,
    passport_nullifier: Field,
    trust_tier: u8,
    max_slots: u32,
    expiry_block: u32,
) -> Field {
    poseidon2_hash([
        DOMAIN_ISSUER_ATTESTATION,
        issuer_id,
        controller.to_field(),
        passport_nullifier,
        trust_tier as Field,
        max_slots as Field,
        expiry_block as Field,
    ])
}
