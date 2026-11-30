// Aztec-8004 v0.1 public record types, domain separators, and AEX <-> Noir digest helpers.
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

use dep::aztec::protocol_types::{
    address::AztecAddress,
    hash::poseidon2_hash,
    traits::{Deserialize, Packable, Serialize, ToField},
};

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

/// Public accountability record stored per `agent_id_hash`.
///
/// Readable in O(1) by any counterparty, marketplace, TAP broker, or B2G Cyber Port Authority
/// without revealing the human controller's AztecAddress or Human Passport nullifier.
#[derive(Eq, Packable, Serialize, Deserialize)]
pub struct PublicAgentRecord {
    /// Upper 128 bits of canonical `X-AEX-Metadata-SHA256` (`0 <= hi < 2^128`).
    pub metadata_sha256_hi: Field,
    /// Lower 128 bits of canonical `X-AEX-Metadata-SHA256` (`0 <= lo < 2^128`).
    pub metadata_sha256_lo: Field,
    /// Canonical hash of allowed TAP read/write capability scopes (`capabilities.json`).
    pub capability_hash: Field,
    /// True when registration proved a bound Human Passport uniqueness nullifier.
    pub humanity_verified: bool,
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
            registered_block: 0,
            updated_block: 0,
        }
    }

    pub fn is_registered(self) -> bool {
        self.registered_block != 0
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
