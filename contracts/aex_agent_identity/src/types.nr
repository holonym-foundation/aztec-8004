// Aztec-8004 v0.3 public record types, authorized issuer registry, trust tiers, domain separators,
// and AEX <-> Noir digest & signed-attestation helpers.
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
//     attestation digest commitments.
//
// v0.3 additions:
//   - `IssuerKeyRecord` compactly packed into 3 Fields (`pub_key_x`, `pub_key_y`, `active`,
//     `max_grantable_tier`, `pythia_risk_weight_bps`) for admin-managed trusted issuers and
//     live Pythia Abuse Oracle quarantine (`pythia_risk_weight_bps == 0`).
//   - Canonical 137-byte SHA-256 signed-attestation message hash (`DOMAIN_SIGNED_ATTESTATION`)
//     for real in-circuit `std::ecdsa_secp256k1::verify_signature` verification.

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

/// v0.3 Pythia Abuse Oracle risk weight ceiling in basis points (0 = quarantined, 10000 = full weight).
pub global MAX_PYTHIA_RISK_WEIGHT_BPS: u16 = 10000;

/// Fixed canonical preimage length (bytes) for `compute_signed_attestation_message_hash`.
/// Layout: 4 * 32-byte BE Fields + 1-byte trust_tier + 4-byte BE max_slots + 4-byte BE expiry_block = 137 bytes.
pub global SIGNED_ATTESTATION_PREIMAGE_LEN: u32 = 137;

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

/// Domain separator for structured issuer attestation digests (v0.2 backward-compatible hook).
/// ascii("AEX8004_ISSUER_ATT_V2") = 0x414558383030345f4953535545525f4154545f5632
pub global DOMAIN_ISSUER_ATTESTATION: Field = 0x414558383030345f4953535545525f4154545f5632;

/// Domain separator for v0.3 SHA-256 ECDSA secp256k1 signed issuer attestations.
/// ascii("AEX8004_SIG_ATT_V3") = 0x414558383030345f5349475f4154545f5633
pub global DOMAIN_SIGNED_ATTESTATION: Field = 0x414558383030345f5349475f4154545f5633;

/// Public authorized-issuer record stored per `issuer_id` in `AexAgentIdentity.authorized_issuers`.
///
/// Compactly packed into 3 public storage Fields via a manual `Packable` implementation
/// (avoiding 64+ per-byte storage slots) while exposing native `[u8; 32]` secp256k1 coordinates,
/// tier ceiling (`max_grantable_tier`), and Pythia Abuse Oracle weight (`pythia_risk_weight_bps`).
#[derive(Deserialize, Eq, Serialize)]
pub struct IssuerKeyRecord {
    /// Uncompressed secp256k1 public key X coordinate (32 bytes big-endian).
    pub pub_key_x: [u8; 32],
    /// Uncompressed secp256k1 public key Y coordinate (32 bytes big-endian).
    pub pub_key_y: [u8; 32],
    /// Whether this issuer is currently enabled by the registry admin.
    pub active: bool,
    /// Maximum Aztec-8004 trust tier (0..=3) this issuer is permitted to grant.
    pub max_grantable_tier: u8,
    /// Pythia Abuse Oracle risk weight in basis points (0 = quarantined, 10000 = full weight).
    pub pythia_risk_weight_bps: u16,
}

impl IssuerKeyRecord {
    pub fn empty() -> Self {
        Self {
            pub_key_x: [0; 32],
            pub_key_y: [0; 32],
            active: false,
            max_grantable_tier: TRUST_TIER_SANDBOX,
            pythia_risk_weight_bps: 0,
        }
    }

    /// Returns true iff this issuer is active AND has non-zero Pythia Abuse Oracle risk weight.
    pub fn is_active_and_unquarantined(self) -> bool {
        self.active & (self.pythia_risk_weight_bps > 0)
    }

    /// Returns true iff both secp256k1 coordinates are non-zero.
    pub fn has_nonzero_pubkey(self) -> bool {
        is_nonzero_32_bytes(self.pub_key_x) & is_nonzero_32_bytes(self.pub_key_y)
    }
}

impl Packable for IssuerKeyRecord {
    let N: u32 = 3;

    // Packs the 64-byte secp256k1 public key + active + max_grantable_tier + pythia_risk_weight_bps
    // into 3 BN254 Fields:
    //   packed[0] = big-endian pub_key_x[0..31] (248 bits < Fr)
    //   packed[1] = big-endian pub_key_y[0..31] (248 bits < Fr)
    //   packed[2] = 6 big-endian bytes:
    //               [active (1B), weight_hi (1B), weight_lo (1B), max_grantable_tier (1B),
    //                pub_key_y[31] (1B), pub_key_x[31] (1B)]
    fn pack(self) -> [Field; Self::N] {
        let mut x_hi: Field = 0;
        let mut y_hi: Field = 0;
        for i in 0..31 {
            x_hi = x_hi * 256 + (self.pub_key_x[i] as Field);
            y_hi = y_hi * 256 + (self.pub_key_y[i] as Field);
        }

        let active_byte: u8 = if self.active { 1 } else { 0 };
        let weight_hi: u8 = ((self.pythia_risk_weight_bps >> 8) & 0xff) as u8;
        let weight_lo: u8 = (self.pythia_risk_weight_bps & 0xff) as u8;
        let meta_bytes: [u8; 6] = [
            active_byte,
            weight_hi,
            weight_lo,
            self.max_grantable_tier,
            self.pub_key_y[31],
            self.pub_key_x[31],
        ];
        let mut meta: Field = 0;
        for i in 0..6 {
            meta = meta * 256 + (meta_bytes[i] as Field);
        }

        [x_hi, y_hi, meta]
    }

    // Never fails even on arbitrary/non-canonical Field values; `[0, 0, 0]` unpacks to `empty()`.
    fn unpack(packed: [Field; Self::N]) -> Self {
        let mut pub_key_x: [u8; 32] = [0; 32];
        let mut pub_key_y: [u8; 32] = [0; 32];

        let x_be: [u8; 32] = packed[0].to_be_bytes();
        let y_be: [u8; 32] = packed[1].to_be_bytes();
        let meta_be: [u8; 32] = packed[2].to_be_bytes();

        for i in 0..31 {
            pub_key_x[i] = x_be[i + 1];
            pub_key_y[i] = y_be[i + 1];
        }
        pub_key_x[31] = meta_be[31];
        pub_key_y[31] = meta_be[30];

        let max_grantable_tier: u8 = meta_be[29];
        let pythia_risk_weight_bps: u16 = ((meta_be[27] as u16) << 8) | (meta_be[28] as u16);
        let active: bool = meta_be[26] != 0;

        Self {
            pub_key_x,
            pub_key_y,
            active,
            max_grantable_tier,
            pythia_risk_weight_bps,
        }
    }
}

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
/// Retained for v0.2 backward compatibility; v0.3 enforces full in-circuit ECDSA secp256k1
/// signature verification over `compute_signed_attestation_message_hash(...)`.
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

/// Returns true iff at least one byte in a 32-byte array is non-zero.
pub fn is_nonzero_32_bytes(bytes: [u8; 32]) -> bool {
    let mut acc: u8 = 0;
    for i in 0..32 {
        acc = acc | bytes[i];
    }
    acc != 0
}

/// Collision-resistant Poseidon2 binding over the injective 4-Field representation of an
/// uncompressed secp256k1 public key `(pub_key_x, pub_key_y)` (248 bits + 8 bits per coordinate).
///
/// Passed from the private circuit to `_publish_signed_registration` so the public authorized
/// issuer registry verifies the exact signer key with 1 Field of public calldata instead of 64.
pub fn compute_issuer_pubkey_hash(pub_key_x: [u8; 32], pub_key_y: [u8; 32]) -> Field {
    let mut x_hi: Field = 0;
    let mut y_hi: Field = 0;
    for i in 0..31 {
        x_hi = x_hi * 256 + (pub_key_x[i] as Field);
        y_hi = y_hi * 256 + (pub_key_y[i] as Field);
    }
    poseidon2_hash([x_hi, pub_key_x[31] as Field, y_hi, pub_key_y[31] as Field])
}

/// Computes the canonical 32-byte SHA-256 attestation message hash signed by an authorized
/// secp256k1 issuer and verified in-circuit via `std::ecdsa_secp256k1::verify_signature`.
///
/// Exact 137-byte big-endian preimage layout (matches `verifier/issuer-attestation.mjs` byte-for-byte):
///   [0..32]    DOMAIN_SIGNED_ATTESTATION (32B BE Field)
///   [32..64]   issuer_id (32B BE Field)
///   [64..96]   controller.to_field() (32B BE Field)
///   [96..128]  passport_nullifier (32B BE Field)
///   [128]      trust_tier (1B u8)
///   [129..133] max_slots (4B BE u32)
///   [133..137] attestation_expiry_block (4B BE u32)
pub fn compute_signed_attestation_message_hash(
    issuer_id: Field,
    controller: AztecAddress,
    passport_nullifier: Field,
    trust_tier: u8,
    max_slots: u32,
    attestation_expiry_block: u32,
) -> [u8; 32] {
    let mut preimage: [u8; SIGNED_ATTESTATION_PREIMAGE_LEN] = [0; SIGNED_ATTESTATION_PREIMAGE_LEN];
    let domain_bytes: [u8; 32] = DOMAIN_SIGNED_ATTESTATION.to_be_bytes();
    let issuer_bytes: [u8; 32] = issuer_id.to_be_bytes();
    let controller_bytes: [u8; 32] = controller.to_field().to_be_bytes();
    let passport_bytes: [u8; 32] = passport_nullifier.to_be_bytes();

    for i in 0..32 {
        preimage[i] = domain_bytes[i];
        preimage[32 + i] = issuer_bytes[i];
        preimage[64 + i] = controller_bytes[i];
        preimage[96 + i] = passport_bytes[i];
    }

    preimage[128] = trust_tier;
    preimage[129] = ((max_slots >> 24) & 0xff) as u8;
    preimage[130] = ((max_slots >> 16) & 0xff) as u8;
    preimage[131] = ((max_slots >> 8) & 0xff) as u8;
    preimage[132] = (max_slots & 0xff) as u8;
    preimage[133] = ((attestation_expiry_block >> 24) & 0xff) as u8;
    preimage[134] = ((attestation_expiry_block >> 16) & 0xff) as u8;
    preimage[135] = ((attestation_expiry_block >> 8) & 0xff) as u8;
    preimage[136] = (attestation_expiry_block & 0xff) as u8;

    sha256::digest(preimage)
}
