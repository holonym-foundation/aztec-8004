// Unit & Aztec TestEnvironment tests for `AexAgentIdentity` (`Aztec-8004` v0.3).
//
// Run with Aztec v6 toolchain:
//   cd contracts/aex_agent_identity && aztec test
//   (or `nargo test` when configured with an Aztec-compatible Noir toolchain)

use crate::AexAgentIdentity;
use crate::controller_note::ControllerNote;
use crate::types::{
    IssuerKeyRecord,
    MAX_PYTHIA_RISK_WEIGHT_BPS,
    PublicAgentRecord,
    TRUST_TIER_COMPLIANCE_STEALTH,
    TRUST_TIER_INSTITUTIONAL_SOVEREIGN,
    TRUST_TIER_SANDBOX,
    TRUST_TIER_UNIQUE_HUMAN,
    assert_u128_digest_halves,
    compute_agent_slot_nullifier,
    compute_auditor_disclosure_commitment,
    compute_epoch_rate_limit_nullifier,
    compute_issuer_attestation_digest,
    compute_issuer_pubkey_hash,
    compute_passport_binding,
    compute_registration_nullifier,
    compute_revocation_nullifier,
    compute_signed_attestation_message_hash,
    compute_unique_scope_nullifier,
    sha256_bytes_to_field,
    sha256_bytes_to_hi_lo,
};
use aztec::{
    protocol::{
        address::AztecAddress,
        traits::{FromField, Packable, ToField},
    },
    test::helpers::test_environment::TestEnvironment,
};

// Live AEX staging parity test vector captured from:
//   GET https://staging.aex.human.tech/api/agent/staging-privacy-guard/registration
//   X-AEX-Metadata-SHA256: b37027f6a6b65833bcb2f23bf50b8712c0856a39d6a4ed16d84cc1aca92ae21d
global STAGING_PRIVACY_GUARD_SHA256_BYTES: [u8; 32] = [
    179, 112, 39, 246, 166, 182, 88, 51, 188, 178, 242, 59, 245, 11, 135, 18,
    192, 133, 106, 57, 214, 164, 237, 22, 216, 76, 193, 172, 169, 42, 226, 29,
];
global STAGING_PRIVACY_GUARD_SHA256_HI: Field = 0xb37027f6a6b65833bcb2f23bf50b8712;
global STAGING_PRIVACY_GUARD_SHA256_LO: Field = 0xc0856a39d6a4ed16d84cc1aca92ae21d;

// sha256("aztec-8004:agent-id:v1:staging-privacy-guard")
global STAGING_PRIVACY_GUARD_ID_DIGEST_BYTES: [u8; 32] = [
    191, 21, 72, 26, 133, 146, 113, 7, 147, 80, 80, 180, 193, 237, 42, 66,
    158, 65, 143, 143, 225, 144, 80, 214, 186, 211, 111, 52, 206, 76, 125, 153,
];
global STAGING_PRIVACY_GUARD_AGENT_ID_HASH: Field =
    0x00bf15481a85927107935050b4c1ed2a429e418f8fe19050d6bad36f34ce4c7d;

// Secondary deterministic agent IDs for multi-agent 1:K slot & swarm tests.
global AGENT_TWO_ID_HASH: Field =
    0x00a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e02;
global AGENT_THREE_ID_HASH: Field =
    0x00a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e03;

global REG_APP_SCOPE: Field = 0x5245475f53434f50455f4145585f5632;
global GRANT_APP_SCOPE: Field = 0x4752414e545f53434f50455f5632;
global VOTE_APP_SCOPE: Field = 0x564f54455f53434f50455f5632;
global RATE_APP_SCOPE: Field = 0x535741524d5f524154455f5632;
global HUMAN_PASSPORT_ISSUER_ID: Field = 0x48554d414e5f50415353504f52545f495353554552;

// -----------------------------------------------------------------------------
// v0.3 TEST_ONLY_VECTOR secp256k1 public keys & ECDSA signatures (NEVER for production)
// Generated deterministically via `verifier/issuer-attestation.mjs`.
// -----------------------------------------------------------------------------

// TEST_ONLY_VECTOR:aztec-8004:v0.3:human-passport-issuer
global TEST_TRUSTED_ISSUER_PUB_X: [u8; 32] = [
    0x7d, 0xc2, 0x44, 0xc4, 0xa3, 0x41, 0xfb, 0xf4, 0xb4, 0x33, 0x38, 0x8c, 0x38, 0x9e, 0x6f, 0xf8,
    0xcb, 0x08, 0xa6, 0x03, 0xc2, 0x26, 0x2e, 0x46, 0x97, 0x90, 0x6b, 0xb2, 0x96, 0x95, 0xfa, 0x0e,
];
global TEST_TRUSTED_ISSUER_PUB_Y: [u8; 32] = [
    0x25, 0xf0, 0xac, 0xd0, 0x16, 0x52, 0xc7, 0x52, 0x5d, 0x0d, 0x35, 0x2d, 0xcd, 0xd7, 0xce, 0xc0,
    0x83, 0xaf, 0x74, 0x0d, 0x55, 0x49, 0xfd, 0x5c, 0x54, 0x51, 0xe0, 0xa9, 0xce, 0xfb, 0x79, 0x9c,
];

// TEST_ONLY_VECTOR:aztec-8004:v0.3:rogue-attacker-issuer
global TEST_ATTACKER_PUB_X: [u8; 32] = [
    0x87, 0x73, 0x89, 0xc0, 0x39, 0xb8, 0x1b, 0xdc, 0xd0, 0xc7, 0x1b, 0x02, 0xc9, 0x4c, 0x43, 0x84,
    0xb1, 0xcc, 0xe1, 0xdd, 0xd9, 0x4e, 0x5e, 0x5d, 0x84, 0x9c, 0x14, 0x0e, 0x79, 0x2c, 0x75, 0xe7,
];
global TEST_ATTACKER_PUB_Y: [u8; 32] = [
    0x75, 0x3e, 0xd3, 0x39, 0xe4, 0x6c, 0x1c, 0xa0, 0x6f, 0x3f, 0x6c, 0x88, 0x5f, 0xd1, 0xdb, 0x5c,
    0x6b, 0xdb, 0x57, 0x1c, 0x7b, 0xcc, 0x2b, 0x68, 0xc5, 0x0f, 0xa6, 0x96, 0x5f, 0x10, 0x24, 0xab,
];

// Pure Noir <-> Node parity vector for controller = 0x1234, passport = 0x9988776655443322,
// trust_tier = 2, max_slots = 3, expiry = 100000.
global TEST_UNIT_MSG_HASH: [u8; 32] = [
    0xf9, 0xa4, 0x0e, 0x13, 0x86, 0x6b, 0xf7, 0x39, 0xda, 0x86, 0x06, 0x43, 0x0e, 0x15, 0x8b, 0x82,
    0x45, 0x20, 0xfb, 0x9b, 0x8d, 0xb7, 0x58, 0xf5, 0x09, 0xb2, 0x78, 0x18, 0x99, 0xcd, 0x93, 0xaf,
];
global TEST_UNIT_SIG: [u8; 64] = [
    0x0f, 0x9f, 0xa4, 0xf1, 0xee, 0xc9, 0x32, 0xfc, 0x06, 0xfb, 0xe9, 0xb7, 0xe3, 0x45, 0xe8, 0x4a,
    0xe8, 0xe3, 0x67, 0x81, 0x19, 0x79, 0xa5, 0x24, 0x8b, 0x5c, 0x8b, 0x8b, 0x15, 0xe5, 0x27, 0x9c,
    0x20, 0x24, 0x4a, 0xd4, 0x6f, 0x55, 0x03, 0xcf, 0xd0, 0xd2, 0x8c, 0xa6, 0xcb, 0x67, 0x15, 0x38,
    0x4b, 0x68, 0x0e, 0xad, 0x01, 0x7d, 0x44, 0xde, 0x8a, 0x5f, 0xa9, 0xb6, 0x19, 0xef, 0x3b, 0xc9,
];

// -----------------------------------------------------------------------------
// Pure Noir unit tests (parity with `verifier/hash-bridge.mjs` & v0.2 domain separation)
// -----------------------------------------------------------------------------

#[test]
fn test_sha256_hi_lo_matches_aex_staging_vector() {
    let (hi, lo) = sha256_bytes_to_hi_lo(STAGING_PRIVACY_GUARD_SHA256_BYTES);
    assert(hi == STAGING_PRIVACY_GUARD_SHA256_HI, "hi half mismatch with AEX staging vector");
    assert(lo == STAGING_PRIVACY_GUARD_SHA256_LO, "lo half mismatch with AEX staging vector");
    assert_u128_digest_halves(hi, lo);
}

#[test]
fn test_agent_id_hash_matches_hash_bridge_vector() {
    let field_id = sha256_bytes_to_field(STAGING_PRIVACY_GUARD_ID_DIGEST_BYTES);
    assert(
        field_id == STAGING_PRIVACY_GUARD_AGENT_ID_HASH,
        "agent_id_hash mismatch with verifier/hash-bridge.mjs",
    );
}

#[test(should_fail)]
fn test_u128_digest_bound_rejects_overflow() {
    // 2^128 must be rejected so metadata halves stay bijective with 256-bit SHA-256.
    let overflow_129_bits: Field = 0x100000000000000000000000000000000;
    assert_u128_digest_halves(overflow_129_bits, 0);
}

#[test]
fn test_domain_separation_and_controller_note_reblind() {
    let controller = AztecAddress::from_field(0x1234);
    let agent_id_hash = STAGING_PRIVACY_GUARD_AGENT_ID_HASH;
    let passport_nullifier: Field = 0xabcdef;
    let auditor_ovpk_hash: Field = 0x7777;

    let reg_null = compute_registration_nullifier(agent_id_hash);
    let rev_null = compute_revocation_nullifier(agent_id_hash, controller);
    let passport_bind = compute_passport_binding(agent_id_hash, controller, passport_nullifier);
    let disclosure_a = compute_auditor_disclosure_commitment(
        agent_id_hash,
        controller,
        passport_nullifier,
        auditor_ovpk_hash,
        101,
    );
    let disclosure_b = compute_auditor_disclosure_commitment(
        agent_id_hash,
        controller,
        passport_nullifier,
        auditor_ovpk_hash,
        102,
    );

    assert(reg_null != rev_null, "register and revoke nullifiers must differ");
    assert(reg_null != passport_bind, "register and passport commitments must differ");
    assert(disclosure_a != disclosure_b, "auditor disclosures must be nonce-scoped");

    let note = ControllerNote::new(
        agent_id_hash,
        controller,
        passport_nullifier,
        auditor_ovpk_hash,
        42,
    );
    let rotated = note.with_new_randomness(99);
    assert(rotated.controller == note.controller);
    assert(rotated.agent_id_hash == note.agent_id_hash);
    assert(rotated.trust_tier == note.trust_tier);
    assert(rotated.slot_index == note.slot_index);
    assert(rotated.max_slots == note.max_slots);
    assert(rotated.randomness == 99);
}

#[test]
fn test_v02_domain_separation_and_attestation_digest() {
    let controller = AztecAddress::from_field(0x1234);
    let passport_nullifier: Field = 0xabcdef;
    let scope = GRANT_APP_SCOPE;

    let unique_a = compute_unique_scope_nullifier(scope, passport_nullifier);
    let unique_b = compute_unique_scope_nullifier(VOTE_APP_SCOPE, passport_nullifier);
    let slot_0 = compute_agent_slot_nullifier(scope, passport_nullifier, 0);
    let slot_1 = compute_agent_slot_nullifier(scope, passport_nullifier, 1);
    let rate_e1_c0 = compute_epoch_rate_limit_nullifier(scope, 1, passport_nullifier, 0);
    let rate_e1_c1 = compute_epoch_rate_limit_nullifier(scope, 1, passport_nullifier, 1);
    let rate_e2_c0 = compute_epoch_rate_limit_nullifier(scope, 2, passport_nullifier, 0);

    let att_t2 = compute_issuer_attestation_digest(
        HUMAN_PASSPORT_ISSUER_ID,
        controller,
        passport_nullifier,
        TRUST_TIER_COMPLIANCE_STEALTH,
        3,
        1000,
    );
    let att_t3 = compute_issuer_attestation_digest(
        HUMAN_PASSPORT_ISSUER_ID,
        controller,
        passport_nullifier,
        TRUST_TIER_INSTITUTIONAL_SOVEREIGN,
        3,
        1000,
    );
    let att_slots = compute_issuer_attestation_digest(
        HUMAN_PASSPORT_ISSUER_ID,
        controller,
        passport_nullifier,
        TRUST_TIER_COMPLIANCE_STEALTH,
        5,
        1000,
    );

    assert(unique_a != unique_b, "unique nullifiers must be scope-separated");
    assert(slot_0 != slot_1, "agent slot nullifiers must differ by slot index");
    assert(unique_a != slot_0, "unique and slot nullifiers must be domain-separated");
    assert(slot_0 != rate_e1_c0, "slot and rate-limit nullifiers must be domain-separated");
    assert(rate_e1_c0 != rate_e1_c1, "rate-limit nullifiers must differ by counter");
    assert(rate_e1_c0 != rate_e2_c0, "rate-limit nullifiers must differ by epoch");
    assert(att_t2 != att_t3, "attestation digest must bind trust_tier");
    assert(att_t2 != att_slots, "attestation digest must bind max_slots");

    let note_v2 = ControllerNote::new_v2(
        STAGING_PRIVACY_GUARD_AGENT_ID_HASH,
        controller,
        passport_nullifier,
        0x7777,
        TRUST_TIER_COMPLIANCE_STEALTH,
        1,
        3,
        55,
    );
    let rotated = note_v2.with_new_randomness(88);
    assert(rotated.trust_tier == TRUST_TIER_COMPLIANCE_STEALTH);
    assert(rotated.slot_index == 1);
    assert(rotated.max_slots == 3);
    assert(rotated.randomness == 88);
}

// -----------------------------------------------------------------------------
// Aztec TestEnvironment contract integration tests (v0.1 + v0.2 + v0.3)
// -----------------------------------------------------------------------------

unconstrained fn setup_with_admin() -> (TestEnvironment, AztecAddress, AztecAddress, AztecAddress, AztecAddress) {
    let mut env = TestEnvironment::new();
    let admin = env.create_light_account();
    let controller = env.create_light_account();
    let stranger = env.create_light_account();
    let contract_addr = env.deploy("AexAgentIdentity").with_public_initializer(
        admin,
        AexAgentIdentity::interface().constructor(admin),
    );
    (env, contract_addr, admin, controller, stranger)
}

unconstrained fn setup() -> (TestEnvironment, AztecAddress, AztecAddress, AztecAddress) {
    let (env, contract_addr, _admin, controller, stranger) = setup_with_admin();
    (env, contract_addr, controller, stranger)
}

#[test]
unconstrained fn test_register_update_disclose_and_revoke_lifecycle() {
    let (mut env, contract_addr, controller, _stranger) = setup();
    let agent_id_hash = STAGING_PRIVACY_GUARD_AGENT_ID_HASH;
    let capability_hash: Field = 0x1111222233334444;
    let passport_nullifier: Field = 0x9988776655443322;
    let auditor_ovpk_hash: Field = 0x5555666677778888;
    let passport_commitment =
        compute_passport_binding(agent_id_hash, controller, passport_nullifier);

    // 1. Register privately via v0.1 entrypoint and verify public anchor.
    env.call_private(
        controller,
        AexAgentIdentity::at(contract_addr).register_agent_private(
            agent_id_hash,
            STAGING_PRIVACY_GUARD_SHA256_HI,
            STAGING_PRIVACY_GUARD_SHA256_LO,
            capability_hash,
            true,
            passport_nullifier,
            passport_commitment,
            auditor_ovpk_hash,
            1001,
        ),
    );

    let record: PublicAgentRecord = env.view_public(
        AexAgentIdentity::at(contract_addr).get_agent_record(agent_id_hash),
    );
    assert(record.metadata_sha256_hi == STAGING_PRIVACY_GUARD_SHA256_HI);
    assert(record.metadata_sha256_lo == STAGING_PRIVACY_GUARD_SHA256_LO);
    assert(record.capability_hash == capability_hash);
    assert(record.humanity_verified);
    assert(record.trust_tier == TRUST_TIER_UNIQUE_HUMAN);
    assert(record.attestation_expiry_block == 0);
    assert(record.registered_block > 0);
    assert(!env.view_public(AexAgentIdentity::at(contract_addr).is_revoked(agent_id_hash)));
    assert(env.view_public(AexAgentIdentity::at(contract_addr).is_active(agent_id_hash)));

    // 2. Controller updates metadata hash & capability hash privately.
    let updated_hi: Field = 0x0102030405060708090a0b0c0d0e0f10;
    let updated_lo: Field = 0x1112131415161718191a1b1c1d1e1f20;
    let updated_cap: Field = 0xdeadbeefcafebabe;

    env.call_private(
        controller,
        AexAgentIdentity::at(contract_addr).update_metadata_private(
            agent_id_hash,
            updated_hi,
            updated_lo,
            updated_cap,
            1002,
        ),
    );

    let updated_record: PublicAgentRecord = env.view_public(
        AexAgentIdentity::at(contract_addr).get_agent_record(agent_id_hash),
    );
    assert(updated_record.metadata_sha256_hi == updated_hi);
    assert(updated_record.metadata_sha256_lo == updated_lo);
    assert(updated_record.capability_hash == updated_cap);
    assert(updated_record.trust_tier == TRUST_TIER_UNIQUE_HUMAN);
    assert(updated_record.registered_block == record.registered_block);

    // 3. Controller generates a scoped disclosure proof for an auditor nonce.
    let auditor_nonce: Field = 0x20261130;
    let disclosure: Field = env.call_private(
        controller,
        AexAgentIdentity::at(contract_addr).prove_controller_for_auditor(
            agent_id_hash,
            auditor_nonce,
        ),
    );
    let expected_disclosure = compute_auditor_disclosure_commitment(
        agent_id_hash,
        controller,
        passport_nullifier,
        auditor_ovpk_hash,
        auditor_nonce,
    );
    assert(disclosure == expected_disclosure);

    // 4. Controller triggers instant public kill switch.
    env.call_private(
        controller,
        AexAgentIdentity::at(contract_addr).revoke_agent_private(agent_id_hash, 1003),
    );
    assert(env.view_public(AexAgentIdentity::at(contract_addr).is_revoked(agent_id_hash)));
    assert(!env.view_public(AexAgentIdentity::at(contract_addr).is_active(agent_id_hash)));
}

#[test(should_fail)]
unconstrained fn test_duplicate_registration_rejected() {
    let (mut env, contract_addr, controller, stranger) = setup();
    let agent_id_hash = STAGING_PRIVACY_GUARD_AGENT_ID_HASH;

    env.call_private(
        controller,
        AexAgentIdentity::at(contract_addr).register_agent_private(
            agent_id_hash,
            STAGING_PRIVACY_GUARD_SHA256_HI,
            STAGING_PRIVACY_GUARD_SHA256_LO,
            0x1234,
            false,
            0,
            0,
            0,
            2001,
        ),
    );

    // Attempting to re-claim the same `agent_id_hash` collides on the registration nullifier.
    env.call_private(
        stranger,
        AexAgentIdentity::at(contract_addr).register_agent_private(
            agent_id_hash,
            STAGING_PRIVACY_GUARD_SHA256_HI,
            STAGING_PRIVACY_GUARD_SHA256_LO,
            0x5678,
            false,
            0,
            0,
            0,
            2002,
        ),
    );
}

#[test(should_fail)]
unconstrained fn test_update_after_revocation_rejected() {
    let (mut env, contract_addr, controller, _stranger) = setup();
    let agent_id_hash = STAGING_PRIVACY_GUARD_AGENT_ID_HASH;

    env.call_private(
        controller,
        AexAgentIdentity::at(contract_addr).register_agent_private(
            agent_id_hash,
            STAGING_PRIVACY_GUARD_SHA256_HI,
            STAGING_PRIVACY_GUARD_SHA256_LO,
            0x1234,
            false,
            0,
            0,
            0,
            3001,
        ),
    );

    env.call_private(
        controller,
        AexAgentIdentity::at(contract_addr).revoke_agent_private(agent_id_hash, 3002),
    );

    // Public `_publish_metadata_update` must reject mutations on revoked agents.
    env.call_private(
        controller,
        AexAgentIdentity::at(contract_addr).update_metadata_private(
            agent_id_hash,
            0x01,
            0x02,
            0x9999,
            3003,
        ),
    );
}

// -----------------------------------------------------------------------------
// Aztec-8004 v0.2 TXE tests: 1:K bounded slots, 1:1 uniqueness, swarm rate-limit, tiers & expiry
// -----------------------------------------------------------------------------

#[test]
unconstrained fn test_v02_bounded_slots_allow_k_agents() {
    let (mut env, contract_addr, controller, _stranger) = setup();
    let passport_nullifier: Field = 0x1000200030004000;
    let max_slots: u32 = 2;
    let attestation = compute_issuer_attestation_digest(
        HUMAN_PASSPORT_ISSUER_ID,
        controller,
        passport_nullifier,
        TRUST_TIER_UNIQUE_HUMAN,
        max_slots,
        0,
    );

    // Agent 1 uses slot 0 (0 < 2).
    env.call_private(
        controller,
        AexAgentIdentity::at(contract_addr).register_agent_with_tier_and_slot(
            STAGING_PRIVACY_GUARD_AGENT_ID_HASH,
            STAGING_PRIVACY_GUARD_SHA256_HI,
            STAGING_PRIVACY_GUARD_SHA256_LO,
            0x1111,
            REG_APP_SCOPE,
            TRUST_TIER_UNIQUE_HUMAN,
            0,
            max_slots,
            HUMAN_PASSPORT_ISSUER_ID,
            0,
            passport_nullifier,
            attestation,
            0xaaaa,
            4001,
        ),
    );

    // Agent 2 uses slot 1 (1 < 2).
    env.call_private(
        controller,
        AexAgentIdentity::at(contract_addr).register_agent_with_tier_and_slot(
            AGENT_TWO_ID_HASH,
            STAGING_PRIVACY_GUARD_SHA256_HI,
            STAGING_PRIVACY_GUARD_SHA256_LO,
            0x2222,
            REG_APP_SCOPE,
            TRUST_TIER_UNIQUE_HUMAN,
            1,
            max_slots,
            HUMAN_PASSPORT_ISSUER_ID,
            0,
            passport_nullifier,
            attestation,
            0xbbbb,
            4002,
        ),
    );

    assert(env.view_public(AexAgentIdentity::at(contract_addr).is_active(STAGING_PRIVACY_GUARD_AGENT_ID_HASH)));
    assert(env.view_public(AexAgentIdentity::at(contract_addr).is_active(AGENT_TWO_ID_HASH)));
    assert(
        env.view_public(AexAgentIdentity::at(contract_addr).get_trust_tier(STAGING_PRIVACY_GUARD_AGENT_ID_HASH))
            == TRUST_TIER_UNIQUE_HUMAN,
    );
    assert(
        env.view_public(AexAgentIdentity::at(contract_addr).get_trust_tier(AGENT_TWO_ID_HASH))
            == TRUST_TIER_UNIQUE_HUMAN,
    );
}

#[test(should_fail)]
unconstrained fn test_v02_bounded_slots_reject_slot_overflow() {
    let (mut env, contract_addr, controller, _stranger) = setup();
    let passport_nullifier: Field = 0x1000200030004001;
    let max_slots: u32 = 2;
    let attestation = compute_issuer_attestation_digest(
        HUMAN_PASSPORT_ISSUER_ID,
        controller,
        passport_nullifier,
        TRUST_TIER_UNIQUE_HUMAN,
        max_slots,
        0,
    );

    // Register slot 0 and slot 1 cleanly.
    env.call_private(
        controller,
        AexAgentIdentity::at(contract_addr).register_agent_with_tier_and_slot(
            STAGING_PRIVACY_GUARD_AGENT_ID_HASH,
            STAGING_PRIVACY_GUARD_SHA256_HI,
            STAGING_PRIVACY_GUARD_SHA256_LO,
            0x1111,
            REG_APP_SCOPE,
            TRUST_TIER_UNIQUE_HUMAN,
            0,
            max_slots,
            HUMAN_PASSPORT_ISSUER_ID,
            0,
            passport_nullifier,
            attestation,
            0,
            4101,
        ),
    );
    env.call_private(
        controller,
        AexAgentIdentity::at(contract_addr).register_agent_with_tier_and_slot(
            AGENT_TWO_ID_HASH,
            STAGING_PRIVACY_GUARD_SHA256_HI,
            STAGING_PRIVACY_GUARD_SHA256_LO,
            0x2222,
            REG_APP_SCOPE,
            TRUST_TIER_UNIQUE_HUMAN,
            1,
            max_slots,
            HUMAN_PASSPORT_ISSUER_ID,
            0,
            passport_nullifier,
            attestation,
            0,
            4102,
        ),
    );

    // Agent 3 attempting slot 2 (>= max_slots = 2) MUST fail.
    env.call_private(
        controller,
        AexAgentIdentity::at(contract_addr).register_agent_with_tier_and_slot(
            AGENT_THREE_ID_HASH,
            STAGING_PRIVACY_GUARD_SHA256_HI,
            STAGING_PRIVACY_GUARD_SHA256_LO,
            0x3333,
            REG_APP_SCOPE,
            TRUST_TIER_UNIQUE_HUMAN,
            2,
            max_slots,
            HUMAN_PASSPORT_ISSUER_ID,
            0,
            passport_nullifier,
            attestation,
            0,
            4103,
        ),
    );
}

#[test(should_fail)]
unconstrained fn test_v02_bounded_slots_reject_slot_reuse() {
    let (mut env, contract_addr, controller, _stranger) = setup();
    let passport_nullifier: Field = 0x1000200030004002;
    let max_slots: u32 = 2;
    let attestation = compute_issuer_attestation_digest(
        HUMAN_PASSPORT_ISSUER_ID,
        controller,
        passport_nullifier,
        TRUST_TIER_UNIQUE_HUMAN,
        max_slots,
        0,
    );

    env.call_private(
        controller,
        AexAgentIdentity::at(contract_addr).register_agent_with_tier_and_slot(
            STAGING_PRIVACY_GUARD_AGENT_ID_HASH,
            STAGING_PRIVACY_GUARD_SHA256_HI,
            STAGING_PRIVACY_GUARD_SHA256_LO,
            0x1111,
            REG_APP_SCOPE,
            TRUST_TIER_UNIQUE_HUMAN,
            0,
            max_slots,
            HUMAN_PASSPORT_ISSUER_ID,
            0,
            passport_nullifier,
            attestation,
            0,
            4201,
        ),
    );

    // Reusing slot 0 for a second agent MUST fail via slot nullifier collision.
    env.call_private(
        controller,
        AexAgentIdentity::at(contract_addr).register_agent_with_tier_and_slot(
            AGENT_TWO_ID_HASH,
            STAGING_PRIVACY_GUARD_SHA256_HI,
            STAGING_PRIVACY_GUARD_SHA256_LO,
            0x2222,
            REG_APP_SCOPE,
            TRUST_TIER_UNIQUE_HUMAN,
            0,
            max_slots,
            HUMAN_PASSPORT_ISSUER_ID,
            0,
            passport_nullifier,
            attestation,
            0,
            4202,
        ),
    );
}

#[test(should_fail)]
unconstrained fn test_v02_unique_human_action_rejects_second_agent_same_scope() {
    let (mut env, contract_addr, controller_a, controller_b) = setup();
    let passport_nullifier: Field = 0x2000300040005000;
    let max_slots: u32 = 2;

    // Even when a single human registers Agent 1 and Agent 2 from two distinct unlinkable
    // Aztec accounts sharing the same Human Passport nullifier:
    let att_a = compute_issuer_attestation_digest(
        HUMAN_PASSPORT_ISSUER_ID,
        controller_a,
        passport_nullifier,
        TRUST_TIER_UNIQUE_HUMAN,
        max_slots,
        0,
    );
    let att_b = compute_issuer_attestation_digest(
        HUMAN_PASSPORT_ISSUER_ID,
        controller_b,
        passport_nullifier,
        TRUST_TIER_UNIQUE_HUMAN,
        max_slots,
        0,
    );

    env.call_private(
        controller_a,
        AexAgentIdentity::at(contract_addr).register_agent_with_tier_and_slot(
            STAGING_PRIVACY_GUARD_AGENT_ID_HASH,
            STAGING_PRIVACY_GUARD_SHA256_HI,
            STAGING_PRIVACY_GUARD_SHA256_LO,
            0x1111,
            REG_APP_SCOPE,
            TRUST_TIER_UNIQUE_HUMAN,
            0,
            max_slots,
            HUMAN_PASSPORT_ISSUER_ID,
            0,
            passport_nullifier,
            att_a,
            0,
            5001,
        ),
    );
    env.call_private(
        controller_b,
        AexAgentIdentity::at(contract_addr).register_agent_with_tier_and_slot(
            AGENT_TWO_ID_HASH,
            STAGING_PRIVACY_GUARD_SHA256_HI,
            STAGING_PRIVACY_GUARD_SHA256_LO,
            0x2222,
            REG_APP_SCOPE,
            TRUST_TIER_UNIQUE_HUMAN,
            1,
            max_slots,
            HUMAN_PASSPORT_ISSUER_ID,
            0,
            passport_nullifier,
            att_b,
            0,
            5002,
        ),
    );

    // Agent 1 succeeds on GRANT_APP_SCOPE.
    let emitted: Field = env.call_private(
        controller_a,
        AexAgentIdentity::at(contract_addr).prove_unique_human_action_private(
            STAGING_PRIVACY_GUARD_AGENT_ID_HASH,
            GRANT_APP_SCOPE,
        ),
    );
    assert(emitted == compute_unique_scope_nullifier(GRANT_APP_SCOPE, passport_nullifier));

    // Agent 2 attempting the SAME GRANT_APP_SCOPE MUST fail via 1:1 nullifier collision.
    let _blocked: Field = env.call_private(
        controller_b,
        AexAgentIdentity::at(contract_addr).prove_unique_human_action_private(
            AGENT_TWO_ID_HASH,
            GRANT_APP_SCOPE,
        ),
    );
}

#[test]
unconstrained fn test_v02_unique_human_action_allows_distinct_scopes() {
    let (mut env, contract_addr, controller, _stranger) = setup();
    let passport_nullifier: Field = 0x2000300040005001;
    let max_slots: u32 = 2;
    let attestation = compute_issuer_attestation_digest(
        HUMAN_PASSPORT_ISSUER_ID,
        controller,
        passport_nullifier,
        TRUST_TIER_UNIQUE_HUMAN,
        max_slots,
        0,
    );

    env.call_private(
        controller,
        AexAgentIdentity::at(contract_addr).register_agent_with_tier_and_slot(
            STAGING_PRIVACY_GUARD_AGENT_ID_HASH,
            STAGING_PRIVACY_GUARD_SHA256_HI,
            STAGING_PRIVACY_GUARD_SHA256_LO,
            0x1111,
            REG_APP_SCOPE,
            TRUST_TIER_UNIQUE_HUMAN,
            0,
            max_slots,
            HUMAN_PASSPORT_ISSUER_ID,
            0,
            passport_nullifier,
            attestation,
            0,
            5101,
        ),
    );
    env.call_private(
        controller,
        AexAgentIdentity::at(contract_addr).register_agent_with_tier_and_slot(
            AGENT_TWO_ID_HASH,
            STAGING_PRIVACY_GUARD_SHA256_HI,
            STAGING_PRIVACY_GUARD_SHA256_LO,
            0x2222,
            REG_APP_SCOPE,
            TRUST_TIER_UNIQUE_HUMAN,
            1,
            max_slots,
            HUMAN_PASSPORT_ISSUER_ID,
            0,
            passport_nullifier,
            attestation,
            0,
            5102,
        ),
    );

    let n_grant: Field = env.call_private(
        controller,
        AexAgentIdentity::at(contract_addr).prove_unique_human_action_private(
            STAGING_PRIVACY_GUARD_AGENT_ID_HASH,
            GRANT_APP_SCOPE,
        ),
    );
    let n_vote: Field = env.call_private(
        controller,
        AexAgentIdentity::at(contract_addr).prove_unique_human_action_private(
            AGENT_TWO_ID_HASH,
            VOTE_APP_SCOPE,
        ),
    );

    assert(n_grant == compute_unique_scope_nullifier(GRANT_APP_SCOPE, passport_nullifier));
    assert(n_vote == compute_unique_scope_nullifier(VOTE_APP_SCOPE, passport_nullifier));
    assert(n_grant != n_vote);
}

#[test]
unconstrained fn test_v02_swarm_epoch_rate_limit_and_next_epoch_reset() {
    let (mut env, contract_addr, controller, _stranger) = setup();
    let passport_nullifier: Field = 0x3000400050006000;
    let max_slots: u32 = 2;
    let max_per_epoch: u32 = 2;
    let epoch_1: Field = 100;
    let epoch_2: Field = 101;
    let attestation = compute_issuer_attestation_digest(
        HUMAN_PASSPORT_ISSUER_ID,
        controller,
        passport_nullifier,
        TRUST_TIER_UNIQUE_HUMAN,
        max_slots,
        0,
    );

    env.call_private(
        controller,
        AexAgentIdentity::at(contract_addr).register_agent_with_tier_and_slot(
            STAGING_PRIVACY_GUARD_AGENT_ID_HASH,
            STAGING_PRIVACY_GUARD_SHA256_HI,
            STAGING_PRIVACY_GUARD_SHA256_LO,
            0x1111,
            REG_APP_SCOPE,
            TRUST_TIER_UNIQUE_HUMAN,
            0,
            max_slots,
            HUMAN_PASSPORT_ISSUER_ID,
            0,
            passport_nullifier,
            attestation,
            0,
            6001,
        ),
    );
    env.call_private(
        controller,
        AexAgentIdentity::at(contract_addr).register_agent_with_tier_and_slot(
            AGENT_TWO_ID_HASH,
            STAGING_PRIVACY_GUARD_SHA256_HI,
            STAGING_PRIVACY_GUARD_SHA256_LO,
            0x2222,
            REG_APP_SCOPE,
            TRUST_TIER_UNIQUE_HUMAN,
            1,
            max_slots,
            HUMAN_PASSPORT_ISSUER_ID,
            0,
            passport_nullifier,
            attestation,
            0,
            6002,
        ),
    );

    // Agent 1 uses counter = 0 in epoch 100.
    let rl_0: Field = env.call_private(
        controller,
        AexAgentIdentity::at(contract_addr).prove_epoch_rate_limit_private(
            STAGING_PRIVACY_GUARD_AGENT_ID_HASH,
            RATE_APP_SCOPE,
            epoch_1,
            0,
            max_per_epoch,
        ),
    );
    assert(
        rl_0 == compute_epoch_rate_limit_nullifier(RATE_APP_SCOPE, epoch_1, passport_nullifier, 0),
    );

    // Agent 2 uses counter = 1 in epoch 100 (shared human budget now 2/2).
    let rl_1: Field = env.call_private(
        controller,
        AexAgentIdentity::at(contract_addr).prove_epoch_rate_limit_private(
            AGENT_TWO_ID_HASH,
            RATE_APP_SCOPE,
            epoch_1,
            1,
            max_per_epoch,
        ),
    );
    assert(
        rl_1 == compute_epoch_rate_limit_nullifier(RATE_APP_SCOPE, epoch_1, passport_nullifier, 1),
    );

    // Advancing to epoch_1 + 1 resets the swarm quota cleanly!
    let rl_next: Field = env.call_private(
        controller,
        AexAgentIdentity::at(contract_addr).prove_epoch_rate_limit_private(
            STAGING_PRIVACY_GUARD_AGENT_ID_HASH,
            RATE_APP_SCOPE,
            epoch_2,
            0,
            max_per_epoch,
        ),
    );
    assert(
        rl_next
            == compute_epoch_rate_limit_nullifier(RATE_APP_SCOPE, epoch_2, passport_nullifier, 0),
    );
    assert(rl_next != rl_0);
}

#[test(should_fail)]
unconstrained fn test_v02_swarm_epoch_rate_limit_rejects_counter_overflow() {
    let (mut env, contract_addr, controller, _stranger) = setup();
    let passport_nullifier: Field = 0x3000400050006001;
    let attestation = compute_issuer_attestation_digest(
        HUMAN_PASSPORT_ISSUER_ID,
        controller,
        passport_nullifier,
        TRUST_TIER_UNIQUE_HUMAN,
        2,
        0,
    );

    env.call_private(
        controller,
        AexAgentIdentity::at(contract_addr).register_agent_with_tier_and_slot(
            STAGING_PRIVACY_GUARD_AGENT_ID_HASH,
            STAGING_PRIVACY_GUARD_SHA256_HI,
            STAGING_PRIVACY_GUARD_SHA256_LO,
            0x1111,
            REG_APP_SCOPE,
            TRUST_TIER_UNIQUE_HUMAN,
            0,
            2,
            HUMAN_PASSPORT_ISSUER_ID,
            0,
            passport_nullifier,
            attestation,
            0,
            6101,
        ),
    );

    // counter = 2 with max_per_epoch = 2 MUST fail (`counter < max_per_epoch`).
    let _blocked: Field = env.call_private(
        controller,
        AexAgentIdentity::at(contract_addr).prove_epoch_rate_limit_private(
            STAGING_PRIVACY_GUARD_AGENT_ID_HASH,
            RATE_APP_SCOPE,
            100,
            2,
            2,
        ),
    );
}

#[test(should_fail)]
unconstrained fn test_v02_swarm_epoch_rate_limit_rejects_duplicate_counter() {
    let (mut env, contract_addr, controller, _stranger) = setup();
    let passport_nullifier: Field = 0x3000400050006002;
    let attestation = compute_issuer_attestation_digest(
        HUMAN_PASSPORT_ISSUER_ID,
        controller,
        passport_nullifier,
        TRUST_TIER_UNIQUE_HUMAN,
        2,
        0,
    );

    env.call_private(
        controller,
        AexAgentIdentity::at(contract_addr).register_agent_with_tier_and_slot(
            STAGING_PRIVACY_GUARD_AGENT_ID_HASH,
            STAGING_PRIVACY_GUARD_SHA256_HI,
            STAGING_PRIVACY_GUARD_SHA256_LO,
            0x1111,
            REG_APP_SCOPE,
            TRUST_TIER_UNIQUE_HUMAN,
            0,
            2,
            HUMAN_PASSPORT_ISSUER_ID,
            0,
            passport_nullifier,
            attestation,
            0,
            6201,
        ),
    );
    env.call_private(
        controller,
        AexAgentIdentity::at(contract_addr).register_agent_with_tier_and_slot(
            AGENT_TWO_ID_HASH,
            STAGING_PRIVACY_GUARD_SHA256_HI,
            STAGING_PRIVACY_GUARD_SHA256_LO,
            0x2222,
            REG_APP_SCOPE,
            TRUST_TIER_UNIQUE_HUMAN,
            1,
            2,
            HUMAN_PASSPORT_ISSUER_ID,
            0,
            passport_nullifier,
            attestation,
            0,
            6202,
        ),
    );

    // Agent 1 consumes counter = 0 in epoch 100.
    let _first: Field = env.call_private(
        controller,
        AexAgentIdentity::at(contract_addr).prove_epoch_rate_limit_private(
            STAGING_PRIVACY_GUARD_AGENT_ID_HASH,
            RATE_APP_SCOPE,
            100,
            0,
            2,
        ),
    );

    // Agent 2 attempting to reuse counter = 0 in epoch 100 MUST fail via nullifier collision.
    let _dup: Field = env.call_private(
        controller,
        AexAgentIdentity::at(contract_addr).prove_epoch_rate_limit_private(
            AGENT_TWO_ID_HASH,
            RATE_APP_SCOPE,
            100,
            0,
            2,
        ),
    );
}

#[test]
unconstrained fn test_v02_trust_tier_and_future_expiry() {
    let (mut env, contract_addr, controller, _stranger) = setup();
    let passport_nullifier: Field = 0x4000500060007000;
    let expiry_block: u32 = 100000;
    let attestation = compute_issuer_attestation_digest(
        HUMAN_PASSPORT_ISSUER_ID,
        controller,
        passport_nullifier,
        TRUST_TIER_COMPLIANCE_STEALTH,
        3,
        expiry_block,
    );

    env.call_private(
        controller,
        AexAgentIdentity::at(contract_addr).register_agent_with_tier_and_slot(
            STAGING_PRIVACY_GUARD_AGENT_ID_HASH,
            STAGING_PRIVACY_GUARD_SHA256_HI,
            STAGING_PRIVACY_GUARD_SHA256_LO,
            0x5555,
            REG_APP_SCOPE,
            TRUST_TIER_COMPLIANCE_STEALTH,
            0,
            3,
            HUMAN_PASSPORT_ISSUER_ID,
            expiry_block,
            passport_nullifier,
            attestation,
            0x9999,
            7001,
        ),
    );

    let tier: u8 = env.view_public(
        AexAgentIdentity::at(contract_addr).get_trust_tier(STAGING_PRIVACY_GUARD_AGENT_ID_HASH),
    );
    assert(tier == TRUST_TIER_COMPLIANCE_STEALTH);

    let record: PublicAgentRecord = env.view_public(
        AexAgentIdentity::at(contract_addr).get_agent_record(STAGING_PRIVACY_GUARD_AGENT_ID_HASH),
    );
    assert(record.trust_tier == 2);
    assert(record.humanity_verified);
    assert(record.attestation_expiry_block == expiry_block);
    assert(env.view_public(AexAgentIdentity::at(contract_addr).is_active(STAGING_PRIVACY_GUARD_AGENT_ID_HASH)));
    assert(!env.view_public(AexAgentIdentity::at(contract_addr).is_expired(STAGING_PRIVACY_GUARD_AGENT_ID_HASH)));

    // Metadata update preserves trust_tier and attestation_expiry_block.
    env.call_private(
        controller,
        AexAgentIdentity::at(contract_addr).update_metadata_private(
            STAGING_PRIVACY_GUARD_AGENT_ID_HASH,
            0xaa,
            0xbb,
            0x7777,
            7002,
        ),
    );
    let after: PublicAgentRecord = env.view_public(
        AexAgentIdentity::at(contract_addr).get_agent_record(STAGING_PRIVACY_GUARD_AGENT_ID_HASH),
    );
    assert(after.trust_tier == TRUST_TIER_COMPLIANCE_STEALTH);
    assert(after.attestation_expiry_block == expiry_block);
}

#[test(should_fail)]
unconstrained fn test_v02_invalid_trust_tier_rejected() {
    let (mut env, contract_addr, controller, _stranger) = setup();
    let passport_nullifier: Field = 0x4000500060007001;
    let invalid_tier: u8 = 4;
    let attestation = compute_issuer_attestation_digest(
        HUMAN_PASSPORT_ISSUER_ID,
        controller,
        passport_nullifier,
        invalid_tier,
        1,
        0,
    );

    env.call_private(
        controller,
        AexAgentIdentity::at(contract_addr).register_agent_with_tier_and_slot(
            STAGING_PRIVACY_GUARD_AGENT_ID_HASH,
            STAGING_PRIVACY_GUARD_SHA256_HI,
            STAGING_PRIVACY_GUARD_SHA256_LO,
            0x1234,
            REG_APP_SCOPE,
            invalid_tier,
            0,
            1,
            HUMAN_PASSPORT_ISSUER_ID,
            0,
            passport_nullifier,
            attestation,
            0,
            7101,
        ),
    );
}

#[test(should_fail)]
unconstrained fn test_v02_expired_attestation_rejected() {
    let (mut env, contract_addr, controller, _stranger) = setup();
    let passport_nullifier: Field = 0x4000500060007002;

    // Register a baseline Sandbox agent first so we observe an already-mined block number.
    env.call_private(
        controller,
        AexAgentIdentity::at(contract_addr).register_agent_private(
            STAGING_PRIVACY_GUARD_AGENT_ID_HASH,
            STAGING_PRIVACY_GUARD_SHA256_HI,
            STAGING_PRIVACY_GUARD_SHA256_LO,
            0x1234,
            false,
            0,
            0,
            0,
            7201,
        ),
    );
    let baseline: PublicAgentRecord = env.view_public(
        AexAgentIdentity::at(contract_addr).get_agent_record(STAGING_PRIVACY_GUARD_AGENT_ID_HASH),
    );
    let past_expiry_block: u32 = baseline.registered_block;

    let attestation = compute_issuer_attestation_digest(
        HUMAN_PASSPORT_ISSUER_ID,
        controller,
        passport_nullifier,
        TRUST_TIER_UNIQUE_HUMAN,
        2,
        past_expiry_block,
    );

    // Public `_publish_registration` MUST reject already-expired `attestation_expiry_block`.
    env.call_private(
        controller,
        AexAgentIdentity::at(contract_addr).register_agent_with_tier_and_slot(
            AGENT_TWO_ID_HASH,
            STAGING_PRIVACY_GUARD_SHA256_HI,
            STAGING_PRIVACY_GUARD_SHA256_LO,
            0x5678,
            REG_APP_SCOPE,
            TRUST_TIER_UNIQUE_HUMAN,
            0,
            2,
            HUMAN_PASSPORT_ISSUER_ID,
            past_expiry_block,
            passport_nullifier,
            attestation,
            0,
            7202,
        ),
    );
}

#[test(should_fail)]
unconstrained fn test_v02_sandbox_tier_cannot_prove_unique_human_action() {
    let (mut env, contract_addr, controller, _stranger) = setup();

    // Register T0 Sandbox agent without passport_nullifier.
    env.call_private(
        controller,
        AexAgentIdentity::at(contract_addr).register_agent_with_tier_and_slot(
            STAGING_PRIVACY_GUARD_AGENT_ID_HASH,
            STAGING_PRIVACY_GUARD_SHA256_HI,
            STAGING_PRIVACY_GUARD_SHA256_LO,
            0x1234,
            REG_APP_SCOPE,
            TRUST_TIER_SANDBOX,
            0,
            1,
            0,
            0,
            0,
            0,
            0,
            7301,
        ),
    );

    // T0 Sandbox MUST NOT be allowed to prove a 1:1 unique human action.
    let _blocked: Field = env.call_private(
        controller,
        AexAgentIdentity::at(contract_addr).prove_unique_human_action_private(
            STAGING_PRIVACY_GUARD_AGENT_ID_HASH,
            GRANT_APP_SCOPE,
        ),
    );
}

#[test(should_fail)]
unconstrained fn test_v02_invalid_issuer_attestation_rejected() {
    let (mut env, contract_addr, controller, _stranger) = setup();
    let passport_nullifier: Field = 0x4000500060007003;

    // Forged/tampered issuer attestation commitment for T1 MUST fail.
    env.call_private(
        controller,
        AexAgentIdentity::at(contract_addr).register_agent_with_tier_and_slot(
            STAGING_PRIVACY_GUARD_AGENT_ID_HASH,
            STAGING_PRIVACY_GUARD_SHA256_HI,
            STAGING_PRIVACY_GUARD_SHA256_LO,
            0x1234,
            REG_APP_SCOPE,
            TRUST_TIER_UNIQUE_HUMAN,
            0,
            2,
            HUMAN_PASSPORT_ISSUER_ID,
            0,
            passport_nullifier,
            0xdeadbeef,
            0,
            7401,
        ),
    );
}

// -----------------------------------------------------------------------------
// Aztec-8004 v0.3 unit & TXE tests: in-circuit secp256k1 ECDSA verification,
// authorized-issuer registry, tier caps, and Pythia Abuse Oracle quarantine
// -----------------------------------------------------------------------------

// Deterministic TXE light account #2 (`controller` from `setup_with_admin()`) & real secp256k1
// TEST_ONLY_VECTOR signatures verified identically in Node (`verifier/issuer-attestation.test.mjs`)
// and inside real Aztec v6.1.0 TXE.
global TEST_TXE_PASSPORT_NULLIFIER: Field = 0x5000600070008000;
global TEST_TXE_MAX_SLOTS: u32 = 3;
global TEST_TXE_EXPIRY_BLOCK: u32 = 100000;
global TEST_TXE_CONTROLLER_FIELD: Field =
    0x0582a49d2778586c7a8562a4a610c99cf3d9c3f32c63d9c637a3e85c7a988b3c;

// Valid T2 attestation signed by TEST_TRUSTED_ISSUER for TXE controller.
global TEST_TXE_VALID_T2_SIG: [u8; 64] = [
    0xb4, 0x66, 0xb7, 0x1e, 0x6c, 0xa1, 0x17, 0x3a, 0x96, 0x4d, 0x4a, 0xf6, 0x33, 0x60, 0xf4, 0xdd,
    0x08, 0x5e, 0xb7, 0xfb, 0x03, 0x0f, 0xd8, 0x82, 0x57, 0x78, 0x54, 0x9c, 0xf3, 0xbd, 0xb4, 0x0e,
    0x5d, 0x9c, 0x88, 0x4a, 0xca, 0xb8, 0x95, 0xba, 0x1b, 0x2d, 0x75, 0xbc, 0xf8, 0x8e, 0x9f, 0x23,
    0xb8, 0xcc, 0x2e, 0x66, 0x87, 0x4d, 0x80, 0x57, 0xb5, 0x2c, 0xa1, 0x54, 0xe5, 0x67, 0x3f, 0xa5,
];

// Self-signed T2 attestation signed by TEST_ATTACKER (passes private ECDSA, fails public registry).
global TEST_TXE_ATTACKER_T2_SIG: [u8; 64] = [
    0x1f, 0xed, 0xb6, 0xbc, 0xe5, 0xd0, 0x2a, 0x2a, 0xd4, 0x75, 0x70, 0x8b, 0x26, 0xbb, 0x7a, 0xe5,
    0xc1, 0xc2, 0x79, 0xd9, 0x33, 0xb1, 0xca, 0x3d, 0xc1, 0xa2, 0x9b, 0x27, 0xe6, 0xe3, 0xda, 0x54,
    0x12, 0x97, 0xf8, 0xe0, 0x35, 0x16, 0xec, 0x3f, 0x8f, 0xb7, 0x14, 0x3c, 0xb3, 0xef, 0x1e, 0x44,
    0x14, 0x08, 0x5c, 0x9e, 0x91, 0x5c, 0xc6, 0xd0, 0xcc, 0xac, 0x98, 0x50, 0xc7, 0x26, 0xd1, 0x0f,
];

// Escalated T3 attestation signed by TEST_TRUSTED_ISSUER (capped at T2 -> fails public tier check).
global TEST_TXE_ESCALATED_T3_SIG: [u8; 64] = [
    0x86, 0x8f, 0x8e, 0xee, 0xd5, 0x14, 0x90, 0x2a, 0x8b, 0x67, 0xf3, 0xb6, 0x7c, 0x9b, 0x07, 0x38,
    0x6a, 0xdc, 0xb6, 0x34, 0xfc, 0x67, 0x87, 0x17, 0xed, 0x59, 0xd8, 0xcf, 0x55, 0xf5, 0xc1, 0xd8,
    0x6d, 0x08, 0x34, 0x90, 0xa0, 0x9a, 0xce, 0x2a, 0x43, 0xbf, 0x1b, 0xa8, 0x52, 0x82, 0x75, 0x56,
    0x24, 0xd5, 0xbc, 0x98, 0xda, 0xd1, 0xff, 0xab, 0x57, 0xe3, 0xda, 0xfc, 0xab, 0xd3, 0x5b, 0x89,
];

#[test]
fn test_v03_issuer_key_record_pack_unpack_roundtrip() {
    let empty = IssuerKeyRecord::empty();
    assert_eq(empty.pack(), [0, 0, 0]);
    assert_eq(IssuerKeyRecord::unpack([0, 0, 0]), empty);
    assert(!empty.has_nonzero_pubkey());
    assert(!empty.is_active_and_unquarantined());

    let record = IssuerKeyRecord {
        pub_key_x: TEST_TRUSTED_ISSUER_PUB_X,
        pub_key_y: TEST_TRUSTED_ISSUER_PUB_Y,
        active: true,
        max_grantable_tier: TRUST_TIER_COMPLIANCE_STEALTH,
        pythia_risk_weight_bps: MAX_PYTHIA_RISK_WEIGHT_BPS,
    };
    let packed = record.pack();
    let unpacked = IssuerKeyRecord::unpack(packed);
    assert_eq(unpacked, record);
    assert(unpacked.has_nonzero_pubkey());
    assert(unpacked.is_active_and_unquarantined());

    // Arbitrary / non-canonical Field values must never fail `unpack`.
    let _ = IssuerKeyRecord::unpack([-1, -1, -1]);

    // Distinct public keys must produce distinct Poseidon2 key hashes.
    let trusted_hash =
        compute_issuer_pubkey_hash(TEST_TRUSTED_ISSUER_PUB_X, TEST_TRUSTED_ISSUER_PUB_Y);
    let attacker_hash = compute_issuer_pubkey_hash(TEST_ATTACKER_PUB_X, TEST_ATTACKER_PUB_Y);
    assert(trusted_hash != attacker_hash, "distinct issuer pubkeys must produce distinct hashes");
}

#[test]
fn test_v03_signed_attestation_message_hash_and_ecdsa_parity() {
    let controller = AztecAddress::from_field(0x1234);
    let msg_hash = compute_signed_attestation_message_hash(
        HUMAN_PASSPORT_ISSUER_ID,
        controller,
        0x9988776655443322,
        TRUST_TIER_COMPLIANCE_STEALTH,
        3,
        100000,
    );
    assert_eq(msg_hash, TEST_UNIT_MSG_HASH);

    // Valid secp256k1 signature generated by Node `verifier/issuer-attestation.mjs` MUST verify in Noir.
    assert(std::ecdsa_secp256k1::verify_signature(
        TEST_TRUSTED_ISSUER_PUB_X,
        TEST_TRUSTED_ISSUER_PUB_Y,
        TEST_UNIT_SIG,
        msg_hash,
    ));

    // Flipping 1 bit in signature MUST return false.
    let mut tampered_sig = TEST_UNIT_SIG;
    tampered_sig[0] = tampered_sig[0] ^ 1;
    assert(!std::ecdsa_secp256k1::verify_signature(
        TEST_TRUSTED_ISSUER_PUB_X,
        TEST_TRUSTED_ISSUER_PUB_Y,
        tampered_sig,
        msg_hash,
    ));

    // Wrong public key MUST return false.
    assert(!std::ecdsa_secp256k1::verify_signature(
        TEST_ATTACKER_PUB_X,
        TEST_ATTACKER_PUB_Y,
        TEST_UNIT_SIG,
        msg_hash,
    ));
}

#[test]
unconstrained fn test_v03_admin_issuer_registry_and_quarantine() {
    let (mut env, contract_addr, admin, _controller, _stranger) = setup_with_admin();

    assert_eq(env.view_public(AexAgentIdentity::at(contract_addr).get_admin()), admin);
    assert(!env.view_public(
        AexAgentIdentity::at(contract_addr).is_issuer_active(HUMAN_PASSPORT_ISSUER_ID),
    ));

    env.call_public(
        admin,
        AexAgentIdentity::at(contract_addr).set_authorized_issuer(
            HUMAN_PASSPORT_ISSUER_ID,
            TEST_TRUSTED_ISSUER_PUB_X,
            TEST_TRUSTED_ISSUER_PUB_Y,
            TRUST_TIER_COMPLIANCE_STEALTH,
            MAX_PYTHIA_RISK_WEIGHT_BPS,
            true,
        ),
    );

    let stored: IssuerKeyRecord = env.view_public(
        AexAgentIdentity::at(contract_addr).get_issuer(HUMAN_PASSPORT_ISSUER_ID),
    );
    assert_eq(stored.pub_key_x, TEST_TRUSTED_ISSUER_PUB_X);
    assert_eq(stored.pub_key_y, TEST_TRUSTED_ISSUER_PUB_Y);
    assert(stored.active);
    assert_eq(stored.max_grantable_tier, TRUST_TIER_COMPLIANCE_STEALTH);
    assert_eq(stored.pythia_risk_weight_bps, MAX_PYTHIA_RISK_WEIGHT_BPS);
    assert(env.view_public(
        AexAgentIdentity::at(contract_addr).is_issuer_active(HUMAN_PASSPORT_ISSUER_ID),
    ));

    // Pythia Abuse Oracle quarantine sets active = false, pythia_risk_weight_bps = 0.
    env.call_public(
        admin,
        AexAgentIdentity::at(contract_addr).quarantine_issuer(HUMAN_PASSPORT_ISSUER_ID),
    );
    let quarantined: IssuerKeyRecord = env.view_public(
        AexAgentIdentity::at(contract_addr).get_issuer(HUMAN_PASSPORT_ISSUER_ID),
    );
    assert(!quarantined.active);
    assert_eq(quarantined.pythia_risk_weight_bps, 0);
    assert_eq(quarantined.pub_key_x, TEST_TRUSTED_ISSUER_PUB_X);
    assert(!env.view_public(
        AexAgentIdentity::at(contract_addr).is_issuer_active(HUMAN_PASSPORT_ISSUER_ID),
    ));
}

#[test(should_fail_with = "only admin can manage authorized issuers")]
unconstrained fn test_v03_non_admin_cannot_set_issuer() {
    let (mut env, contract_addr, _admin, _controller, stranger) = setup_with_admin();
    env.call_public(
        stranger,
        AexAgentIdentity::at(contract_addr).set_authorized_issuer(
            HUMAN_PASSPORT_ISSUER_ID,
            TEST_ATTACKER_PUB_X,
            TEST_ATTACKER_PUB_Y,
            TRUST_TIER_INSTITUTIONAL_SOVEREIGN,
            MAX_PYTHIA_RISK_WEIGHT_BPS,
            true,
        ),
    );
}

#[test(should_fail_with = "only admin can quarantine issuer")]
unconstrained fn test_v03_non_admin_cannot_quarantine_issuer() {
    let (mut env, contract_addr, admin, _controller, stranger) = setup_with_admin();
    env.call_public(
        admin,
        AexAgentIdentity::at(contract_addr).set_authorized_issuer(
            HUMAN_PASSPORT_ISSUER_ID,
            TEST_TRUSTED_ISSUER_PUB_X,
            TEST_TRUSTED_ISSUER_PUB_Y,
            TRUST_TIER_COMPLIANCE_STEALTH,
            MAX_PYTHIA_RISK_WEIGHT_BPS,
            true,
        ),
    );
    env.call_public(
        stranger,
        AexAgentIdentity::at(contract_addr).quarantine_issuer(HUMAN_PASSPORT_ISSUER_ID),
    );
}

#[test]
unconstrained fn test_v03_signed_attestation_valid_end_to_end() {
    let (mut env, contract_addr, admin, controller, _stranger) = setup_with_admin();
    let controller_field = controller.to_field();
    assert(
        controller_field == TEST_TXE_CONTROLLER_FIELD,
        f"txe_controller={controller_field}",
    );

    env.call_public(
        admin,
        AexAgentIdentity::at(contract_addr).set_authorized_issuer(
            HUMAN_PASSPORT_ISSUER_ID,
            TEST_TRUSTED_ISSUER_PUB_X,
            TEST_TRUSTED_ISSUER_PUB_Y,
            TRUST_TIER_COMPLIANCE_STEALTH,
            MAX_PYTHIA_RISK_WEIGHT_BPS,
            true,
        ),
    );

    env.call_private(
        controller,
        AexAgentIdentity::at(contract_addr).register_agent_with_signed_attestation(
            STAGING_PRIVACY_GUARD_AGENT_ID_HASH,
            STAGING_PRIVACY_GUARD_SHA256_HI,
            STAGING_PRIVACY_GUARD_SHA256_LO,
            0x5555,
            REG_APP_SCOPE,
            HUMAN_PASSPORT_ISSUER_ID,
            TEST_TRUSTED_ISSUER_PUB_X,
            TEST_TRUSTED_ISSUER_PUB_Y,
            TEST_TXE_VALID_T2_SIG,
            TEST_TXE_PASSPORT_NULLIFIER,
            TRUST_TIER_COMPLIANCE_STEALTH,
            TEST_TXE_MAX_SLOTS,
            0,
            TEST_TXE_EXPIRY_BLOCK,
            0x9999,
            8001,
        ),
    );

    let record: PublicAgentRecord = env.view_public(
        AexAgentIdentity::at(contract_addr).get_agent_record(STAGING_PRIVACY_GUARD_AGENT_ID_HASH),
    );
    assert(record.humanity_verified);
    assert_eq(record.trust_tier, TRUST_TIER_COMPLIANCE_STEALTH);
    assert_eq(record.attestation_expiry_block, TEST_TXE_EXPIRY_BLOCK);
    assert_eq(record.metadata_sha256_hi, STAGING_PRIVACY_GUARD_SHA256_HI);
    assert_eq(record.metadata_sha256_lo, STAGING_PRIVACY_GUARD_SHA256_LO);
    assert(env.view_public(
        AexAgentIdentity::at(contract_addr).is_active(STAGING_PRIVACY_GUARD_AGENT_ID_HASH),
    ));

    // Confirm encrypted ControllerNote works seamlessly with v0.2 1:1 unique action proof.
    let emitted: Field = env.call_private(
        controller,
        AexAgentIdentity::at(contract_addr).prove_unique_human_action_private(
            STAGING_PRIVACY_GUARD_AGENT_ID_HASH,
            GRANT_APP_SCOPE,
        ),
    );
    assert_eq(emitted, compute_unique_scope_nullifier(GRANT_APP_SCOPE, TEST_TXE_PASSPORT_NULLIFIER));
}

#[test(should_fail_with = "invalid secp256k1 issuer signature")]
unconstrained fn test_v03_signed_attestation_tampered_sig_rejected() {
    let (mut env, contract_addr, admin, controller, _stranger) = setup_with_admin();
    env.call_public(
        admin,
        AexAgentIdentity::at(contract_addr).set_authorized_issuer(
            HUMAN_PASSPORT_ISSUER_ID,
            TEST_TRUSTED_ISSUER_PUB_X,
            TEST_TRUSTED_ISSUER_PUB_Y,
            TRUST_TIER_COMPLIANCE_STEALTH,
            MAX_PYTHIA_RISK_WEIGHT_BPS,
            true,
        ),
    );

    let mut tampered_sig = TEST_TXE_VALID_T2_SIG;
    tampered_sig[0] = tampered_sig[0] ^ 1;

    env.call_private(
        controller,
        AexAgentIdentity::at(contract_addr).register_agent_with_signed_attestation(
            STAGING_PRIVACY_GUARD_AGENT_ID_HASH,
            STAGING_PRIVACY_GUARD_SHA256_HI,
            STAGING_PRIVACY_GUARD_SHA256_LO,
            0x5555,
            REG_APP_SCOPE,
            HUMAN_PASSPORT_ISSUER_ID,
            TEST_TRUSTED_ISSUER_PUB_X,
            TEST_TRUSTED_ISSUER_PUB_Y,
            tampered_sig,
            TEST_TXE_PASSPORT_NULLIFIER,
            TRUST_TIER_COMPLIANCE_STEALTH,
            TEST_TXE_MAX_SLOTS,
            0,
            TEST_TXE_EXPIRY_BLOCK,
            0x9999,
            8002,
        ),
    );
}

#[test(should_fail_with = "unauthorized issuer public key")]
unconstrained fn test_v03_signed_attestation_unauthorized_pubkey_rejected() {
    let (mut env, contract_addr, admin, controller, _stranger) = setup_with_admin();
    env.call_public(
        admin,
        AexAgentIdentity::at(contract_addr).set_authorized_issuer(
            HUMAN_PASSPORT_ISSUER_ID,
            TEST_TRUSTED_ISSUER_PUB_X,
            TEST_TRUSTED_ISSUER_PUB_Y,
            TRUST_TIER_COMPLIANCE_STEALTH,
            MAX_PYTHIA_RISK_WEIGHT_BPS,
            true,
        ),
    );

    // Self-signed attacker key passes private ECDSA verify, then fails closed on public issuer check!
    env.call_private(
        controller,
        AexAgentIdentity::at(contract_addr).register_agent_with_signed_attestation(
            STAGING_PRIVACY_GUARD_AGENT_ID_HASH,
            STAGING_PRIVACY_GUARD_SHA256_HI,
            STAGING_PRIVACY_GUARD_SHA256_LO,
            0x5555,
            REG_APP_SCOPE,
            HUMAN_PASSPORT_ISSUER_ID,
            TEST_ATTACKER_PUB_X,
            TEST_ATTACKER_PUB_Y,
            TEST_TXE_ATTACKER_T2_SIG,
            TEST_TXE_PASSPORT_NULLIFIER,
            TRUST_TIER_COMPLIANCE_STEALTH,
            TEST_TXE_MAX_SLOTS,
            0,
            TEST_TXE_EXPIRY_BLOCK,
            0x9999,
            8003,
        ),
    );
}

#[test(should_fail_with = "trust_tier exceeds issuer max_grantable_tier")]
unconstrained fn test_v03_signed_attestation_tier_escalation_rejected() {
    let (mut env, contract_addr, admin, controller, _stranger) = setup_with_admin();
    env.call_public(
        admin,
        AexAgentIdentity::at(contract_addr).set_authorized_issuer(
            HUMAN_PASSPORT_ISSUER_ID,
            TEST_TRUSTED_ISSUER_PUB_X,
            TEST_TRUSTED_ISSUER_PUB_Y,
            TRUST_TIER_COMPLIANCE_STEALTH, // capped at T2
            MAX_PYTHIA_RISK_WEIGHT_BPS,
            true,
        ),
    );

    // Issuer capped at T2 attempts to grant T3 -> fails closed on public tier-ceiling check!
    env.call_private(
        controller,
        AexAgentIdentity::at(contract_addr).register_agent_with_signed_attestation(
            STAGING_PRIVACY_GUARD_AGENT_ID_HASH,
            STAGING_PRIVACY_GUARD_SHA256_HI,
            STAGING_PRIVACY_GUARD_SHA256_LO,
            0x5555,
            REG_APP_SCOPE,
            HUMAN_PASSPORT_ISSUER_ID,
            TEST_TRUSTED_ISSUER_PUB_X,
            TEST_TRUSTED_ISSUER_PUB_Y,
            TEST_TXE_ESCALATED_T3_SIG,
            TEST_TXE_PASSPORT_NULLIFIER,
            TRUST_TIER_INSTITUTIONAL_SOVEREIGN,
            TEST_TXE_MAX_SLOTS,
            0,
            TEST_TXE_EXPIRY_BLOCK,
            0x9999,
            8004,
        ),
    );
}

#[test(should_fail_with = "issuer quarantined by Pythia Abuse Oracle")]
unconstrained fn test_v03_signed_attestation_pythia_quarantine_rejected() {
    let (mut env, contract_addr, admin, controller, _stranger) = setup_with_admin();
    env.call_public(
        admin,
        AexAgentIdentity::at(contract_addr).set_authorized_issuer(
            HUMAN_PASSPORT_ISSUER_ID,
            TEST_TRUSTED_ISSUER_PUB_X,
            TEST_TRUSTED_ISSUER_PUB_Y,
            TRUST_TIER_COMPLIANCE_STEALTH,
            MAX_PYTHIA_RISK_WEIGHT_BPS,
            true,
        ),
    );

    // Live Pythia Abuse Oracle quarantine immediately revokes issuer weight & active flag.
    env.call_public(
        admin,
        AexAgentIdentity::at(contract_addr).quarantine_issuer(HUMAN_PASSPORT_ISSUER_ID),
    );

    // Previously valid signed attestation MUST fail closed after Pythia quarantine!
    env.call_private(
        controller,
        AexAgentIdentity::at(contract_addr).register_agent_with_signed_attestation(
            STAGING_PRIVACY_GUARD_AGENT_ID_HASH,
            STAGING_PRIVACY_GUARD_SHA256_HI,
            STAGING_PRIVACY_GUARD_SHA256_LO,
            0x5555,
            REG_APP_SCOPE,
            HUMAN_PASSPORT_ISSUER_ID,
            TEST_TRUSTED_ISSUER_PUB_X,
            TEST_TRUSTED_ISSUER_PUB_Y,
            TEST_TXE_VALID_T2_SIG,
            TEST_TXE_PASSPORT_NULLIFIER,
            TRUST_TIER_COMPLIANCE_STEALTH,
            TEST_TXE_MAX_SLOTS,
            0,
            TEST_TXE_EXPIRY_BLOCK,
            0x9999,
            8005,
        ),
    );
}
