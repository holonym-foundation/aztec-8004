// Unit & Aztec TestEnvironment tests for `AexAgentIdentity` (`Aztec-8004` v0.1).
//
// Run with Aztec v6 toolchain:
//   cd contracts/aex_agent_identity && aztec test
//   (or `nargo test` when configured with an Aztec-compatible Noir toolchain)

use crate::AexAgentIdentity;
use crate::controller_note::ControllerNote;
use crate::types::{
    PublicAgentRecord,
    assert_u128_digest_halves,
    compute_auditor_disclosure_commitment,
    compute_passport_binding,
    compute_registration_nullifier,
    compute_revocation_nullifier,
    sha256_bytes_to_field,
    sha256_bytes_to_hi_lo,
};
use aztec::{
    protocol::{
        address::AztecAddress,
        traits::FromField,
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

// -----------------------------------------------------------------------------
// Pure Noir unit tests (parity with `verifier/hash-bridge.mjs`)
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
    assert(rotated.randomness == 99);
}

// -----------------------------------------------------------------------------
// Aztec TestEnvironment contract integration tests
// -----------------------------------------------------------------------------

unconstrained fn setup() -> (TestEnvironment, AztecAddress, AztecAddress, AztecAddress) {
    let mut env = TestEnvironment::new();
    let controller = env.create_light_account();
    let stranger = env.create_light_account();
    let contract_addr = env.deploy("AexAgentIdentity").without_initializer();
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

    // 1. Register privately and verify public anchor.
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
