// Aztec-8004 v0.3 — `AexAgentIdentity` Confidential Know-Your-Agent (KYA) Registry
//
// Hybrid public + private Noir smart contract for Aztec v6 (`aztec-nr` v6.1.0):
//   - PUBLIC state:
//       * `admin` and `authorized_issuers` maintain the trusted Human Passport / Clean Hands /
//         TrustVC secp256k1 issuer registry, per-issuer `max_grantable_tier`, and live Pythia
//         Abuse Oracle risk weights (`pythia_risk_weight_bps`, `0` = quarantined).
//       * `agent_records` and `revoked` enable O(1) verification of canonical
//         `X-AEX-Metadata-SHA256`, TAP `capability_hash`, `humanity_verified`, `trust_tier`
//         (T0-T3), `attestation_expiry_block`, and instant revocation by any counterparty,
//         marketplace, or Cyber Port Authority.
//   - PRIVATE state: `controller_notes` bind the agent to its human controller's
//     `AztecAddress`, Human Passport uniqueness nullifier, optional auditor viewing-key hash,
//     `trust_tier`, and bounded `1:K` slot allowance (`slot_index`, `max_slots`) without ever
//     exposing the controller, passport nullifier, or slot index publicly.
//   - v0.2 SYBIL & SWARM CONTROLS:
//       * 1:K bounded unlinkable agent slots via `register_agent_with_tier_and_slot`
//       * 1:1 per-human unique action proofs across all agents via `prove_unique_human_action_private`
//       * Per-human swarm epoch rate-limiting via `prove_epoch_rate_limit_private`
//   - v0.3 IN-CIRCUIT ECDSA ISSUER VERIFICATION & PYTHIA QUARANTINE:
//       * `register_agent_with_signed_attestation` computes the canonical 137-byte SHA-256
//         attestation message hash and verifies a real secp256k1 ECDSA signature in-circuit via
//         `std::ecdsa_secp256k1::verify_signature`.
//       * Enqueued `_publish_signed_registration` fails closed unless `(issuer_id, pub_key_x,
//         pub_key_y)` matches `authorized_issuers`, `active == true`, `pythia_risk_weight_bps > 0`,
//         and `trust_tier <= max_grantable_tier`.
//
// Security boundary:
//   This contract governs identity anchoring, authorized-issuer verification, controller
//   authorization, revocation, Sybil/rate nullifiers, and scoped selective disclosure only.
//   It does NOT grant unsupervised execution or mainnet transaction-signing authority on AEX.

mod controller_note;
mod test;
mod types;

use aztec::macros::aztec;

#[aztec]
pub contract AexAgentIdentity {
    use crate::controller_note::ControllerNote;
    use crate::types::{
        IssuerKeyRecord,
        MAX_PYTHIA_RISK_WEIGHT_BPS,
        MAX_TRUST_TIER,
        PublicAgentRecord,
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
        is_nonzero_32_bytes,
    };
    use aztec::{
        macros::{
            functions::{external, initializer, only_self, view},
            storage::storage,
        },
        messages::delivery::MessageDelivery,
        protocol::{address::AztecAddress, traits::ToField},
        state_vars::{Map, Owned, PrivateMutable, PublicMutable},
    };

    #[storage]
    struct Storage<Context> {
        // PUBLIC: Registry admin authorized to register trusted issuers and trigger Pythia quarantine.
        admin: PublicMutable<AztecAddress, Context>,

        // PUBLIC: Authorized secp256k1 issuer registry & Pythia Abuse Oracle risk weights.
        authorized_issuers: Map<Field, PublicMutable<IssuerKeyRecord, Context>, Context>,

        // PUBLIC: Verifiable by any counterparty, TAP broker, or Cyber Port Authority.
        // Key: `agent_id_hash` = 248-bit Field prefix of sha256("aztec-8004:agent-id:v1:" || agent_id).
        agent_records: Map<Field, PublicMutable<PublicAgentRecord, Context>, Context>,
        revoked: Map<Field, PublicMutable<bool, Context>, Context>,

        // PRIVATE: Controller binding encrypted to the human controller's viewing key.
        // Never exposes `controller`, `passport_nullifier`, or `slot_index` to public L2 state.
        controller_notes: Map<Field, Owned<PrivateMutable<ControllerNote, Context>, Context>, Context>,
    }

    /// v0.3 public initializer setting the authorized-issuer registry administrator.
    #[external("public")]
    #[initializer]
    fn constructor(admin: AztecAddress) {
        assert(!admin.is_zero(), "admin must be non-zero");
        self.storage.admin.write(admin);
    }

    // -------------------------------------------------------------------------
    // v0.3 Admin-owned Authorized Issuer & Pythia Abuse Oracle Registry
    // -------------------------------------------------------------------------

    /// Registers or updates a trusted Human Passport / Clean Hands / TrustVC secp256k1 issuer
    /// with its tier ceiling (`max_grantable_tier`) and Pythia risk weight (`0..=10000` bps).
    #[external("public")]
    fn set_authorized_issuer(
        issuer_id: Field,
        pub_key_x: [u8; 32],
        pub_key_y: [u8; 32],
        max_grantable_tier: u8,
        pythia_risk_weight_bps: u16,
        active: bool,
    ) {
        assert(
            self.msg_sender() == self.storage.admin.read(),
            "only admin can manage authorized issuers",
        );
        assert(issuer_id != 0, "issuer_id must be non-zero");
        assert(
            is_nonzero_32_bytes(pub_key_x) & is_nonzero_32_bytes(pub_key_y),
            "issuer public key must be non-zero",
        );
        assert(max_grantable_tier <= MAX_TRUST_TIER, "max_grantable_tier must be in 0..=3");
        assert(
            pythia_risk_weight_bps <= MAX_PYTHIA_RISK_WEIGHT_BPS,
            "pythia_risk_weight_bps must be <= 10000",
        );

        let record = IssuerKeyRecord {
            pub_key_x,
            pub_key_y,
            active,
            max_grantable_tier,
            pythia_risk_weight_bps,
        };
        self.storage.authorized_issuers.at(issuer_id).write(record);
    }

    /// Pythia Abuse Oracle quarantine kill switch: sets `active = false` and
    /// `pythia_risk_weight_bps = 0` so all new registrations signed by `issuer_id` fail closed.
    #[external("public")]
    fn quarantine_issuer(issuer_id: Field) {
        assert(
            self.msg_sender() == self.storage.admin.read(),
            "only admin can quarantine issuer",
        );
        assert(issuer_id != 0, "issuer_id must be non-zero");

        let existing = self.storage.authorized_issuers.at(issuer_id).read();
        assert(existing.has_nonzero_pubkey(), "issuer not registered");

        let quarantined = IssuerKeyRecord {
            pub_key_x: existing.pub_key_x,
            pub_key_y: existing.pub_key_y,
            active: false,
            max_grantable_tier: existing.max_grantable_tier,
            pythia_risk_weight_bps: 0,
        };
        self.storage.authorized_issuers.at(issuer_id).write(quarantined);
    }

    /// v0.1 backward-compatible entrypoint: privately registers a new `Aztec-8004` agent identity
    /// and publishes its public metadata anchor (`metadata_sha256_hi`, `metadata_sha256_lo`,
    /// `capability_hash`).
    ///
    /// - Emits a deterministic registration nullifier `poseidon2([DOMAIN_REGISTER, agent_id_hash])`
    ///   so the same `agent_id_hash` cannot be claimed twice.
    /// - When `humanity_verified` is true, constrains a non-zero `passport_nullifier` bound via
    ///   `passport_commitment` and assigns `trust_tier = 1` (`Unique Human`); otherwise `0` (`Sandbox`).
    /// - Creates a private `ControllerNote` owned by `msg_sender` and enqueues public publication.
    #[external("private")]
    fn register_agent_private(
        agent_id_hash: Field,
        metadata_sha256_hi: Field,
        metadata_sha256_lo: Field,
        capability_hash: Field,
        humanity_verified: bool,
        passport_nullifier: Field,
        passport_commitment: Field,
        auditor_ovpk_hash: Field,
        note_randomness: Field,
    ) {
        assert(agent_id_hash != 0, "agent_id_hash must be non-zero");
        assert(note_randomness != 0, "note_randomness must be non-zero");
        assert_u128_digest_halves(metadata_sha256_hi, metadata_sha256_lo);

        let controller = self.msg_sender();

        if humanity_verified {
            assert(passport_nullifier != 0, "humanity_verified requires passport_nullifier");
            let expected_binding =
                compute_passport_binding(agent_id_hash, controller, passport_nullifier);
            assert(
                passport_commitment == expected_binding,
                "invalid Human Passport nullifier binding",
            );
        }

        // Prevent duplicate claiming of the same `agent_id_hash` across all accounts.
        let reg_nullifier = compute_registration_nullifier(agent_id_hash);
        self.context.push_nullifier_unsafe(reg_nullifier);

        let trust_tier = if humanity_verified {
            TRUST_TIER_UNIQUE_HUMAN
        } else {
            TRUST_TIER_SANDBOX
        };

        // Initialize the private ControllerNote encrypted to the human controller.
        let note = ControllerNote::new_v2(
            agent_id_hash,
            controller,
            passport_nullifier,
            auditor_ovpk_hash,
            trust_tier,
            0,
            1,
            note_randomness,
        );
        self.storage
            .controller_notes
            .at(agent_id_hash)
            .at(controller)
            .initialize(note)
            .deliver(MessageDelivery::onchain_constrained());

        // Enqueue public publication without revealing `controller` or `passport_nullifier`.
        self.enqueue_self._publish_registration(
            agent_id_hash,
            metadata_sha256_hi,
            metadata_sha256_lo,
            capability_hash,
            humanity_verified,
            trust_tier,
            0,
        );
    }

    /// v0.2 entrypoint: privately registers an agent with an explicit Trust Tier (`T0-T3`),
    /// optional attestation expiry block, and bounded `1:K` unlinkable slot enforcement.
    ///
    /// - Enforces `trust_tier <= 3`, `max_slots >= 1`, and `slot_index < max_slots`.
    /// - For `T1` (`Unique Human`), `T2` (`Compliance/Stealth`), and `T3` (`Institutional/Sovereign`),
    ///   requires non-zero `passport_nullifier`, non-zero `issuer_id`, and a matching
    ///   `issuer_attestation_commitment == compute_issuer_attestation_digest(...)`.
    /// - Emits BOTH `compute_registration_nullifier(agent_id_hash)` AND the bounded `1:K` slot
    ///   nullifier `compute_agent_slot_nullifier(app_scope, passport_nullifier, slot_index)`,
    ///   blocking a human from registering more than `max_slots` unlinkable agents or reusing a slot.
    /// - Stores `trust_tier`, `slot_index`, and `max_slots` privately in `ControllerNote` and
    ///   publishes only `trust_tier` and `attestation_expiry_block` publicly (never leaking
    ///   `controller`, `passport_nullifier`, or `slot_index`).
    #[external("private")]
    fn register_agent_with_tier_and_slot(
        agent_id_hash: Field,
        metadata_sha256_hi: Field,
        metadata_sha256_lo: Field,
        capability_hash: Field,
        app_scope: Field,
        trust_tier: u8,
        slot_index: u32,
        max_slots: u32,
        issuer_id: Field,
        attestation_expiry_block: u32,
        passport_nullifier: Field,
        issuer_attestation_commitment: Field,
        auditor_ovpk_hash: Field,
        note_randomness: Field,
    ) {
        assert(agent_id_hash != 0, "agent_id_hash must be non-zero");
        assert(app_scope != 0, "app_scope must be non-zero");
        assert(note_randomness != 0, "note_randomness must be non-zero");
        assert_u128_digest_halves(metadata_sha256_hi, metadata_sha256_lo);
        assert(trust_tier <= MAX_TRUST_TIER, "trust_tier must be in 0..=3");
        assert(max_slots >= 1, "max_slots must be at least 1");
        assert(slot_index < max_slots, "slot_index exceeds max_slots");

        let controller = self.msg_sender();
        let humanity_verified = trust_tier >= TRUST_TIER_UNIQUE_HUMAN;

        if humanity_verified {
            assert(passport_nullifier != 0, "trust_tier >= 1 requires passport_nullifier");
            assert(issuer_id != 0, "trust_tier >= 1 requires issuer_id");
            let expected_attestation = compute_issuer_attestation_digest(
                issuer_id,
                controller,
                passport_nullifier,
                trust_tier,
                max_slots,
                attestation_expiry_block,
            );
            assert(
                issuer_attestation_commitment == expected_attestation,
                "invalid issuer attestation commitment",
            );
        }

        // 1. Prevent duplicate claiming of the same `agent_id_hash` across all accounts.
        let reg_nullifier = compute_registration_nullifier(agent_id_hash);
        self.context.push_nullifier_unsafe(reg_nullifier);

        // 2. Enforce bounded 1:K unlinkable agent slots per human (or per Sandbox controller if T0 without passport).
        let slot_owner_key = if passport_nullifier != 0 {
            passport_nullifier
        } else {
            controller.to_field()
        };
        let slot_nullifier = compute_agent_slot_nullifier(app_scope, slot_owner_key, slot_index);
        self.context.push_nullifier_unsafe(slot_nullifier);

        // 3. Initialize private ControllerNote with tier and private slot bounds.
        let note = ControllerNote::new_v2(
            agent_id_hash,
            controller,
            passport_nullifier,
            auditor_ovpk_hash,
            trust_tier,
            slot_index,
            max_slots,
            note_randomness,
        );
        self.storage
            .controller_notes
            .at(agent_id_hash)
            .at(controller)
            .initialize(note)
            .deliver(MessageDelivery::onchain_constrained());

        // 4. Publish public accountability anchor & enforce expiry block publicly (no private leaks).
        self.enqueue_self._publish_registration(
            agent_id_hash,
            metadata_sha256_hi,
            metadata_sha256_lo,
            capability_hash,
            humanity_verified,
            trust_tier,
            attestation_expiry_block,
        );
    }

    /// v0.3 entrypoint: privately registers a verified (`T1-T3`) agent using a real in-circuit
    /// secp256k1 ECDSA issuer signature (`std::ecdsa_secp256k1::verify_signature`), verified
    /// against the public `authorized_issuers` registry and Pythia Abuse Oracle quarantine gate.
    ///
    /// - Computes the canonical 137-byte SHA-256 attestation message hash over
    ///   `(DOMAIN_SIGNED_ATTESTATION, issuer_id, controller, passport_nullifier, trust_tier,
    ///     max_slots, attestation_expiry_block)`.
    /// - Verifies `std::ecdsa_secp256k1::verify_signature(issuer_pub_key_x, issuer_pub_key_y,
    ///   issuer_signature, attestation_msg_hash)` inside the Noir private circuit and fails closed
    ///   unless `valid == true`.
    /// - Emits the exact same `registration_nullifier` and bounded `1:K` `slot_nullifier`, creates
    ///   the encrypted `ControllerNote`, and enqueues `_publish_signed_registration` which verifies
    ///   on public state that `(issuer_id, pub_key_x, pub_key_y)` matches `authorized_issuers`,
    ///   `active == true`, `pythia_risk_weight_bps > 0`, and `trust_tier <= max_grantable_tier`.
    #[external("private")]
    fn register_agent_with_signed_attestation(
        agent_id_hash: Field,
        metadata_sha256_hi: Field,
        metadata_sha256_lo: Field,
        capability_hash: Field,
        app_scope: Field,
        issuer_id: Field,
        issuer_pub_key_x: [u8; 32],
        issuer_pub_key_y: [u8; 32],
        issuer_signature: [u8; 64],
        passport_nullifier: Field,
        trust_tier: u8,
        max_slots: u32,
        slot_index: u32,
        attestation_expiry_block: u32,
        auditor_ovpk_hash: Field,
        note_randomness: Field,
    ) {
        assert(agent_id_hash != 0, "agent_id_hash must be non-zero");
        assert(app_scope != 0, "app_scope must be non-zero");
        assert(issuer_id != 0, "issuer_id must be non-zero");
        assert(passport_nullifier != 0, "signed attestation requires passport_nullifier");
        assert(note_randomness != 0, "note_randomness must be non-zero");
        assert_u128_digest_halves(metadata_sha256_hi, metadata_sha256_lo);
        assert(
            trust_tier >= TRUST_TIER_UNIQUE_HUMAN,
            "signed attestation requires trust_tier >= 1",
        );
        assert(trust_tier <= MAX_TRUST_TIER, "trust_tier must be in 0..=3");
        assert(max_slots >= 1, "max_slots must be at least 1");
        assert(slot_index < max_slots, "slot_index exceeds max_slots");
        assert(
            is_nonzero_32_bytes(issuer_pub_key_x) & is_nonzero_32_bytes(issuer_pub_key_y),
            "issuer public key must be non-zero",
        );

        let controller = self.msg_sender();

        // 1. Compute canonical 32-byte SHA-256 attestation message hash & verify secp256k1 ECDSA in-circuit.
        let attestation_msg_hash = compute_signed_attestation_message_hash(
            issuer_id,
            controller,
            passport_nullifier,
            trust_tier,
            max_slots,
            attestation_expiry_block,
        );
        let valid = std::ecdsa_secp256k1::verify_signature(
            issuer_pub_key_x,
            issuer_pub_key_y,
            issuer_signature,
            attestation_msg_hash,
        );
        assert(valid, "invalid secp256k1 issuer signature");

        // 2. Prevent duplicate claiming of the same `agent_id_hash` across all accounts.
        let reg_nullifier = compute_registration_nullifier(agent_id_hash);
        self.context.push_nullifier_unsafe(reg_nullifier);

        // 3. Enforce bounded 1:K unlinkable agent slots per human.
        let slot_nullifier =
            compute_agent_slot_nullifier(app_scope, passport_nullifier, slot_index);
        self.context.push_nullifier_unsafe(slot_nullifier);

        // 4. Initialize private ControllerNote encrypted to the human controller.
        let note = ControllerNote::new_v2(
            agent_id_hash,
            controller,
            passport_nullifier,
            auditor_ovpk_hash,
            trust_tier,
            slot_index,
            max_slots,
            note_randomness,
        );
        self.storage
            .controller_notes
            .at(agent_id_hash)
            .at(controller)
            .initialize(note)
            .deliver(MessageDelivery::onchain_constrained());

        // 5. Enqueue public authorized-issuer + Pythia quarantine check and record publication.
        let issuer_pub_key_hash = compute_issuer_pubkey_hash(issuer_pub_key_x, issuer_pub_key_y);
        self.enqueue_self._publish_signed_registration(
            agent_id_hash,
            metadata_sha256_hi,
            metadata_sha256_lo,
            capability_hash,
            trust_tier,
            attestation_expiry_block,
            issuer_id,
            issuer_pub_key_hash,
        );
    }

    /// v0.2 1:1 cross-agent unique human proof: reads the caller's private `ControllerNote`,
    /// verifies `trust_tier >= 1`, and emits `compute_unique_scope_nullifier(app_scope, passport_nullifier)`.
    ///
    /// Guarantees at most ONE claim per unique human per `app_scope`, even if that human controls
    /// `K` unlinkable agents across distinct Aztec accounts, without touching public state.
    #[external("private")]
    fn prove_unique_human_action_private(agent_id_hash: Field, app_scope: Field) -> pub Field {
        assert(agent_id_hash != 0, "agent_id_hash must be non-zero");
        assert(app_scope != 0, "app_scope must be non-zero");

        let caller = self.msg_sender();
        let note_message = self.storage.controller_notes.at(agent_id_hash).at(caller).get_note();
        let note = note_message.get_note();
        note_message.deliver(MessageDelivery::onchain_constrained());

        assert(note.agent_id_hash == agent_id_hash, "agent_id_hash mismatch");
        assert(note.controller == caller, "only human controller can prove unique action");
        assert(
            note.trust_tier >= TRUST_TIER_UNIQUE_HUMAN,
            "unique human action requires trust_tier >= 1",
        );
        assert(note.passport_nullifier != 0, "missing passport_nullifier");

        let unique_nullifier = compute_unique_scope_nullifier(app_scope, note.passport_nullifier);
        self.context.push_nullifier_unsafe(unique_nullifier);
        unique_nullifier
    }

    /// v0.2 swarm epoch rate-limiting proof: reads the caller's private `ControllerNote`,
    /// verifies `trust_tier >= 1`, constrains `max_per_epoch >= 1` and `counter < max_per_epoch`,
    /// and emits `compute_epoch_rate_limit_nullifier(app_scope, epoch_id, passport_nullifier, counter)`.
    ///
    /// Enforces a hard per-human ceiling of `max_per_epoch` actions across ALL agents owned by
    /// that human within `epoch_id`, resetting cleanly when advancing to `epoch_id + 1`.
    #[external("private")]
    fn prove_epoch_rate_limit_private(
        agent_id_hash: Field,
        app_scope: Field,
        epoch_id: Field,
        counter: u32,
        max_per_epoch: u32,
    ) -> pub Field {
        assert(agent_id_hash != 0, "agent_id_hash must be non-zero");
        assert(app_scope != 0, "app_scope must be non-zero");
        assert(max_per_epoch >= 1, "max_per_epoch must be at least 1");
        assert(counter < max_per_epoch, "counter exceeds max_per_epoch");

        let caller = self.msg_sender();
        let note_message = self.storage.controller_notes.at(agent_id_hash).at(caller).get_note();
        let note = note_message.get_note();
        note_message.deliver(MessageDelivery::onchain_constrained());

        assert(note.agent_id_hash == agent_id_hash, "agent_id_hash mismatch");
        assert(note.controller == caller, "only human controller can prove rate limit");
        assert(
            note.trust_tier >= TRUST_TIER_UNIQUE_HUMAN,
            "epoch rate limit requires trust_tier >= 1",
        );
        assert(note.passport_nullifier != 0, "missing passport_nullifier");

        let rate_limit_nullifier = compute_epoch_rate_limit_nullifier(
            app_scope,
            epoch_id,
            note.passport_nullifier,
            counter,
        );
        self.context.push_nullifier_unsafe(rate_limit_nullifier);
        rate_limit_nullifier
    }

    /// Privately updates the canonical `X-AEX-Metadata-SHA256` halves and `capability_hash`
    /// for an active agent. Proves possession of `ControllerNote` (nullifying the previous note
    /// and emitting a re-blinded replacement) without revealing the controller publicly.
    #[external("private")]
    fn update_metadata_private(
        agent_id_hash: Field,
        new_metadata_sha256_hi: Field,
        new_metadata_sha256_lo: Field,
        new_capability_hash: Field,
        new_randomness: Field,
    ) {
        assert(agent_id_hash != 0, "agent_id_hash must be non-zero");
        assert(new_randomness != 0, "new_randomness must be non-zero");
        assert_u128_digest_halves(new_metadata_sha256_hi, new_metadata_sha256_lo);

        let caller = self.msg_sender();

        // Proves controller ownership and rotates note randomness privately.
        self.storage
            .controller_notes
            .at(agent_id_hash)
            .at(caller)
            .replace(|old_note| {
                assert(old_note.agent_id_hash == agent_id_hash, "agent_id_hash mismatch");
                assert(old_note.controller == caller, "only human controller can update metadata");
                old_note.with_new_randomness(new_randomness)
            })
            .deliver(MessageDelivery::onchain_constrained());

        // Public handler enforces `!revoked[agent_id_hash]` before writing new anchor.
        self.enqueue_self._publish_metadata_update(
            agent_id_hash,
            new_metadata_sha256_hi,
            new_metadata_sha256_lo,
            new_capability_hash,
        );
    }

    /// Instant, irreversible public kill switch triggered privately by the human controller.
    ///
    /// Proves ownership of `ControllerNote`, emits a deterministic revocation nullifier, and
    /// enqueues `revoked[agent_id_hash] = true` so every counterparty, TAP broker, and
    /// Cyber Port Authority immediately refuses further actions for this agent.
    #[external("private")]
    fn revoke_agent_private(agent_id_hash: Field, new_randomness: Field) {
        assert(agent_id_hash != 0, "agent_id_hash must be non-zero");
        assert(new_randomness != 0, "new_randomness must be non-zero");

        let caller = self.msg_sender();

        self.storage
            .controller_notes
            .at(agent_id_hash)
            .at(caller)
            .replace(|old_note| {
                assert(old_note.agent_id_hash == agent_id_hash, "agent_id_hash mismatch");
                assert(old_note.controller == caller, "only human controller can revoke agent");
                old_note.with_new_randomness(new_randomness)
            })
            .deliver(MessageDelivery::onchain_constrained());

        let revoke_nullifier = compute_revocation_nullifier(agent_id_hash, caller);
        self.context.push_nullifier_unsafe(revoke_nullifier);

        self.enqueue_self._set_revoked(agent_id_hash);
    }

    /// Generates a scoped, non-transferable selective-disclosure commitment for a specific
    /// auditor or B2G dispute reviewer without touching public chain state.
    ///
    /// The controller proves possession of `ControllerNote` in zero knowledge and returns
    /// `poseidon2([DOMAIN_AUDITOR_DISCLOSURE, agent_id_hash, controller, passport_nullifier,
    ///             auditor_ovpk_hash, auditor_nonce])`.
    /// No global backdoor key exists; each disclosure is strictly bound to `auditor_nonce`.
    #[external("private")]
    fn prove_controller_for_auditor(agent_id_hash: Field, auditor_nonce: Field) -> pub Field {
        assert(agent_id_hash != 0, "agent_id_hash must be non-zero");
        assert(auditor_nonce != 0, "auditor_nonce must be non-zero");

        let caller = self.msg_sender();
        let note_message = self.storage.controller_notes.at(agent_id_hash).at(caller).get_note();
        let note = note_message.get_note();
        note_message.deliver(MessageDelivery::onchain_constrained());

        assert(note.agent_id_hash == agent_id_hash, "agent_id_hash mismatch");
        assert(note.controller == caller, "only human controller can prove disclosure");

        compute_auditor_disclosure_commitment(
            note.agent_id_hash,
            note.controller,
            note.passport_nullifier,
            note.auditor_ovpk_hash,
            auditor_nonce,
        )
    }

    // -------------------------------------------------------------------------
    // Internal public state-transition handlers (enqueued exclusively by self)
    // -------------------------------------------------------------------------

    #[external("public")]
    #[only_self]
    fn _publish_registration(
        agent_id_hash: Field,
        metadata_sha256_hi: Field,
        metadata_sha256_lo: Field,
        capability_hash: Field,
        humanity_verified: bool,
        trust_tier: u8,
        attestation_expiry_block: u32,
    ) {
        let existing = self.storage.agent_records.at(agent_id_hash).read();
        assert(!existing.is_registered(), "agent already registered");

        let current_block = self.context.block_number();
        if attestation_expiry_block != 0 {
            assert(
                attestation_expiry_block > current_block,
                "attestation_expiry_block already expired",
            );
        }

        let record = PublicAgentRecord {
            metadata_sha256_hi,
            metadata_sha256_lo,
            capability_hash,
            humanity_verified,
            trust_tier,
            attestation_expiry_block,
            registered_block: current_block,
            updated_block: current_block,
        };
        self.storage.agent_records.at(agent_id_hash).write(record);
        self.storage.revoked.at(agent_id_hash).write(false);
    }

    #[external("public")]
    #[only_self]
    fn _publish_signed_registration(
        agent_id_hash: Field,
        metadata_sha256_hi: Field,
        metadata_sha256_lo: Field,
        capability_hash: Field,
        trust_tier: u8,
        attestation_expiry_block: u32,
        issuer_id: Field,
        issuer_pub_key_hash: Field,
    ) {
        let issuer = self.storage.authorized_issuers.at(issuer_id).read();
        assert(issuer.has_nonzero_pubkey(), "issuer not registered");
        assert(issuer.pythia_risk_weight_bps > 0, "issuer quarantined by Pythia Abuse Oracle");
        assert(issuer.active, "issuer is not active");
        assert(
            trust_tier <= issuer.max_grantable_tier,
            "trust_tier exceeds issuer max_grantable_tier",
        );

        let expected_pub_key_hash =
            compute_issuer_pubkey_hash(issuer.pub_key_x, issuer.pub_key_y);
        assert(issuer_pub_key_hash == expected_pub_key_hash, "unauthorized issuer public key");

        let existing = self.storage.agent_records.at(agent_id_hash).read();
        assert(!existing.is_registered(), "agent already registered");

        let current_block = self.context.block_number();
        if attestation_expiry_block != 0 {
            assert(
                attestation_expiry_block > current_block,
                "attestation_expiry_block already expired",
            );
        }

        let record = PublicAgentRecord {
            metadata_sha256_hi,
            metadata_sha256_lo,
            capability_hash,
            humanity_verified: true,
            trust_tier,
            attestation_expiry_block,
            registered_block: current_block,
            updated_block: current_block,
        };
        self.storage.agent_records.at(agent_id_hash).write(record);
        self.storage.revoked.at(agent_id_hash).write(false);
    }

    #[external("public")]
    #[only_self]
    fn _publish_metadata_update(
        agent_id_hash: Field,
        new_metadata_sha256_hi: Field,
        new_metadata_sha256_lo: Field,
        new_capability_hash: Field,
    ) {
        let existing = self.storage.agent_records.at(agent_id_hash).read();
        assert(existing.is_registered(), "agent not registered");
        assert(!self.storage.revoked.at(agent_id_hash).read(), "cannot update revoked agent");

        let updated = PublicAgentRecord {
            metadata_sha256_hi: new_metadata_sha256_hi,
            metadata_sha256_lo: new_metadata_sha256_lo,
            capability_hash: new_capability_hash,
            humanity_verified: existing.humanity_verified,
            trust_tier: existing.trust_tier,
            attestation_expiry_block: existing.attestation_expiry_block,
            registered_block: existing.registered_block,
            updated_block: self.context.block_number(),
        };
        self.storage.agent_records.at(agent_id_hash).write(updated);
    }

    #[external("public")]
    #[only_self]
    fn _set_revoked(agent_id_hash: Field) {
        let existing = self.storage.agent_records.at(agent_id_hash).read();
        assert(existing.is_registered(), "agent not registered");
        assert(!self.storage.revoked.at(agent_id_hash).read(), "agent already revoked");

        self.storage.revoked.at(agent_id_hash).write(true);
        let updated = PublicAgentRecord {
            metadata_sha256_hi: existing.metadata_sha256_hi,
            metadata_sha256_lo: existing.metadata_sha256_lo,
            capability_hash: existing.capability_hash,
            humanity_verified: existing.humanity_verified,
            trust_tier: existing.trust_tier,
            attestation_expiry_block: existing.attestation_expiry_block,
            registered_block: existing.registered_block,
            updated_block: self.context.block_number(),
        };
        self.storage.agent_records.at(agent_id_hash).write(updated);
    }

    // -------------------------------------------------------------------------
    // Public view helpers (O(1) verification for counterparties & regulators)
    // -------------------------------------------------------------------------

    /// Returns the authorized-issuer registry administrator address.
    #[external("public")]
    #[view]
    fn get_admin() -> AztecAddress {
        self.storage.admin.read()
    }

    /// Returns the public `IssuerKeyRecord` for `issuer_id` (empty if unregistered).
    #[external("public")]
    #[view]
    fn get_issuer(issuer_id: Field) -> IssuerKeyRecord {
        self.storage.authorized_issuers.at(issuer_id).read()
    }

    /// Returns true iff `issuer_id` is registered, active, and NOT quarantined by Pythia
    /// (`pythia_risk_weight_bps > 0`).
    #[external("public")]
    #[view]
    fn is_issuer_active(issuer_id: Field) -> bool {
        let issuer = self.storage.authorized_issuers.at(issuer_id).read();
        issuer.has_nonzero_pubkey() & issuer.is_active_and_unquarantined()
    }

    /// Returns the public `PublicAgentRecord` for `agent_id_hash` (empty if unregistered).
    #[external("public")]
    #[view]
    fn get_agent_record(agent_id_hash: Field) -> PublicAgentRecord {
        self.storage.agent_records.at(agent_id_hash).read()
    }

    /// Returns the public v0.2 trust tier (0 = Sandbox, 1 = Unique Human,
    /// 2 = Compliance/Stealth, 3 = Institutional/Sovereign). Returns 0 if unregistered.
    #[external("public")]
    #[view]
    fn get_trust_tier(agent_id_hash: Field) -> u8 {
        self.storage.agent_records.at(agent_id_hash).read().trust_tier
    }

    /// Returns true if `agent_id_hash` has been permanently revoked by its human controller.
    #[external("public")]
    #[view]
    fn is_revoked(agent_id_hash: Field) -> bool {
        self.storage.revoked.at(agent_id_hash).read()
    }

    /// Returns true if `agent_id_hash` is registered with a non-zero `attestation_expiry_block`
    /// that has been reached (`current_block >= attestation_expiry_block`).
    #[external("public")]
    #[view]
    fn is_expired(agent_id_hash: Field) -> bool {
        let record = self.storage.agent_records.at(agent_id_hash).read();
        record.is_registered() & record.is_expired_at(self.context.block_number())
    }

    /// Convenience O(1) liveness check: true iff registered, not revoked, and not expired.
    #[external("public")]
    #[view]
    fn is_active(agent_id_hash: Field) -> bool {
        let record = self.storage.agent_records.at(agent_id_hash).read();
        let not_revoked = !self.storage.revoked.at(agent_id_hash).read();
        let not_expired = !record.is_expired_at(self.context.block_number());
        record.is_registered() & not_revoked & not_expired
    }
}
