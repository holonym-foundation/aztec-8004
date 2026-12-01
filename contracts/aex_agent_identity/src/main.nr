// Aztec-8004 v0.1 — `AexAgentIdentity` Confidential Know-Your-Agent (KYA) Registry
//
// Hybrid public + private Noir smart contract for Aztec v6 (`aztec-nr` v6.1.0):
//   - PUBLIC state: `agent_records` and `revoked` enable O(1) verification of canonical
//     `X-AEX-Metadata-SHA256`, TAP `capability_hash`, `humanity_verified`, and instant
//     revocation by any counterparty, marketplace, or Cyber Port Authority.
//   - PRIVATE state: `controller_notes` bind the agent to its human controller's
//     `AztecAddress`, Human Passport uniqueness nullifier, and optional auditor viewing-key
//     hash without exposing the controller publicly.
//
// Security boundary:
//   This contract governs identity anchoring, controller authorization, revocation, and
//   scoped selective disclosure only. It does NOT grant unsupervised execution or mainnet
//   transaction-signing authority on AEX.

mod controller_note;
mod test;
mod types;

use aztec::macros::aztec;

#[aztec]
pub contract AexAgentIdentity {
    use crate::controller_note::ControllerNote;
    use crate::types::{
        PublicAgentRecord,
        assert_u128_digest_halves,
        compute_auditor_disclosure_commitment,
        compute_passport_binding,
        compute_registration_nullifier,
        compute_revocation_nullifier,
    };
    use aztec::{
        macros::{
            functions::{external, only_self, view},
            storage::storage,
        },
        messages::delivery::MessageDelivery,
        state_vars::{Map, Owned, PrivateMutable, PublicMutable},
    };

    #[storage]
    struct Storage<Context> {
        // PUBLIC: Verifiable by any counterparty, TAP broker, or Cyber Port Authority.
        // Key: `agent_id_hash` = 248-bit Field prefix of sha256("aztec-8004:agent-id:v1:" || agent_id).
        agent_records: Map<Field, PublicMutable<PublicAgentRecord, Context>, Context>,
        revoked: Map<Field, PublicMutable<bool, Context>, Context>,

        // PRIVATE: Controller binding encrypted to the human controller's viewing key.
        // Never exposes `controller` or `passport_nullifier` to public L2 state.
        controller_notes: Map<Field, Owned<PrivateMutable<ControllerNote, Context>, Context>, Context>,
    }

    /// Privately registers a new `Aztec-8004` agent identity and publishes its public
    /// metadata anchor (`metadata_sha256_hi`, `metadata_sha256_lo`, `capability_hash`).
    ///
    /// - Emits a deterministic registration nullifier `poseidon2([DOMAIN_REGISTER, agent_id_hash])`
    ///   so the same `agent_id_hash` cannot be claimed twice.
    /// - When `humanity_verified` is true, constrains a non-zero `passport_nullifier` bound via
    ///   `passport_commitment` (v0.1 attestation hook; Phase 2 verifies full Human Passport
    ///   signature/membership proof in-circuit).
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

        // Initialize the private ControllerNote encrypted to the human controller.
        let note = ControllerNote::new(
            agent_id_hash,
            controller,
            passport_nullifier,
            auditor_ovpk_hash,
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
        );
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
    ) {
        let existing = self.storage.agent_records.at(agent_id_hash).read();
        assert(!existing.is_registered(), "agent already registered");

        let current_block = self.context.block_number();
        let record = PublicAgentRecord {
            metadata_sha256_hi,
            metadata_sha256_lo,
            capability_hash,
            humanity_verified,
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
            registered_block: existing.registered_block,
            updated_block: self.context.block_number(),
        };
        self.storage.agent_records.at(agent_id_hash).write(updated);
    }

    // -------------------------------------------------------------------------
    // Public view helpers (O(1) verification for counterparties & regulators)
    // -------------------------------------------------------------------------

    /// Returns the public `PublicAgentRecord` for `agent_id_hash` (empty if unregistered).
    #[external("public")]
    #[view]
    fn get_agent_record(agent_id_hash: Field) -> PublicAgentRecord {
        self.storage.agent_records.at(agent_id_hash).read()
    }

    /// Returns true if `agent_id_hash` has been permanently revoked by its human controller.
    #[external("public")]
    #[view]
    fn is_revoked(agent_id_hash: Field) -> bool {
        self.storage.revoked.at(agent_id_hash).read()
    }

    /// Convenience O(1) liveness check: true iff registered and not revoked.
    #[external("public")]
    #[view]
    fn is_active(agent_id_hash: Field) -> bool {
        let record = self.storage.agent_records.at(agent_id_hash).read();
        record.is_registered() & !self.storage.revoked.at(agent_id_hash).read()
    }
}
