// Private controller note for Aztec-8004 v0.2 (`AexAgentIdentity`).
//
// Stored inside `PrivateMutable<ControllerNote, Context>` encrypted to the human controller's
// incoming viewing key. Neither `controller`, `passport_nullifier`, `auditor_ovpk_hash`,
// `slot_index`, nor `max_slots` is ever written to public L2 state.

use aztec::{
    macros::notes::note,
    protocol::{
        address::AztecAddress,
        traits::{Deserialize, Packable, Serialize},
    },
};

#[derive(Deserialize, Eq, Packable, Serialize)]
#[note]
pub struct ControllerNote {
    /// Deterministic Field key matching the public `agent_records` map key.
    pub agent_id_hash: Field,
    /// Human owner's private Aztec address (never leaked to public state).
    pub controller: AztecAddress,
    /// Domain-scoped Human Passport uniqueness nullifier (0 if unverified Sandbox).
    pub passport_nullifier: Field,
    /// Optional outgoing-viewing-key hash for B2G / enterprise selective disclosure (0 if none).
    pub auditor_ovpk_hash: Field,
    /// v0.2 trust tier (0 = Sandbox, 1 = Unique Human, 2 = Compliance/Stealth, 3 = Institutional/Sovereign).
    pub trust_tier: u8,
    /// v0.2 private bounded slot index assigned to this agent (`0 <= slot_index < max_slots`).
    pub slot_index: u32,
    /// v0.2 private upper bound on unlinkable agents authorized for this human in the registration scope.
    pub max_slots: u32,
    /// Blinding randomness to prevent note-commitment guessing.
    pub randomness: Field,
}

impl ControllerNote {
    /// v0.1-compatible constructor defaulting to single-slot (`slot_index = 0`, `max_slots = 1`).
    pub fn new(
        agent_id_hash: Field,
        controller: AztecAddress,
        passport_nullifier: Field,
        auditor_ovpk_hash: Field,
        randomness: Field,
    ) -> Self {
        let trust_tier = if passport_nullifier != 0 { 1 } else { 0 };
        Self {
            agent_id_hash,
            controller,
            passport_nullifier,
            auditor_ovpk_hash,
            trust_tier,
            slot_index: 0,
            max_slots: 1,
            randomness,
        }
    }

    /// v0.2 constructor storing explicit `trust_tier`, `slot_index`, and `max_slots` privately.
    pub fn new_v2(
        agent_id_hash: Field,
        controller: AztecAddress,
        passport_nullifier: Field,
        auditor_ovpk_hash: Field,
        trust_tier: u8,
        slot_index: u32,
        max_slots: u32,
        randomness: Field,
    ) -> Self {
        Self {
            agent_id_hash,
            controller,
            passport_nullifier,
            auditor_ovpk_hash,
            trust_tier,
            slot_index,
            max_slots,
            randomness,
        }
    }

    /// Returns a re-blinded copy preserving controller, trust tier, slot bounds, and disclosure metadata.
    pub fn with_new_randomness(self, new_randomness: Field) -> Self {
        Self {
            agent_id_hash: self.agent_id_hash,
            controller: self.controller,
            passport_nullifier: self.passport_nullifier,
            auditor_ovpk_hash: self.auditor_ovpk_hash,
            trust_tier: self.trust_tier,
            slot_index: self.slot_index,
            max_slots: self.max_slots,
            randomness: new_randomness,
        }
    }
}
