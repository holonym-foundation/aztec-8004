// Private controller note for Aztec-8004 (`AexAgentIdentity`).
//
// Stored inside `PrivateMutable<ControllerNote, Context>` encrypted to the human controller's
// incoming viewing key. Neither `controller`, `passport_nullifier`, nor `auditor_ovpk_hash`
// is ever written to public L2 state.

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
    /// Domain-scoped Human Passport uniqueness nullifier (0 if unverified).
    pub passport_nullifier: Field,
    /// Optional outgoing-viewing-key hash for B2G / enterprise selective disclosure (0 if none).
    pub auditor_ovpk_hash: Field,
    /// Blinding randomness to prevent note-commitment guessing.
    pub randomness: Field,
}

impl ControllerNote {
    pub fn new(
        agent_id_hash: Field,
        controller: AztecAddress,
        passport_nullifier: Field,
        auditor_ovpk_hash: Field,
        randomness: Field,
    ) -> Self {
        Self {
            agent_id_hash,
            controller,
            passport_nullifier,
            auditor_ovpk_hash,
            randomness,
        }
    }

    /// Returns a re-blinded copy preserving controller and disclosure metadata.
    pub fn with_new_randomness(self, new_randomness: Field) -> Self {
        Self {
            agent_id_hash: self.agent_id_hash,
            controller: self.controller,
            passport_nullifier: self.passport_nullifier,
            auditor_ovpk_hash: self.auditor_ovpk_hash,
            randomness: new_randomness,
        }
    }
}
