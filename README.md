# Aztec-8004 — Confidential Agent Identity & AEX Parity Bridge

**Apache-2.0 Open-Source Reference Implementation by [human.tech](https://human.tech)**  
**Target Network:** Aztec v6 (`aztec-nr` v6.1.0) · **Paired Runtime:** [AEX (`staging.aex.human.tech`)](https://staging.aex.human.tech)

Aztec-8004 brings **Confidential Know-Your-Agent (KYA)** to AI agents by extending ERC-8004's public metadata accountability with Aztec's hybrid public + private Noir execution model:

- **Public Accountability (O(1) verifiable):** Any counterparty, marketplace, TAP broker, or B2G Cyber Port Authority can verify `is_active(agent_id_hash)`, `get_trust_tier(agent_id_hash)` (`T0` Sandbox – `T3` Institutional/Sovereign), `attestation_expiry_block`, canonical `X-AEX-Metadata-SHA256`, TAP `capability_hash`, and `humanity_verified` publicly.
- **In-Circuit ECDSA secp256k1 Issuer Verification & Pythia Quarantine (v0.3):** `register_agent_with_signed_attestation` verifies real secp256k1 ECDSA issuer signatures inside the Noir private circuit (`std::ecdsa_secp256k1::verify_signature`) over a canonical 137-byte SHA-256 attestation message hash, then checks the admin-owned public `authorized_issuers` registry (`pub_key_x/y`, `active`, `max_grantable_tier`, and `pythia_risk_weight_bps`). Self-signed attacker keys, tier escalation (`trust_tier > max_grantable_tier`), and issuers quarantined by the **Pythia Abuse Oracle** (`quarantine_issuer` → `pythia_risk_weight_bps = 0`) fail closed immediately.
- **Private Controller Binding & `1:K` Bounded Agent Slots (v0.2):** The human owner's `AztecAddress`, Human Passport uniqueness nullifier, optional auditor viewing-key hash, `trust_tier`, and private slot bounds (`slot_index < max_slots`) live exclusively inside an encrypted `ControllerNote` (`PrivateMutable`)—never leaked to public L2 state. Deterministic slot nullifiers allow up to `K` unlinkable agents per human and cryptographically block slot `K + 1` or slot reuse.
- **1:1 Cross-Agent Uniqueness & Swarm Epoch Rate-Limiting (v0.2):** Even when a human operates `K` unlinkable agents across distinct Aztec accounts, `prove_unique_human_action_private` enforces at most 1 claim per human per `app_scope`, and `prove_epoch_rate_limit_private` enforces a hard ceiling of `max_per_epoch` actions across the human's entire agent swarm per `epoch_id`.
- **Instant Private Kill Switch:** The human controller can permanently revoke an agent (`revoke_agent_private`) while proving controller ownership in zero knowledge.
- **Scoped Selective Disclosure Without Backdoors:** Controllers can generate non-transferable, nonce-scoped disclosure commitments (`prove_controller_for_auditor`) for a specific B2G auditor or dispute reviewer without exposing a global master viewing key or mutating public state.

---

## Repository Layout

```text
aztec-8004/
├── contracts/
│   └── aex_agent_identity/          # Aztec v6 Noir contract (Aztec-8004 v0.3)
│       ├── Nargo.toml
│       └── src/
│           ├── main.nr              # AexAgentIdentity contract (v0.1 + v0.2 + v0.3 ECDSA & Pythia registry)
│           ├── types.nr             # PublicAgentRecord, IssuerKeyRecord, trust tiers T0-T3 & SHA-256/Field helpers
│           ├── controller_note.nr   # Private ControllerNote (#[note]) with tier & 1:K slot bounds
│           └── test.nr              # Unit parity vectors + Aztec TestEnvironment v0.1/v0.2/v0.3 TXE tests
├── verifier/                        # Zero-dependency Node 22/24+ ESM parity CLI & library
│   ├── hash-bridge.mjs              # Canonical SHA-256 + (hi, lo) 128-bit Field bridge
│   ├── issuer-attestation.mjs       # v0.3 secp256k1 ECDSA attestation preimage/sign/verify & Pythia gate parity
│   ├── issuer-attestation.test.mjs  # v0.3 ECDSA low-S, Noir parity, tamper, escalation & quarantine tests
│   ├── verify-aex-identity.mjs      # CLI for live AEX URLs and local registration JSON files
│   ├── hash-bridge.test.mjs         # Node test suite (unit + mocked HTTP + CLI checks)
│   ├── verify-stealth-receipt.mjs   # Stealth execution bundle (Aztec-8004 + Shield cUSDC + Pi TEE) verifier
│   └── verify-stealth-receipt.test.mjs
├── fixtures/                        # Offline Confidential AEX Execution Bundle fixtures
│   ├── valid-stealth-bundle.json
│   └── tampered-stealth-bundle.json
├── scripts/
│   └── deploy-testnet.sh            # Safe preflight-checked Aztec v6 testnet deploy & smoke runbook
├── docs/
│   └── CONFIDENTIAL-SEASON.md       # Aztec Confidential Season partner & developer guide
├── recipes/                         # Honest AEX-compatible Aztec starter agent recipes
│   ├── shield-agent/                # Shield v6 cUSDC/cWETH monitor, hygiene audit & TAP proposals (#4042)
│   └── cleansdk-agent/              # @human.tech/clean.sdk v6 ZK compliance verifier (#4068)
├── package.json
├── LICENSE                          # Apache-2.0
└── README.md
```

---

## Exact Parity With Live AEX `X-AEX-Metadata-SHA256`

AEX computes a deterministic SHA-256 content digest over every agent's EIP-8004 registration-v1 JSON (`lib/registration.ts` in `holonym-foundation/aex`):

1. Recursively sort all JSON object keys lexicographically (`Array.prototype.sort()`).
2. Omit the top-level `integrity` object (so verifiers can hash fetched documents directly).
3. Omit `undefined` object keys; normalize `undefined` array entries and non-finite numbers to `null`.
4. Hash the compact UTF-8 JSON bytes with SHA-256 → lowercase 64-hex `X-AEX-Metadata-SHA256`.

Because BN254's scalar field `Fr` is ~254 bits, Aztec-8004 stores the 256-bit SHA-256 digest losslessly as two constrained 128-bit unsigned `Field` halves (`assert_max_bit_size::<128>()`):

| AEX Field | Aztec-8004 Noir Field (`AexAgentIdentity.nr`) | Derivation |
| --- | --- | --- |
| `X-AEX-Metadata-SHA256[0..32]` | `metadata_sha256_hi: Field` | Upper 128 bits (`0x` + first 32 hex chars) |
| `X-AEX-Metadata-SHA256[32..64]` | `metadata_sha256_lo: Field` | Lower 128 bits (`0x` + last 32 hex chars) |
| `agentId` (e.g. `staging-privacy-guard`) | `agent_id_hash: Field` | First 31 bytes (248 bits, `< BN254 Fr`) of `sha256("aztec-8004:agent-id:v1:" \|\| utf8(agentId))` |
| `capabilities.json` | `capability_hash: Field` | First 31 bytes (248 bits, `< BN254 Fr`) of `sha256("aztec-8004:capabilities:v1:" \|\| canonicalJson)` |

Both `verifier/hash-bridge.mjs` and `contracts/aex_agent_identity/src/types.nr` implement identical big-endian byte conversions and share live test vectors from `staging.aex.human.tech`.

---

## Quickstart: Live AEX Parity Verifier (Zero Dependencies)

Requires Node.js `>=22` (tested on Node 24/25). No `npm install` required.

### 1. Run Unit & CLI Tests
```bash
node --test verifier/hash-bridge.test.mjs
# or: npm test
```

### 2. Verify Live AEX Staging Identity & Registration Endpoints
```bash
# Follow /identity -> registrationUrl, verify headers & canonical SHA-256, and emit Aztec Fields:
node verifier/verify-aex-identity.mjs \
  --url https://staging.aex.human.tech/api/agent/staging-privacy-guard/identity

# Verify /registration directly:
node verifier/verify-aex-identity.mjs \
  --url https://staging.aex.human.tech/api/agent/staging-privacy-guard/registration
```

### 3. Verify a Local Registration JSON + Recipe `capabilities.json`
```bash
node verifier/verify-aex-identity.mjs \
  --file ./registration.json \
  --agent-id shield-agent \
  --capabilities ./recipes/shield-agent/capabilities.json \
  --json
```

Pass `--strict` to exit non-zero if an AEX `/identity` endpoint's `X-AEX-Metadata-SHA256` diverges from its linked `/registration` document's canonical SHA-256.

### 4. Verify a Confidential AEX Execution Bundle (Aztec-8004 + Shield cUSDC + Pi TEE)
```bash
# Verify the bundled offline fixture:
npm run verify:stealth:fixture

# Run the Aztec v6 testnet deploy preflight & smoke check (safe --dry-run default):
npm run deploy:testnet:dry-run
```

See [docs/CONFIDENTIAL-SEASON.md](./docs/CONFIDENTIAL-SEASON.md) for the complete Aztec Confidential Season partner & developer guide, bundle schema contract, and `--execute` testnet deployment walkthrough.

---

## Building & Testing the Noir Contract (`AexAgentIdentity.nr`)

`contracts/aex_agent_identity/` targets **Aztec v6 (`aztec-nr` v6.1.0)**.

### Install the Aztec v6 Toolchain
```bash
curl -fsSL https://install.aztec.network | bash -s -- -y
# Optionally pin a specific version:
aztec-up install 6.1.0
```

### Compile & Run Noir + Aztec `TestEnvironment` Tests
```bash
cd contracts/aex_agent_identity

# Compile contract + generate Aztec ABI artifact
aztec compile

# Run pure Noir parity unit tests + Aztec TestEnvironment lifecycle tests
aztec test
```

> **Note:** On machines with a standalone Aztec-compatible `nargo` installed, `nargo check` and `nargo test` can also be invoked inside `contracts/aex_agent_identity/`. Always use `aztec compile` when producing deployable Aztec contract artifacts.

### Contract Entrypoints (`AexAgentIdentity.nr`)
- `constructor(admin)` (`#[external("public")] #[initializer]`) — **v0.3** public initializer setting the authorized-issuer registry administrator.
- `set_authorized_issuer(issuer_id, pub_key_x, pub_key_y, max_grantable_tier, pythia_risk_weight_bps, active)` (`#[external("public")]`) — **v0.3** admin entrypoint registering/updating a trusted Human Passport / Clean Hands / TrustVC secp256k1 issuer key, tier ceiling (`0..=3`), and Pythia Abuse Oracle risk weight (`0..=10000` bps).
- `quarantine_issuer(issuer_id)` (`#[external("public")]`) — **v0.3** live Pythia Abuse Oracle quarantine kill switch (`active = false, pythia_risk_weight_bps = 0`), causing new registrations signed by that issuer to fail closed immediately.
- `register_agent_with_signed_attestation(...)` (`#[external("private")]`) — **v0.3** production entrypoint: computes the canonical 137-byte SHA-256 attestation message hash (`DOMAIN_SIGNED_ATTESTATION`), verifies a real secp256k1 ECDSA signature in-circuit via `std::ecdsa_secp256k1::verify_signature`, emits `registration_nullifier` + bounded `1:K` `slot_nullifier`, creates encrypted `ControllerNote`, and enqueues `_publish_signed_registration` to enforce authorized issuer pubkey match, active status, `pythia_risk_weight_bps > 0`, and `trust_tier <= max_grantable_tier`.
- `register_agent_private(...)` (`#[external("private")]`) — Backward-compatible v0.1 entrypoint: emits one-time registration nullifier `poseidon2([DOMAIN_REGISTER, agent_id_hash])`, binds optional Human Passport nullifier proof, initializes encrypted `ControllerNote`, and enqueues `_publish_registration`.
- `register_agent_with_tier_and_slot(...)` (`#[external("private")]`) — Backward-compatible v0.2 entrypoint: enforces Trust Tier `0..=3`, `max_slots >= 1`, `slot_index < max_slots`, optional `attestation_expiry_block`, and structured `compute_issuer_attestation_digest(...)` binding for `T1–T3`.
- `prove_unique_human_action_private(agent_id_hash, app_scope)` (`#[external("private")]`) — **v0.2** 1:1 Sybil-proof action claim across all unlinkable agents controlled by the same verified human (`trust_tier >= 1`).
- `prove_epoch_rate_limit_private(agent_id_hash, app_scope, epoch_id, counter, max_per_epoch)` (`#[external("private")]`) — **v0.2** swarm rate-limiting nullifier enforcing `0 <= counter < max_per_epoch` across all agents owned by one human within `epoch_id`, resetting cleanly on `epoch_id + 1`.
- `update_metadata_private(...)` (`#[external("private")]`) — Proves controller ownership privately via `ControllerNote.replace`, rotates blinding randomness, and enqueues `_publish_metadata_update` (guarded by `!revoked`, preserving `trust_tier` and `attestation_expiry_block`).
- `revoke_agent_private(...)` (`#[external("private")]`) — Irreversible public kill switch triggered privately by the human controller.
- `prove_controller_for_auditor(agent_id_hash, auditor_nonce)` (`#[external("private")]`) — Produces a nonce-scoped, non-transferable disclosure commitment without mutating public chain state.
- `get_admin()` / `get_issuer(issuer_id)` / `is_issuer_active(issuer_id)` / `get_agent_record(agent_id_hash)` / `get_trust_tier(agent_id_hash)` / `is_revoked(agent_id_hash)` / `is_expired(agent_id_hash)` / `is_active(agent_id_hash)` (`#[external("public")] #[view]`) — O(1) public accountability and issuer-registry checks.

---

## Starter Aztec Agent Recipes

Both recipes follow AEX's honest action-execution boundary: read-only monitoring/verification by default, zero spending-key custody, and explicit human TAP-passkey or multisig confirmation for any proposed state change.

1. **`recipes/shield-agent/`** (`holonym-foundation/internal-docs#4042`) — Ethereum ↔ Aztec Shield v6 `cUSDC`/`cWETH` balance monitoring, bridge timing/amount privacy-hygiene auditing, and exact capped TAP-passkey shielding & AEX credit top-up proposals.
2. **`recipes/cleansdk-agent/`** (`holonym-foundation/internal-docs#4068`) — Private Clean Hands / Proof-of-Innocence zero-knowledge compliance verification on Aztec powered by `@human.tech/clean.sdk` v6 for DAOs and B2G Cyber Port Authorities.

---

## Scope, Security Boundary & Roadmap

- **Action Boundary Honesty:** `AexAgentIdentity.nr` governs confidential identity, authorized-issuer verification, revocation, Sybil/swarm rate nullifiers, and scoped audit disclosure only. It does **not** grant unsupervised mainnet execution or bypass AEX's inert action-execution boundary.
- **v0.3 (This Branch — Closes v0.1/v0.2 Issuer Signature Caveat):** Adds real in-circuit secp256k1 ECDSA issuer signature verification (`std::ecdsa_secp256k1::verify_signature`) via `register_agent_with_signed_attestation`, an admin-owned public `authorized_issuers` registry with compact 3-Field `IssuerKeyRecord` packing, per-issuer `max_grantable_tier` ceilings, and a live **Pythia Abuse Oracle** quarantine gate (`quarantine_issuer` → `pythia_risk_weight_bps = 0`), plus full Node (`verifier/issuer-attestation.mjs`) and Aztec v6.1.0 TXE test parity. Backward-compatible v0.1/v0.2 entrypoints remain available for existing integrations; production deployments requiring cryptographic issuer provenance should gate on `register_agent_with_signed_attestation`.
- **Planned Follow-Ons (v0.4+):** `AexAttestation.nr` (nullifier-gated Human Passport / Covenant Signatory safety jury) and `AexMandateEscrow.nr` (private Shield `cUSDC` spend caps & inference settlement).

---

## License

Licensed under the [Apache License, Version 2.0](./LICENSE).
