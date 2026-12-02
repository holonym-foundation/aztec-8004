# Aztec Confidential Season — Partner & Developer Guide

**Building & Verifying Pure Stealth Agents on Aztec v6 + AEX**  
**Open-Source Stack:** `Aztec-8004` (`AexAgentIdentity.nr`) · `Shield cUSDC` · `@human.tech/clean.sdk` v6 · Private Inference (`Pi` TEE)  
**License:** Apache-2.0 · **Maintainer:** [human.tech](https://human.tech)

---

## 1. What Is a Pure Stealth Agent?

Traditional AI agents leak three things simultaneously: who owns them (public wallet graph), how they are funded (public stablecoin transfers), and what they think about (plaintext prompts sent to third-party inference providers).

A **Pure Stealth Agent** on Aztec v6 + AEX closes all three leakage surfaces while keeping public safety accountability verifiable in O(1):

```text
+-----------------------------------------------------------------------------+
|                         PURE STEALTH AGENT STACK                            |
+-----------------------------------------------------------------------------+
|                                                                             |
|  1. CONFIDENTIAL IDENTITY — Aztec-8004 v0.3 (AexAgentIdentity.nr, Aztec v6) |
|     • Public state : metadata_sha256_hi/lo, capability_hash, trust_tier     |
|                      (T0-T3), attestation_expiry_block, is_active(),        |
|                      authorized_issuers (secp256k1 + Pythia risk weight)    |
|     • Private note : ControllerNote (human AztecAddress, Passport nullifier,|
|                      trust_tier, private 1:K slot_index & max_slots)        |
|     • Issuer proof : In-circuit secp256k1 ECDSA verification (SHA-256) +    |
|                      public tier-ceiling & Pythia Abuse Oracle quarantine   |
|     • Sybil/Swarm  : 1:K bounded slots, 1:1 unique action nullifiers, and   |
|                      per-human swarm epoch rate-limiting nullifiers         |
|     • Kill switch  : revoke_agent_private() -> instant public revocation    |
|     • Auditability : prove_controller_for_auditor() (nonce-scoped, no back- |
|                      door key, zero public state mutation)                  |
|                                                                             |
|  2. PRIVATE FUNDING & COMPLIANCE — Shield cUSDC + @human.tech/clean.sdk v6  |
|     • Private top-ups : Shield v6 Aztec cUSDC (6-decimal integer micros)    |
|     • Accounting      : exact BigInt floor division (1 credit = 1,000 µUSDC)|
|     • Replay defense  : unique note nullifier + idempotent shield:cusdc:tx  |
|     • Compliance      : Clean Hands / Proof-of-Innocence ZK proofs (0 PII)  |
|                                                                             |
|  3. CONFIDENTIAL INFERENCE — Private Inference (Pi TEE on AEX)              |
|     • Hardware TEE    : x-enclave-measurement + x-tee-attestation headers   |
|     • Digest binding  : attestationSha256 = sha256(teeAttestation)          |
|     • Zero plaintext  : promptSha256 / responseSha256 commitments only      |
|                                                                             |
+-----------------------------------------------------------------------------+
```

Every execution can be independently audited offline or in CI via a single **Confidential AEX Execution Bundle** (`aex-stealth-bundle-v1`) verified by `verifier/verify-stealth-receipt.mjs`.

---

## 2. Honest Security & Action Boundary

Before deploying or integrating, note the explicit security invariants enforced across this repository and AEX:

- **Fail-Closed Verification:** Missing credentials, unconfigured verifiers, non-allowlisted HTTPS hosts, revoked `Aztec-8004` identities, replayed nullifiers, stale TEE timestamps, or tampered SHA-256 digests ALWAYS fail closed.
- **No Unsupervised Spending Keys:** Both starter recipes (`shield-agent` and `cleansdk-agent`) default to read-only monitoring, privacy-hygiene auditing, and proposal/packet generation. Neither holds human spending keys or executes unsupervised transfers; state-changing actions require explicit human TAP-passkey or multisig approval.
- **Zero Plaintext / Secret Leakage in Receipts:** Confidential inference receipts commit only to `promptSha256`, `responseSha256`, and `attestationSha256`. Any receipt containing raw prompts, completions, API keys, or authorization headers is rejected by the verifier.
- **In-Circuit ECDSA Issuer Verification & Pythia Quarantine (v0.3):** Aztec-8004 v0.3 closes the v0.1/v0.2 issuer-signature caveat. `register_agent_with_signed_attestation` computes the canonical 137-byte SHA-256 attestation message hash (`DOMAIN_SIGNED_ATTESTATION`) and verifies a real secp256k1 ECDSA signature in-circuit via `std::ecdsa_secp256k1::verify_signature` (BIP-0062 low-`s`), then enqueues `_publish_signed_registration` against the admin-managed public `authorized_issuers` registry. Self-signed attacker keys, tier escalation (`trust_tier > max_grantable_tier`), and issuers quarantined by the **Pythia Abuse Oracle** (`quarantine_issuer` → `active = false, pythia_risk_weight_bps = 0`) fail closed immediately. Backward-compatible v0.1/v0.2 entrypoints remain intact for legacy flows; production deployments requiring cryptographic issuer provenance should use `register_agent_with_signed_attestation`.

---

## 3. Developer Quickstart (Copy-Paste Commands)

Requires **Node.js >= 22** (zero `npm install` dependencies required for the verifiers). For Noir contract compilation and deployment, install **Aztec v6 (`aztec-up install 6.1.0`)**.

### Step 1: Run the Full Offline Parity & Stealth Verifier Test Suite

```bash
npm test
```

This runs both `verifier/hash-bridge.test.mjs` (AEX `X-AEX-Metadata-SHA256` <-> BN254 `Field` parity) and `verifier/verify-stealth-receipt.test.mjs` (Aztec-8004 + Shield `cUSDC` + `Pi` TEE bundle verification + dry-run deploy checks).

### Step 2: Verify a Confidential AEX Execution Bundle (`aex-stealth-bundle-v1`)

```bash
# 1. Verify the bundled valid Confidential AEX Execution Bundle fixture:
node verifier/verify-stealth-receipt.mjs --fixture

# 2. Emit machine-readable JSON for CI pipelines:
node verifier/verify-stealth-receipt.mjs --fixture --json

# 3. Verify a custom bundle against a spent-nullifier registry & expected Aztec network:
node verifier/verify-stealth-receipt.mjs \
  --bundle ./fixtures/valid-stealth-bundle.json \
  --expected-network aztec:testnet \
  --now 2026-11-30T22:01:00.000Z \
  --json

# 4. Confirm tampered bundles fail closed (exits 1):
node verifier/verify-stealth-receipt.mjs \
  --bundle ./fixtures/tampered-stealth-bundle.json \
  --now 2026-11-30T22:01:00.000Z
```

To cross-check the bundle's `aztec8004` anchor live against an AEX deployment, pass `--identity-url`:

```bash
node verifier/verify-stealth-receipt.mjs \
  --bundle ./my-stealth-bundle.json \
  --identity-url https://staging.aex.human.tech/api/agent/<agent-id>/identity \
  --seen-nullifiers ./spent-nullifiers.json
```

### Step 3: Verify Live AEX Metadata Parity Directly

```bash
node verifier/verify-aex-identity.mjs \
  --url https://staging.aex.human.tech/api/agent/staging-privacy-guard/identity
```

### Step 4: One-Command Aztec v6 Testnet Deploy & Smoke Runbook

`scripts/deploy-testnet.sh` defaults to `--dry-run` safely — it checks toolchain/env readiness (without echoing any secret values), prints the exact compilation & deployment commands, and runs both the metadata-hash and stealth-receipt verifiers:

```bash
# Safe preflight + local verification (exits 0 even without Aztec CLI installed):
bash scripts/deploy-testnet.sh --dry-run
```

When ready to compile, test, and deploy `AexAgentIdentity.nr` to Aztec v6 testnet:

```bash
# 1. Install Aztec v6 toolchain
curl -fsSL https://install.aztec.network | bash -s -- -y
aztec-up install 6.1.0

# 2. Export target testnet node and deployer secret key (never echoed by the script)
export AZTEC_NODE_URL="https://<your-aztec-v6-testnet-node>"
export AZTEC_DEPLOYER_SECRET_KEY="<your-deployer-secret-key>"
# Optional: export AZTEC_SPONSORED_FPC_ADDRESS="0x..."

# 3. Compile, run aztec test, deploy, and run post-deploy smoke verifiers
bash scripts/deploy-testnet.sh --execute
```

---

## 4. Confidential Execution Bundle Contract (`aex-stealth-bundle-v1`)

`verifier/verify-stealth-receipt.mjs` enforces exact parity with AEX's server-side contracts (`lib/registration.ts`, `lib/shield-cusdc.ts`, and `lib/inference/private-inference.ts`):

| Section | Required Invariants Enforced | AEX Reference Contract |
| --- | --- | --- |
| `aztec8004` | Valid `agentId` + deterministic `agent_id_hash` (`sha256_be31_field`); non-zero 32-byte `contractAddress`; `revoked === false`; lossless `(metadataSha256Hi, metadataSha256Lo)` bijection; SHA-256 parity against `aexIdentity`, `registration`, and/or live `--identity-url` | `lib/registration.ts` & `AexAgentIdentity.nr` |
| `shieldTopup` | Non-zero 32-byte `txHash`, `noteCommitment`, and `nullifier` (`nullifier != noteCommitment`, `nullifier != txHash`); replay rejection via `--seen-nullifiers` / `createNullifierReplayGuard()`; non-zero EVM `recipientWallet`; exact `asset === "cUSDC"`; `aztec:*` network; strict positive integer `amountCusdcMicros` (6 decimals); exact BigInt floor `creditsGranted === floor(micros / (usdPerCredit * 1e6))`; allowlisted `verifiedVia` host; canonical `ref === "shield:cusdc:<txHash>"` | `lib/shield-cusdc.ts` |
| `piTeeAttestation` | `providerId === "private-inference"`; allowlisted `endpointHost`; valid `enclaveMeasurement` (plus optional measurement allowlist); exact `attestationSha256 === sha256(teeAttestation)`; `attested === true`; 2xx `httpStatus`; `markup >= 1` and `billedCostUsd === baseCostUsd * markup`; non-zero 64-hex `promptSha256` & `responseSha256`; strict ISO-8601 `observedAt` freshness window; rejects leaked plaintext/secret keys | `lib/inference/private-inference.ts` |
| Cross-Section | Consistent `aztecNetwork`, `recipientWallet`, and `agentId` across sections; optional canonical `bundleIntegrity.bundleSha256` verification | `verifier/verify-stealth-receipt.mjs` |

### Programmatic Verification (ESM)

```js
import { readFile } from 'node:fs/promises'
import {
  createNullifierReplayGuard,
  verifyStealthBundle,
} from '@human.tech/aztec-8004/stealth-verifier'

const replayGuard = createNullifierReplayGuard()
const bundle = JSON.parse(await readFile('./fixtures/valid-stealth-bundle.json', 'utf8'))

const result = await verifyStealthBundle(bundle, {
  seenNullifiers: replayGuard.nullifiers,
  seenTxHashes: replayGuard.txHashes,
  expectedNetwork: 'aztec:testnet',
})

if (!result.ok) {
  throw new Error(`Stealth bundle rejected: ${result.errors.join(', ')}`)
}
replayGuard.record(result.shieldTopup.normalized.nullifier, result.shieldTopup.normalized.txHash)
```

---

## 5. Starter Recipes for Aztec Builders

Both starter recipes in `recipes/` are ready to fork for custom Pure Stealth Agents:

### A. `recipes/shield-agent/` — Shield v6 Privacy Hygiene & Private Credit Top-Up Agent
- **Purpose:** Monitors Ethereum and Aztec Shield v6 `cUSDC`/`cWETH` balances, flags bridge timing/amount correlation and fee-payer leakage, and prepares capped TAP-passkey approval proposals whenever AEX inference credit runway drops below threshold.
- **Boundary:** Proposal-only (`autoSignAllowed: false`, `requiresTapPasskeyForWrites: true`, `spendingKeyCustody: "human-only-waap-and-aztec-pxe"`).
- **Files:** `recipes/shield-agent/{recipe.json,capabilities.json,SOUL.md}`.

### B. `recipes/cleansdk-agent/` — `@human.tech/clean.sdk` v6 Private Compliance Verifier
- **Purpose:** Verifies private Clean Hands and Proof-of-Innocence zero-knowledge proofs on Aztec v6 via `@human.tech/clean.sdk` v6 for DAOs and B2G Cyber Port Authorities, cross-checking `Aztec-8004` `is_revoked()` and `X-AEX-Metadata-SHA256` anchors.
- **Boundary:** Verify-and-report-only (`piiRetention: "none"`, `autoSignAllowed: false`, `selectiveDisclosureSupported: true`).
- **Files:** `recipes/cleansdk-agent/{recipe.json,capabilities.json,SOUL.md}`.

### Compute `capability_hash` for Your Custom Recipe

```bash
node verifier/verify-aex-identity.mjs \
  --file ./my-registration.json \
  --agent-id my-stealth-agent \
  --capabilities ./recipes/cleansdk-agent/capabilities.json \
  --json
```

Use the returned `aztec.agent_id_hash`, `aztec.metadata_sha256_hi`, `aztec.metadata_sha256_lo`, and `aztec.capability_hash` directly when calling `AexAgentIdentity.register_agent_private(...)` on Aztec v6.

---

## 6. Partner Verification Checklist

Aztec Foundation reviewers and ecosystem teams can verify any Pure Stealth Agent submission in under 60 seconds:

1. **Identity Parity:** Run `verify-aex-identity.mjs` against the agent's AEX `/identity` and `/registration` URLs and confirm `(metadata_sha256_hi, metadata_sha256_lo)` match `AexAgentIdentity.get_agent_record(agent_id_hash)` and `is_active(agent_id_hash) == true`.
2. **Private Funding Integrity:** Confirm `shieldTopup` passes `verify-stealth-receipt.mjs` with `asset: "cUSDC"`, exact micro-USDC -> credit floor math, an allowlisted Shield verifier host, and an unspent nullifier.
3. **Confidential Inference Attestation:** Confirm `piTeeAttestation` carries `attested: true`, an expected `enclaveMeasurement`, exact `attestationSha256`, valid `promptSha256`/`responseSha256`, fresh `observedAt`, and zero plaintext/secret keys.
4. **Action Boundary Review:** Inspect the agent's `recipe.json` and `capabilities.json` to verify read/proposal defaults and explicit human TAP-passkey or multisig gating for writes.
5. **Kill-Switch Readiness:** Confirm the human controller can invoke `revoke_agent_private(agent_id_hash, new_randomness)` on `AexAgentIdentity.nr` and that counterparties reject revoked identities immediately.
