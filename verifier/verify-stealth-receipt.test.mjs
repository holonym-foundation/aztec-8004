// Comprehensive test suite for the Aztec Confidential Season Stealth Receipt & TEE Attestation
// Verifier (`verifier/verify-stealth-receipt.mjs`) and Aztec v6 testnet dry-run runbook
// (`scripts/deploy-testnet.sh`).
//
// Run: node --test verifier/verify-stealth-receipt.test.mjs

import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  DEFAULT_ATTESTATION_MAX_AGE_MS,
  DEFAULT_SHIELD_VERIFIER_ALLOWED_HOSTS,
  PRIVATE_INFERENCE_ALLOWED_HOSTS,
  STEALTH_BUNDLE_SCHEMA_VERSION,
  computeStealthBundleDigest,
  createNullifierReplayGuard,
  cusdcMicrosToCredits,
  parseCusdcMicros,
  shieldLedgerRef,
  verifyAztec8004Anchor,
  verifyPiTeeAttestation,
  verifyShieldTopupReceipt,
  verifyStealthBundle,
} from './verify-stealth-receipt.mjs'

const HERE = dirname(fileURLToPath(import.meta.url))
const REPO_ROOT = resolve(HERE, '..')
const CLI_PATH = join(HERE, 'verify-stealth-receipt.mjs')
const DEPLOY_SCRIPT_PATH = join(REPO_ROOT, 'scripts', 'deploy-testnet.sh')
const VALID_FIXTURE_PATH = join(REPO_ROOT, 'fixtures', 'valid-stealth-bundle.json')
const TAMPERED_FIXTURE_PATH = join(REPO_ROOT, 'fixtures', 'tampered-stealth-bundle.json')

const VALID_BUNDLE = JSON.parse(readFileSync(VALID_FIXTURE_PATH, 'utf8'))
const TAMPERED_BUNDLE = JSON.parse(readFileSync(TAMPERED_FIXTURE_PATH, 'utf8'))
const FIXTURE_NOW_MS = Date.parse(VALID_BUNDLE.piTeeAttestation.observedAt) + 60_000

function cloneBundle(bundle = VALID_BUNDLE) {
  return structuredClone(bundle)
}

function withFreshBundleIntegrity(bundle) {
  const next = cloneBundle(bundle)
  next.bundleIntegrity = {
    algorithm: 'sha256',
    bundleSha256: computeStealthBundleDigest(next),
    canonical: true,
  }
  return next
}

test('valid-stealth-bundle.json passes full end-to-end verification', async () => {
  const result = await verifyStealthBundle(VALID_BUNDLE, { nowMs: FIXTURE_NOW_MS })
  assert.equal(result.ok, true)
  assert.equal(result.schemaVersion, STEALTH_BUNDLE_SCHEMA_VERSION)
  assert.deepEqual(result.errors, [])
  assert.equal(result.crossChecks.bundleIntegrityMatches, true)
  assert.equal(result.crossChecks.networkConsistent, true)
  assert.equal(result.crossChecks.walletConsistent, true)
  assert.equal(result.crossChecks.agentIdConsistent, true)
  assert.equal(result.aztec8004.ok, true)
  assert.equal(result.shieldTopup.ok, true)
  assert.equal(result.piTeeAttestation.ok, true)
})

test('tampered-stealth-bundle.json fails closed across all three layers and bundleIntegrity', async () => {
  const result = await verifyStealthBundle(TAMPERED_BUNDLE, { nowMs: FIXTURE_NOW_MS })
  assert.equal(result.ok, false)
  assert.equal(result.crossChecks.bundleIntegrityMatches, false)
  assert.equal(result.aztec8004.ok, false)
  assert.ok(result.aztec8004.errors.includes('registration_metadata_sha256_mismatch'))
  assert.equal(result.shieldTopup.ok, false)
  assert.ok(result.shieldTopup.errors.includes('credits_granted_mismatch'))
  assert.ok(result.shieldTopup.errors.includes('untrusted_shield_verifier'))
  assert.equal(result.piTeeAttestation.ok, false)
  assert.ok(result.piTeeAttestation.errors.includes('attestation_sha256_mismatch'))
  assert.ok(result.piTeeAttestation.errors.includes('not_attested'))
})

test('verifyAztec8004Anchor catches revocation, field drift, invalid contract, and missing parity evidence', async () => {
  // Revoked agent fails closed
  const revoked = cloneBundle().aztec8004
  revoked.revoked = true
  const revokedRes = await verifyAztec8004Anchor(revoked)
  assert.equal(revokedRes.ok, false)
  assert.ok(revokedRes.errors.includes('agent_revoked'))

  // Zero contract address fails closed
  const zeroContract = cloneBundle().aztec8004
  zeroContract.contractAddress = '0x' + '0'.repeat(64)
  const zeroRes = await verifyAztec8004Anchor(zeroContract)
  assert.equal(zeroRes.ok, false)
  assert.ok(zeroRes.errors.includes('invalid_contract_address'))

  // metadataSha256Hi / Lo mismatch fails closed
  const badSplit = cloneBundle().aztec8004
  badSplit.metadataSha256Lo = '0x00000000000000000000000000000001'
  const badSplitRes = await verifyAztec8004Anchor(badSplit)
  assert.equal(badSplitRes.ok, false)
  assert.ok(badSplitRes.errors.includes('metadata_hi_lo_mismatch'))

  // agentIdHash mismatch fails closed
  const badAgentHash = cloneBundle().aztec8004
  badAgentHash.agentIdHash = '0x00' + '11'.repeat(31)
  const badAgentHashRes = await verifyAztec8004Anchor(badAgentHash)
  assert.equal(badAgentHashRes.ok, false)
  assert.ok(badAgentHashRes.errors.includes('agent_id_hash_mismatch'))

  // Missing parity evidence (no aexIdentity, no registration, no live URL) fails closed
  const noParity = cloneBundle().aztec8004
  delete noParity.aexIdentity
  delete noParity.registration
  const noParityRes = await verifyAztec8004Anchor(noParity)
  assert.equal(noParityRes.ok, false)
  assert.ok(noParityRes.errors.includes('missing_aex_identity_parity_evidence'))
})

test('verifyAztec8004Anchor validates v0.2 trustTier (T0-T3), minTrustTier, and attestationExpiryBlock', async () => {
  // Valid T2 Compliance/Stealth anchor with future expiry passes
  const t2Anchor = {
    ...cloneBundle().aztec8004,
    trustTier: 2,
    attestationExpiryBlock: 50000,
  }
  const t2Ok = await verifyAztec8004Anchor(t2Anchor, { minTrustTier: 2, currentBlock: 1000 })
  assert.equal(t2Ok.ok, true)
  assert.equal(t2Ok.derived.trustTier, 2)
  assert.equal(t2Ok.derived.trustTierLabel, 'Compliance/Stealth')
  assert.equal(t2Ok.derived.attestationExpiryBlock, 50000)

  // Expired attestation fails closed when currentBlock >= attestationExpiryBlock
  const t2Expired = await verifyAztec8004Anchor(t2Anchor, { minTrustTier: 2, currentBlock: 50000 })
  assert.equal(t2Expired.ok, false)
  assert.ok(t2Expired.errors.includes('attestation_expired'))

  // Insufficient trust tier fails closed
  const tooLow = await verifyAztec8004Anchor(t2Anchor, { minTrustTier: 3, currentBlock: 1000 })
  assert.equal(tooLow.ok, false)
  assert.ok(tooLow.errors.includes('insufficient_trust_tier'))

  // Invalid trust tier (4) fails closed
  const badTier = { ...cloneBundle().aztec8004, trustTier: 4 }
  const badTierRes = await verifyAztec8004Anchor(badTier)
  assert.equal(badTierRes.ok, false)
  assert.ok(badTierRes.errors.includes('invalid_trust_tier'))

  // T0 Sandbox combined with humanityVerified=true fails closed
  const mismatchedTier = { ...cloneBundle().aztec8004, trustTier: 0, humanityVerified: true }
  const mismatchRes = await verifyAztec8004Anchor(mismatchedTier)
  assert.equal(mismatchRes.ok, false)
  assert.ok(mismatchRes.errors.includes('trust_tier_humanity_mismatch'))
})

test('verifyAztec8004Anchor supports live mocked AEX /identity + /registration parity verification', async () => {
  const anchor = cloneBundle().aztec8004
  const expectedSha = anchor.metadataSha256
  const mockReg = anchor.registration
  const mockIdentity = anchor.aexIdentity
  delete anchor.aexIdentity
  delete anchor.registration

  const okFetch = async (url) => ({
    ok: true,
    status: 200,
    headers: new Headers({ 'X-AEX-Metadata-SHA256': expectedSha }),
    json: async () => (url.endsWith('/identity') ? mockIdentity : mockReg),
  })

  const liveOk = await verifyAztec8004Anchor(anchor, {
    identityUrl: 'https://staging.aex.human.tech/api/agent/shield-agent/identity',
    fetchImpl: okFetch,
  })
  assert.equal(liveOk.ok, true)
  assert.equal(liveOk.checks.liveAexIdentityParity, true)

  const driftedFetch = async (url) => ({
    ok: true,
    status: 200,
    headers: new Headers({ 'X-AEX-Metadata-SHA256': 'a'.repeat(64) }),
    json: async () =>
      url.endsWith('/identity') ? { ...mockIdentity, metadataSha256: 'a'.repeat(64) } : mockReg,
  })

  const liveDrift = await verifyAztec8004Anchor(anchor, {
    identityUrl: 'https://staging.aex.human.tech/api/agent/shield-agent/identity',
    fetchImpl: driftedFetch,
  })
  assert.equal(liveDrift.ok, false)
  assert.ok(liveDrift.errors.includes('live_aex_identity_parity_failed'))
})

test('verifyShieldTopupReceipt matches AEX lib/shield-cusdc.ts integer accounting & replay invariants', () => {
  // Exact BigInt floor rounding (sub-credit dust never over-mints)
  assert.equal(parseCusdcMicros('1000500'), 1_000_500n)
  assert.equal(parseCusdcMicros(0), null)
  assert.equal(parseCusdcMicros(-100), null)
  assert.equal(parseCusdcMicros('10.5'), null)
  assert.equal(cusdcMicrosToCredits('1000999'), 1000)
  assert.equal(cusdcMicrosToCredits('25000000'), 25000)
  assert.equal(
    shieldLedgerRef(VALID_BUNDLE.shieldTopup.txHash.toUpperCase()),
    VALID_BUNDLE.shieldTopup.ref
  )

  // Replay guard catches duplicate nullifier and duplicate txHash
  const guard = createNullifierReplayGuard()
  const first = verifyShieldTopupReceipt(VALID_BUNDLE.shieldTopup, {
    seenNullifiers: guard.nullifiers,
    seenTxHashes: guard.txHashes,
  })
  assert.equal(first.ok, true)
  guard.record(first.normalized.nullifier, first.normalized.txHash)

  const replayNullifier = verifyShieldTopupReceipt(
    {
      ...VALID_BUNDLE.shieldTopup,
      txHash: '0x' + 'ab'.repeat(32),
      ref: shieldLedgerRef('0x' + 'ab'.repeat(32)),
    },
    { seenNullifiers: guard.nullifiers, seenTxHashes: guard.txHashes }
  )
  assert.equal(replayNullifier.ok, false)
  assert.ok(replayNullifier.errors.includes('duplicate_nullifier'))

  // Invalid hex / zero commitment / nullifier == commitment
  const sameCommitNullifier = {
    ...VALID_BUNDLE.shieldTopup,
    nullifier: VALID_BUNDLE.shieldTopup.noteCommitment,
  }
  const sameRes = verifyShieldTopupReceipt(sameCommitNullifier)
  assert.equal(sameRes.ok, false)
  assert.ok(sameRes.errors.includes('nullifier_equals_commitment'))

  // Wrong asset, wrong network, out-of-bounds amount, wrong ref
  const badFields = {
    ...VALID_BUNDLE.shieldTopup,
    asset: 'USDC',
    aztecNetwork: 'ethereum:mainnet',
    amountCusdcMicros: '500000', // $0.50 < $1 min
    amountUsd: 0.5,
    creditsGranted: 500,
    ref: 'shield:cusdc:0xwrong',
  }
  const badRes = verifyShieldTopupReceipt(badFields)
  assert.equal(badRes.ok, false)
  assert.ok(badRes.errors.includes('asset_mismatch'))
  assert.ok(badRes.errors.includes('invalid_network'))
  assert.ok(badRes.errors.includes('amount_out_of_bounds'))
  assert.ok(badRes.errors.includes('ledger_ref_mismatch'))

  // Allowlist matches lib/shield-cusdc.ts
  assert.ok(DEFAULT_SHIELD_VERIFIER_ALLOWED_HOSTS.includes('verifier.shield.human.tech'))
})

test('verifyPiTeeAttestation enforces TEE measurement, digests, freshness, billing, and secret hygiene', () => {
  assert.ok(PRIVATE_INFERENCE_ALLOWED_HOSTS.includes('api.privateinference.ai'))

  // Expired attestation fails closed
  const expired = verifyPiTeeAttestation(VALID_BUNDLE.piTeeAttestation, {
    nowMs: Date.parse(VALID_BUNDLE.piTeeAttestation.observedAt) + DEFAULT_ATTESTATION_MAX_AGE_MS + 1000,
  })
  assert.equal(expired.ok, false)
  assert.ok(expired.errors.includes('attestation_expired'))

  // Future timestamp beyond skew fails closed
  const future = verifyPiTeeAttestation(VALID_BUNDLE.piTeeAttestation, {
    nowMs: Date.parse(VALID_BUNDLE.piTeeAttestation.observedAt) - 10 * 60 * 1000,
  })
  assert.equal(future.ok, false)
  assert.ok(future.errors.includes('attestation_from_future'))

  // Plaintext prompt or secret key leak fails closed
  const leaked = {
    ...VALID_BUNDLE.piTeeAttestation,
    prompt: 'secret wallet balance query',
    apiKey: 'pi_live_should_never_appear',
  }
  const leakedRes = verifyPiTeeAttestation(leaked, { nowMs: FIXTURE_NOW_MS })
  assert.equal(leakedRes.ok, false)
  assert.ok(leakedRes.errors.includes('plaintext_or_secret_field_forbidden'))

  // Enclave measurement allowlist mismatch, wrong provider, wrong billing, invalid digests
  const badPi = {
    ...VALID_BUNDLE.piTeeAttestation,
    providerId: 'openai',
    endpointHost: 'api.openai.com',
    markup: 0.9,
    billedCostUsd: 0.001,
    promptSha256: '0'.repeat(64),
    responseSha256: 'not-a-sha256',
  }
  const badPiRes = verifyPiTeeAttestation(badPi, {
    nowMs: FIXTURE_NOW_MS,
    expectedEnclaveMeasurements: ['0x' + 'ff'.repeat(32)],
  })
  assert.equal(badPiRes.ok, false)
  assert.ok(badPiRes.errors.includes('invalid_provider_id'))
  assert.ok(badPiRes.errors.includes('untrusted_inference_host'))
  assert.ok(badPiRes.errors.includes('enclave_measurement_not_allowlisted'))
  assert.ok(badPiRes.errors.includes('invalid_markup'))
  assert.ok(badPiRes.errors.includes('billing_cost_mismatch'))
  assert.ok(badPiRes.errors.includes('invalid_prompt_sha256'))
  assert.ok(badPiRes.errors.includes('invalid_response_sha256'))
})

test('verifyStealthBundle catches cross-section mismatches (network, wallet, agentId)', async () => {
  const mismatched = cloneBundle()
  mismatched.shieldTopup.aztecNetwork = 'aztec:mainnet'
  mismatched.aztec8004.recipientWallet = '0x' + '22'.repeat(20)
  mismatched.piTeeAttestation.agentId = 'cleansdk-agent'
  const signed = withFreshBundleIntegrity(mismatched)

  const res = await verifyStealthBundle(signed, { nowMs: FIXTURE_NOW_MS })
  assert.equal(res.ok, false)
  assert.ok(res.errors.includes('cross_section_network_mismatch'))
  assert.ok(res.errors.includes('cross_section_wallet_mismatch'))
  assert.ok(res.errors.includes('cross_section_agent_id_mismatch'))
})

test('CLI handles --fixture, --bundle, --seen-nullifiers, --json, and exits non-zero on tamper', () => {
  // 1) --fixture --json succeeds regardless of wall-clock date
  const fixtureOut = execFileSync(process.execPath, [CLI_PATH, '--fixture', '--json'], {
    encoding: 'utf8',
  })
  const fixtureJson = JSON.parse(fixtureOut)
  assert.equal(fixtureJson.ok, true)
  assert.equal(fixtureJson.fixtureClockUsed, true)

  // 2) --bundle tampered fixture exits 1 with structured JSON error summary
  const tamperedRun = spawnSync(
    process.execPath,
    [CLI_PATH, '--bundle', TAMPERED_FIXTURE_PATH, '--now', '2026-11-30T22:01:00.000Z', '--json'],
    { encoding: 'utf8' }
  )
  assert.equal(tamperedRun.status, 1)
  const tamperedJson = JSON.parse(tamperedRun.stdout)
  assert.equal(tamperedJson.ok, false)
  assert.ok(tamperedJson.errors.length >= 5)

  // 3) --seen-nullifiers rejects replay via CLI
  const dir = mkdtempSync(join(tmpdir(), 'aztec-8004-stealth-test-'))
  try {
    const nullifiersFile = join(dir, 'seen-nullifiers.json')
    writeFileSync(nullifiersFile, JSON.stringify([VALID_BUNDLE.shieldTopup.nullifier]))

    const replayRun = spawnSync(
      process.execPath,
      [CLI_PATH, '--fixture', '--seen-nullifiers', nullifiersFile, '--json'],
      { encoding: 'utf8' }
    )
    assert.equal(replayRun.status, 1)
    const replayJson = JSON.parse(replayRun.stdout)
    assert.equal(replayJson.ok, false)
    assert.ok(replayJson.errors.includes('shieldTopup:duplicate_nullifier'))
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('scripts/deploy-testnet.sh passes bash -n, exits 0 on --dry-run without aztec CLI, and never leaks secrets', () => {
  // Syntax check
  const syntaxCheck = spawnSync('bash', ['-n', DEPLOY_SCRIPT_PATH], { encoding: 'utf8' })
  assert.equal(syntaxCheck.status, 0, syntaxCheck.stderr)

  const fakeHome = mkdtempSync(join(tmpdir(), 'aztec-8004-no-aztec-home-'))
  const secretSentinel = 'aztec_sk_test_sentinel_must_never_be_printed_987654'
  const strippedPath = `${dirname(process.execPath)}:/usr/bin:/bin`

  try {
    // 1) --dry-run with aztec CLI absent exits 0, reports exact `aztec-up install 6.1.0`, and runs verifiers
    const dryRun = spawnSync('bash', [DEPLOY_SCRIPT_PATH, '--dry-run'], {
      encoding: 'utf8',
      env: {
        PATH: strippedPath,
        HOME: fakeHome,
        AZTEC_DEPLOYER_SECRET_KEY: secretSentinel,
        AZTEC_NODE_URL: 'https://testnet.aztec.network',
      },
    })
    assert.equal(dryRun.status, 0, `stderr: ${dryRun.stderr}\nstdout: ${dryRun.stdout}`)
    assert.match(dryRun.stdout, /aztec-up install 6\.1\.0/)
    assert.match(dryRun.stdout, /Overall Status\s+:\s+VERIFIED/)
    assert.match(dryRun.stdout, /AZTEC_DEPLOYER_SECRET_KEY\s+:\s+\[SET\]/)
    assert.match(dryRun.stdout, /DRY-RUN COMPLETE/)
    assert.ok(!dryRun.stdout.includes(secretSentinel), 'Secret leaked to stdout!')
    assert.ok(!dryRun.stderr.includes(secretSentinel), 'Secret leaked to stderr!')

    // 2) --execute fails closed when aztec CLI is absent and never leaks secret
    const execFail = spawnSync('bash', [DEPLOY_SCRIPT_PATH, '--execute'], {
      encoding: 'utf8',
      env: {
        PATH: strippedPath,
        HOME: fakeHome,
        AZTEC_DEPLOYER_SECRET_KEY: secretSentinel,
        AZTEC_NODE_URL: 'https://testnet.aztec.network',
      },
    })
    assert.notEqual(execFail.status, 0)
    assert.match(execFail.stderr, /aztec-up install 6\.1\.0/)
    assert.ok(!execFail.stdout.includes(secretSentinel), 'Secret leaked to stdout on --execute!')
    assert.ok(!execFail.stderr.includes(secretSentinel), 'Secret leaked to stderr on --execute!')
  } finally {
    rmSync(fakeHome, { recursive: true, force: true })
  }
})
