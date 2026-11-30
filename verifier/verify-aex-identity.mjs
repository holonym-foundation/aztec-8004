#!/usr/bin/env node
// Aztec-8004 <-> AEX Live Metadata Parity Verifier CLI (zero external dependencies, Node 22/24+).
//
// Examples:
//   node verifier/verify-aex-identity.mjs --url https://staging.aex.human.tech/api/agent/staging-privacy-guard/identity
//   node verifier/verify-aex-identity.mjs --url https://staging.aex.human.tech/api/agent/staging-privacy-guard/registration
//   node verifier/verify-aex-identity.mjs --file registration.json --agent-id shield-agent --capabilities recipes/shield-agent/capabilities.json

import { readFile } from 'node:fs/promises'
import process from 'node:process'
import {
  verifyAexUrl,
  verifyRegistrationDocument,
} from './hash-bridge.mjs'

function printUsage() {
  console.log(`Aztec-8004 <-> AEX Metadata Parity Verifier

Usage:
  verify-aex-identity.mjs --url <AEX /identity or /registration URL> [options]
  verify-aex-identity.mjs --file <path/to/registration.json> [options]

Options:
  --url <url>                Fetch and verify a live AEX /identity or /registration endpoint
  --file <path>              Verify a local EIP-8004 / AEX registration JSON file
  --agent-id <slug>          Override AEX agentId slug used to derive agent_id_hash
  --capabilities <path>      Optional capabilities.json to derive capability_hash
  --expect-sha256 <hex>      Optional expected 64-hex X-AEX-Metadata-SHA256 digest
  --no-follow-registration   For /identity URLs, do not follow registrationUrl
  --strict                   Exit non-zero if /identity and /registration digests diverge
  --json                     Output machine-readable JSON
  -h, --help                 Show this help message`)
}

function parseArgs(argv) {
  const opts = {
    url: null,
    file: null,
    agentId: null,
    capabilitiesPath: null,
    expectSha256: null,
    followRegistration: true,
    strict: false,
    json: false,
    help: false,
  }

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]
    switch (arg) {
      case '-h':
      case '--help':
        opts.help = true
        break
      case '--url':
        opts.url = argv[++i] ?? null
        break
      case '--file':
        opts.file = argv[++i] ?? null
        break
      case '--agent-id':
        opts.agentId = argv[++i] ?? null
        break
      case '--capabilities':
        opts.capabilitiesPath = argv[++i] ?? null
        break
      case '--expect-sha256':
        opts.expectSha256 = argv[++i] ?? null
        break
      case '--no-follow-registration':
        opts.followRegistration = false
        break
      case '--strict':
        opts.strict = true
        break
      case '--json':
        opts.json = true
        break
      default:
        throw new Error(`Unknown argument: ${arg}`)
    }
  }
  return opts
}

function toJsonSafe(value) {
  return JSON.parse(
    JSON.stringify(value, (_k, v) => (typeof v === 'bigint' ? v.toString(10) : v))
  )
}

function formatBool(v) {
  if (v === true) return 'PASS'
  if (v === false) return 'FAIL'
  return 'N/A'
}

function printHumanReport(report) {
  console.log('=== Aztec-8004 <-> AEX Identity Parity Report ===')
  if (report.sourceUrl) {
    console.log(`Source URL      : ${report.sourceUrl} (${report.endpointKind})`)
  } else if (report.sourceFile) {
    console.log(`Source File     : ${report.sourceFile} (local registration JSON)`)
  }
  console.log(`Overall Status  : ${report.ok ? 'VERIFIED' : 'FAILED'}`)
  if (report.agentId) {
    console.log(`Agent ID        : ${report.agentId}`)
  }

  if (report.endpointKind === 'identity') {
    console.log('\n[1] AEX /identity Endpoint')
    console.log(`  X-AEX-Metadata-SHA256 : ${report.identity.headerMetadataSha256 ?? '(missing)'}`)
    console.log(`  Body metadataSha256   : ${report.identity.bodyMetadataSha256 ?? '(missing)'}`)
    console.log(`  Header == Body        : ${formatBool(report.identity.headerMatchesBody)}`)
    console.log(`  Persisted ERC-8004    : ${report.persisted}`)
    if (report.identity.aztecFields) {
      console.log(`  Identity Field hi     : ${report.identity.aztecFields.metadata_sha256_hi}`)
      console.log(`  Identity Field lo     : ${report.identity.aztecFields.metadata_sha256_lo}`)
    }
  }

  if (report.registration) {
    const r = report.registration
    console.log(
      report.endpointKind === 'identity'
        ? `\n[2] Canonical EIP-8004 Registration (${report.registrationUrl})`
        : '\n[1] Canonical EIP-8004 Registration'
    )
    console.log(`  Name                  : ${r.name ?? '(none)'}`)
    console.log(`  Recipe                : ${r.recipeSlug ?? '(none)'}${r.recipeVersion ? ` @ ${r.recipeVersion}` : ''}`)
    console.log(`  Canonical Bytes       : ${r.canonicalByteLength}`)
    console.log(`  Recomputed SHA-256    : ${r.computedMetadataSha256}`)
    if (r.embeddedMetadataSha256) {
      console.log(`  integrity.metadata    : ${r.embeddedMetadataSha256} [${formatBool(r.checks.embeddedIntegrityMatches)}]`)
    }
    if (r.headerMetadataSha256) {
      console.log(`  X-AEX-Metadata-SHA256 : ${r.headerMetadataSha256} [${formatBool(r.checks.headerMatches)}]`)
    }
  }

  if (report.endpointKind === 'identity' && report.identityMatchesRegistration !== null) {
    console.log(`\n[3] Cross-Endpoint Parity (/identity vs /registration)`)
    console.log(`  Digests Match         : ${formatBool(report.identityMatchesRegistration)}`)
    if (report.crossEndpointWarning) {
      console.log(`  Diagnostic            : ${report.crossEndpointWarning}`)
    }
  }

  console.log('\n[Aztec-8004 Contract Arguments (AexAgentIdentity.nr)]')
  console.log(`  agent_id_hash         : ${report.aztec.agent_id_hash ?? '(provide --agent-id)'}`)
  console.log(`  metadata_sha256_hi    : ${report.aztec.metadata_sha256_hi}`)
  console.log(`  metadata_sha256_lo    : ${report.aztec.metadata_sha256_lo}`)
  console.log(`  capability_hash       : ${report.aztec.capability_hash}`)
  if (report.aztec.metadataSource) {
    console.log(`  metadata_source       : ${report.aztec.metadataSource}`)
  }
}

async function main() {
  const opts = parseArgs(process.argv.slice(2))
  if (opts.help || (!opts.url && !opts.file)) {
    printUsage()
    process.exit(opts.help ? 0 : 2)
  }
  if (opts.url && opts.file) {
    throw new Error('Specify either --url or --file, not both.')
  }

  let capabilities = null
  if (opts.capabilitiesPath) {
    capabilities = JSON.parse(await readFile(opts.capabilitiesPath, 'utf8'))
  }

  let report
  if (opts.url) {
    report = await verifyAexUrl(opts.url, {
      followRegistration: opts.followRegistration,
      strictCrossEndpoint: opts.strict,
      expectedSha256: opts.expectSha256,
      agentIdOverride: opts.agentId,
      capabilities,
    })
  } else {
    const doc = JSON.parse(await readFile(opts.file, 'utf8'))
    const reg = verifyRegistrationDocument(doc, {
      expectedHeaderSha256: opts.expectSha256,
      agentId: opts.agentId,
      capabilities,
    })
    report = {
      ok: reg.ok,
      sourceFile: opts.file,
      endpointKind: 'file',
      agentId: reg.agentId,
      registration: reg,
      aztec: reg.aztec,
    }
  }

  if (opts.json) {
    console.log(JSON.stringify(toJsonSafe(report), null, 2))
  } else {
    printHumanReport(report)
  }

  process.exit(report.ok ? 0 : 1)
}

main().catch((err) => {
  console.error(`Error: ${err instanceof Error ? err.message : String(err)}`)
  process.exit(1)
})
