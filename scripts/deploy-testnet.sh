#!/usr/bin/env bash
# Aztec Confidential Season — One-Command Aztec v6 Testnet Deploy & Smoke Runbook
# Target contract: contracts/aex_agent_identity (AexAgentIdentity.nr, aztec-nr v6.1.0)
#
# Safety defaults:
#   - Defaults to --dry-run (never broadcasts transactions or modifies remote state).
#   - Pass --execute explicitly to compile, test, and deploy to Aztec v6 testnet.
#   - Never prints secret values, private keys, or full environment listings.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
CONTRACT_DIR="${REPO_ROOT}/contracts/aex_agent_identity"
ARTIFACT_PATH="${CONTRACT_DIR}/target/aex_agent_identity-AexAgentIdentity.json"
VALID_FIXTURE="${REPO_ROOT}/fixtures/valid-stealth-bundle.json"

MODE="dry-run"
AZTEC_TARGET_NETWORK="${AZTEC_NETWORK:-aztec:testnet}"
VERIFY_URL=""
SKIP_CONTRACT_TESTS="0"
SKIP_VERIFIERS="0"

usage() {
  cat <<'EOF'
Aztec-8004 v6 Testnet Deploy & Smoke Runbook

Usage:
  bash scripts/deploy-testnet.sh [options]

Options:
  --dry-run              Preflight, print exact deploy plan, and run local verifiers (default)
  --execute              Compile AexAgentIdentity.nr, run aztec test, deploy to Aztec v6 testnet,
                         and run metadata-hash + stealth-receipt verifiers
  --network <id>         Target Aztec network identifier (default: aztec:testnet)
  --verify-url <url>     Optional live AEX /identity or /registration URL to smoke-check
  --skip-contract-tests  Skip `aztec test` during --execute (not recommended)
  --skip-verifiers       Skip post-deploy Node metadata & stealth-receipt verifiers
  -h, --help             Show this help message

Environment variables (values are never echoed):
  AZTEC_NODE_URL               Required for --execute (Aztec v6 testnet node / PXE URL)
  AZTEC_DEPLOYER_SECRET_KEY    Required for --execute (deployer secret key; never logged)
  AZTEC_DEPLOYER_ALIAS         Optional deployer wallet alias (default: aex-deployer)
  AZTEC_SPONSORED_FPC_ADDRESS  Optional SponsoredFPC contract address on Aztec v6 testnet
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)
      MODE="dry-run"
      shift
      ;;
    --execute)
      MODE="execute"
      shift
      ;;
    --network)
      if [[ $# -lt 2 ]]; then
        echo "[ERROR] --network requires a value" >&2
        exit 2
      fi
      AZTEC_TARGET_NETWORK="$2"
      shift 2
      ;;
    --verify-url)
      if [[ $# -lt 2 ]]; then
        echo "[ERROR] --verify-url requires a URL" >&2
        exit 2
      fi
      VERIFY_URL="$2"
      shift 2
      ;;
    --skip-contract-tests)
      SKIP_CONTRACT_TESTS="1"
      shift
      ;;
    --skip-verifiers)
      SKIP_VERIFIERS="1"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "[ERROR] Unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

# Include default Aztec v6 CLI bin dirs if present on the machine.
for aztec_bin_dir in \
  "${HOME:-}/.aztec/bin" \
  "${HOME:-}/.aztec/current/node_modules/.bin" \
  "${HOME:-}/.aztec/current/bin"; do
  if [[ -d "${aztec_bin_dir}" ]]; then
    export PATH="${aztec_bin_dir}:${PATH}"
  fi
done

TMP_DIR=""
cleanup() {
  if [[ -n "${TMP_DIR}" && -d "${TMP_DIR}" ]]; then
    rm -rf "${TMP_DIR}"
  fi
}
trap cleanup EXIT

env_presence_label() {
  local var_name="$1"
  local var_value="${!var_name:-}"
  if [[ -n "${var_value}" ]]; then
    printf 'SET'
  else
    printf 'MISSING'
  fi
}

echo "======================================================================"
echo "Aztec Confidential Season — Aztec-8004 v6 Testnet Deploy & Smoke Check"
echo "======================================================================"
echo "Mode            : ${MODE}"
echo "Target Network  : ${AZTEC_TARGET_NETWORK}"
echo "Contract Dir    : ${CONTRACT_DIR}"
echo ""

# ----------------------------------------------------------------------
# Step 1: Toolchain & Environment Preflight (zero secret echoing)
# ----------------------------------------------------------------------
echo "[1/5] Toolchain & environment preflight"

if ! command -v node >/dev/null 2>&1; then
  echo "  [ERROR] node (>=22) is required to run the Aztec-8004 verifiers." >&2
  exit 1
fi
NODE_VERSION="$(node --version)"
echo "  node            : ${NODE_VERSION}"

AZTEC_AVAILABLE="0"
AZTEC_V6_OK="0"
AZTEC_VERSION="not installed"
if command -v aztec >/dev/null 2>&1; then
  AZTEC_AVAILABLE="1"
  AZTEC_VERSION="$(aztec --version 2>/dev/null | head -n 1 || echo "unknown")"
  if [[ "${AZTEC_VERSION}" == *"6."* ]]; then
    AZTEC_V6_OK="1"
  fi
fi

NARGO_AVAILABLE="0"
NARGO_VERSION="not installed"
if command -v nargo >/dev/null 2>&1; then
  NARGO_AVAILABLE="1"
  NARGO_VERSION="$(nargo --version 2>/dev/null | head -n 1 || echo "unknown")"
fi

echo "  aztec CLI       : ${AZTEC_VERSION}"
echo "  nargo CLI       : ${NARGO_VERSION}"

if [[ "${AZTEC_AVAILABLE}" != "1" || "${AZTEC_V6_OK}" != "1" ]]; then
  echo "  [WARN] Aztec v6 CLI is not installed or not pinned to 6.x."
  echo "         Install or upgrade with:"
  echo "           curl -fsSL https://install.aztec.network | bash -s -- -y"
  echo "           aztec-up install 6.1.0"
fi

echo "  Env check (values redacted):"
echo "    AZTEC_NODE_URL              : [$(env_presence_label AZTEC_NODE_URL)]"
echo "    AZTEC_DEPLOYER_SECRET_KEY   : [$(env_presence_label AZTEC_DEPLOYER_SECRET_KEY)]"
echo "    AZTEC_DEPLOYER_ALIAS        : [$(env_presence_label AZTEC_DEPLOYER_ALIAS)]"
echo "    AZTEC_SPONSORED_FPC_ADDRESS : [$(env_presence_label AZTEC_SPONSORED_FPC_ADDRESS)]"

if [[ "${MODE}" == "execute" ]]; then
  MISSING_PREFLIGHT="0"
  if [[ "${AZTEC_AVAILABLE}" != "1" || "${AZTEC_V6_OK}" != "1" ]]; then
    echo "  [ERROR] --execute requires Aztec CLI v6 (install via: aztec-up install 6.1.0)." >&2
    MISSING_PREFLIGHT="1"
  fi
  if [[ -z "${AZTEC_NODE_URL:-}" ]]; then
    echo "  [ERROR] --execute requires AZTEC_NODE_URL to be set." >&2
    MISSING_PREFLIGHT="1"
  fi
  if [[ -z "${AZTEC_DEPLOYER_SECRET_KEY:-}" ]]; then
    echo "  [ERROR] --execute requires AZTEC_DEPLOYER_SECRET_KEY to be set." >&2
    MISSING_PREFLIGHT="1"
  fi
  if [[ "${MISSING_PREFLIGHT}" != "0" ]]; then
    exit 1
  fi
fi

# ----------------------------------------------------------------------
# Step 2: Compile AexAgentIdentity.nr
# ----------------------------------------------------------------------
echo ""
echo "[2/5] Compile AexAgentIdentity.nr (aztec-nr v6.1.0)"
if [[ "${MODE}" == "dry-run" ]]; then
  echo "  [DRY-RUN] Would run: (cd contracts/aex_agent_identity && aztec compile)"
  echo "  [DRY-RUN] Expected artifact: contracts/aex_agent_identity/target/aex_agent_identity-AexAgentIdentity.json"
else
  (
    cd "${CONTRACT_DIR}"
    aztec compile
  )
  if [[ ! -f "${ARTIFACT_PATH}" ]]; then
    echo "  [ERROR] Expected compiled contract artifact not found: ${ARTIFACT_PATH}" >&2
    exit 1
  fi
  echo "  [OK] Compiled artifact: ${ARTIFACT_PATH}"
fi

# ----------------------------------------------------------------------
# Step 3: Run Noir & Aztec TestEnvironment Contract Tests
# ----------------------------------------------------------------------
echo ""
echo "[3/5] Run AexAgentIdentity.nr contract tests"
if [[ "${SKIP_CONTRACT_TESTS}" == "1" ]]; then
  echo "  [SKIP] --skip-contract-tests specified."
elif [[ "${MODE}" == "dry-run" ]]; then
  echo "  [DRY-RUN] Would run: (cd contracts/aex_agent_identity && aztec test)"
else
  (
    cd "${CONTRACT_DIR}"
    aztec test
  )
  echo "  [OK] Contract tests passed."
fi

# ----------------------------------------------------------------------
# Step 4: Deploy AexAgentIdentity.nr to Aztec v6 Testnet
# ----------------------------------------------------------------------
echo ""
echo "[4/5] Deploy AexAgentIdentity.nr (${AZTEC_TARGET_NETWORK})"
DEPLOYER_ALIAS="${AZTEC_DEPLOYER_ALIAS:-aex-deployer}"

if [[ "${MODE}" == "dry-run" ]]; then
  echo "  [DRY-RUN] No transaction broadcast."
  echo "  [DRY-RUN] Planned deployment sequence (secret key supplied via env only):"
  echo "    1) aztec-wallet import-account --node-url \"\${AZTEC_NODE_URL}\" --alias \"${DEPLOYER_ALIAS}\" --secret-key \"<REDACTED>\""
  echo "    2) aztec-wallet deploy \"${ARTIFACT_PATH}\" --node-url \"\${AZTEC_NODE_URL}\" --from \"${DEPLOYER_ALIAS}\""
  echo "  [DRY-RUN] Re-run with --execute after installing Aztec v6 (aztec-up install 6.1.0) and setting required env vars."
else
  DEPLOY_CLI="aztec-wallet"
  if ! command -v aztec-wallet >/dev/null 2>&1; then
    DEPLOY_CLI="aztec"
  fi
  if [[ "${DEPLOY_CLI}" == "aztec-wallet" ]]; then
    aztec-wallet import-account \
      --node-url "${AZTEC_NODE_URL}" \
      --alias "${DEPLOYER_ALIAS}" \
      --secret-key "${AZTEC_DEPLOYER_SECRET_KEY}" >/dev/null
    DEPLOY_ARGS=(
      deploy "${ARTIFACT_PATH}"
      --node-url "${AZTEC_NODE_URL}"
      --from "${DEPLOYER_ALIAS}"
    )
    if [[ -n "${AZTEC_SPONSORED_FPC_ADDRESS:-}" ]]; then
      DEPLOY_ARGS+=(--payment "method=fpc-sponsored,fpc=${AZTEC_SPONSORED_FPC_ADDRESS}")
    fi
    aztec-wallet "${DEPLOY_ARGS[@]}"
  else
    aztec deploy "${ARTIFACT_PATH}" \
      --node-url "${AZTEC_NODE_URL}" \
      --secret-key "${AZTEC_DEPLOYER_SECRET_KEY}"
  fi
  echo "  [OK] Deployment command completed."
fi

# ----------------------------------------------------------------------
# Step 5: Run Metadata-Hash & Stealth-Receipt Verifiers
# ----------------------------------------------------------------------
echo ""
echo "[5/5] Run Aztec-8004 metadata-hash & stealth-receipt verifiers"
if [[ "${SKIP_VERIFIERS}" == "1" ]]; then
  echo "  [SKIP] --skip-verifiers specified."
else
  if [[ -n "${VERIFY_URL}" ]]; then
    echo "  -> Verifying live AEX endpoint: ${VERIFY_URL}"
    node "${REPO_ROOT}/verifier/verify-aex-identity.mjs" --url "${VERIFY_URL}"
  else
    TMP_DIR="$(mktemp -d)"
    REG_JSON="${TMP_DIR}/shield-agent-registration.json"
    node -e '
      const fs = require("node:fs");
      const bundle = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
      fs.writeFileSync(process.argv[2], JSON.stringify(bundle.aztec8004.registration, null, 2));
    ' "${VALID_FIXTURE}" "${REG_JSON}"

    echo "  -> Verifying EIP-8004 registration metadata hash + shield-agent capabilities"
    node "${REPO_ROOT}/verifier/verify-aex-identity.mjs" \
      --file "${REG_JSON}" \
      --agent-id shield-agent \
      --capabilities "${REPO_ROOT}/recipes/shield-agent/capabilities.json"
  fi

  echo ""
  echo "  -> Verifying Confidential AEX Execution Bundle (Aztec-8004 + Shield cUSDC + Pi TEE)"
  node "${REPO_ROOT}/verifier/verify-stealth-receipt.mjs" --fixture
fi

echo ""
echo "======================================================================"
if [[ "${MODE}" == "dry-run" ]]; then
  echo "DRY-RUN COMPLETE: preflight & offline verifiers succeeded."
else
  echo "DEPLOY & SMOKE VERIFICATION COMPLETE."
fi
echo "======================================================================"
