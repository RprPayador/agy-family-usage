#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUTPUT="${SCRIPT_DIR}/dist"
UPDATE_PUBLIC_KEY=""
SIGNING_KEY=""
ALLOW_UNSIGNED=0
MANIFEST_SCHEMA="${AGY_MANIFEST_SCHEMA:-}"
SERVER_MANIFEST_V2_READY="${AGY_SERVER_MANIFEST_V2_READY:-}"
SERVER_REPO="${AGY_MAGPIE_SERVER_REPO:-}"
PLATFORMS=("windows-amd64" "darwin-arm64" "darwin-amd64")

while [[ $# -gt 0 ]]; do
  case "$1" in
    --output) OUTPUT="$2"; shift 2 ;;
    --public-key) UPDATE_PUBLIC_KEY="$2"; shift 2 ;;
    --signing-key) SIGNING_KEY="$2"; shift 2 ;;
    --manifest-schema) MANIFEST_SCHEMA="$2"; shift 2 ;;
    --server-manifest-v2-ready) SERVER_MANIFEST_V2_READY=1; shift ;;
    --server-repo) SERVER_REPO="$2"; shift 2 ;;
    --platforms) IFS=',' read -r -a PLATFORMS <<< "$2"; shift 2 ;;
    --allow-unsigned) ALLOW_UNSIGNED=1; shift ;;
    *) echo "Unknown arg: $1" >&2; exit 2 ;;
  esac
done

mkdir -p "$OUTPUT"
OUTPUT="$(cd "$OUTPUT" && pwd)"
cd "$SCRIPT_DIR"

VER="$(node -e 'const fs=require("fs");console.log(JSON.parse(fs.readFileSync("plugin.json","utf8")).version)')"
if [[ -z "$MANIFEST_SCHEMA" ]]; then
  MANIFEST_SCHEMA="$(node -e '
    const ver = process.argv[1];
    const parts = ver.split(".").map((s) => (/^\d+$/.test(s) ? Number.parseInt(s, 10) : -1));
    const min = [0, 4, 23];
    let isBelow = false;
    if (parts.length === 3 && parts.every((n) => Number.isInteger(n) && n >= 0)) {
      for (let i = 0; i < 3; i++) {
        if (parts[i] !== min[i]) {
          isBelow = parts[i] < min[i];
          break;
        }
      }
    }
    console.log(isBelow ? "v1" : "v2");
  ' "$VER")"
fi

case "$MANIFEST_SCHEMA" in
  v1|v2|agy-family-usage/manifest/v1|agy-family-usage/manifest/v2) ;;
  *) echo "Invalid --manifest-schema: ${MANIFEST_SCHEMA} (expected v1 or v2)" >&2; exit 2 ;;
esac
if [[ -z "$SIGNING_KEY" && "$ALLOW_UNSIGNED" != "1" ]]; then
  echo "Release builds require --signing-key to generate signed manifest.json artifacts (pass --allow-unsigned only for local development builds)." >&2
  exit 1
fi

if [[ -n "$SIGNING_KEY" ]]; then
  GATE_ARGS=(--version "$VER" --manifest-schema "$MANIFEST_SCHEMA")
  if [[ "$SERVER_MANIFEST_V2_READY" == "1" || "$SERVER_MANIFEST_V2_READY" == "true" || "$SERVER_MANIFEST_V2_READY" == "TRUE" ]]; then
    GATE_ARGS+=(--server-manifest-v2-ready)
  fi
  if [[ -n "$SERVER_REPO" ]]; then
    GATE_ARGS+=(--server-repo "$SERVER_REPO")
  fi
  go run ./cmd/agy-release gate "${GATE_ARGS[@]}"
fi

if [[ -n "$SIGNING_KEY" && -z "$UPDATE_PUBLIC_KEY" ]]; then
  UPDATE_PUBLIC_KEY="$(go run ./cmd/agy-release public "$SIGNING_KEY" | tr -d '[:space:]')"
fi

if [[ -n "$UPDATE_PUBLIC_KEY" ]]; then
  if [[ ! "$UPDATE_PUBLIC_KEY" =~ ^[a-f0-9]{64}$ ]]; then
    echo "Invalid Ed25519 public key: ${UPDATE_PUBLIC_KEY}" >&2
    exit 1
  fi
  node - "$SCRIPT_DIR" "$UPDATE_PUBLIC_KEY" <<'JS'
const fs = require('node:fs');
const path = require('node:path');
const [root, expected] = process.argv.slice(2);
const checks = [
  ['installer/install.ps1', /\$OfficialPublicKey\s*=\s*'([a-f0-9]{64})'/],
  ['installer/install.sh', /OFFICIAL_PUBLIC_KEY="([a-f0-9]{64})"/],
  ['installer/bin/cli.mjs', /OFFICIAL_PUBLIC_KEY\s*=\s*[\r\n\s]*'([a-f0-9]{64})'/],
];
for (const [rel, re] of checks) {
  const full = path.join(root, rel);
  if (!fs.existsSync(full)) {
    console.error(`Missing installer file for public key verification: ${rel}`);
    process.exit(1);
  }
  const m = fs.readFileSync(full, 'utf8').match(re);
  if (!m) {
    console.error(`Embedded Ed25519 public key not found in ${rel}`);
    process.exit(1);
  }
  if (m[1].toLowerCase() !== expected.toLowerCase()) {
    console.error(`Public key mismatch in ${rel}: embedded=${m[1]}, expected=${expected}`);
    process.exit(1);
  }
}
console.log(`Verified embedded Ed25519 public key (${expected}) across all 3 installers.`);
JS
fi

LDFLAGS="-s -w -X main.version=${VER}"
if [[ -n "$UPDATE_PUBLIC_KEY" ]]; then
  LDFLAGS="${LDFLAGS} -X main.releasePublicKey=${UPDATE_PUBLIC_KEY}"
fi

SUM_LINES=()
for PLATFORM_ID in "${PLATFORMS[@]}"; do
  GOOS_VAL="${PLATFORM_ID%%-*}"
  GOARCH_VAL="${PLATFORM_ID#*-}"
  if [[ "$GOOS_VAL" == "windows" ]]; then
    BIN_NAME="agy-usage.exe"
    ZIP_NAME="agy-usage-${VER}.zip"
    STAGE="${OUTPUT}/agy-usage"
    DESC_NAME="${VER}.json"
    REL_BIN_NAME="${VER}.exe"
  else
    BIN_NAME="agy-usage"
    ZIP_NAME="agy-usage-${VER}-${PLATFORM_ID}.zip"
    STAGE="${OUTPUT}/agy-usage-${PLATFORM_ID}"
    DESC_NAME="${VER}-${PLATFORM_ID}.json"
    REL_BIN_NAME="${VER}-${PLATFORM_ID}"
  fi

  rm -rf "$STAGE"
  mkdir -p "$STAGE"

  GOOS="$GOOS_VAL" GOARCH="$GOARCH_VAL" CGO_ENABLED=0 GOWORK=off \
    go build -mod=readonly -buildvcs=false -trimpath -ldflags "$LDFLAGS" -o "${STAGE}/${BIN_NAME}" .

  for rel in plugin.json README.md LICENSE; do
    if [[ -f "${SCRIPT_DIR}/${rel}" ]]; then
      cp "${SCRIPT_DIR}/${rel}" "${STAGE}/${rel}"
    fi
  done

  if [[ "$GOOS_VAL" == "windows" ]]; then
    cp "${SCRIPT_DIR}/hooks.json" "${STAGE}/hooks.json"
    cp "${SCRIPT_DIR}/mcp_config.json" "${STAGE}/mcp_config.json"
  else
    chmod 0755 "${STAGE}/${BIN_NAME}"
    cat > "${STAGE}/hooks.json" <<'JSON'
{
  "agy-family-usage": {
    "SessionStart": [
      {
        "type": "command",
        "command": "./agy-usage hook",
        "timeout": 15
      }
    ],
    "PreInvocation": [
      {
        "type": "command",
        "command": "./agy-usage hook",
        "timeout": 15
      }
    ],
    "PostInvocation": [
      {
        "type": "command",
        "command": "./agy-usage hook",
        "timeout": 15
      }
    ],
    "Stop": [
      {
        "type": "command",
        "command": "./agy-usage hook",
        "timeout": 20
      }
    ]
  }
}
JSON
    cat > "${STAGE}/mcp_config.json" <<'JSON'
{
  "mcpServers": {
    "family": {
      "command": "./agy-usage",
      "args": ["mcp"],
      "cwd": "${PLUGIN_ROOT}"
    }
  }
}
JSON
  fi

  if [[ -n "$SIGNING_KEY" ]]; then
    go run ./cmd/agy-release manifest --schema "$MANIFEST_SCHEMA" "$SIGNING_KEY" agy "$VER" "$STAGE" "${STAGE}/manifest.json" "$PLATFORM_ID"
    rm -f "${OUTPUT}/${DESC_NAME}"
    go run ./cmd/agy-release sign "$SIGNING_KEY" agy "$VER" "${STAGE}/${BIN_NAME}" "${OUTPUT}/${DESC_NAME}" "$PLATFORM_ID"
    cp "${STAGE}/${BIN_NAME}" "${OUTPUT}/${REL_BIN_NAME}"
  fi

  rm -f "${OUTPUT}/${ZIP_NAME}"
  (cd "$STAGE" && zip -q -r "${OUTPUT}/${ZIP_NAME}" .)
  if command -v shasum >/dev/null 2>&1; then
    ZIP_HASH="$(shasum -a 256 "${OUTPUT}/${ZIP_NAME}" | awk '{print tolower($1)}')"
  else
    ZIP_HASH="$(sha256sum "${OUTPUT}/${ZIP_NAME}" | awk '{print tolower($1)}')"
  fi
  SUM_LINES+=("${ZIP_HASH}  ${ZIP_NAME}")
  echo "Built ${PLATFORM_ID} -> ${OUTPUT}/${ZIP_NAME} (sha256=${ZIP_HASH})"
done

printf '%s\n' "${SUM_LINES[@]}" > "${OUTPUT}/SHA256SUMS.txt"
