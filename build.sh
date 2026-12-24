#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUTPUT="${SCRIPT_DIR}/dist"
UPDATE_PUBLIC_KEY=""
SIGNING_KEY=""
PLATFORMS=("windows-amd64" "darwin-arm64" "darwin-amd64")

while [[ $# -gt 0 ]]; do
  case "$1" in
    --output) OUTPUT="$2"; shift 2 ;;
    --public-key) UPDATE_PUBLIC_KEY="$2"; shift 2 ;;
    --signing-key) SIGNING_KEY="$2"; shift 2 ;;
    --platforms) IFS=',' read -r -a PLATFORMS <<< "$2"; shift 2 ;;
    *) echo "Unknown arg: $1" >&2; exit 2 ;;
  esac
done

mkdir -p "$OUTPUT"
OUTPUT="$(cd "$OUTPUT" && pwd)"
cd "$SCRIPT_DIR"

VER="$(node -e 'const fs=require("fs");console.log(JSON.parse(fs.readFileSync("plugin.json","utf8")).version)')"
if [[ -n "$SIGNING_KEY" && -z "$UPDATE_PUBLIC_KEY" ]]; then
  UPDATE_PUBLIC_KEY="$(go run ./cmd/agy-release public "$SIGNING_KEY" | tr -d '[:space:]')"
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
    go run ./cmd/agy-release manifest "$SIGNING_KEY" agy "$VER" "$STAGE" "${STAGE}/manifest.json" "$PLATFORM_ID"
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
