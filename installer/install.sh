#!/usr/bin/env bash
set -euo pipefail

INSTALLER_VERSION="0.4.22"
DEFAULT_VERSION="0.4.22"
GITHUB_RELEASE_BASE="https://github.com/RprPayador/agy-family-usage/releases/download"

# Official 32-byte Ed25519 public key (hex) matching build.ps1 UpdatePublicKey.
OFFICIAL_PUBLIC_KEY="3878f705a8b1f3c95e4b1436de7f3092c5d61b46d2a039bf8011835ef786da2e"
MANIFEST_SCHEMA_V1="agy-family-usage/manifest/v1"
MANIFEST_SCHEMA_V2="agy-family-usage/manifest/v2"
MANIFEST_SCHEMA="$MANIFEST_SCHEMA_V2"
MANIFEST_V2_MIN_VERSION="0.4.23"
MANIFEST_CLIENT="agy"
MAX_DOWNLOAD_BYTES=67108864   # 64 MiB (aligned with internal/update/release.go Limit)
MAX_MANIFEST_BYTES=32768      # 32 KiB (aligned with internal/update/manifest.go)
MAX_EXTRACTED_BYTES=134217728 # 128 MiB zip-bomb guard
MAX_REDIRECTS=5
MAX_ZIP_ENTRIES=64
MAX_ZIP_ENTRY_BYTES=52428800
MAX_ZIP_TOTAL_BYTES=104857600

INVITE="${AGY_USAGE_INVITE:-}"
SOURCE="${AGY_USAGE_SOURCE:-auto}"
VERSION="${AGY_USAGE_VERSION:-$DEFAULT_VERSION}"
MIRROR="${AGY_USAGE_MIRROR_URL:-}"
TARGET_DIR="${AGY_USAGE_DIR:-}"
SCOPE="cli,desktop"
HISTORY=1
NO_JOIN="${AGY_USAGE_NO_JOIN:-0}"
DRY_RUN="${AGY_USAGE_DRY_RUN:-0}"
SIMULATE_PLATFORM="${AGY_USAGE_PLATFORM:-}"

usage() {
  cat <<EOF
agy-usage macOS 一键安装脚本 v${INSTALLER_VERSION}

用法:
  curl -fsSL https://github.com/RprPayador/agy-family-usage/releases/latest/download/install.sh | bash
  bash install.sh [选项]

选项:
  --invite "<邀请串>"     安装完成后自动调用 agy-usage join 加入家庭组
  --source <auto|github|mirror>
                          下载源策略，默认 auto（默认 GitHub Release；若配置了 --mirror 则优先镜像并自动回退 GitHub）
  --version <版本号>      指定插件版本，默认 ${DEFAULT_VERSION}
  --mirror <URL>          可选自定义镜像基地址（必须为 https://，也可通过环境变量 AGY_USAGE_MIRROR_URL 指定）
  --dir <目标目录>        解压目录，默认 ~/Library/Application Support/agy-usage-plugin/agy-usage
  --scope <范围>          加入时上报范围，默认 cli,desktop
  --no-history            关闭 7 天历史回填（默认开启）
  --no-join               仅安装插件，不执行 join
  --dry-run               仅实测下载、SHA-256 与 Ed25519 签名校验及环境检测，不修改本机插件与授权
  -h, --help              显示帮助信息
  -v, --cli-version       显示安装器版本
EOF
}

validate_https_url() {
  local raw="$1"
  local label="${2:-URL}"
  if [[ -z "$raw" ]]; then
    echo "[参数错误] ${label} 不能为空" >&2
    return 1
  fi
  if printf '%s' "$raw" | LC_ALL=C grep -q '[[:cntrl:][:space:]]'; then
    echo "[参数错误] ${label} 包含非法空白或控制字符" >&2
    return 1
  fi
  if [[ "$raw" != https://* ]]; then
    echo "[参数错误] 禁止非 HTTPS 协议（${label} 必须以 https:// 开头）: ${raw}" >&2
    return 1
  fi
  local rest="${raw#https://}"
  local authority="${rest%%/*}"
  authority="${authority%%\?*}"
  authority="${authority%%#*}"
  if [[ -z "$authority" ]]; then
    echo "[参数错误] ${label} 缺少有效主机名: ${raw}" >&2
    return 1
  fi
  if [[ "$authority" == *"@"* ]]; then
    echo "[参数错误] ${label} 禁止包含明文凭据" >&2
    return 1
  fi
  local host="${authority%%:*}"
  if [[ -z "$host" ]]; then
    echo "[参数错误] ${label} 缺少有效主机名: ${raw}" >&2
    return 1
  fi
  return 0
}

lookup_pinned_release() {
  local ver="$1"
  local plat="$2"
  case "${ver}:${plat}" in
    0.4.22:darwin-arm64) echo "720ca99fd0c88f9d727d25f2062f460ca19e409505112ec0a9802dbb5e89ac4d 4858832" ;;
    0.4.22:darwin-amd64) echo "5a5480cbc3eae50e8c849617eb3d7d32d27ecde671aafbf1ad3c0eb5f84c5755 5117978" ;;
    0.4.21:darwin-arm64) echo "3c29ad18e78c5e1cb2aff4513c338628ece83e036ee083649202691e79b00feb 4736152" ;;
    0.4.21:darwin-amd64) echo "d6cc7716a60a3f511a52f332b5c913dbb5776fb47f8e71cc175fa199db467cf1 4992755" ;;
    0.4.20:darwin-arm64) echo "c55f15488bd8eeac39ef6046307de2879d4dcb0052f66c87046e907462fb89c0 4638998" ;;
    0.4.20:darwin-amd64) echo "f5892348b4f1a739e993bf7e43a1460d69395d1016da8c758fe38ff92b25c81c 4884145" ;;
    0.4.19:darwin-arm64) echo "7f8726b08a86c8340a2fde4f1bf4be30444e951ebeeaae202d060b6c6c997857 4627386" ;;
    0.4.19:darwin-amd64) echo "e31d48eb6771c63d50b1a7108c0692e2911e9d8668e18febd9a26d7df55d65c6 4872454" ;;
    0.4.18:darwin-arm64) echo "3956d5dc502210d22b3dc43ad397ebc7c7faaca5c205eb672e7eb4032655767f 4626558" ;;
    0.4.18:darwin-amd64) echo "fcd645a9c18c181a175443a19435938206b960b38d6f8861d9407c1c8b588109 4871408" ;;
    0.4.17:darwin-arm64) echo "b03797c73184a39369eeecd6c8ae954fba4782ed9c4bba90807ada3ccdb8a282 4575700" ;;
    0.4.17:darwin-amd64) echo "f1ab2aaf16f211fa0bcbadb0296824d67b351f4a75d5747375dbbdefbb16cd9f 4813155" ;;
    *) echo "" ;;
  esac
}

parse_args_and_init() {
while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help)
      usage
      exit 0
      ;;
    -v|--cli-version)
      echo "${INSTALLER_VERSION}"
      exit 0
      ;;
    --no-join)
      NO_JOIN=1
      shift
      ;;
    --no-history)
      HISTORY=0
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --invite|--source|--version|--mirror|--dir|--scope)
      if [[ $# -lt 2 || "$2" == -* ]]; then
        echo "[参数错误] 参数 $1 缺少取值" >&2
        exit 2
      fi
      case "$1" in
        --invite) INVITE="$2" ;;
        --source) SOURCE="$2" ;;
        --version) VERSION="$2" ;;
        --mirror) MIRROR="$2" ;;
        --dir) TARGET_DIR="$2" ;;
        --scope) SCOPE="$2" ;;
      esac
      shift 2
      ;;
    --invite=*|--source=*|--version=*|--mirror=*|--dir=*|--scope=*)
      FLAG="${1%%=*}"
      VAL="${1#*=}"
      case "$FLAG" in
        --invite) INVITE="$VAL" ;;
        --source) SOURCE="$VAL" ;;
        --version) VERSION="$VAL" ;;
        --mirror) MIRROR="$VAL" ;;
        --dir) TARGET_DIR="$VAL" ;;
        --scope) SCOPE="$VAL" ;;
      esac
      shift
      ;;
    *)
      echo "[参数错误] 未知参数: $1（使用 --help 查看用法）" >&2
      exit 2
      ;;
  esac
done

SOURCE="$(printf '%s' "$SOURCE" | tr '[:upper:]' '[:lower:]')"
if [[ "$SOURCE" == "vps" ]]; then
  SOURCE="mirror"
fi
if [[ "$SOURCE" != "auto" && "$SOURCE" != "github" && "$SOURCE" != "mirror" ]]; then
  echo "[参数错误] 无效的 --source 值: $SOURCE（仅支持 auto | github | mirror）" >&2
  exit 2
fi
if [[ ! "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "[参数错误] 无效的版本号格式: $VERSION（应为如 0.4.22）" >&2
  exit 2
fi
MIRROR="$(printf '%s' "$MIRROR" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
while [[ "$MIRROR" == */ ]]; do
  MIRROR="${MIRROR%/}"
done
if [[ -n "$MIRROR" ]]; then
  if ! validate_https_url "$MIRROR" "--mirror"; then
    exit 2
  fi
fi
if [[ "$SOURCE" == "mirror" && -z "$MIRROR" ]]; then
  echo "[参数错误] 使用 --source mirror 时必须同时指定 --mirror <URL> 或环境变量 AGY_USAGE_MIRROR_URL" >&2
  exit 2
fi

if [[ -n "$SIMULATE_PLATFORM" ]]; then
  if [[ "$DRY_RUN" != "1" ]]; then
    echo "[参数错误] AGY_USAGE_PLATFORM 仅允许在 --dry-run 模式下使用" >&2
    exit 2
  fi
  PLATFORM_ID="$SIMULATE_PLATFORM"
else
  OS_NAME="$(uname -s)"
  ARCH_NAME="$(uname -m)"
  if [[ "$OS_NAME" != "Darwin" ]]; then
    echo "[不支持的平台] install.sh 仅支持 macOS（当前系统: ${OS_NAME}/${ARCH_NAME}）。Windows 请使用 install.ps1 或 npx agy-usage-installer。" >&2
    exit 1
  fi
  case "$ARCH_NAME" in
    arm64|aarch64) PLATFORM_ID="darwin-arm64" ;;
    x86_64|amd64)  PLATFORM_ID="darwin-amd64" ;;
    *)
      echo "[不支持的平台] 暂不支持 macOS 架构: ${ARCH_NAME}" >&2
      exit 1
      ;;
  esac
fi

case "$PLATFORM_ID" in
  darwin-arm64|darwin-amd64)
    FILENAME="agy-usage-${VERSION}-${PLATFORM_ID}.zip"
    ;;
  *)
    echo "[不支持的平台] 不支持的平台标识: ${PLATFORM_ID}" >&2
    exit 1
    ;;
esac

if [[ -z "$TARGET_DIR" ]]; then
  TARGET_DIR="${HOME}/Library/Application Support/agy-usage-plugin/agy-usage"
fi
}

sha256_file() {
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print tolower($1)}'
  elif command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print tolower($1)}'
  else
    echo ""
  fi
}

validate_zip_archive_safety() {
  local zip_path="$1"
  if command -v unzip >/dev/null 2>&1; then
    local listing
    if ! listing="$(unzip -Z -l "$zip_path" 2>/dev/null)"; then
      echo "无法读取 ZIP 压缩包目录" >&2
      return 1
    fi
    local bad_entry
    bad_entry="$(printf '%s\n' "$listing" | awk -v max_bytes="$MAX_EXTRACTED_BYTES" '
      BEGIN { total = 0 }
      NR <= 2 { next }
      /^[0-9]+ files?,/ { next }
      /^-+$/ { next }
      NF >= 9 {
        mode = $1
        size = $4 + 0
        total += size
        if (total > max_bytes) {
          print "ZIP 解压后总大小超过安全上限"
          exit 0
        }
        if (substr(mode, 1, 1) == "l") {
          print "压缩包包含符号链接条目"
          exit 0
        }
        # Reconstruct path from field 9 onward
        p = ""
        for (i = 9; i <= NF; i++) {
          p = (i == 9 ? $i : p " " $i)
        }
        if (p ~ /^\// || p ~ /\\/ || p ~ /^[A-Za-z]:/ || p == ".." || p ~ /(^|\/)\.\.(\/|$)/) {
          print "压缩包包含不安全路径条目: " p
          exit 0
        }
      }
    ')"
    if [[ -n "$bad_entry" ]]; then
      echo "$bad_entry" >&2
      return 1
    fi
    return 0
  elif command -v python3 >/dev/null 2>&1; then
    python3 - "$zip_path" "$MAX_EXTRACTED_BYTES" <<'PY'
import sys, zipfile
zip_path, max_bytes = sys.argv[1], int(sys.argv[2])
total = 0
with zipfile.ZipFile(zip_path, 'r') as zf:
    for info in zf.infolist():
        name = info.filename
        if '\x00' in name or '\\' in name or name.startswith('/') or (len(name) >= 2 and name[1] == ':'):
            sys.stderr.write(f"压缩包包含不安全路径条目: {name}\n")
            sys.exit(1)
        if any(part == '..' for part in name.split('/')):
            sys.stderr.write(f"压缩包包含路径穿越条目: {name}\n")
            sys.exit(1)
        unix_mode = (info.external_attr >> 16) & 0o170000
        if unix_mode == 0o120000:
            sys.stderr.write(f"压缩包包含符号链接条目: {name}\n")
            sys.exit(1)
        total += info.file_size
        if total > max_bytes:
            sys.stderr.write("ZIP 解压后总大小超过安全上限\n")
            sys.exit(1)
PY
    return $?
  else
    echo "缺少校验 ZIP 安全性的工具 (unzip / python3)" >&2
    return 1
  fi
}

openssl_supports_ed25519_rawin() {
  command -v openssl >/dev/null 2>&1 || return 1
  openssl version 2>/dev/null | grep -qiE '^OpenSSL 3\.' || return 1
  openssl pkeyutl -help 2>&1 | grep -q -- '-rawin' || return 1
  return 0
}

verify_ed25519_with_openssl() {
  local pub_hex="$1"
  local msg_file="$2"
  local sig_hex="$3"
  local work_dir="$4"
  local spki_hex="302a300506032b6570032100${pub_hex}"
  local pub_der="${work_dir}/pub.der"
  local sig_bin="${work_dir}/sig.bin"

  if command -v xxd >/dev/null 2>&1; then
    printf '%s' "$spki_hex" | xxd -r -p > "$pub_der"
    printf '%s' "$sig_hex" | xxd -r -p > "$sig_bin"
  elif command -v perl >/dev/null 2>&1; then
    perl -e 'print pack("H*", $ARGV[0])' "$spki_hex" > "$pub_der"
    perl -e 'print pack("H*", $ARGV[0])' "$sig_hex" > "$sig_bin"
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c 'import sys; open(sys.argv[1],"wb").write(bytes.fromhex(sys.argv[2]))' "$pub_der" "$spki_hex"
    python3 -c 'import sys; open(sys.argv[1],"wb").write(bytes.fromhex(sys.argv[2]))' "$sig_bin" "$sig_hex"
  else
    return 1
  fi

  openssl pkeyutl -verify -pubin -keyform DER -inkey "$pub_der" -rawin -in "$msg_file" -sigfile "$sig_bin" >/dev/null 2>&1
}

verify_manifest_with_node() {
  local payload_dir="$1"
  local expected_version="$2"
  local expected_platform="$3"
  local pub_hex="$4"
  local work_dir="${5:-}"
  node - "$payload_dir" "$expected_version" "$expected_platform" "$pub_hex" "$MANIFEST_SCHEMA_V1" "$MANIFEST_SCHEMA_V2" "$MANIFEST_V2_MIN_VERSION" "$MANIFEST_CLIENT" "$MAX_MANIFEST_BYTES" "$MAX_DOWNLOAD_BYTES" "$work_dir" <<'JS'
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const [payloadDir, expectedVersion, expectedPlatform, pubHexRaw, schemaV1, schemaV2, v2MinVer, client, maxManifestStr, maxFileStr, workDir] = process.argv.slice(2);
const maxManifest = Number(maxManifestStr);
const maxFile = Number(maxFileStr);
const pubHex = pubHexRaw.trim().toLowerCase();
if (!/^[a-f0-9]{64}$/.test(pubHex)) {
  console.error('内嵌 Ed25519 公钥格式无效');
  process.exit(1);
}
function parseVer(v) {
  if (typeof v !== 'string') return null;
  const parts = v.split('.');
  if (parts.length !== 3) return null;
  const nums = [];
  for (const p of parts) {
    if (!p || p.length > 6 || !/^\d+$/.test(p)) return null;
    const n = Number.parseInt(p, 10);
    if (!Number.isSafeInteger(n) || n < 0 || String(n) !== p) return null;
    nums.push(n);
  }
  return nums;
}
function v1Allowed(ver, minVer) {
  const v = parseVer(ver);
  if (!v) return false;
  const cutoff = (minVer || '').trim();
  if (!cutoff) return true;
  const mv = parseVer(cutoff);
  if (!mv) return false;
  for (let i = 0; i < 3; i += 1) {
    if (v[i] !== mv[i]) return v[i] < mv[i];
  }
  return false;
}
const manifestPath = path.join(payloadDir, 'manifest.json');
let mst;
try { mst = fs.lstatSync(manifestPath); } catch { console.error('缺少 manifest.json'); process.exit(1); }
if (!mst.isFile() || mst.isSymbolicLink() || mst.size <= 0 || mst.size > maxManifest) {
  console.error('manifest.json 非普通文件或大小超限');
  process.exit(1);
}
let m;
try { m = JSON.parse(fs.readFileSync(manifestPath, 'utf8')); } catch { console.error('manifest.json JSON 解析失败'); process.exit(1); }
if (!m || typeof m !== 'object' || Array.isArray(m) || (m.schema !== schemaV2 && m.schema !== schemaV1) || m.client !== client || !parseVer(m.version) || m.version !== expectedVersion || m.platform !== expectedPlatform) {
  console.error('manifest.json 元数据不匹配');
  process.exit(1);
}
if (m.schema === schemaV1 && !v1Allowed(m.version, v2MinVer)) {
  console.error(`manifest.json 版本 ${m.version} 已强制要求 ${schemaV2}，已拒绝 ${schemaV1} 清单`);
  process.exit(1);
}
if (typeof m.manifestHash !== 'string' || !/^[a-fA-F0-9]{64}$/.test(m.manifestHash)) {
  console.error('manifestHash 格式无效');
  process.exit(1);
}
if (typeof m.signature !== 'string' || !/^[a-fA-F0-9]{128}$/.test(m.signature.trim())) {
  console.error('signature 格式无效');
  process.exit(1);
}
if (!m.files || typeof m.files !== 'object' || Array.isArray(m.files)) {
  console.error('manifest.json files 缺失');
  process.exit(1);
}
const required = ['agy-usage', 'hooks.json', 'mcp_config.json', 'plugin.json'];
for (const req of required) {
  if (!Object.prototype.hasOwnProperty.call(m.files, req)) {
    console.error(`manifest.json 缺少必选文件: ${req}`);
    process.exit(1);
  }
}
const names = Object.keys(m.files).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
if (names.length === 0 || names.length > 64) {
  console.error('manifest.json files 清单为空或条目数超限');
  process.exit(1);
}
const mh = crypto.createHash('sha256');
for (const name of names) {
  if (!name || name.includes('/') || name.includes('\\') || name.includes('..') || name.includes('\0')) {
    console.error(`非法文件名: ${name}`);
    process.exit(1);
  }
  const entry = m.files[name];
  if (!entry || !Number.isInteger(entry.size) || entry.size <= 0 || entry.size > maxFile || typeof entry.sha256 !== 'string' || !/^[a-fA-F0-9]{64}$/.test(entry.sha256)) {
    console.error(`文件条目无效: ${name}`);
    process.exit(1);
  }
  mh.update(`${name}:${entry.size}:${entry.sha256.toLowerCase()}\n`, 'utf8');
}
const computed = mh.digest('hex').toLowerCase();
if (computed !== m.manifestHash.toLowerCase()) {
  console.error('manifestHash 校验失败');
  process.exit(1);
}
const exeSha = m.files['agy-usage'].sha256.toLowerCase();
const msgText = m.schema === schemaV2
  ? `${schemaV2}\n${m.client}\n${m.version}\n${expectedPlatform}\n${exeSha}\n${computed}\n`
  : `${schemaV1}\n${m.client}\n${m.version}\n${exeSha}\n${computed}\n`;
const msg = Buffer.from(msgText, 'utf8');
const pub = crypto.createPublicKey({
  key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(pubHex, 'hex')]),
  format: 'der',
  type: 'spki',
});
if (!crypto.verify(null, msg, pub, Buffer.from(m.signature.trim(), 'hex'))) {
  console.error('Ed25519 签名验证失败');
  process.exit(1);
}
const resolvedBase = path.resolve(payloadDir);
for (const name of names) {
  const entry = m.files[name];
  const full = path.resolve(payloadDir, name);
  if (!full.startsWith(resolvedBase + path.sep)) {
    console.error(`文件路径越界: ${name}`);
    process.exit(1);
  }
  let st;
  try { st = fs.lstatSync(full); } catch { console.error(`缺少文件: ${name}`); process.exit(1); }
  if (!st.isFile() || st.isSymbolicLink() || st.size !== entry.size || st.size > maxFile) {
    console.error(`文件类型或大小不匹配: ${name}`);
    process.exit(1);
  }
  const data = fs.readFileSync(full);
  const sum = crypto.createHash('sha256').update(data).digest('hex').toLowerCase();
  if (sum !== entry.sha256.toLowerCase()) {
    console.error(`文件 SHA-256 不匹配: ${name}`);
    process.exit(1);
  }
}
const expectedSet = new Set([...names, 'manifest.json']);
const optionalDocSet = new Set(['README.md', 'LICENSE']);
let dirEntries;
try { dirEntries = fs.readdirSync(payloadDir, { withFileTypes: true }); } catch { console.error('无法读取解压目录'); process.exit(1); }
const actualSet = new Set();
for (const entry of dirEntries) {
  if (entry.isSymbolicLink()) {
    console.error(`解压目录包含未在 manifest.json 中声明的符号链接: ${entry.name}`);
    process.exit(1);
  }
  if (entry.isDirectory()) {
    console.error(`解压目录包含未在 manifest.json 中声明的额外子目录: ${entry.name}`);
    process.exit(1);
  }
  if (!entry.isFile()) {
    console.error(`解压目录包含未在 manifest.json 中声明的非普通文件: ${entry.name}`);
    process.exit(1);
  }
  if (!expectedSet.has(entry.name) && !optionalDocSet.has(entry.name)) {
    console.error(`解压目录包含未在 manifest.json 中声明的额外文件: ${entry.name}`);
    process.exit(1);
  }
  if (expectedSet.has(entry.name)) {
    actualSet.add(entry.name);
  }
}
if (actualSet.size !== expectedSet.size) {
  const missing = [...expectedSet].filter((x) => !actualSet.has(x));
  console.error(`解压目录文件集合与 manifest.json 不一致，缺少文件: ${missing.join(', ')}`);
  process.exit(1);
}
if (workDir) {
  const verifiedList = [...expectedSet].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  fs.writeFileSync(path.join(workDir, 'verified-files.txt'), verifiedList.join('\n') + '\n', 'utf8');
}
console.log(`${computed} ${names.length} node`);
JS
}

verify_manifest_with_python() {
  local payload_dir="$1"
  local expected_version="$2"
  local expected_platform="$3"
  local pub_hex="$4"
  local mode="${5:-0}"
  local work_dir="${6:-}"
  python3 - "$payload_dir" "$expected_version" "$expected_platform" "$pub_hex" "$MANIFEST_SCHEMA_V1" "$MANIFEST_SCHEMA_V2" "$MANIFEST_V2_MIN_VERSION" "$MANIFEST_CLIENT" "$MAX_MANIFEST_BYTES" "$MAX_DOWNLOAD_BYTES" "$mode" "$work_dir" <<'PY'
import hashlib, json, os, re, stat, sys

payload_dir, expected_ver, expected_plat, pub_hex, schema_v1, schema_v2, v2_min_ver, client, max_m, max_f, mode, work_dir = sys.argv[1:13]
max_m, max_f = int(max_m), int(max_f)
pub_hex = pub_hex.strip().lower()
if not re.fullmatch(r'[a-f0-9]{64}', pub_hex):
    sys.stderr.write('内嵌 Ed25519 公钥格式无效\n')
    sys.exit(1)

def parse_ver(v):
    if not isinstance(v, str):
        return None
    parts = v.split('.')
    if len(parts) != 3:
        return None
    nums = []
    for p in parts:
        if not p or len(p) > 6 or not p.isdigit():
            return None
        n = int(p)
        if n < 0 or str(n) != p:
            return None
        nums.append(n)
    return tuple(nums)

def v1_allowed(ver, min_ver):
    v = parse_ver(ver)
    if v is None:
        return False
    cutoff = (min_ver or '').strip()
    if not cutoff:
        return True
    mv = parse_ver(cutoff)
    if mv is None:
        return False
    return v < mv

mpath = os.path.join(payload_dir, 'manifest.json')
try:
    mst = os.lstat(mpath)
except OSError:
    sys.stderr.write('缺少 manifest.json\n')
    sys.exit(1)
if not stat.S_ISREG(mst.st_mode) or mst.st_size <= 0 or mst.st_size > max_m:
    sys.stderr.write('manifest.json 非普通文件或大小超限\n')
    sys.exit(1)

try:
    with open(mpath, 'rb') as f:
        m = json.loads(f.read().decode('utf-8'))
except Exception:
    sys.stderr.write('manifest.json JSON 解析失败\n')
    sys.exit(1)

m_schema = m.get('schema') if isinstance(m, dict) else None
if not isinstance(m, dict) or m_schema not in (schema_v2, schema_v1) or m.get('client') != client or parse_ver(m.get('version')) is None or m.get('version') != expected_ver or m.get('platform') != expected_plat:
    sys.stderr.write('manifest.json 元数据不匹配\n')
    sys.exit(1)
if m_schema == schema_v1 and not v1_allowed(expected_ver, v2_min_ver):
    sys.stderr.write(f'manifest.json 版本 {expected_ver} 已强制要求 {schema_v2}，已拒绝 {schema_v1} 清单\n')
    sys.exit(1)

mhash = m.get('manifestHash', '')
sig_hex = (m.get('signature', '') or '').strip()
if not isinstance(mhash, str) or not re.fullmatch(r'[a-fA-F0-9]{64}', mhash):
    sys.stderr.write('manifestHash 格式无效\n')
    sys.exit(1)
if not isinstance(sig_hex, str) or not re.fullmatch(r'[a-fA-F0-9]{128}', sig_hex):
    sys.stderr.write('signature 格式无效\n')
    sys.exit(1)

files = m.get('files')
if not isinstance(files, dict) or not files or len(files) > 64:
    sys.stderr.write('manifest.json files 缺失或条目数超限\n')
    sys.exit(1)

for req in ('agy-usage', 'hooks.json', 'mcp_config.json', 'plugin.json'):
    if req not in files:
        sys.stderr.write(f'manifest.json 缺少必选文件: {req}\n')
        sys.exit(1)

mh = hashlib.sha256()
names = sorted(files.keys())
for name in names:
    if not name or '/' in name or '\\' in name or '..' in name or '\x00' in name:
        sys.stderr.write(f'非法文件名: {name}\n')
        sys.exit(1)
    entry = files[name]
    if not isinstance(entry, dict):
        sys.stderr.write(f'文件条目无效: {name}\n')
        sys.exit(1)
    exp_size = entry.get('size')
    exp_sha = entry.get('sha256', '')
    if not isinstance(exp_size, int) or isinstance(exp_size, bool) or exp_size <= 0 or exp_size > max_f or not isinstance(exp_sha, str) or not re.fullmatch(r'[a-fA-F0-9]{64}', exp_sha):
        sys.stderr.write(f'文件条目无效: {name}\n')
        sys.exit(1)
    mh.update(f'{name}:{exp_size}:{exp_sha.lower()}\n'.encode('utf-8'))

computed = mh.hexdigest().lower()
if computed != mhash.lower():
    sys.stderr.write('manifestHash 校验失败\n')
    sys.exit(1)

exe_sha = files['agy-usage']['sha256'].lower()
if m_schema == schema_v2:
    msg = f'{schema_v2}\n{client}\n{expected_ver}\n{expected_plat}\n{exe_sha}\n{computed}\n'.encode('utf-8')
else:
    msg = f'{schema_v1}\n{client}\n{expected_ver}\n{exe_sha}\n{computed}\n'.encode('utf-8')

expected_set = set(names)
expected_set.add('manifest.json')
optional_doc_set = {'README.md', 'LICENSE'}

def write_verified_list():
    if work_dir:
        list_file = os.path.join(work_dir, 'verified-files.txt')
        with open(list_file, 'w', encoding='utf-8') as lf:
            for item in sorted(expected_set):
                lf.write(item + '\n')

def verify_disk_files():
    base_real = os.path.realpath(payload_dir)
    for name in names:
        entry = files[name]
        exp_size = entry['size']
        exp_sha = entry['sha256'].lower()
        full = os.path.join(payload_dir, name)
        try:
            st = os.lstat(full)
        except OSError:
            sys.stderr.write(f'缺少文件: {name}\n')
            sys.exit(1)
        if not stat.S_ISREG(st.st_mode) or st.st_size != exp_size or st.st_size > max_f:
            sys.stderr.write(f'文件类型或大小不匹配: {name}\n')
            sys.exit(1)
        if os.path.realpath(full) != os.path.join(base_real, name):
            sys.stderr.write(f'文件路径越界: {name}\n')
            sys.exit(1)
        h = hashlib.sha256()
        total = 0
        with open(full, 'rb') as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_f:
                    sys.stderr.write(f'文件大小超限: {name}\n')
                    sys.exit(1)
                h.update(chunk)
        actual_sha = h.hexdigest().lower()
        if total != exp_size or actual_sha != exp_sha:
            sys.stderr.write(f'文件 SHA-256 不匹配: {name}\n')
            sys.exit(1)

    try:
        dir_names = os.listdir(payload_dir)
    except OSError:
        sys.stderr.write('无法读取解压目录\n')
        sys.exit(1)
    actual_set = set()
    for dname in dir_names:
        dfull = os.path.join(payload_dir, dname)
        try:
            dst = os.lstat(dfull)
        except OSError:
            sys.stderr.write(f'无法检查解压目录条目: {dname}\n')
            sys.exit(1)
        if stat.S_ISLNK(dst.st_mode):
            sys.stderr.write(f'解压目录包含未在 manifest.json 中声明的符号链接: {dname}\n')
            sys.exit(1)
        if stat.S_ISDIR(dst.st_mode):
            sys.stderr.write(f'解压目录包含未在 manifest.json 中声明的额外子目录: {dname}\n')
            sys.exit(1)
        if not stat.S_ISREG(dst.st_mode):
            sys.stderr.write(f'解压目录包含未在 manifest.json 中声明的非普通文件: {dname}\n')
            sys.exit(1)
        if dname not in expected_set and dname not in optional_doc_set:
            sys.stderr.write(f'解压目录包含未在 manifest.json 中声明的额外文件: {dname}\n')
            sys.exit(1)
        if dname in expected_set:
            actual_set.add(dname)
    if actual_set != expected_set:
        missing = sorted(expected_set - actual_set)
        sys.stderr.write(f'解压目录文件集合与 manifest.json 不一致，缺少文件: {", ".join(missing)}\n')
        sys.exit(1)
if mode == 'openssl-prepare':
    if not work_dir:
        sys.stderr.write('缺少 OpenSSL 验签工作目录\n')
        sys.exit(1)
    msg_file = os.path.join(work_dir, 'msg.bin')
    with open(msg_file, 'wb') as f:
        f.write(msg)
    print(f'{computed} {len(names)} {sig_hex.lower()}')
    sys.exit(0)
elif mode == 'openssl-verify-files':
    verify_disk_files()
    write_verified_list()
    print(f'{computed} {len(names)} openssl3')
    sys.exit(0)
elif mode not in ('0', 'direct'):
    sys.stderr.write(f'未知验签模式: {mode}\n')
    sys.exit(1)

pub_bytes = bytes.fromhex(pub_hex)
sig_bytes = bytes.fromhex(sig_hex)

# Try native cryptography package first if installed, otherwise pure-Python RFC 8032.
try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    Ed25519PublicKey.from_public_bytes(pub_bytes).verify(sig_bytes, msg)
    verify_disk_files()
    write_verified_list()
    print(f'{computed} {len(names)} python3-cryptography')
    sys.exit(0)
except ImportError:
    pass
except Exception:
    sys.stderr.write('Ed25519 签名验证失败\n')
    sys.exit(1)

# Pure-Python RFC 8032 Ed25519 verifier (stdlib only).
P = (1 << 255) - 19
L = (1 << 252) + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, P - 2, P)) % P
I_CONST = pow(2, (P - 1) // 4, P)
BY = (4 * pow(5, P - 2, P)) % P

def recover_x(y, sign):
    if y >= P:
        return None
    x2 = ((y * y - 1) * pow(D * y * y + 1, P - 2, P)) % P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = (x * I_CONST) % P
    if (x * x - x2) % P != 0:
        return None
    if (x & 1) != sign:
        x = P - x
    return x

BX = recover_x(BY, 0)
B = (BX, BY, 1, (BX * BY) % P)

def point_add(p1, p2):
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % P
    b = ((y1 + x1) * (y2 + x2)) % P
    c = (2 * D * t1 * t2) % P
    d = (2 * z1 * z2) % P
    e = (b - a) % P
    f = (d - c) % P
    g = (d + c) % P
    h = (b + a) % P
    return ((e * f) % P, (g * h) % P, (f * g) % P, (e * h) % P)

def point_mul(s, p):
    q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            q = point_add(q, p)
        p = point_add(p, p)
        s >>= 1
    return q

def decode_point(b):
    if len(b) != 32:
        return None
    y = int.from_bytes(b, 'little')
    sign = (y >> 255) & 1
    y &= (1 << 255) - 1
    x = recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % P)

def point_equal(p1, p2):
    return (p1[0] * p2[2] - p2[0] * p1[2]) % P == 0 and (p1[1] * p2[2] - p2[1] * p1[2]) % P == 0

A = decode_point(pub_bytes)
R = decode_point(sig_bytes[:32])
S = int.from_bytes(sig_bytes[32:], 'little')
if A is None or R is None or S >= L:
    sys.stderr.write('Ed25519 公钥或签名解码失败\n')
    sys.exit(1)

k = int.from_bytes(hashlib.sha512(sig_bytes[:32] + pub_bytes + msg).digest(), 'little') % L
lhs = point_mul(S, B)
rhs = point_add(R, point_mul(k, A))
if not point_equal(lhs, rhs):
    sys.stderr.write('Ed25519 签名验证失败\n')
    sys.exit(1)
verify_disk_files()
write_verified_list()
print(f'{computed} {len(names)} python3-pure')
PY
}

verify_manifest_with_perl() {
  local payload_dir="$1"
  local expected_version="$2"
  local expected_platform="$3"
  local pub_hex="$4"
  local work_dir="${5:-}"
  perl - "$payload_dir" "$expected_version" "$expected_platform" "$pub_hex" "$MANIFEST_SCHEMA_V1" "$MANIFEST_SCHEMA_V2" "$MANIFEST_V2_MIN_VERSION" "$MANIFEST_CLIENT" "$MAX_MANIFEST_BYTES" "$MAX_DOWNLOAD_BYTES" "$work_dir" <<'PL'
use strict;
use warnings;
use Digest::SHA qw(sha256_hex sha512);
use JSON::PP qw(decode_json);
use Math::BigInt;

my ($payload_dir, $exp_ver, $exp_plat, $pub_hex, $schema_v1, $schema_v2, $v2_min_ver, $client, $max_m, $max_f, $work_dir) = @ARGV;
$pub_hex = lc($pub_hex);
die "内嵌 Ed25519 公钥格式无效\n" unless $pub_hex =~ /^[a-f0-9]{64}$/;

sub parse_ver {
  my ($v) = @_;
  return undef unless defined $v && !ref($v);
  my @parts = split(/\./, $v, -1);
  return undef unless @parts == 3;
  my @nums;
  for my $p (@parts) {
    return undef if length($p) == 0 || length($p) > 6 || $p !~ /^[0-9]+$/;
    my $n = int($p);
    return undef if "$n" ne $p;
    push @nums, $n;
  }
  return \@nums;
}

sub v1_allowed {
  my ($ver, $min_ver) = @_;
  my $v = parse_ver($ver);
  return 0 unless defined $v;
  $min_ver //= '';
  $min_ver =~ s/^\s+|\s+$//g;
  return 1 if $min_ver eq '';
  my $mv = parse_ver($min_ver);
  return 0 unless defined $mv;
  for my $i (0..2) {
    return ($v->[$i] < $mv->[$i] ? 1 : 0) if $v->[$i] != $mv->[$i];
  }
  return 0;
}

my $mpath = "$payload_dir/manifest.json";
die "缺少 manifest.json\n" unless -e $mpath && !-l $mpath && -f $mpath;
my $msize = -s $mpath;
die "manifest.json 大小超限\n" if !$msize || $msize > $max_m;

open my $mfh, '<:raw', $mpath or die "无法读取 manifest.json\n";
local $/;
my $mraw = <$mfh>;
close $mfh;

my $m = eval { decode_json($mraw) };
die "manifest.json JSON 解析失败\n" if $@ || ref($m) ne 'HASH';
my $m_schema = $m->{schema} // '';
die "manifest.json 元数据不匹配\n"
  if ($m_schema ne $schema_v2 && $m_schema ne $schema_v1)
  || ($m->{client} // '') ne $client
  || !defined(parse_ver($m->{version}))
  || ($m->{version} // '') ne $exp_ver
  || ($m->{platform} // '') ne $exp_plat;
die "manifest.json 版本 $exp_ver 已强制要求 $schema_v2，已拒绝 $schema_v1 清单\n"
  if $m_schema eq $schema_v1 && !v1_allowed($exp_ver, $v2_min_ver);

my $mhash = lc($m->{manifestHash} // '');
my $sig_hex = lc($m->{signature} // '');
$sig_hex =~ s/^\s+|\s+$//g;
die "manifestHash 格式无效\n" unless $mhash =~ /^[a-f0-9]{64}$/;
die "signature 格式无效\n" unless $sig_hex =~ /^[a-f0-9]{128}$/;

my $files = $m->{files};
die "manifest.json files 缺失或条目数超限\n" unless ref($files) eq 'HASH' && keys(%$files) > 0 && keys(%$files) <= 64;
for my $req ('agy-usage', 'hooks.json', 'mcp_config.json', 'plugin.json') {
  die "manifest.json 缺少必选文件: $req\n" unless exists $files->{$req};
}

my $mh_ctx = Digest::SHA->new(256);
my @names = sort keys %$files;
for my $name (@names) {
  die "非法文件名: $name\n" if !$name || $name =~ m{[/\\\x00]} || $name =~ /\.\./;
  my $entry = $files->{$name};
  die "文件条目无效: $name\n" unless ref($entry) eq 'HASH';
  my $esize = $entry->{size};
  my $esha = lc($entry->{sha256} // '');
  die "文件条目无效: $name\n" unless defined($esize) && $esize =~ /^[1-9][0-9]*$/ && $esize <= $max_f && $esha =~ /^[a-f0-9]{64}$/;
  $mh_ctx->add("$name:$esize:$esha\n");
}

my $computed = lc($mh_ctx->hexdigest);
die "manifestHash 校验失败\n" if $computed ne $mhash;

my $exe_sha = lc($files->{'agy-usage'}->{sha256});
my $msg = $m_schema eq $schema_v2
  ? "$schema_v2\n$client\n$exp_ver\n$exp_plat\n$exe_sha\n$computed\n"
  : "$schema_v1\n$client\n$exp_ver\n$exe_sha\n$computed\n";
my $pub_bytes = pack('H*', $pub_hex);
my $sig_bytes = pack('H*', $sig_hex);

# Pure-Perl RFC 8032 Ed25519 verifier (core modules only).
my $P = Math::BigInt->new(1)->blsft(255)->bsub(19);
my $L = Math::BigInt->new(1)->blsft(252)->badd('27742317777372353535851937790883648493');
my $P_M2 = $P->copy->bsub(2);
my $P_P3_8 = $P->copy->badd(3)->brsft(3);
my $P_M1_4 = $P->copy->bsub(1)->brsft(2);

sub modp {
  my ($x) = @_;
  my $r = $x->copy->bmod($P);
  $r->badd($P) if $r->is_neg;
  return $r;
}
sub invp {
  my ($x) = @_;
  return modp($x)->bmodpow($P_M2, $P);
}

my $D = modp(Math::BigInt->new(-121665)->bmul(invp(Math::BigInt->new(121666))));
my $TWO_D = modp($D->copy->bmul(2));
my $I_CONST = Math::BigInt->new(2)->bmodpow($P_M1_4, $P);
my $BY = modp(Math::BigInt->new(4)->bmul(invp(Math::BigInt->new(5))));

sub bytes_le_to_int {
  my ($bytes) = @_;
  my $hex = unpack('H*', reverse($bytes));
  return Math::BigInt->from_hex('0x' . $hex);
}

sub recover_x {
  my ($y, $sign) = @_;
  return undef if $y->bcmp($P) >= 0;
  my $y2 = modp($y->copy->bmul($y));
  my $u = modp($y2->copy->bsub(1));
  my $v = modp($D->copy->bmul($y2)->badd(1));
  my $x2 = modp($u->copy->bmul(invp($v)));
  if ($x2->is_zero) {
    return $sign ? undef : Math::BigInt->bzero();
  }
  my $x = $x2->copy->bmodpow($P_P3_8, $P);
  if (!modp($x->copy->bmul($x)->bsub($x2))->is_zero) {
    $x = modp($x->copy->bmul($I_CONST));
  }
  return undef if !modp($x->copy->bmul($x)->bsub($x2))->is_zero;
  if (($x->copy->band(1)->is_odd ? 1 : 0) != $sign) {
    $x = $P->copy->bsub($x);
  }
  return $x;
}

sub decode_point {
  my ($b) = @_;
  return undef if length($b) != 32;
  my @raw = unpack('C32', $b);
  my $sign = ($raw[31] >> 7) & 1;
  $raw[31] &= 0x7f;
  my $y = bytes_le_to_int(pack('C32', @raw));
  my $x = recover_x($y, $sign);
  return undef unless defined $x;
  return [$x, $y, Math::BigInt->bone(), modp($x->copy->bmul($y))];
}

sub point_add {
  my ($p1, $p2) = @_;
  my ($x1, $y1, $z1, $t1) = @$p1;
  my ($x2, $y2, $z2, $t2) = @$p2;
  my $a = modp($y1->copy->bsub($x1)->bmul($y2->copy->bsub($x2)));
  my $b = modp($y1->copy->badd($x1)->bmul($y2->copy->badd($x2)));
  my $c = modp($TWO_D->copy->bmul($t1)->bmul($t2));
  my $d = modp($z1->copy->bmul($z2)->bmul(2));
  my $e = modp($b->copy->bsub($a));
  my $f = modp($d->copy->bsub($c));
  my $g = modp($d->copy->badd($c));
  my $h = modp($b->copy->badd($a));
  return [modp($e->copy->bmul($f)), modp($g->copy->bmul($h)), modp($f->copy->bmul($g)), modp($e->copy->bmul($h))];
}

sub point_mul {
  my ($s, $p) = @_;
  my $q = [Math::BigInt->bzero(), Math::BigInt->bone(), Math::BigInt->bone(), Math::BigInt->bzero()];
  my $k = $s->copy;
  my $cur = $p;
  while (!$k->is_zero) {
    $q = point_add($q, $cur) if $k->is_odd;
    $cur = point_add($cur, $cur);
    $k->brsft(1);
  }
  return $q;
}

my $BX = recover_x($BY, 0);
my $B = [$BX, $BY, Math::BigInt->bone(), modp($BX->copy->bmul($BY))];
my $A = decode_point($pub_bytes);
my $R_bytes = substr($sig_bytes, 0, 32);
my $R = decode_point($R_bytes);
my $S = bytes_le_to_int(substr($sig_bytes, 32, 32));
die "Ed25519 公钥或签名解码失败\n" if !defined($A) || !defined($R) || $S->bcmp($L) >= 0;

my $h_digest = sha512($R_bytes . $pub_bytes . $msg);
my $k = bytes_le_to_int($h_digest)->bmod($L);
my $lhs = point_mul($S, $B);
my $rhs = point_add($R, point_mul($k, $A));

my $eq_x = modp($lhs->[0]->copy->bmul($rhs->[2])->bsub($rhs->[0]->copy->bmul($lhs->[2])))->is_zero;
my $eq_y = modp($lhs->[1]->copy->bmul($rhs->[2])->bsub($rhs->[1]->copy->bmul($lhs->[2])))->is_zero;
die "Ed25519 签名验证失败\n" unless $eq_x && $eq_y;

for my $name (@names) {
  my $entry = $files->{$name};
  my $esize = $entry->{size};
  my $esha = lc($entry->{sha256});
  my $full = "$payload_dir/$name";
  die "缺少或非普通文件: $name\n" unless -e $full && !-l $full && -f $full;
  my $asize = -s $full;
  die "文件大小不匹配: $name\n" if $asize != $esize || $asize > $max_f;
  open my $fh, '<:raw', $full or die "无法读取文件: $name\n";
  my $fctx = Digest::SHA->new(256);
  $fctx->addfile($fh);
  close $fh;
  my $asha = lc($fctx->hexdigest);
  die "文件 SHA-256 不匹配: $name\n" if $asha ne $esha;
}

my %expected_set = map { $_ => 1 } (@names, 'manifest.json');
my %optional_doc_set = ('README.md' => 1, 'LICENSE' => 1);
opendir(my $dh, $payload_dir) or die "无法读取解压目录\n";
my @dir_entries = readdir($dh);
closedir($dh);
my %actual_set;
for my $dname (@dir_entries) {
  next if $dname eq '.' || $dname eq '..';
  my $dfull = "$payload_dir/$dname";
  lstat($dfull) or die "无法检查解压目录条目: $dname\n";
  if (-l _) {
    die "解压目录包含未在 manifest.json 中声明的符号链接: $dname\n";
  }
  if (-d _) {
    die "解压目录包含未在 manifest.json 中声明的额外子目录: $dname\n";
  }
  if (!-f _) {
    die "解压目录包含未在 manifest.json 中声明的非普通文件: $dname\n";
  }
  if (!exists $expected_set{$dname} && !exists $optional_doc_set{$dname}) {
    die "解压目录包含未在 manifest.json 中声明的额外文件: $dname\n";
  }
  $actual_set{$dname} = 1 if exists $expected_set{$dname};
}
if (scalar(keys %actual_set) != scalar(keys %expected_set)) {
  my @missing = sort grep { !exists $actual_set{$_} } keys %expected_set;
  die "解压目录文件集合与 manifest.json 不一致，缺少文件: " . join(', ', @missing) . "\n";
}

if (defined($work_dir) && $work_dir ne '') {
  open my $lfh, '>:raw', "$work_dir/verified-files.txt" or die "无法写入已验签文件清单\n";
  for my $item (sort keys %expected_set) {
    print $lfh "$item\n";
  }
  close $lfh;
}

print "$computed " . scalar(@names) . " perl-pure\n";
PL
}

verify_staged_manifest() {
  local payload_dir="$1"
  local expected_version="$2"
  local expected_platform="$3"
  local work_dir="$4"
  local result=""

  # Priority 1: OpenSSL 3 native Ed25519 verification (-rawin) paired with Python 3 manifest parser
  if openssl_supports_ed25519_rawin && command -v python3 >/dev/null 2>&1; then
    if result="$(verify_manifest_with_python "$payload_dir" "$expected_version" "$expected_platform" "$OFFICIAL_PUBLIC_KEY" "openssl-prepare" "$work_dir")"; then
      local computed_hash file_count sig_hex
      read -r computed_hash file_count sig_hex <<< "$result"
      if verify_ed25519_with_openssl "$OFFICIAL_PUBLIC_KEY" "${work_dir}/msg.bin" "$sig_hex" "$work_dir"; then
        rm -f "${work_dir}/msg.bin"
        local verify_result="" verify_hash="" verify_count="" verify_backend=""
        if verify_result="$(verify_manifest_with_python "$payload_dir" "$expected_version" "$expected_platform" "$OFFICIAL_PUBLIC_KEY" "openssl-verify-files" "$work_dir")"; then
          read -r verify_hash verify_count verify_backend <<< "$verify_result"
          if [[ "$verify_hash" != "$computed_hash" || "$verify_count" != "$file_count" ]]; then
            rm -f "${work_dir}/verified-files.txt"
            echo "manifest.json 验签前后摘要不一致 (openssl3)" >&2
            return 1
          fi
          echo "${verify_hash} ${verify_count} ${verify_backend}"
          return 0
        else
          rm -f "${work_dir}/verified-files.txt"
          return 1
        fi
      else
        rm -f "${work_dir}/msg.bin" "${work_dir}/verified-files.txt"
        echo "Ed25519 签名验证失败 (openssl3)" >&2
        return 1
      fi
    else
      rm -f "${work_dir}/msg.bin" "${work_dir}/verified-files.txt"
      return 1
    fi
  fi

  # Priority 2: Node.js 18+ built-in node:crypto Ed25519 verifier
  if command -v node >/dev/null 2>&1; then
    local node_major
    node_major="$(node -p 'Number(process.versions.node.split(".")[0])' 2>/dev/null || echo 0)"
    if [[ "$node_major" -ge 18 ]]; then
      verify_manifest_with_node "$payload_dir" "$expected_version" "$expected_platform" "$OFFICIAL_PUBLIC_KEY" "$work_dir"
      return $?
    fi
  fi

  # Priority 3: Python 3 (cryptography if installed, else pure-Python stdlib RFC 8032)
  if command -v python3 >/dev/null 2>&1; then
    verify_manifest_with_python "$payload_dir" "$expected_version" "$expected_platform" "$OFFICIAL_PUBLIC_KEY" 0 "$work_dir"
    return $?
  fi

  # Priority 4: Perl (pure-Perl stdlib RFC 8032, preinstalled on macOS)
  if command -v perl >/dev/null 2>&1; then
    verify_manifest_with_perl "$payload_dir" "$expected_version" "$expected_platform" "$OFFICIAL_PUBLIC_KEY" "$work_dir"
    return $?
  fi

  echo "未找到可用的 Ed25519 验签运行时（需要 OpenSSL 3 / Node.js 18+ / Python 3 / Perl），已严格拒绝安装" >&2
  return 1
}

resolve_staged_payload_dir() {
  local stage_dir="$1"
  if [[ -f "${stage_dir}/plugin.json" ]]; then
    printf '%s\n' "$stage_dir"
    return 0
  fi

  local entries=()
  local entry
  while IFS= read -r -d '' entry; do
    entries+=("$entry")
  done < <(find "$stage_dir" -mindepth 1 -maxdepth 1 -print0)

  if [[ "${#entries[@]}" -eq 1 && ! -L "${entries[0]}" && -d "${entries[0]}" && -f "${entries[0]}/plugin.json" ]]; then
    printf '%s\n' "${entries[0]}"
    return 0
  fi

  if [[ "${#entries[@]}" -gt 1 ]]; then
    local candidate=""
    for entry in "${entries[@]}"; do
      if [[ ! -L "$entry" && -d "$entry" && -f "${entry}/plugin.json" ]]; then
        candidate="$entry"
        break
      fi
    done
    if [[ -n "$candidate" ]]; then
      local extras=()
      for entry in "${entries[@]}"; do
        if [[ "$entry" != "$candidate" ]]; then
          extras+=("${entry##*/}")
        fi
      done
      echo "压缩包顶层目录包含未在 manifest.json 中声明的额外文件或子目录: ${extras[*]}" >&2
      return 1
    fi
  fi

  printf '%s\n' "$stage_dir"
  return 0
}

deploy_verified_files() {
  local payload_dir="$1"
  local target_dir="$2"
  local list_file="$3"

  if [[ ! -f "$list_file" || ! -s "$list_file" ]]; then
    echo "[错误] 缺少已验签文件清单，拒绝部署" >&2
    return 1
  fi

  mkdir -p "$(dirname "$target_dir")"
  rm -rf "$target_dir"
  mkdir -p "$target_dir"

  local copied=0
  local fname
  while IFS= read -r fname; do
    [[ -z "$fname" ]] && continue
    if [[ "$fname" == */* || "$fname" == *\\* || "$fname" == ".." || "$fname" == "." ]]; then
      echo "[错误] 已验签文件清单包含非法文件名: ${fname}" >&2
      return 1
    fi
    local src="${payload_dir}/${fname}"
    if [[ -L "$src" || ! -f "$src" ]]; then
      echo "[错误] 已验签文件不存在或非普通文件: ${fname}" >&2
      return 1
    fi
    cp "$src" "${target_dir}/${fname}"
    copied=$((copied + 1))
  done < "$list_file"

  if [[ "$copied" -eq 0 ]]; then
    echo "[错误] 已验签文件清单为空，拒绝部署" >&2
    return 1
  fi

  chmod 0755 "${target_dir}/agy-usage"
  if command -v xattr >/dev/null 2>&1; then
    xattr -dr com.apple.quarantine "$target_dir" 2>/dev/null || true
  fi
  return 0
}

normalize_posix_path() {
  local raw="$1"
  local abs="$raw"
  if [[ "$abs" != /* ]]; then
    local base_cwd
    base_cwd="$(pwd -L 2>/dev/null || pwd)"
    abs="${base_cwd%/}/${abs}"
  fi
  local IFS='/'
  local -a parts=()
  local -a stack=()
  read -r -a parts <<< "$abs"
  local seg
  for seg in "${parts[@]}"; do
    if [[ -z "$seg" || "$seg" == "." ]]; then
      continue
    elif [[ "$seg" == ".." ]]; then
      if [[ "${#stack[@]}" -gt 0 ]]; then
        unset 'stack[${#stack[@]}-1]'
        stack=("${stack[@]}")
      fi
    else
      stack+=("$seg")
    fi
  done
  if [[ "${#stack[@]}" -eq 0 ]]; then
    printf '/\n'
  else
    local out=""
    for seg in "${stack[@]}"; do
      out+="/${seg}"
    done
    printf '%s\n' "$out"
  fi
}

find_agy_bin() {
  local candidates=(
    "/opt/homebrew/bin/agy"
    "/usr/local/bin/agy"
    "/Applications/Antigravity.app/Contents/MacOS/agy"
    "/Applications/Antigravity.app/Contents/Resources/app/bin/agy"
    "/Applications/Antigravity - Insiders.app/Contents/MacOS/agy"
    "/Applications/Antigravity - Insiders.app/Contents/Resources/app/bin/agy"
    "${HOME}/Applications/Antigravity.app/Contents/MacOS/agy"
    "${HOME}/Applications/Antigravity.app/Contents/Resources/app/bin/agy"
    "${HOME}/.local/bin/agy"
  )
  local c
  for c in "${candidates[@]}"; do
    if [[ -n "$c" && -f "$c" && -x "$c" ]]; then
      printf '%s\n' "$c"
      return 0
    fi
  done

  local cwd_log cwd_phys
  cwd_log="$(pwd -L 2>/dev/null || pwd)"
  cwd_phys="$(pwd -P 2>/dev/null || pwd)"
  cwd_log="${cwd_log%/}"
  cwd_phys="${cwd_phys%/}"
  [[ -z "$cwd_log" ]] && cwd_log="/"
  [[ -z "$cwd_phys" ]] && cwd_phys="/"

  local path_val="${PATH:-}"
  local -a path_entries=()
  IFS=':' read -r -a path_entries <<< "$path_val"
  local entry entry_norm dir_phys cand
  for entry in "${path_entries[@]}"; do
    if [[ -z "$entry" || "$entry" == "." || "$entry" != /* ]]; then
      continue
    fi
    entry_norm="${entry%/}"
    [[ -z "$entry_norm" ]] && entry_norm="/"
    if [[ "$entry_norm" == "$cwd_log" || "$entry_norm" == "$cwd_phys" ]]; then
      continue
    fi
    dir_phys="$(cd "$entry" 2>/dev/null && pwd -P || true)"
    if [[ -z "$dir_phys" ]]; then
      continue
    fi
    dir_phys="${dir_phys%/}"
    [[ -z "$dir_phys" ]] && dir_phys="/"
    if [[ "$dir_phys" == "$cwd_phys" || "$dir_phys" == "$cwd_log" ]]; then
      continue
    fi
    if [[ "$dir_phys" == "/" ]]; then
      cand="/agy"
    else
      cand="${dir_phys}/agy"
    fi
    if [[ -f "$cand" && -x "$cand" ]]; then
      printf '%s\n' "$cand"
      return 0
    fi
  done
  return 1
}

is_forbidden_target_dir() {
  local p="$1"
  p="${p%/}"
  [[ -z "$p" ]] && p="/"
  local home_norm="${HOME%/}"
  [[ -z "$home_norm" ]] && home_norm="/"
  case "$p" in
    "/"|"/Users"|"/Applications"|"/System"|"/usr"|"/Library"|"/tmp"|"/private/tmp"|"/var"|"/private/var"|"/etc"|"/private/etc"|"/bin"|"/sbin"|"/opt"|"/Volumes")
      return 0
      ;;
  esac
  if [[ "$p" == "$home_norm" || "$p" == "${home_norm}/Library" || "$p" == "${home_norm}/Library/Application Support" ]]; then
    return 0
  fi
  return 1
}

validate_target_dir() {
  local raw_target="$1"
  if [[ -z "$raw_target" ]]; then
    echo "[安全护栏] 目标目录为空，已拒绝操作。" >&2
    return 1
  fi
  local norm_target
  norm_target="$(normalize_posix_path "$raw_target")"
  if is_forbidden_target_dir "$norm_target"; then
    echo "[安全护栏] 拒绝操作高危目标目录: ${norm_target}。请通过 --dir 指定专用的插件子目录。" >&2
    return 1
  fi

  local IFS='/'
  local -a parts=()
  read -r -a parts <<< "${norm_target#/}"
  local cur=""
  local deepest="/"
  local rem=""
  local i
  local total="${#parts[@]}"
  for ((i=0; i<total; i++)); do
    cur="${cur}/${parts[$i]}"
    if [[ -e "$cur" || -L "$cur" ]]; then
      if [[ -L "$cur" ]]; then
        if [[ "$cur" == "$norm_target" || ( "$cur" != "/tmp" && "$cur" != "/var" && "$cur" != "/etc" ) ]]; then
          echo "[安全护栏] 拒绝删除或覆盖符号链接路径: ${cur}。请通过 --dir 指定真实目录。" >&2
          return 1
        fi
      fi
      deepest="$cur"
    else
      local j
      for ((j=i; j<total; j++)); do
        rem+="/${parts[$j]}"
      done
      break
    fi
  done

  if [[ -d "$deepest" ]]; then
    local real_deepest effective_real
    real_deepest="$(cd "$deepest" 2>/dev/null && pwd -P || true)"
    if [[ -n "$real_deepest" ]]; then
      real_deepest="${real_deepest%/}"
      effective_real="${real_deepest}${rem}"
      [[ -z "$effective_real" ]] && effective_real="/"
      if is_forbidden_target_dir "$effective_real"; then
        echo "[安全护栏] 目标目录解析后指向高危路径 (${effective_real})，已拒绝操作。" >&2
        return 1
      fi
    fi
  fi

  if [[ -L "$norm_target" ]]; then
    echo "[安全护栏] 目标路径为符号链接，已拒绝删除: ${norm_target}" >&2
    return 1
  fi
  if [[ -e "$norm_target" ]]; then
    if [[ ! -d "$norm_target" ]]; then
      echo "[安全护栏] 目标路径不是目录，已拒绝覆盖: ${norm_target}" >&2
      return 1
    fi
    if [[ -n "$(ls -A "$norm_target" 2>/dev/null)" ]]; then
      if [[ ! -f "${norm_target}/plugin.json" || -L "${norm_target}/plugin.json" ]]; then
        echo "[安全护栏] 目标目录非空且不包含 plugin.json（不是既有 agy-usage 插件目录），已拒绝删除: ${norm_target}。请更换为空目录或专用插件子目录。" >&2
        return 1
      fi
    fi
  fi
  return 0
}

inspect_and_extract_zip() {
  local zip_path="$1"
  local stage_dir="$2"

  if command -v python3 >/dev/null 2>&1; then
    python3 - "$zip_path" "$stage_dir" "$MAX_ZIP_ENTRIES" "$MAX_ZIP_ENTRY_BYTES" "$MAX_ZIP_TOTAL_BYTES" <<'PY' || return 1
import os, stat, sys, zipfile

zip_path, stage_dir = sys.argv[1], os.path.realpath(sys.argv[2])
max_entries, max_entry_bytes, max_total_bytes = int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5])

with zipfile.ZipFile(zip_path, "r") as zf:
    infos = zf.infolist()
    if not infos:
        sys.stderr.write("[安全护栏] 压缩包为空，已拒绝解压\n")
        sys.exit(1)
    if len(infos) > max_entries:
        sys.stderr.write(f"[安全护栏] 压缩包条目数 ({len(infos)}) 超过上限 ({max_entries})\n")
        sys.exit(1)

    declared_total = 0
    validated = []
    for info in infos:
        name = info.filename
        if not name or "\x00" in name or name.startswith("/") or name.startswith("\\") or (len(name) >= 2 and name[1] == ":" and name[0].isalpha()):
            sys.stderr.write(f"[安全护栏] 压缩包包含非法或绝对路径条目: {name}\n")
            sys.exit(1)
        if info.flag_bits & 0x1:
            sys.stderr.write(f"[安全护栏] 不支持加密 ZIP 条目: {name}\n")
            sys.exit(1)
        unix_mode = (info.external_attr >> 16) & 0xFFFF
        unix_type = stat.S_IFMT(unix_mode)
        if unix_type == stat.S_IFLNK or unix_type in (stat.S_IFIFO, stat.S_IFCHR, stat.S_IFBLK, stat.S_IFSOCK) or (info.external_attr & 0x400):
            sys.stderr.write(f"[安全护栏] 压缩包包含符号链接或特殊条目: {name}\n")
            sys.exit(1)
        norm = name.replace("\\", "/")
        if ".." in norm.split("/"):
            sys.stderr.write(f"[安全护栏] 压缩包包含路径穿越条目: {name}\n")
            sys.exit(1)
        dest = os.path.realpath(os.path.join(stage_dir, norm))
        if dest != stage_dir and not dest.startswith(stage_dir + os.sep):
            sys.stderr.write(f"[安全护栏] 压缩包条目越界: {name}\n")
            sys.exit(1)
        if not info.is_dir():
            if dest == stage_dir:
                sys.stderr.write(f"[安全护栏] 压缩包包含非法根目录文件条目: {name}\n")
                sys.exit(1)
            if info.file_size > max_entry_bytes:
                sys.stderr.write(f"[安全护栏] 压缩包单文件超过上限: {name}\n")
                sys.exit(1)
            declared_total += info.file_size
            if declared_total > max_total_bytes:
                sys.stderr.write(f"[安全护栏] 压缩包总解压大小超过上限: {declared_total}\n")
                sys.exit(1)
        validated.append((info, dest, unix_mode))

    total_bytes = 0
    for info, dest, unix_mode in validated:
        if info.is_dir():
            os.makedirs(dest, exist_ok=True)
            continue
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        entry_bytes = 0
        created = False
        try:
            try:
                dst = open(dest, "xb")
            except FileExistsError:
                sys.stderr.write(f"[安全护栏] 压缩包包含重复文件条目: {info.filename}\n")
                sys.exit(1)
            created = True
            with dst, zf.open(info, "r") as src:
                while True:
                    chunk = src.read(65536)
                    if not chunk:
                        break
                    entry_bytes += len(chunk)
                    total_bytes += len(chunk)
                    if entry_bytes > max_entry_bytes or total_bytes > max_total_bytes:
                        sys.stderr.write(f"[安全护栏] 压缩包实际解压体积超过上限: {info.filename}\n")
                        sys.exit(1)
                    dst.write(chunk)
        except BaseException:
            if created:
                try:
                    os.unlink(dest)
                except OSError:
                    pass
            raise
        safe_mode = 0o755 if (unix_mode & 0o111) else 0o644
        os.chmod(dest, safe_mode)
PY
  elif command -v node >/dev/null 2>&1; then
    node - "$zip_path" "$stage_dir" "$MAX_ZIP_ENTRIES" "$MAX_ZIP_ENTRY_BYTES" "$MAX_ZIP_TOTAL_BYTES" <<'NODEJS' || return 1
'use strict';
const fs = require('node:fs');
const fsp = require('node:fs/promises');
const path = require('node:path');
const { Readable, Transform } = require('node:stream');
const { pipeline } = require('node:stream/promises');
const { createInflateRaw } = require('node:zlib');

const zipPath = process.argv[2];
const stageDir = fs.realpathSync(process.argv[3]);
const maxEntries = Number.parseInt(process.argv[4], 10);
const maxEntryBytes = Number.parseInt(process.argv[5], 10);
const maxTotalBytes = Number.parseInt(process.argv[6], 10);

const CRC32_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i += 1) {
  let c = i;
  for (let k = 0; k < 8; k += 1) {
    c = (c & 1) !== 0 ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
  }
  CRC32_TABLE[i] = c >>> 0;
}
function crc32Update(crc, chunk) {
  let c = (crc ^ 0xffffffff) >>> 0;
  for (let i = 0; i < chunk.length; i += 1) {
    c = CRC32_TABLE[(c ^ chunk[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}
function* sliceChunks(buf, size) {
  for (let off = 0; off < buf.length; off += size) {
    yield buf.subarray(off, Math.min(off + size, buf.length));
  }
}

(async () => {
  const buf = await fsp.readFile(zipPath);
  if (buf.length < 22) throw new Error('无效的 ZIP 归档文件');
  const minEocd = Math.max(0, buf.length - 65557);
  let eocdOffset = -1;
  for (let i = buf.length - 22; i >= minEocd; i -= 1) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      const commentLen = buf.readUInt16LE(i + 20);
      if (i + 22 + commentLen === buf.length) {
        eocdOffset = i;
        break;
      }
    }
  }
  if (eocdOffset < 0) throw new Error('无效的 ZIP 归档文件（缺少 EOCD）');
  const totalEntries = buf.readUInt16LE(eocdOffset + 10);
  const cdSize = buf.readUInt32LE(eocdOffset + 12);
  const cdOffset = buf.readUInt32LE(eocdOffset + 16);
  if (totalEntries === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) {
    throw new Error('不支持 ZIP64 归档格式');
  }
  if (totalEntries === 0) throw new Error('压缩包为空，已拒绝解压');
  if (totalEntries > maxEntries) throw new Error(`压缩包条目数 (${totalEntries}) 超过上限 (${maxEntries})`);
  if (cdOffset + cdSize > buf.length) throw new Error('ZIP 中央目录越界');

  const stagePrefix = stageDir.endsWith(path.sep) ? stageDir : `${stageDir}${path.sep}`;
  const entries = [];
  let declaredTotal = 0;
  let offset = cdOffset;
  for (let idx = 0; idx < totalEntries; idx += 1) {
    if (offset + 46 > cdOffset + cdSize || buf.readUInt32LE(offset) !== 0x02014b50) {
      throw new Error('ZIP 中央目录记录损坏');
    }
    const flags = buf.readUInt16LE(offset + 8);
    const method = buf.readUInt16LE(offset + 10);
    const crc32 = buf.readUInt32LE(offset + 16);
    const compSize = buf.readUInt32LE(offset + 20);
    const uncompSize = buf.readUInt32LE(offset + 24);
    const nameLen = buf.readUInt16LE(offset + 28);
    const extraLen = buf.readUInt16LE(offset + 30);
    const commentLen = buf.readUInt16LE(offset + 32);
    const diskStart = buf.readUInt16LE(offset + 34);
    const extAttrs = buf.readUInt32LE(offset + 38);
    const lhOffset = buf.readUInt32LE(offset + 42);
    const recordEnd = offset + 46 + nameLen + extraLen + commentLen;
    if (recordEnd > cdOffset + cdSize) throw new Error('ZIP 中央目录条目长度越界');

    const name = buf.subarray(offset + 46, offset + 46 + nameLen).toString('utf8');
    if (!name || name.includes('\0') || name.startsWith('/') || name.startsWith('\\') || /^[a-zA-Z]:/.test(name)) {
      throw new Error(`压缩包包含非法或绝对路径条目: ${name}`);
    }
    const norm = name.replace(/\\/g, '/');
    if (norm.split('/').includes('..')) throw new Error(`压缩包包含路径穿越条目: ${name}`);
    if (compSize === 0xffffffff || uncompSize === 0xffffffff || lhOffset === 0xffffffff || diskStart === 0xffff) {
      throw new Error(`不支持 ZIP64 条目: ${name}`);
    }
    if ((flags & 0x0001) !== 0 || (flags & 0x0040) !== 0) {
      throw new Error(`不支持加密 ZIP 条目: ${name}`);
    }
    if (method !== 0 && method !== 8) throw new Error(`不支持的压缩方式 (${method}): ${name}`);
    if (method === 0 && compSize !== uncompSize) throw new Error(`Store 条目体积不一致: ${name}`);

    const unixMode = (extAttrs >>> 16) & 0xffff;
    const unixType = unixMode & 0o170000;
    if (unixType === 0o120000 || unixType === 0o010000 || unixType === 0o020000 || unixType === 0o060000 || unixType === 0o140000 || (extAttrs & 0x400) !== 0) {
      throw new Error(`压缩包包含符号链接或特殊条目: ${name}`);
    }
    const isDir = norm.endsWith('/') || unixType === 0o040000;
    const dest = path.resolve(stageDir, norm);
    if (dest !== stageDir && !dest.startsWith(stagePrefix)) {
      throw new Error(`压缩包条目越界: ${name}`);
    }
    if (!isDir) {
      if (dest === stageDir) throw new Error(`非法根目录文件条目: ${name}`);
      if (uncompSize > maxEntryBytes) throw new Error(`压缩包单文件超过上限: ${name}`);
      declaredTotal += uncompSize;
      if (declaredTotal > maxTotalBytes) throw new Error(`压缩包总解压大小超过上限: ${declaredTotal}`);
    }
    entries.push({ name, isDir, dest, method, crc32, compSize, uncompSize, lhOffset, unixMode });
    offset = recordEnd;
  }

  let totalBytes = 0;
  for (const entry of entries) {
    const lh = entry.lhOffset;
    if (lh + 30 > buf.length || buf.readUInt32LE(lh) !== 0x04034b50) {
      throw new Error(`ZIP 本地文件头损坏: ${entry.name}`);
    }
    const lfhFlags = buf.readUInt16LE(lh + 6);
    const lfhMethod = buf.readUInt16LE(lh + 8);
    const lfhCrc = buf.readUInt32LE(lh + 14);
    const lfhComp = buf.readUInt32LE(lh + 18);
    const lfhUncomp = buf.readUInt32LE(lh + 22);
    const lfhNameLen = buf.readUInt16LE(lh + 26);
    const lfhExtraLen = buf.readUInt16LE(lh + 28);
    if ((lfhFlags & 0x0001) !== 0 || (lfhFlags & 0x0040) !== 0) throw new Error(`不支持加密 ZIP 条目: ${entry.name}`);
    if (lfhMethod !== entry.method) throw new Error(`本地文件头压缩方式不一致: ${entry.name}`);
    const dataStart = lh + 30 + lfhNameLen + lfhExtraLen;
    if (dataStart > buf.length) throw new Error(`本地文件头越界: ${entry.name}`);
    const lfhName = buf.subarray(lh + 30, lh + 30 + lfhNameLen).toString('utf8');
    if (lfhName !== entry.name) throw new Error(`本地文件头名称不一致: ${entry.name}`);
    if ((lfhFlags & 0x0008) === 0 && (lfhCrc !== entry.crc32 || lfhComp !== entry.compSize || lfhUncomp !== entry.uncompSize)) {
      throw new Error(`本地文件头校验字段不一致: ${entry.name}`);
    }
    const dataEnd = dataStart + entry.compSize;
    if (dataEnd > buf.length) throw new Error(`压缩数据越界: ${entry.name}`);

    if (entry.isDir) {
      await fsp.mkdir(entry.dest, { recursive: true });
      continue;
    }
    await fsp.mkdir(path.dirname(entry.dest), { recursive: true });
    let entryBytes = 0;
    let actualCrc = 0;
    const source = Readable.from(sliceChunks(buf.subarray(dataStart, dataEnd), 65536));
    const limiter = new Transform({
      transform(chunk, _enc, cb) {
        entryBytes += chunk.length;
        totalBytes += chunk.length;
        if (entryBytes > maxEntryBytes || totalBytes > maxTotalBytes) {
          cb(new Error(`[安全护栏] 压缩包实际解压体积超过上限: ${entry.name}`));
          return;
        }
        actualCrc = crc32Update(actualCrc, chunk);
        cb(null, chunk);
      },
    });
    let created = false;
    try {
      const writer = fs.createWriteStream(entry.dest, { flags: 'wx' });
      writer.once('open', () => {
        created = true;
      });
      if (entry.method === 8) {
        await pipeline(source, createInflateRaw({ chunkSize: 16 * 1024 }), limiter, writer);
      } else {
        await pipeline(source, limiter, writer);
      }
      if (actualCrc !== entry.crc32 || entryBytes !== entry.uncompSize) {
        throw new Error(`[安全护栏] 压缩包条目完整性校验失败: ${entry.name}`);
      }
      await fsp.chmod(entry.dest, (entry.unixMode & 0o111) !== 0 ? 0o755 : 0o644);
    } catch (err) {
      if (created) {
        await fsp.rm(entry.dest, { force: true }).catch(() => {});
      }
      throw err;
    }
  }
})().catch((err) => {
  process.stderr.write(`${err && err.message ? err.message : String(err)}\n`);
  process.exit(1);
});
NODEJS
  elif command -v unzip >/dev/null 2>&1; then
    local listing validated_entries
    if ! listing="$(unzip -Z -T "$zip_path" 2>&1)"; then
      echo "[错误] 无法读取压缩包条目清单: ${listing}" >&2
      return 1
    fi

    if ! validated_entries="$(printf '%s\n' "$listing" | awk \
      -v max_entries="$MAX_ZIP_ENTRIES" \
      -v max_entry_bytes="$MAX_ZIP_ENTRY_BYTES" \
      -v max_total_bytes="$MAX_ZIP_TOTAL_BYTES" '
      BEGIN { count = 0; total = 0; failed = 0 }
      $7 ~ /^[0-9]{8}\.[0-9]{6}$/ {
        count++
        if (count > max_entries) {
          printf("[安全护栏] 压缩包条目数超过上限 (%d)，已拒绝解压\n", max_entries) > "/dev/stderr"
          failed = 1; exit 1
        }
        mode = $1
        size = $4 + 0
        flags_col = $5
        if (substr(flags_col, 1, 1) ~ /^[A-Z]$/) {
          printf("[安全护栏] 不支持加密 ZIP 条目，已拒绝解压\n") > "/dev/stderr"
          failed = 1; exit 1
        }
        first = substr(mode, 1, 1)
        if (first == "l" || first == "b" || first == "c" || first == "p" || first == "s") {
          printf("[安全护栏] 压缩包包含符号链接或特殊文件条目 (%s)，已拒绝解压\n", mode) > "/dev/stderr"
          failed = 1; exit 1
        }
        line = $0
        sub(/^([^[:space:]]+[[:space:]]+){7}/, "", line)
        if (line == "" || substr(line, 1, 1) == "/" || substr(line, 1, 1) == "\\" || line ~ /^[A-Za-z]:/) {
          printf("[安全护栏] 压缩包包含绝对路径或盘符路径条目 (%s)，已拒绝解压\n", line) > "/dev/stderr"
          failed = 1; exit 1
        }
        norm = line
        gsub(/\\/, "/", norm)
        is_dir = (first == "d" || substr(norm, length(norm), 1) == "/")
        n = split(norm, segs, "/")
        canon = ""
        for (i = 1; i <= n; i++) {
          if (segs[i] == "..") {
            printf("[安全护栏] 压缩包包含路径穿越条目 (%s)，已拒绝解压\n", line) > "/dev/stderr"
            failed = 1; exit 1
          }
          if (segs[i] == "" || segs[i] == ".") {
            continue
          }
          canon = (canon == "" ? segs[i] : canon "/" segs[i])
        }
        if (canon == "") {
          if (is_dir) {
            next
          }
          printf("[安全护栏] 压缩包包含非法空路径条目 (%s)，已拒绝解压\n", line) > "/dev/stderr"
          failed = 1; exit 1
        }
        cn = split(canon, csegs, "/")
        anc = ""
        for (i = 1; i < cn; i++) {
          anc = (i == 1 ? csegs[1] : anc "/" csegs[i])
          if (anc in seen_files) {
            printf("[安全护栏] 压缩包包含文件与目录同名冲突条目 (%s)，已拒绝解压\n", line) > "/dev/stderr"
            failed = 1; exit 1
          }
          seen_dirs[anc] = 1
        }
        if (is_dir) {
          if (canon in seen_files) {
            printf("[安全护栏] 压缩包包含文件与目录同名冲突条目 (%s)，已拒绝解压\n", line) > "/dev/stderr"
            failed = 1; exit 1
          }
          seen_dirs[canon] = 1
        } else {
          if (canon in seen_files) {
            printf("[安全护栏] 压缩包包含重复条目 (%s)，已拒绝解压\n", line) > "/dev/stderr"
            failed = 1; exit 1
          }
          if (canon in seen_dirs) {
            printf("[安全护栏] 压缩包包含文件与目录同名冲突条目 (%s)，已拒绝解压\n", line) > "/dev/stderr"
            failed = 1; exit 1
          }
          seen_files[canon] = 1
        }
        if (size > max_entry_bytes) {
          printf("[安全护栏] 压缩包单文件大小 (%d) 超过上限 (%d): %s\n", size, max_entry_bytes, line) > "/dev/stderr"
          failed = 1; exit 1
        }
        total += size
        if (total > max_total_bytes) {
          printf("[安全护栏] 压缩包总解压大小 (%d) 超过上限 (%d)\n", total, max_total_bytes) > "/dev/stderr"
          failed = 1; exit 1
        }
        printf("%s\t%s\n", mode, line)
      }
      END {
        if (!failed && count == 0) {
          printf("[安全护栏] 压缩包为空或格式无效，已拒绝解压\n") > "/dev/stderr"
          exit 1
        }
      }')"; then
      return 1
    fi

    local total_extracted=0
    local entry_mode entry_name norm_name dest_path escaped_name remaining limit read_cap written
    while IFS=$'\t' read -r entry_mode entry_name; do
      [[ -z "$entry_name" ]] && continue
      norm_name="${entry_name//\\//}"
      dest_path="${stage_dir}/${norm_name}"

      if [[ "${entry_mode:0:1}" == "d" || "$norm_name" == */ ]]; then
        if [[ -e "$dest_path" || -L "$dest_path" ]] && [[ ! -d "$dest_path" || -L "$dest_path" ]]; then
          echo "[安全护栏] 压缩包目录条目与已有路径冲突: ${entry_name}" >&2
          return 1
        fi
        mkdir -p "$dest_path" || return 1
        continue
      fi

      mkdir -p "$(dirname "$dest_path")" || return 1
      if [[ -e "$dest_path" || -L "$dest_path" ]]; then
        echo "[安全护栏] 压缩包包含重复或冲突条目，拒绝覆盖已有文件: ${entry_name}" >&2
        return 1
      fi
      remaining=$((MAX_ZIP_TOTAL_BYTES - total_extracted))
      if [[ "$remaining" -lt 0 ]]; then
        remaining=0
      fi
      limit="$MAX_ZIP_ENTRY_BYTES"
      if [[ "$remaining" -lt "$limit" ]]; then
        limit="$remaining"
      fi
      read_cap=$((limit + 1))

      escaped_name="$entry_name"
      escaped_name="${escaped_name//\\/\\\\}"
      escaped_name="${escaped_name//\[/\\[}"
      escaped_name="${escaped_name//\*/\\*}"
      escaped_name="${escaped_name//\?/\\?}"

      local pipe_ok=0 rc_extract=0
      if (
        set -C
        { exec 3>"$dest_path"; } 2>/dev/null || exit 98
        set -o pipefail
        unzip -p -- "$zip_path" "$escaped_name" 2>/dev/null | head -c "$read_cap" >&3
      ); then
        pipe_ok=1
      else
        rc_extract=$?
      fi

      if [[ "$rc_extract" -eq 98 ]]; then
        echo "[安全护栏] 压缩包包含重复或冲突条目，拒绝覆盖已有文件: ${entry_name}" >&2
        return 1
      fi

      written="$(wc -c < "$dest_path" | tr -d '[:space:]')"
      if [[ "$written" -gt "$limit" ]]; then
        rm -f "$dest_path"
        echo "[安全护栏] 压缩包实际解压体积超过上限: ${entry_name}" >&2
        return 1
      fi
      if [[ "$pipe_ok" -ne 1 ]]; then
        rm -f "$dest_path"
        echo "[错误] 解压条目失败: ${entry_name} (rc=${rc_extract})" >&2
        return 1
      fi

      total_extracted=$((total_extracted + written))
      if [[ "${entry_mode:1:9}" == *x* ]]; then
        chmod 0755 "$dest_path" || return 1
      else
        chmod 0644 "$dest_path" || return 1
      fi
    done < <(printf '%s\n' "$validated_entries")
  else
    echo "[错误] 缺少 python3、node 或 unzip 安全解压工具" >&2
    return 1
  fi

  # Post-extract defense-in-depth verification
  if [[ -n "$(find "$stage_dir" -type l 2>/dev/null)" ]]; then
    echo "[安全护栏] 检测到压缩包解压出符号链接，已中止安装。" >&2
    return 1
  fi
  local extracted_count=0
  local extracted_total=0
  local item sz
  while IFS= read -r -d '' item; do
    extracted_count=$((extracted_count + 1))
    if [[ "$extracted_count" -gt "$MAX_ZIP_ENTRIES" ]]; then
      echo "[安全护栏] 解压后条目数超过上限 (${MAX_ZIP_ENTRIES})，已中止安装。" >&2
      return 1
    fi
    if [[ -f "$item" ]]; then
      sz="$(wc -c < "$item" | tr -d '[:space:]')"
      if [[ "$sz" -gt "$MAX_ZIP_ENTRY_BYTES" ]]; then
        echo "[安全护栏] 解压后单文件超过大小上限 (${MAX_ZIP_ENTRY_BYTES} 字节)，已中止安装。" >&2
        return 1
      fi
      extracted_total=$((extracted_total + sz))
      if [[ "$extracted_total" -gt "$MAX_ZIP_TOTAL_BYTES" ]]; then
        echo "[安全护栏] 解压后总字节数超过上限 (${MAX_ZIP_TOTAL_BYTES} 字节)，已中止安装。" >&2
        return 1
      fi
    elif [[ ! -d "$item" ]]; then
      echo "[安全护栏] 检测到压缩包解压出非常规文件，已中止安装。" >&2
      return 1
    fi
  done < <(find "$stage_dir" -mindepth 1 -print0)
  return 0
}

supports_invite_stdin() {
  local join_bin="$1"
  local help_out=""
  help_out="$("$join_bin" --help 2>&1 || true)"
  if [[ "$help_out" == *"--invite-stdin"* ]]; then
    return 0
  fi
  help_out="$("$join_bin" join --help 2>&1 || true)"
  if [[ "$help_out" == *"--invite-stdin"* ]]; then
    return 0
  fi
  return 1
}

run_join_command() {
  local join_bin="$1"
  local invite_text="$2"
  local scope_val="$3"
  local history_flag="$4"
  local join_args=()
  if supports_invite_stdin "$join_bin"; then
    join_args=(join --invite-stdin --scope "$scope_val")
    if [[ "$history_flag" != "1" ]]; then
      join_args+=(--history=false)
    fi
    printf '%s\n' "$invite_text" | "$join_bin" "${join_args[@]}" 2>&1
  else
    join_args=(join --invite "$invite_text" --scope "$scope_val")
    if [[ "$history_flag" != "1" ]]; then
      join_args+=(--history=false)
    fi
    "$join_bin" "${join_args[@]}" 2>&1
  fi
}

describe_join_state() {
  case "$1" in
    sent) echo "已加入家庭组并完成首次上报" ;;
    offline) echo "已加入家庭组，当前网络暂不可达，已进入离线队列自动重试" ;;
    evidence) echo "已加入家庭组（暂无新的可核验调用，正常使用 AGY 后将自动上报）" ;;
    quota) echo "已加入家庭组（暂未读到周配额，请确认 agy login 状态正常）" ;;
    quota:no_exe) echo "已加入家庭组（未找到 agy，请确认已安装 Antigravity CLI）" ;;
    quota:timeout) echo "已加入家庭组（读取本机周配额超时，请检查代理/TUN 或 HTTP_PROXY/HTTPS_PROXY 设置）" ;;
    quota:exec_err) echo "已加入家庭组（执行 agy usage 失败，请检查代理/TUN 及 agy login 状态）" ;;
    quota:parse_err) echo "已加入家庭组（本机 agy usage 返回格式异常，请检查 CLI 版本与登录状态）" ;;
    quota:email_mismatch) echo "已加入家庭组（本机 agy usage 账号与家庭授权不一致，请切换对应 Google 账号）" ;;
    quota:no_reset) echo "已加入家庭组（本机与服务端均暂无已激活的周额度周期，开始使用模型后将自动恢复同步）" ;;
    identity) echo "当前 AGY 登录账号与邀请/授权不符，未上传，请先核对登录账号" ;;
    integrity) echo "客户端完整性校验未通过，请重新安装官方签名版本（https://github.com/RprPayador/agy-family-usage）" ;;
    denied) echo "服务端拒绝或已撤销授权，请联系管理员确认邀请有效" ;;
    expired) echo "邀请或授权已过期，请联系管理员重新生成邀请" ;;
    invite) echo "邀请格式无效，请检查是否粘贴了完整的 \"<地址>#<邀请码>\"" ;;
    *) echo "状态: ${1:-unknown}" ;;
  esac
}

main() {
parse_args_and_init "$@"

MODE_TAG=""
if [[ "$DRY_RUN" == "1" ]]; then
  MODE_TAG=" [DRY-RUN 预演模式]"
fi

echo "=== agy-usage ${VERSION} (${PLATFORM_ID}) 安装程序${MODE_TAG} ==="
echo "目标解压目录: ${TARGET_DIR}"
echo "下载源策略:   ${SOURCE}"

TEMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/agy-usage-dl.XXXXXX")"
trap 'rm -rf "$TEMP_DIR"' EXIT
ZIP_PATH="${TEMP_DIR}/${FILENAME}"

CANDIDATE_LABELS=()
CANDIDATE_ZIP_URLS=()

if [[ "$SOURCE" == "mirror" ]]; then
  CANDIDATE_LABELS+=("自定义镜像源")
  CANDIDATE_ZIP_URLS+=("${MIRROR}/${FILENAME}")
elif [[ "$SOURCE" == "github" ]]; then
  CANDIDATE_LABELS+=("GitHub Release")
  CANDIDATE_ZIP_URLS+=("${GITHUB_RELEASE_BASE}/v${VERSION}/${FILENAME}")
else
  if [[ -n "$MIRROR" ]]; then
    CANDIDATE_LABELS+=("自定义镜像源")
    CANDIDATE_ZIP_URLS+=("${MIRROR}/${FILENAME}")
  fi
  CANDIDATE_LABELS+=("GitHub Release")
  CANDIDATE_ZIP_URLS+=("${GITHUB_RELEASE_BASE}/v${VERSION}/${FILENAME}")
fi

PINNED_INFO="$(lookup_pinned_release "$VERSION" "$PLATFORM_ID")"
PINNED_SHA=""
PINNED_SIZE=""
if [[ -n "$PINNED_INFO" ]]; then
  read -r PINNED_SHA PINNED_SIZE <<< "$PINNED_INFO"
fi

VERIFIED=0
VERIFIED_LABEL=""
VERIFIED_URL=""
VERIFIED_SHA=""
VERIFIED_MANIFEST_HASH=""
VERIFIED_FILE_COUNT=""
VERIFIED_BACKEND=""
VERIFIED_PAYLOAD_DIR=""
ERRORS=()

TOTAL="${#CANDIDATE_ZIP_URLS[@]}"
for ((i=0; i<TOTAL; i++)); do
  LABEL="${CANDIDATE_LABELS[$i]}"
  ZIP_URL="${CANDIDATE_ZIP_URLS[$i]}"
  STAGE_DIR="${TEMP_DIR}/stage-${i}"
  VERIFY_WORK="${TEMP_DIR}/verify-${i}"
  echo ""
  echo "[$((i+1))/${TOTAL}] 尝试从${LABEL}下载: ${ZIP_URL}"

  if ! validate_https_url "$ZIP_URL" "下载地址"; then
    ERRORS+=("${LABEL}: 非法或非 HTTPS 下载地址")
    continue
  fi

  rm -f "$ZIP_PATH"
  rm -rf "$STAGE_DIR" "$VERIFY_WORK"

  set +e
  curl -fsSL \
    --proto '=https' \
    --proto-redir '=https' \
    --max-redirs "$MAX_REDIRECTS" \
    --max-filesize "$MAX_DOWNLOAD_BYTES" \
    --connect-timeout 20 \
    --max-time 180 \
    -A "agy-usage-installer/${INSTALLER_VERSION}" \
    "$ZIP_URL" \
    | head -c $((MAX_DOWNLOAD_BYTES + 1)) > "$ZIP_PATH"
  PIPE_STATUS=("${PIPESTATUS[@]}")
  CURL_STATUS="${PIPE_STATUS[0]:-1}"
  HEAD_STATUS="${PIPE_STATUS[1]:-1}"
  set -e

  FILE_SIZE=0
  if [[ -f "$ZIP_PATH" ]]; then
    FILE_SIZE="$(wc -c < "$ZIP_PATH" | tr -d '[:space:]')"
  fi

  if [[ "$FILE_SIZE" -gt "$MAX_DOWNLOAD_BYTES" || "$CURL_STATUS" -eq 63 ]]; then
    rm -f "$ZIP_PATH"
    echo "[失败] ${LABEL}: 下载体积超过硬上限 (${MAX_DOWNLOAD_BYTES} 字节)，已强制中止" >&2
    ERRORS+=("${LABEL}: 下载体积超过 64 MiB 上限")
    continue
  fi

  if [[ "$CURL_STATUS" -ne 0 || "$HEAD_STATUS" -ne 0 || "$FILE_SIZE" -le 0 ]]; then
    rm -f "$ZIP_PATH"
    echo "[失败] ${LABEL}: 下载失败（可能为网络错误、非 HTTPS 重定向降级或体积超限）" >&2
    ERRORS+=("${LABEL}: 下载失败")
    continue
  fi

  ACTUAL_SHA="$(sha256_file "$ZIP_PATH")"
  if [[ -z "$ACTUAL_SHA" ]]; then
    rm -f "$ZIP_PATH"
    echo "[失败] ${LABEL}: 缺少 SHA-256 计算工具" >&2
    ERRORS+=("${LABEL}: 缺少 SHA-256 计算工具")
    continue
  fi

  if [[ -n "$PINNED_SHA" ]]; then
    if [[ -n "$PINNED_SIZE" && "$FILE_SIZE" -ne "$PINNED_SIZE" ]]; then
      rm -f "$ZIP_PATH"
      echo "[失败] ${LABEL}: 文件大小校验失败 (期望 ${PINNED_SIZE} 字节，实际 ${FILE_SIZE} 字节)" >&2
      ERRORS+=("${LABEL}: 文件大小校验失败")
      continue
    fi
    if [[ "$ACTUAL_SHA" != "$PINNED_SHA" ]]; then
      rm -f "$ZIP_PATH"
      echo "[失败] ${LABEL}: SHA-256 校验失败 (期望 ${PINNED_SHA}, 实际 ${ACTUAL_SHA})" >&2
      ERRORS+=("${LABEL}: SHA-256 校验失败")
      continue
    fi
  fi

  mkdir -p "$STAGE_DIR" "$VERIFY_WORK"
  if ! inspect_and_extract_zip "$ZIP_PATH" "$STAGE_DIR"; then
    rm -f "$ZIP_PATH"
    rm -rf "$STAGE_DIR" "$VERIFY_WORK"
    echo "[失败] ${LABEL}: 压缩包安全检查或解压失败（路径穿越、符号链接或体积超限）" >&2
    ERRORS+=("${LABEL}: 压缩包安全检查或解压失败")
    continue
  fi

  PAYLOAD_DIR=""
  if ! PAYLOAD_DIR="$(resolve_staged_payload_dir "$STAGE_DIR")"; then
    rm -f "$ZIP_PATH"
    rm -rf "$STAGE_DIR" "$VERIFY_WORK"
    echo "[失败] ${LABEL}: 压缩包顶层目录包含未在 manifest.json 中声明的额外文件或子目录，已拒绝安装" >&2
    ERRORS+=("${LABEL}: 压缩包顶层目录包含额外条目")
    continue
  fi

  MANIFEST_VERIFY_OUT=""
  if ! MANIFEST_VERIFY_OUT="$(verify_staged_manifest "$PAYLOAD_DIR" "$VERSION" "$PLATFORM_ID" "$VERIFY_WORK")"; then
    rm -f "$ZIP_PATH"
    rm -rf "$STAGE_DIR" "$VERIFY_WORK"
    echo "[失败] ${LABEL}: Ed25519 签名或文件完整性校验失败，已拒绝安装" >&2
    ERRORS+=("${LABEL}: Ed25519 签名校验失败")
    continue
  fi

  read -r VERIFIED_MANIFEST_HASH VERIFIED_FILE_COUNT VERIFIED_BACKEND <<< "$MANIFEST_VERIFY_OUT"
  echo "[校验通过] ${FILE_SIZE} 字节，SHA-256: ${ACTUAL_SHA}，Ed25519 签名验证通过 (${VERIFIED_FILE_COUNT} 个文件, ${VERIFIED_BACKEND})"
  VERIFIED=1
  VERIFIED_LABEL="$LABEL"
  VERIFIED_URL="$ZIP_URL"
  VERIFIED_SHA="$ACTUAL_SHA"
  VERIFIED_PAYLOAD_DIR="$PAYLOAD_DIR"
  VERIFIED_LIST_FILE="${VERIFY_WORK}/verified-files.txt"
  break
done

if [[ "$VERIFIED" != "1" ]]; then
  echo "" >&2
  echo "[中止] 所有下载源均失败或未通过安全校验（HTTPS / 体积 / SHA-256 / Ed25519），已拒绝安装。" >&2
  for e in "${ERRORS[@]}"; do
    echo "  - $e" >&2
  done
  exit 1
fi

AGY_BIN="$(find_agy_bin || true)"

if [[ "$DRY_RUN" == "1" ]]; then
  echo ""
  echo "[DRY-RUN] 预演摘要（未对本机插件目录、AGY 配置或授权做任何写入）："
  echo "  - 目标平台:     ${PLATFORM_ID}"
  echo "  - 下载源:       ${VERIFIED_LABEL} (${VERIFIED_URL})"
  echo "  - SHA-256 校验: 通过 (${VERIFIED_SHA})"
  echo "  - Ed25519 验签: 通过 (manifestHash=${VERIFIED_MANIFEST_HASH}, ${VERIFIED_FILE_COUNT} 个文件, ${VERIFIED_BACKEND})"
  echo "  - 计划解压到:   ${TARGET_DIR}"
  if [[ -n "$AGY_BIN" ]]; then
    echo "  - agy 检测:     已找到 (${AGY_BIN})"
    echo "  - 计划执行安装: \"${AGY_BIN}\" plugin install \"${TARGET_DIR}\""
  else
    echo "  - agy 检测:     未检测到 agy"
  fi
  if [[ "$NO_JOIN" == "1" ]]; then
    echo "  - 加入家庭组:   跳过 (--no-join)"
  elif [[ -n "$INVITE" ]]; then
    HIST_FLAG=""
    if [[ "$HISTORY" != "1" ]]; then
      HIST_FLAG=" --history=false"
    fi
    echo "  - 加入家庭组:   将执行 agy-usage join --scope ${SCOPE}${HIST_FLAG}（支持 --invite-stdin 时优先经标准输入管道传入，旧版本自动回退至 --invite）"
  else
    echo "  - 加入家庭组:   安装后将交互询问邀请串（直接回车跳过）"
  fi
  echo ""
  echo "[DRY-RUN 完成] 所有前置检查、下载、SHA-256 与 Ed25519 签名校验均通过。"
  exit 0
fi

if ! validate_target_dir "$TARGET_DIR"; then
  exit 1
fi

echo ""
echo "正在部署已验签文件到 ${TARGET_DIR} ..."
if ! deploy_verified_files "$VERIFIED_PAYLOAD_DIR" "$TARGET_DIR" "$VERIFIED_LIST_FILE"; then
  exit 1
fi
echo "[完成] 插件文件已通过 Ed25519 验签、完成部署并设置可执行权限。"

if [[ -z "$AGY_BIN" ]]; then
  echo "" >&2
  echo "[提示] 未自动检测到 agy（已查找 ~/.local/bin/agy、PATH、/opt/homebrew/bin/agy、/usr/local/bin/agy 与 Antigravity.app）。" >&2
  echo "请先安装 Antigravity CLI，然后手动执行:" >&2
  echo "  agy plugin install \"${TARGET_DIR}\"" >&2
  exit 1
fi

echo ""
echo "正在注册插件到 Antigravity (${AGY_BIN}) ..."
if ! "$AGY_BIN" plugin install "$TARGET_DIR"; then
  echo "检测到已有插件或文件占用，尝试停用后覆盖安装..."
  "$AGY_BIN" plugin disable agy-usage >/dev/null 2>&1 || true
  if ! "$AGY_BIN" plugin install "$TARGET_DIR"; then
    echo "[安装失败] agy plugin install 执行失败，请退出 Antigravity 桌面端后重试。" >&2
    exit 1
  fi
  "$AGY_BIN" plugin enable agy-usage >/dev/null 2>&1 || true
fi

INSTALLED_BIN="${HOME}/.gemini/config/plugins/agy-usage/agy-usage"
if [[ -f "$INSTALLED_BIN" ]]; then
  chmod 0755 "$INSTALLED_BIN"
  if command -v xattr >/dev/null 2>&1; then
    xattr -dr com.apple.quarantine "${HOME}/.gemini/config/plugins/agy-usage" 2>/dev/null || true
  fi
fi
echo "[完成] 插件已成功安装到 Antigravity。"

if [[ "$NO_JOIN" == "1" ]]; then
  echo ""
  echo "已按 --no-join 跳过加入步骤。稍后可在 Antigravity 侧栏 Plugins -> 家庭组用量 粘贴邀请串。"
  exit 0
fi

if [[ -z "$INVITE" && -t 0 && -t 1 ]]; then
  echo ""
  read -r -p "请输入管理员提供的完整邀请串（直接回车跳过，稍后可在 AGY 侧栏 Plugins -> 家庭组用量 粘贴）：" INVITE || true
  INVITE="$(printf '%s' "$INVITE" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
fi

if [[ -z "$INVITE" ]]; then
  echo ""
  echo "已跳过命令行加入。请在 Antigravity 侧栏打开 Plugins -> 家庭组用量 粘贴完整邀请串即可。"
  exit 0
fi

if [[ "$INVITE" != *"#"* ]]; then
  echo "[警告] 邀请串格式不完整（应包含 \"#\"，形如 https://...#<token>），已跳过自动加入。" >&2
  exit 1
fi

JOIN_BIN="$INSTALLED_BIN"
if [[ ! -x "$JOIN_BIN" ]]; then
  JOIN_BIN="${TARGET_DIR}/agy-usage"
fi

HIST_LABEL="开启"
if [[ "$HISTORY" != "1" ]]; then
  HIST_LABEL="关闭"
fi

echo ""
echo "正在执行加入家庭组（上报范围: ${SCOPE}，7天历史回填: ${HIST_LABEL}）..."
set +e
JOIN_OUT="$(run_join_command "$JOIN_BIN" "$INVITE" "$SCOPE" "$HISTORY")"
JOIN_CODE=$?
set -e
JOIN_STATE="$(printf '%s' "$JOIN_OUT" | sed -n 's/.*"state"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"

if [[ "$JOIN_CODE" -eq 0 ]]; then
  echo "[成功] $(describe_join_state "${JOIN_STATE:-ok}")"
else
  echo "[加入失败] $(describe_join_state "${JOIN_STATE:-$JOIN_OUT}")" >&2
  echo "请确认本机已登录 AGY（agy login）且邀请未过期，或稍后在 AGY 侧栏 Plugins -> 家庭组用量 重试。" >&2
  exit 1
fi
}

if [[ "${AGY_INSTALLER_LIB_ONLY:-0}" != "1" ]]; then
  main "$@"
fi
