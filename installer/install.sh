#!/usr/bin/env bash
set -euo pipefail

INSTALLER_VERSION="0.4.20"
DEFAULT_VERSION="0.4.20"
GITHUB_RELEASE_BASE="https://github.com/RprPayador/agy-family-usage/releases/download"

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
  --mirror <URL>          可选自定义镜像基地址（也可通过环境变量 AGY_USAGE_MIRROR_URL 指定）
  --dir <目标目录>        解压目录，默认 ~/Library/Application Support/agy-usage-plugin/agy-usage
  --scope <范围>          加入时上报范围，默认 cli,desktop
  --no-history            关闭 7 天历史回填（默认开启）
  --no-join               仅安装插件，不执行 join
  --dry-run               仅实测下载、SHA-256 校验与环境检测，不修改本机插件与授权
  -h, --help              显示帮助信息
  -v, --cli-version       显示安装器版本
EOF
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
  echo "[参数错误] 无效的版本号格式: $VERSION（应为如 0.4.20）" >&2
  exit 2
fi
MIRROR="${MIRROR%/}"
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

  if command -v unzip >/dev/null 2>&1; then
    local listing
    if ! listing="$(unzip -Z -T "$zip_path" 2>&1)"; then
      echo "[错误] 无法读取压缩包条目清单: ${listing}" >&2
      return 1
    fi

    if ! printf '%s\n' "$listing" | awk \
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
        n = split(norm, segs, "/")
        for (i = 1; i <= n; i++) {
          if (segs[i] == "..") {
            printf("[安全护栏] 压缩包包含路径穿越条目 (%s)，已拒绝解压\n", line) > "/dev/stderr"
            failed = 1; exit 1
          }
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
      }
      END {
        if (!failed && count == 0) {
          printf("[安全护栏] 压缩包为空或格式无效，已拒绝解压\n") > "/dev/stderr"
          exit 1
        }
      }'; then
      return 1
    fi

    unzip -q -o "$zip_path" -d "$stage_dir"
  elif command -v python3 >/dev/null 2>&1; then
    python3 - "$zip_path" "$stage_dir" "$MAX_ZIP_ENTRIES" "$MAX_ZIP_ENTRY_BYTES" "$MAX_ZIP_TOTAL_BYTES" <<'PY'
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
    total_bytes = 0
    for info in infos:
        name = info.filename
        if not name or "\x00" in name or name.startswith("/") or name.startswith("\\") or (len(name) >= 2 and name[1] == ":" and name[0].isalpha()):
            sys.stderr.write(f"[安全护栏] 压缩包包含非法或绝对路径条目: {name}\n")
            sys.exit(1)
        unix_type = stat.S_IFMT(info.external_attr >> 16)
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
        if info.is_dir():
            os.makedirs(dest, exist_ok=True)
            continue
        if info.file_size > max_entry_bytes:
            sys.stderr.write(f"[安全护栏] 压缩包单文件超过上限: {name}\n")
            sys.exit(1)
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        entry_bytes = 0
        with zf.open(info, "r") as src, open(dest, "wb") as dst:
            while True:
                chunk = src.read(65536)
                if not chunk:
                    break
                entry_bytes += len(chunk)
                total_bytes += len(chunk)
                if entry_bytes > max_entry_bytes or total_bytes > max_total_bytes:
                    sys.stderr.write(f"[安全护栏] 压缩包实际解压体积超过上限: {name}\n")
                    sys.exit(1)
                dst.write(chunk)
PY
  else
    echo "[错误] 缺少 unzip 或 python3 安全解压工具" >&2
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
CANDIDATE_SUMS_URLS=()

if [[ "$SOURCE" == "mirror" ]]; then
  CANDIDATE_LABELS+=("自定义镜像源")
  CANDIDATE_ZIP_URLS+=("${MIRROR}/${FILENAME}")
  CANDIDATE_SUMS_URLS+=("${MIRROR}/SHA256SUMS.txt")
elif [[ "$SOURCE" == "github" ]]; then
  CANDIDATE_LABELS+=("GitHub Release")
  CANDIDATE_ZIP_URLS+=("${GITHUB_RELEASE_BASE}/v${VERSION}/${FILENAME}")
  CANDIDATE_SUMS_URLS+=("${GITHUB_RELEASE_BASE}/v${VERSION}/SHA256SUMS.txt")
else
  if [[ -n "$MIRROR" ]]; then
    CANDIDATE_LABELS+=("自定义镜像源")
    CANDIDATE_ZIP_URLS+=("${MIRROR}/${FILENAME}")
    CANDIDATE_SUMS_URLS+=("${MIRROR}/SHA256SUMS.txt")
  fi
  CANDIDATE_LABELS+=("GitHub Release")
  CANDIDATE_ZIP_URLS+=("${GITHUB_RELEASE_BASE}/v${VERSION}/${FILENAME}")
  CANDIDATE_SUMS_URLS+=("${GITHUB_RELEASE_BASE}/v${VERSION}/SHA256SUMS.txt")
fi

VERIFIED=0
VERIFIED_LABEL=""
VERIFIED_URL=""
VERIFIED_SHA=""
ERRORS=()

TOTAL="${#CANDIDATE_ZIP_URLS[@]}"
for ((i=0; i<TOTAL; i++)); do
  LABEL="${CANDIDATE_LABELS[$i]}"
  ZIP_URL="${CANDIDATE_ZIP_URLS[$i]}"
  SUMS_URL="${CANDIDATE_SUMS_URLS[$i]}"
  echo ""
  echo "[$((i+1))/${TOTAL}] 尝试从${LABEL}下载: ${ZIP_URL}"

  SUMS_TEXT="$(curl -fsSL --connect-timeout 15 --max-time 30 -A "agy-usage-installer/${INSTALLER_VERSION}" "$SUMS_URL" 2>/dev/null || true)"
  EXPECTED_SHA="$(printf '%s\n' "$SUMS_TEXT" | awk -v f="$FILENAME" '
    /^[[:space:]]*#/ || NF < 2 { next }
    {
      h = tolower($1);
      n = $2;
      sub(/^\*/, "", n);
      sub(/^.*\//, "", n);
      if (length(h) == 64 && h ~ /^[a-f0-9]+$/ && n == f) { print h; exit }
    }')"

  if [[ -z "$EXPECTED_SHA" ]]; then
    echo "[失败] ${LABEL}: 未找到 ${FILENAME} 的受信任 SHA-256 校验值" >&2
    ERRORS+=("${LABEL}: 缺少 ${FILENAME} 校验值")
    continue
  fi

  if ! curl -fsSL --connect-timeout 20 --max-time 180 -A "agy-usage-installer/${INSTALLER_VERSION}" -o "$ZIP_PATH" "$ZIP_URL"; then
    rm -f "$ZIP_PATH"
    echo "[失败] ${LABEL}: 下载失败" >&2
    ERRORS+=("${LABEL}: 下载失败")
    continue
  fi

  ACTUAL_SHA="$(sha256_file "$ZIP_PATH")"
  if [[ -z "$ACTUAL_SHA" || "$ACTUAL_SHA" != "$EXPECTED_SHA" ]]; then
    rm -f "$ZIP_PATH"
    echo "[失败] ${LABEL}: SHA-256 校验失败 (期望 ${EXPECTED_SHA}, 实际 ${ACTUAL_SHA:-empty})" >&2
    ERRORS+=("${LABEL}: SHA-256 校验失败")
    continue
  fi

  FILE_SIZE="$(wc -c < "$ZIP_PATH" | tr -d '[:space:]')"
  echo "[校验通过] ${FILE_SIZE} 字节，SHA-256: ${ACTUAL_SHA}"
  VERIFIED=1
  VERIFIED_LABEL="$LABEL"
  VERIFIED_URL="$ZIP_URL"
  VERIFIED_SHA="$ACTUAL_SHA"
  break
done

if [[ "$VERIFIED" != "1" ]]; then
  echo "" >&2
  echo "[中止] 所有下载源均失败或未通过 SHA-256 校验，已拒绝安装。" >&2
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
  echo "[DRY-RUN 完成] 所有前置检查与下载校验均通过。"
  exit 0
fi

if ! validate_target_dir "$TARGET_DIR"; then
  exit 1
fi

echo ""
echo "正在解压到 ${TARGET_DIR} ..."
STAGE_DIR="${TEMP_DIR}/stage"
mkdir -p "$STAGE_DIR"
if ! inspect_and_extract_zip "$ZIP_PATH" "$STAGE_DIR"; then
  exit 1
fi

PAYLOAD_DIR="$STAGE_DIR"
if [[ ! -f "${STAGE_DIR}/plugin.json" ]]; then
  SUB_DIRS=("${STAGE_DIR}"/*)
  if [[ "${#SUB_DIRS[@]}" -eq 1 && -d "${SUB_DIRS[0]}" && -f "${SUB_DIRS[0]}/plugin.json" ]]; then
    PAYLOAD_DIR="${SUB_DIRS[0]}"
  fi
fi

for req in plugin.json manifest.json agy-usage; do
  if [[ ! -f "${PAYLOAD_DIR}/${req}" ]]; then
    echo "[错误] 压缩包内容不完整，缺少 ${req}" >&2
    exit 1
  fi
done

if ! validate_target_dir "$TARGET_DIR"; then
  exit 1
fi
mkdir -p "$(dirname "$TARGET_DIR")"
rm -rf "$TARGET_DIR"
mkdir -p "$TARGET_DIR"
cp -R "${PAYLOAD_DIR}/." "$TARGET_DIR/"
chmod 0755 "${TARGET_DIR}/agy-usage"
if command -v xattr >/dev/null 2>&1; then
  xattr -dr com.apple.quarantine "$TARGET_DIR" 2>/dev/null || true
fi
echo "[完成] 插件文件已解压并设置可执行权限。"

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
