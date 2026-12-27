#!/usr/bin/env node
import { createHash, createPublicKey, verify as cryptoVerify } from 'node:crypto';
import { createWriteStream, realpathSync } from 'node:fs';
import {
  access,
  chmod,
  copyFile,
  cp,
  lstat,
  mkdir,
  mkdtemp,
  open,
  readdir,
  readFile,
  realpath,
  rm,
  stat,
} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import process from 'node:process';
import { spawnSync } from 'node:child_process';
import { createInterface } from 'node:readline/promises';
import { Readable, Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { fileURLToPath } from 'node:url';
import { createInflateRaw } from 'node:zlib';

const INSTALLER_VERSION = '0.4.21';
const DEFAULT_VERSION = '0.4.21';
const DEFAULT_MIRROR_URL = (process.env.AGY_USAGE_MIRROR_URL || '').trim();
const GITHUB_RELEASE_BASE =
  'https://github.com/RprPayador/agy-family-usage/releases/download';

// Official 32-byte Ed25519 public key (hex) matching build.ps1 UpdatePublicKey.
const OFFICIAL_PUBLIC_KEY =
  '3878f705a8b1f3c95e4b1436de7f3092c5d61b46d2a039bf8011835ef786da2e';
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const MANIFEST_SCHEMA_V1 = 'agy-family-usage/manifest/v1';
const MANIFEST_SCHEMA_V2 = 'agy-family-usage/manifest/v2';
const MANIFEST_SCHEMA = MANIFEST_SCHEMA_V2;
const MANIFEST_V2_MIN_VERSION = '0.4.23';
const MANIFEST_CLIENT = 'agy';
const MAX_DOWNLOAD_BYTES = 64 * 1024 * 1024; // 64 MiB (aligned with internal/update/release.go Limit)
const MAX_METADATA_BYTES = 1 * 1024 * 1024; // 1 MiB
const MAX_MANIFEST_BYTES = 32 * 1024; // 32 KiB (aligned with internal/update/manifest.go)
const MAX_REDIRECTS = 5;
const MAX_ZIP_ENTRIES = 64;
const MAX_ZIP_ENTRY_BYTES = 50 * 1024 * 1024;
const MAX_ZIP_TOTAL_BYTES = 100 * 1024 * 1024;

// Built-in pinned release digests for offline-safe SHA-256 verification.
// Legacy versions (<= 0.4.15) are flat Windows x64 entries; newer releases may
// nest per-platform digests under keys such as "windows-amd64", "darwin-arm64",
// and "darwin-amd64".
const KNOWN_RELEASES = Object.freeze({
  '0.4.21': {
    'windows-amd64': {
      sha256: 'bd0b054aff667bdce4bb8da4b6ed0ee80b4905230a3cabb8cf5047268765eb3e',
      size: 5023982,
    },
    'darwin-arm64': {
      sha256: '3c29ad18e78c5e1cb2aff4513c338628ece83e036ee083649202691e79b00feb',
      size: 4736152,
    },
    'darwin-amd64': {
      sha256: 'd6cc7716a60a3f511a52f332b5c913dbb5776fb47f8e71cc175fa199db467cf1',
      size: 4992755,
    },
  },
  '0.4.20': {
    'windows-amd64': {
      sha256: '4372e67783ac1c83df6519c6b88669f35211101a0c09f17fb780b179c7eb7abe',
      size: 4933239,
    },
    'darwin-arm64': {
      sha256: 'c55f15488bd8eeac39ef6046307de2879d4dcb0052f66c87046e907462fb89c0',
      size: 4638998,
    },
    'darwin-amd64': {
      sha256: 'f5892348b4f1a739e993bf7e43a1460d69395d1016da8c758fe38ff92b25c81c',
      size: 4884145,
    },
  },
  '0.4.19': {
    'windows-amd64': {
      sha256: 'e1b495c7eccf67dddde07818ba5fbac8eb3adfe687402d432f3551ca86304b2d',
      size: 4921975,
    },
    'darwin-arm64': {
      sha256: '7f8726b08a86c8340a2fde4f1bf4be30444e951ebeeaae202d060b6c6c997857',
      size: 4627386,
    },
    'darwin-amd64': {
      sha256: 'e31d48eb6771c63d50b1a7108c0692e2911e9d8668e18febd9a26d7df55d65c6',
      size: 4872454,
    },
  },
  '0.4.18': {
    'windows-amd64': {
      sha256: 'a0d137a093a57ca7b2319a214a3d4b32284bf9cfed2b3fd265d039158f42f92b',
      size: 4920839,
    },
    'darwin-arm64': {
      sha256: '3956d5dc502210d22b3dc43ad397ebc7c7faaca5c205eb672e7eb4032655767f',
      size: 4626558,
    },
    'darwin-amd64': {
      sha256: 'fcd645a9c18c181a175443a19435938206b960b38d6f8861d9407c1c8b588109',
      size: 4871408,
    },
  },
  '0.4.17': {
    'windows-amd64': {
      sha256: '31d2e1eca00327fd80ef50f940b8423bd352dd1ea36f3ac30d2908e0acf7757d',
      size: 4856744,
    },
    'darwin-arm64': {
      sha256: 'b03797c73184a39369eeecd6c8ae954fba4782ed9c4bba90807ada3ccdb8a282',
      size: 4575700,
    },
    'darwin-amd64': {
      sha256: 'f1ab2aaf16f211fa0bcbadb0296824d67b351f4a75d5747375dbbdefbb16cd9f',
      size: 4813155,
    },
  },
  '0.4.16': {
    sha256: '3091ef53f4e2386f5189844b1e59eeef3d48b1960ad0c2f78e9b485622c15c59',
    size: 4856832,
  },
  '0.4.15': {
    sha256: '4cb8bbe4daf4dd319f19f5d36768fe487d302f4eca8be2391ce345f2910c6841',
    size: 4851941,
  },
  '0.4.14': {
    sha256: '32bb6f915f5149cefde40336da3dae4392e8d2cd19dcc0fe3a098bb12d537d24',
    size: 4851964,
  },
  '0.4.13': {
    sha256: 'b36d21c1498bf86114cc680cba7e226657332acd02c53d62e5ccf77b898986e4',
    size: 4851847,
  },
  '0.4.12': {
    sha256: '80176c409063125c40c8f34dc37594c189781c8a4c6a64b875a071e4b1b678d5',
    size: 4848849,
  },
  '0.4.11': {
    sha256: '3d76140fb6a3fae3f314843367781fb4907d4fe56b7dcfaf870568ed8b32ed4e',
    size: 4846692,
  },
  '0.4.10': {
    sha256: 'fb4d7260bba7eea718896bde1a5b6d105fa5aee8e43884c0a5ddf1a4f90629d7',
    size: 4834633,
  },
  '0.4.9': {
    sha256: '8b89ca78851650a598f8cf039a7092061a673a9b2b3244ba5023c8dbf30bb682',
    size: 4820042,
  },
  '0.4.8': {
    sha256: '632b15cbef23a4fbc15496f3362a38f13a9e1fd862c849782b64a485818b8d1f',
    size: 4815351,
  },
  '0.4.7': {
    sha256: '448f7f50e0b573a73acbbb34dd1f3a0308de8ceb7316bb2c0002d0d4cd35ec98',
    size: 4805018,
  },
  '0.4.6': {
    sha256: 'cc4d5d3444c9c76d16d66c4ae85dd9542a180c885b39dad59b25053385c9e27c',
    size: 4805024,
  },
});

const SUPPORTED_TARGETS = Object.freeze({
  'windows-amd64': {
    id: 'windows-amd64',
    nodePlatform: 'win32',
    nodeArch: 'x64',
    label: 'Windows x64',
    binaryName: 'agy-usage.exe',
    isWindows: true,
    archiveName: (version) => `agy-usage-${version}.zip`,
  },
  'darwin-arm64': {
    id: 'darwin-arm64',
    nodePlatform: 'darwin',
    nodeArch: 'arm64',
    label: 'macOS Apple Silicon (arm64)',
    binaryName: 'agy-usage',
    isWindows: false,
    archiveName: (version) => `agy-usage-${version}-darwin-arm64.zip`,
  },
  'darwin-amd64': {
    id: 'darwin-amd64',
    nodePlatform: 'darwin',
    nodeArch: 'x64',
    label: 'macOS Intel (amd64)',
    binaryName: 'agy-usage',
    isWindows: false,
    archiveName: (version) => `agy-usage-${version}-darwin-amd64.zip`,
  },
});

function resolveTarget(platformOverride = '', hostPlatform = process.platform, hostArch = process.arch) {
  if (platformOverride) {
    const normalized = platformOverride
      .trim()
      .toLowerCase()
      .replace(/^win32-x64$/, 'windows-amd64')
      .replace(/^darwin-x64$/, 'darwin-amd64')
      .replace(/^darwin-x86_64$/, 'darwin-amd64');
    return SUPPORTED_TARGETS[normalized] || null;
  }
  if (hostPlatform === 'win32' && hostArch === 'x64') {
    return SUPPORTED_TARGETS['windows-amd64'];
  }
  if (hostPlatform === 'darwin' && hostArch === 'arm64') {
    return SUPPORTED_TARGETS['darwin-arm64'];
  }
  if (hostPlatform === 'darwin' && hostArch === 'x64') {
    return SUPPORTED_TARGETS['darwin-amd64'];
  }
  return null;
}

function printHelp() {
  console.log(`agy-usage-installer v${INSTALLER_VERSION}
Windows x64 / macOS (Apple Silicon & Intel) 一键安装 Antigravity 家庭组用量插件 (agy-usage)

用法:
  npx agy-usage-installer [选项]
  node install.mjs [选项]

选项:
  --invite "<邀请串>"     安装完成后自动调用 agy-usage join 加入家庭组
  --source <auto|github|mirror>
                          下载源策略，默认 auto（默认 GitHub Release；若配置了 --mirror 则优先镜像并自动回退 GitHub）
  --version <版本号>      指定插件版本，默认 ${DEFAULT_VERSION}
  --mirror <URL>          可选自定义镜像基地址（也可通过环境变量 AGY_USAGE_MIRROR_URL 指定）
  --dir <目标目录>        解压目录（Windows 默认 %LOCALAPPDATA%\\agy-usage-plugin\\agy-usage；macOS 默认 ~/Library/Application Support/agy-usage-plugin/agy-usage）
  --scope <范围>          加入时上报范围，默认 cli,desktop
  --platform <目标平台>   仅用于 --dry-run 模拟测试：windows-amd64 | darwin-arm64 | darwin-amd64
  --no-history            加入时不回填最近 7 天历史记录（默认开启 7 天历史回填）
  --no-join               仅安装插件，不执行 join（也不交互询问邀请串）
  --dry-run               仅实测下载、SHA-256 与 Ed25519 签名校验及环境检测，不改动本机插件与授权
  -h, --help              显示此帮助信息
  -v, --cli-version       显示安装器版本

示例:
  npx agy-usage-installer
  npx agy-usage-installer --invite "https://server/#<邀请码>"
  npx agy-usage-installer --dry-run`);
}

function validateHttpsUrl(rawUrl, label = 'URL') {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    throw new Error(`${label} 不能为空`);
  }
  const trimmed = rawUrl.trim();
  if (/[\r\n\t\x00-\x1f\x7f]/.test(trimmed)) {
    throw new Error(`${label} 包含非法控制字符`);
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`${label} 格式无效: ${trimmed}`);
  }
  if (parsed.protocol !== 'https:') {
    throw new Error(`禁止非 HTTPS 协议（${label} 必须使用 https://）: ${parsed.protocol}`);
  }
  if (!parsed.hostname) {
    throw new Error(`${label} 缺少有效主机名`);
  }
  if (parsed.username || parsed.password) {
    throw new Error(`${label} 禁止包含明文凭据`);
  }
  return parsed;
}

function parseArgs(argv) {
  const opts = {
    invite: process.env.AGY_USAGE_INVITE || '',
    source: (process.env.AGY_USAGE_SOURCE || 'auto').toLowerCase(),
    version: process.env.AGY_USAGE_VERSION || DEFAULT_VERSION,
    mirror: DEFAULT_MIRROR_URL,
    dir: process.env.AGY_USAGE_DIR || '',
    scope: 'cli,desktop',
    platform: process.env.AGY_USAGE_PLATFORM || '',
    history: true,
    noJoin: process.env.AGY_USAGE_NO_JOIN === '1',
    dryRun: process.env.AGY_USAGE_DRY_RUN === '1',
    help: false,
    showCliVersion: false,
  };

  const readValue = (index, flag) => {
    const val = argv[index + 1];
    if (val === undefined || val.startsWith('-')) {
      throw new Error(`参数 ${flag} 缺少取值`);
    }
    return val;
  };

  for (let i = 0; i < argv.length; i += 1) {
    const raw = argv[i];
    if (raw === '-h' || raw === '--help') {
      opts.help = true;
      continue;
    }
    if (raw === '-v' || raw === '--cli-version') {
      opts.showCliVersion = true;
      continue;
    }
    if (raw === '--no-join') {
      opts.noJoin = true;
      continue;
    }
    if (raw === '--no-history') {
      opts.history = false;
      continue;
    }
    if (raw === '--dry-run') {
      opts.dryRun = true;
      continue;
    }

    const eqIdx = raw.indexOf('=');
    const flag = eqIdx > 0 ? raw.slice(0, eqIdx) : raw;
    const inlineVal = eqIdx > 0 ? raw.slice(eqIdx + 1) : null;
    const takeVal = () => {
      if (inlineVal !== null) return inlineVal;
      const val = readValue(i, flag);
      i += 1;
      return val;
    };

    switch (flag) {
      case '--invite':
        opts.invite = takeVal().trim();
        break;
      case '--source':
        opts.source = takeVal().trim().toLowerCase();
        break;
      case '--version':
        opts.version = takeVal().trim();
        break;
      case '--mirror':
        opts.mirror = takeVal().trim();
        break;
      case '--dir':
        opts.dir = takeVal().trim();
        break;
      case '--scope':
        opts.scope = takeVal().trim();
        break;
      case '--platform':
        opts.platform = takeVal().trim();
        break;
      default:
        throw new Error(`未知参数: ${raw}（使用 --help 查看用法）`);
    }
  }

  if (opts.source === 'vps') {
    opts.source = 'mirror';
  }
  if (!['auto', 'github', 'mirror'].includes(opts.source)) {
    throw new Error(`无效的 --source 值: ${opts.source}（仅支持 auto | github | mirror）`);
  }
  if (!/^\d+\.\d+\.\d+$/.test(opts.version)) {
    throw new Error(`无效的版本号格式: ${opts.version}（应为如 0.4.21）`);
  }
  opts.mirror = opts.mirror.trim().replace(/\/+$/, '');
  if (opts.mirror) {
    validateHttpsUrl(opts.mirror, '--mirror');
  }
  if (opts.source === 'mirror' && !opts.mirror) {
    throw new Error('使用 --source mirror 时必须同时指定 --mirror <URL> 或环境变量 AGY_USAGE_MIRROR_URL');
  }
  if (opts.platform && !opts.dryRun) {
    throw new Error('参数 --platform 仅允许在 --dry-run 预演模式下使用');
  }
  return opts;
}

function defaultTargetDir(target) {
  if (target.isWindows) {
    const localAppData =
      process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
    return path.win32.join(localAppData, 'agy-usage-plugin', 'agy-usage');
  }
  return path.posix.join(
    os.homedir().replace(/\\/g, '/'),
    'Library',
    'Application Support',
    'agy-usage-plugin',
    'agy-usage'
  );
}

function buildCandidates(version, source, mirrorBase, target) {
  const filename = target.archiveName(version);
  const githubItem = {
    id: 'github',
    label: 'GitHub Release',
    zipUrl: `${GITHUB_RELEASE_BASE}/v${version}/${filename}`,
  };
  const mirrorItem = mirrorBase
    ? {
        id: 'mirror',
        label: '自定义镜像源',
        zipUrl: `${mirrorBase}/${filename}`,
      }
    : null;

  if (source === 'mirror') return mirrorItem ? [mirrorItem] : [];
  if (source === 'github') return [githubItem];
  return mirrorItem ? [mirrorItem, githubItem] : [githubItem];
}

function lookupPinnedRelease(version, target) {
  const entry = KNOWN_RELEASES[version];
  if (!entry) return null;
  if (entry[target.id] && /^[a-fA-F0-9]{64}$/.test(entry[target.id].sha256)) {
    return {
      sha256: entry[target.id].sha256.toLowerCase(),
      size: entry[target.id].size || null,
    };
  }
  if (target.id === 'windows-amd64' && /^[a-fA-F0-9]{64}$/.test(entry.sha256 || '')) {
    return { sha256: entry.sha256.toLowerCase(), size: entry.size || null };
  }
  return null;
}

async function fetchHttpsWithManualRedirects(url, signal, maxRedirects = MAX_REDIRECTS) {
  let currentUrl = validateHttpsUrl(url, '下载地址').toString();
  for (let hop = 0; hop <= maxRedirects; hop += 1) {
    const res = await fetch(currentUrl, {
      redirect: 'manual',
      signal,
      headers: { 'User-Agent': `agy-usage-installer/${INSTALLER_VERSION}` },
    });
    if ([301, 302, 303, 307, 308].includes(res.status)) {
      const location = res.headers.get('location');
      if (res.body) {
        await res.body.cancel().catch(() => {});
      }
      if (!location) {
        throw new Error(`HTTP ${res.status} 重定向缺少 Location 响应头`);
      }
      if (hop >= maxRedirects) {
        throw new Error(`重定向次数超过上限 (${maxRedirects})`);
      }
      let nextUrl;
      try {
        nextUrl = new URL(location, currentUrl).toString();
      } catch {
        throw new Error(`重定向目标 URL 格式无效: ${location}`);
      }
      currentUrl = validateHttpsUrl(nextUrl, '重定向目标').toString();
      continue;
    }
    return { res, finalUrl: currentUrl };
  }
  throw new Error(`重定向次数超过上限 (${maxRedirects})`);
}

async function downloadFileWithSha256(
  url,
  destPath,
  maxBytes = MAX_DOWNLOAD_BYTES,
  connectTimeoutMs = 20000,
  totalTimeoutMs = 180000
) {
  const controller = new AbortController();
  let timer = setTimeout(() => controller.abort(), connectTimeoutMs);
  const start = Date.now();
  let sizeExceeded = false;
  try {
    const { res } = await fetchHttpsWithManualRedirects(url, controller.signal);
    if (!res.ok) {
      if (res.body) {
        await res.body.cancel().catch(() => {});
      }
      throw new Error(`HTTP ${res.status} ${res.statusText}`);
    }
    if (!res.body) {
      throw new Error('响应体为空');
    }

    const contentLengthHeader = res.headers.get('content-length');
    if (contentLengthHeader) {
      const declared = Number(contentLengthHeader);
      if (Number.isFinite(declared) && declared > maxBytes) {
        await res.body.cancel().catch(() => {});
        throw new Error(`下载体积超限: Content-Length=${declared} 超过上限 ${maxBytes} 字节`);
      }
    }

    clearTimeout(timer);
    timer = setTimeout(() => controller.abort(), totalTimeoutMs);

    const hash = createHash('sha256');
    let bytes = 0;
    const nodeStream = Readable.fromWeb(res.body);
    const limiter = new Transform({
      transform(chunk, _encoding, callback) {
        bytes += chunk.length;
        if (bytes > maxBytes) {
          sizeExceeded = true;
          controller.abort();
          callback(new Error(`下载体积超过硬上限 (${maxBytes} 字节)，已强制中止`));
          return;
        }
        hash.update(chunk);
        callback(null, chunk);
      },
    });

    await pipeline(nodeStream, limiter, createWriteStream(destPath));
    const elapsedSec = ((Date.now() - start) / 1000).toFixed(2);
    return {
      sha256: hash.digest('hex').toLowerCase(),
      bytes,
      elapsedSec,
    };
  } catch (err) {
    await rm(destPath, { force: true }).catch(() => {});
    if (sizeExceeded) {
      throw new Error(`下载体积超过硬上限 (${maxBytes} 字节)，已强制中止`);
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

async function fileExists(filePath) {
  try {
    await access(filePath);
    return true;
  } catch {
    return false;
  }
}

async function isRegularExecutable(filePath, isWindows) {
  try {
    const info = await stat(filePath);
    if (!info.isFile()) return false;
    if (isWindows) {
      return filePath.toLowerCase().endsWith('.exe');
    }
    return (info.mode & 0o111) !== 0;
  } catch {
    return false;
  }
}

function getAgyCandidates(target) {
  const home = os.homedir();
  if (target.isWindows) {
    const localAppData =
      process.env.LOCALAPPDATA || path.win32.join(home, 'AppData', 'Local');
    return [
      path.win32.join(localAppData, 'agy', 'bin', 'agy.exe'),
      path.win32.join(home, '.local', 'bin', 'agy.exe'),
    ];
  }
  return [
    '/opt/homebrew/bin/agy',
    '/usr/local/bin/agy',
    '/Applications/Antigravity.app/Contents/MacOS/agy',
    '/Applications/Antigravity.app/Contents/Resources/app/bin/agy',
    '/Applications/Antigravity - Insiders.app/Contents/MacOS/agy',
    '/Applications/Antigravity - Insiders.app/Contents/Resources/app/bin/agy',
    path.posix.join(home, 'Applications', 'Antigravity.app', 'Contents', 'MacOS', 'agy'),
    path.posix.join(home, 'Applications', 'Antigravity.app', 'Contents', 'Resources', 'app', 'bin', 'agy'),
    path.posix.join(home, '.local', 'bin', 'agy'),
  ];
}

function normalizeDirForCompare(dirPath, isWindows) {
  const pathMod = isWindows ? path.win32 : path.posix;
  const resolved = pathMod.resolve(dirPath).replace(/[\\/]+$/, '');
  if (isWindows) {
    return (resolved || pathMod.parse(dirPath).root).toLowerCase();
  }
  return resolved || '/';
}

async function findAgyInFilteredPath(
  target,
  rawPath = target.isWindows ? process.env.PATH || process.env.Path || '' : process.env.PATH || '',
  cwd = process.cwd()
) {
  const isWindows = Boolean(target.isWindows);
  const pathMod = isWindows ? path.win32 : path.posix;
  const sep = isWindows ? ';' : ':';
  const exeName = isWindows ? 'agy.exe' : 'agy';

  const cwdLogical = normalizeDirForCompare(cwd, isWindows);
  let cwdReal = cwdLogical;
  try {
    cwdReal = normalizeDirForCompare(await realpath(cwd), isWindows);
  } catch {
    // Keep logical cwd when realpath is unavailable.
  }

  for (const rawEntry of String(rawPath || '').split(sep)) {
    let entry = rawEntry.trim();
    if (isWindows) {
      entry = entry.replace(/^"+|"+$/g, '').trim();
    }
    if (!entry || entry === '.' || !pathMod.isAbsolute(entry)) {
      continue;
    }

    const entryLogical = normalizeDirForCompare(entry, isWindows);
    if (entryLogical === cwdLogical || entryLogical === cwdReal) {
      continue;
    }

    let entryReal = entryLogical;
    try {
      entryReal = normalizeDirForCompare(await realpath(entry), isWindows);
    } catch {
      continue;
    }
    if (entryReal === cwdLogical || entryReal === cwdReal) {
      continue;
    }

    const candidate = pathMod.join(entry, exeName);
    if (await isRegularExecutable(candidate, isWindows)) {
      return candidate;
    }
  }
  return null;
}

async function findAgyExe(target, options = {}) {
  const candidates = options.candidates || getAgyCandidates(target);
  for (const candidate of candidates) {
    if (await isRegularExecutable(candidate, Boolean(target.isWindows))) {
      return candidate;
    }
  }

  if (options.envPath !== undefined || target.isWindows === (process.platform === 'win32')) {
    return await findAgyInFilteredPath(target, options.envPath, options.cwd);
  }
  return null;
}

function clearMacQuarantine(dirPath) {
  if (process.platform !== 'darwin') return;
  spawnSync('xattr', ['-dr', 'com.apple.quarantine', dirPath], {
    encoding: 'utf8',
  });
}

function isSafeArchiveEntryPath(entryName) {
  if (typeof entryName !== 'string' || !entryName || entryName.includes('\0')) return false;
  const normalized = entryName.replace(/\\/g, '/');
  if (normalized.startsWith('/') || /^[a-zA-Z]:/.test(normalized)) {
    return false;
  }
  const parts = normalized.split('/');
  for (const part of parts) {
    if (part === '..') return false;
  }
  return true;
}

function validateZipEntryPath(entryName) {
  if (typeof entryName !== 'string' || entryName.length === 0) {
    throw new Error('压缩包包含空路径条目，已拒绝解压');
  }
  if (entryName.includes('\0')) {
    throw new Error(`压缩包条目路径包含非法空字节: ${entryName}`);
  }
  if (entryName.startsWith('/') || entryName.startsWith('\\') || /^[a-zA-Z]:/.test(entryName)) {
    throw new Error(`压缩包包含绝对路径或盘符路径条目，已拒绝解压: ${entryName}`);
  }
  const normalized = entryName.replace(/\\/g, '/');
  const segments = normalized.split('/');
  for (const seg of segments) {
    if (seg === '..') {
      throw new Error(`压缩包包含路径穿越条目，已拒绝解压: ${entryName}`);
    }
  }
  return normalized;
}

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let c = i;
    for (let k = 0; k < 8; k += 1) {
      c = (c & 1) !== 0 ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    }
    table[i] = c >>> 0;
  }
  return table;
})();

function crc32Update(crc, chunk) {
  let c = (crc ^ 0xffffffff) >>> 0;
  for (let i = 0; i < chunk.length; i += 1) {
    c = CRC32_TABLE[(c ^ chunk[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function* sliceBufferChunks(buf, chunkSize = 65536) {
  for (let off = 0; off < buf.length; off += chunkSize) {
    yield buf.subarray(off, Math.min(off + chunkSize, buf.length));
  }
}

function inspectZipBuffer(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 22) {
    throw new Error('无效的 ZIP 归档文件');
  }
  const minEocdOffset = Math.max(0, buf.length - 65557);
  let eocdOffset = -1;
  for (let i = buf.length - 22; i >= minEocdOffset; i -= 1) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      const commentLen = buf.readUInt16LE(i + 20);
      if (i + 22 + commentLen === buf.length) {
        eocdOffset = i;
        break;
      }
    }
  }
  if (eocdOffset < 0) {
    throw new Error('无效的 ZIP 归档文件（缺少 End of Central Directory）');
  }

  const totalEntries = buf.readUInt16LE(eocdOffset + 10);
  const cdSize = buf.readUInt32LE(eocdOffset + 12);
  const cdOffset = buf.readUInt32LE(eocdOffset + 16);

  if (totalEntries === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) {
    throw new Error('不支持 ZIP64 归档格式，已拒绝解压');
  }
  if (totalEntries === 0) {
    throw new Error('压缩包为空，已拒绝解压');
  }
  if (totalEntries > MAX_ZIP_ENTRIES) {
    throw new Error(`压缩包条目数 (${totalEntries}) 超过上限 (${MAX_ZIP_ENTRIES})，已拒绝解压`);
  }
  if (cdOffset + cdSize > buf.length) {
    throw new Error('ZIP 中央目录越界，已拒绝解压');
  }

  let offset = cdOffset;
  let totalBytes = 0;
  const entries = [];
  for (let idx = 0; idx < totalEntries; idx += 1) {
    if (offset + 46 > cdOffset + cdSize || buf.readUInt32LE(offset) !== 0x02014b50) {
      throw new Error('ZIP 中央目录记录损坏，已拒绝解压');
    }
    const flags = buf.readUInt16LE(offset + 8);
    const compressionMethod = buf.readUInt16LE(offset + 10);
    const crc32 = buf.readUInt32LE(offset + 16);
    const compressedSize = buf.readUInt32LE(offset + 20);
    const uncompressedSize = buf.readUInt32LE(offset + 24);
    const nameLen = buf.readUInt16LE(offset + 28);
    const extraLen = buf.readUInt16LE(offset + 30);
    const commentLen = buf.readUInt16LE(offset + 32);
    const diskNumberStart = buf.readUInt16LE(offset + 34);
    const externalAttrs = buf.readUInt32LE(offset + 38);
    const localHeaderOffset = buf.readUInt32LE(offset + 42);

    const recordEnd = offset + 46 + nameLen + extraLen + commentLen;
    if (recordEnd > cdOffset + cdSize) {
      throw new Error('ZIP 中央目录条目长度越界，已拒绝解压');
    }

    const name = buf.subarray(offset + 46, offset + 46 + nameLen).toString('utf8');
    const normalizedName = validateZipEntryPath(name);

    if (
      compressedSize === 0xffffffff ||
      uncompressedSize === 0xffffffff ||
      localHeaderOffset === 0xffffffff ||
      diskNumberStart === 0xffff
    ) {
      throw new Error(`不支持 ZIP64 条目，已拒绝解压: ${name}`);
    }
    if ((flags & 0x0001) !== 0 || (flags & 0x0040) !== 0) {
      throw new Error(`不支持加密 ZIP 条目，已拒绝解压: ${name}`);
    }
    if (compressionMethod !== 0 && compressionMethod !== 8) {
      throw new Error(`不支持的 ZIP 压缩方式 (${compressionMethod})，已拒绝解压: ${name}`);
    }
    if (compressionMethod === 0 && compressedSize !== uncompressedSize) {
      throw new Error(`ZIP Store 条目压缩与未压缩体积不一致，已拒绝解压: ${name}`);
    }

    const unixMode = (externalAttrs >>> 16) & 0xffff;
    const unixType = unixMode & 0o170000;
    if (unixType === 0o120000) {
      throw new Error(`压缩包包含符号链接条目，已拒绝解压: ${name}`);
    }
    if (
      unixType === 0o010000 ||
      unixType === 0o020000 ||
      unixType === 0o060000 ||
      unixType === 0o140000
    ) {
      throw new Error(`压缩包包含特殊设备/管道条目，已拒绝解压: ${name}`);
    }
    if ((externalAttrs & 0x400) !== 0) {
      throw new Error(`压缩包包含重解析点/符号链接属性条目，已拒绝解压: ${name}`);
    }

    if (uncompressedSize > MAX_ZIP_ENTRY_BYTES) {
      throw new Error(
        `压缩包条目 ${name} 解压大小 (${uncompressedSize} 字节) 超过单文件上限 (${MAX_ZIP_ENTRY_BYTES} 字节)，已拒绝解压`
      );
    }
    totalBytes += uncompressedSize;
    if (totalBytes > MAX_ZIP_TOTAL_BYTES) {
      throw new Error(
        `压缩包总解压大小 (${totalBytes} 字节) 超过上限 (${MAX_ZIP_TOTAL_BYTES} 字节)，已拒绝解压`
      );
    }

    const isDirectory = normalizedName.endsWith('/') || unixType === 0o040000;
    entries.push({
      name,
      normalizedName,
      isDirectory,
      flags,
      compressionMethod,
      crc32,
      compressedSize,
      uncompressedSize,
      localHeaderOffset,
      externalAttrs,
      unixMode,
    });

    offset = recordEnd;
  }

  return { entryCount: totalEntries, totalBytes, entries };
}

async function verifyExtractedTree(rootDir) {
  let entryCount = 0;
  let totalBytes = 0;

  async function walk(currentDir) {
    const items = await readdir(currentDir);
    for (const item of items) {
      entryCount += 1;
      if (entryCount > MAX_ZIP_ENTRIES) {
        throw new Error(`解压后文件数超过上限 (${MAX_ZIP_ENTRIES})，已中止安装`);
      }
      const fullPath = path.join(currentDir, item);
      const info = await lstat(fullPath);
      if (info.isSymbolicLink()) {
        throw new Error(`检测到压缩包解压出符号链接，已中止安装: ${item}`);
      }
      if (info.isDirectory()) {
        await walk(fullPath);
      } else if (info.isFile()) {
        if (info.size > MAX_ZIP_ENTRY_BYTES) {
          throw new Error(`解压后单文件超过大小上限 (${MAX_ZIP_ENTRY_BYTES} 字节): ${item}`);
        }
        totalBytes += info.size;
        if (totalBytes > MAX_ZIP_TOTAL_BYTES) {
          throw new Error(`解压后总字节数超过上限 (${MAX_ZIP_TOTAL_BYTES} 字节)`);
        }
      } else {
        throw new Error(`检测到压缩包解压出非常规文件，已中止安装: ${item}`);
      }
    }
  }

  await walk(rootDir);
  return { entryCount, totalBytes };
}

function buildForbiddenTargetDirs(isWindows, env = process.env, homeDir = os.homedir()) {
  const forbidden = new Set();
  const add = (p) => {
    if (!p) return;
    forbidden.add(normalizeDirForCompare(p, isWindows));
  };

  if (isWindows) {
    const sysDrive = env.SystemDrive || 'C:';
    add(homeDir);
    add(env.USERPROFILE);
    add(env.LOCALAPPDATA);
    add(env.APPDATA);
    add(env.WINDIR);
    add(env.SystemRoot);
    add(env.ProgramFiles);
    add(env['ProgramFiles(x86)']);
    add(env.ProgramW6432);
    add(env.ProgramData);
    add(env.TEMP);
    add(env.TMP);
    add(path.win32.join(sysDrive, 'Users'));
    add(path.win32.join(sysDrive, 'Windows'));
    add(path.win32.join(sysDrive, 'Program Files'));
    add(path.win32.join(sysDrive, 'Program Files (x86)'));
  } else {
    add('/');
    add('/Users');
    add(homeDir);
    add(path.posix.join(homeDir, 'Library'));
    add(path.posix.join(homeDir, 'Library', 'Application Support'));
    add('/Applications');
    add('/System');
    add('/usr');
    add('/Library');
    add('/tmp');
    add('/private/tmp');
    add('/var');
    add('/private/var');
    add('/etc');
    add('/private/etc');
    add('/bin');
    add('/sbin');
    add('/opt');
    add('/Volumes');
  }
  return forbidden;
}

function isForbiddenTargetPath(dirPath, isWindows, forbiddenSet) {
  const norm = normalizeDirForCompare(dirPath, isWindows);
  if (isWindows) {
    if (/^[a-z]:\\?$/.test(norm)) return true;
    if (/^\\\\[^\\]+\\[^\\]+$/.test(norm)) return true;
  } else {
    if (norm === '/') return true;
  }
  return forbiddenSet.has(norm);
}

const MACOS_SYSTEM_ROOT_SYMLINKS = new Set(['/tmp', '/var', '/etc']);

async function validateTargetDirForReplacement(targetDir, target, options = {}) {
  const isWindows = Boolean(target.isWindows);
  const pathMod = isWindows ? path.win32 : path.posix;
  const resolved = pathMod.resolve(targetDir);
  const forbiddenSet = buildForbiddenTargetDirs(
    isWindows,
    options.env || process.env,
    options.homeDir || os.homedir()
  );

  if (isForbiddenTargetPath(resolved, isWindows, forbiddenSet)) {
    throw new Error(
      `[安全护栏] 拒绝操作高危目标目录: ${resolved}。请通过 --dir 指定专用的插件子目录。`
    );
  }

  // Only perform filesystem lstat/realpath checks when target OS matches host OS (or explicitly requested in tests).
  if (!options.skipFs && isWindows === (process.platform === 'win32')) {
    // Check existing ancestors for symlinks/junctions.
    const parsed = pathMod.parse(resolved);
    const rel = resolved.slice(parsed.root.length);
    const parts = rel.split(/[\\/]+/).filter(Boolean);
    let current = parsed.root;
    let deepestExisting = parsed.root;
    let remainingParts = parts;

    for (let i = 0; i < parts.length; i += 1) {
      current = pathMod.join(current, parts[i]);
      const isLast = i === parts.length - 1;
      try {
        const info = await lstat(current);
        if (info.isSymbolicLink()) {
          const allowMacRootLink = !isWindows && !isLast && MACOS_SYSTEM_ROOT_SYMLINKS.has(current);
          if (!allowMacRootLink) {
            throw new Error(
              `[安全护栏] 拒绝删除或覆盖符号链接路径: ${current}。请通过 --dir 指定真实目录。`
            );
          }
        }
        deepestExisting = current;
        remainingParts = parts.slice(i + 1);
      } catch (err) {
        if (err?.code === 'ENOENT') {
          break;
        }
        throw err;
      }
    }

    try {
      const realBase = await realpath(deepestExisting);
      const effectiveReal =
        remainingParts.length > 0 ? pathMod.join(realBase, ...remainingParts) : realBase;
      if (isForbiddenTargetPath(effectiveReal, isWindows, forbiddenSet)) {
        throw new Error(
          `[安全护栏] 目标目录解析后指向高危路径 (${effectiveReal})，已拒绝操作。`
        );
      }
    } catch (err) {
      if (err?.code !== 'ENOENT') {
        throw err;
      }
    }

    let existingInfo = null;
    try {
      existingInfo = await lstat(resolved);
    } catch (err) {
      if (err?.code !== 'ENOENT') {
        throw err;
      }
    }

    if (existingInfo) {
      if (existingInfo.isSymbolicLink()) {
        throw new Error(`[安全护栏] 目标路径为符号链接，已拒绝删除: ${resolved}`);
      }
      if (!existingInfo.isDirectory()) {
        throw new Error(`[安全护栏] 目标路径不是目录，已拒绝覆盖: ${resolved}`);
      }
      const existingEntries = await readdir(resolved);
      if (existingEntries.length > 0) {
        let hasPluginJson = false;
        try {
          const pj = await lstat(path.join(resolved, 'plugin.json'));
          hasPluginJson = pj.isFile() && !pj.isSymbolicLink();
        } catch {
          hasPluginJson = false;
        }
        if (!hasPluginJson) {
          throw new Error(
            `[安全护栏] 目标目录非空且不包含 plugin.json（不是既有 agy-usage 插件目录），已拒绝删除: ${resolved}。请更换为空目录或专用插件子目录。`
          );
        }
      }
    }
  }

  return resolved;
}

async function extractZipSafelyToStaging(zipPath, stagingRoot) {
  if (process.platform === 'win32') {
    const psScript = `
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$maxEntries = ${MAX_ZIP_ENTRIES}
$maxEntryBytes = ${MAX_ZIP_ENTRY_BYTES}L
$maxTotalBytes = ${MAX_ZIP_TOTAL_BYTES}L
$stageFull = [IO.Path]::GetFullPath($env:AGY_ZIP_DST).TrimEnd('\\', '/')
$stagePrefix = $stageFull + [IO.Path]::DirectorySeparatorChar
$archive = [System.IO.Compression.ZipFile]::OpenRead($env:AGY_ZIP_SRC)
try {
  if ($archive.Entries.Count -eq 0) { throw '压缩包为空，已拒绝解压' }
  if ($archive.Entries.Count -gt $maxEntries) { throw "压缩包条目数 ($($archive.Entries.Count)) 超过上限 ($maxEntries)" }
  [long]$totalBytes = 0
  $buffer = New-Object byte[] 65536
  foreach ($entry in $archive.Entries) {
    $rawName = $entry.FullName
    if ([string]::IsNullOrEmpty($rawName) -or $rawName.IndexOf([char]0) -ge 0) { throw "压缩包包含非法条目名" }
    if ($rawName.StartsWith('/') -or $rawName.StartsWith('\\') -or $rawName -match '^[A-Za-z]:') { throw "压缩包包含绝对路径条目: $rawName" }
    $unixType = (($entry.ExternalAttributes -shr 16) -band 0xF000)
    if ($unixType -eq 0xA000) { throw "压缩包包含符号链接条目: $rawName" }
    if (($entry.ExternalAttributes -band 0x400) -ne 0) { throw "压缩包包含重解析点条目: $rawName" }
    $rel = $rawName -replace '/', '\\'
    foreach ($seg in ($rel -split '\\\\')) {
      if ($seg -eq '..') { throw "压缩包包含路径穿越条目: $rawName" }
    }
    $destPath = [IO.Path]::GetFullPath((Join-Path $stageFull $rel))
    if (-not $destPath.StartsWith($stagePrefix, [StringComparison]::OrdinalIgnoreCase)) { throw "压缩包条目越界: $rawName" }
    if ($rawName.EndsWith('/') -or $rawName.EndsWith('\\')) {
      [IO.Directory]::CreateDirectory($destPath) | Out-Null
      continue
    }
    if ($entry.Length -gt $maxEntryBytes) { throw "压缩包单文件超过大小上限: $rawName" }
    $parent = Split-Path -Parent $destPath
    if ($parent) { [IO.Directory]::CreateDirectory($parent) | Out-Null }
    $inStream = $entry.Open()
    $outStream = [IO.File]::Open($destPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
    try {
      [long]$entryBytes = 0
      while (($read = $inStream.Read($buffer, 0, $buffer.Length)) -gt 0) {
        $entryBytes += $read
        $totalBytes += $read
        if ($entryBytes -gt $maxEntryBytes) { throw "压缩包单文件实际解压大小超过上限: $rawName" }
        if ($totalBytes -gt $maxTotalBytes) { throw "压缩包总解压大小超过上限" }
        $outStream.Write($buffer, 0, $read)
      }
    } finally {
      $outStream.Dispose()
      $inStream.Dispose()
    }
  }
} finally {
  $archive.Dispose()
}
`.trim();

    const res = spawnSync(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-Command', psScript],
      {
        encoding: 'utf8',
        windowsHide: true,
        env: {
          ...process.env,
          AGY_ZIP_SRC: zipPath,
          AGY_ZIP_DST: stagingRoot,
        },
      }
    );
    if (res.status !== 0) {
      const detail = (res.stderr || res.stdout || '').trim();
      throw new Error(`解压 zip 失败: ${detail || `exit ${res.status}`}`);
    }
  } else {
    const zipBuf = await readFile(zipPath);
    const { entries } = inspectZipBuffer(zipBuf);

    const stageFull = path.resolve(stagingRoot);
    const stagePrefix = stageFull.endsWith(path.sep) ? stageFull : `${stageFull}${path.sep}`;
    let totalExtractedBytes = 0;

    for (const entry of entries) {
      const lhOffset = entry.localHeaderOffset;
      if (lhOffset + 30 > zipBuf.length || zipBuf.readUInt32LE(lhOffset) !== 0x04034b50) {
        throw new Error(`ZIP 本地文件头损坏或越界，已拒绝解压: ${entry.name}`);
      }

      const lfhFlags = zipBuf.readUInt16LE(lhOffset + 6);
      const lfhMethod = zipBuf.readUInt16LE(lhOffset + 8);
      const lfhCrc32 = zipBuf.readUInt32LE(lhOffset + 14);
      const lfhCompSize = zipBuf.readUInt32LE(lhOffset + 18);
      const lfhUncompSize = zipBuf.readUInt32LE(lhOffset + 22);
      const lfhNameLen = zipBuf.readUInt16LE(lhOffset + 26);
      const lfhExtraLen = zipBuf.readUInt16LE(lhOffset + 28);

      if ((lfhFlags & 0x0001) !== 0 || (lfhFlags & 0x0040) !== 0) {
        throw new Error(`不支持加密 ZIP 条目，已拒绝解压: ${entry.name}`);
      }
      if (lfhMethod !== entry.compressionMethod) {
        throw new Error(`ZIP 本地文件头压缩方式与中央目录不一致，已拒绝解压: ${entry.name}`);
      }
      const dataStart = lhOffset + 30 + lfhNameLen + lfhExtraLen;
      if (dataStart > zipBuf.length) {
        throw new Error(`ZIP 本地文件头长度越界，已拒绝解压: ${entry.name}`);
      }
      const lfhName = zipBuf.subarray(lhOffset + 30, lhOffset + 30 + lfhNameLen).toString('utf8');
      if (lfhName !== entry.name) {
        throw new Error(`ZIP 本地文件头名称与中央目录不一致，已拒绝解压: ${entry.name}`);
      }
      if ((lfhFlags & 0x0008) === 0) {
        if (
          lfhCrc32 !== entry.crc32 ||
          lfhCompSize !== entry.compressedSize ||
          lfhUncompSize !== entry.uncompressedSize
        ) {
          throw new Error(`ZIP 本地文件头校验字段与中央目录不一致，已拒绝解压: ${entry.name}`);
        }
      }

      const dataEnd = dataStart + entry.compressedSize;
      if (dataEnd > zipBuf.length) {
        throw new Error(`ZIP 条目压缩数据越界，已拒绝解压: ${entry.name}`);
      }

      const destPath = path.resolve(stageFull, entry.normalizedName);
      if (destPath !== stageFull && !destPath.startsWith(stagePrefix)) {
        throw new Error(`压缩包条目越界，已拒绝解压: ${entry.name}`);
      }

      if (entry.isDirectory) {
        await mkdir(destPath, { recursive: true });
        continue;
      }

      if (destPath === stageFull) {
        throw new Error(`压缩包包含非法根目录文件条目，已拒绝解压: ${entry.name}`);
      }

      await mkdir(path.dirname(destPath), { recursive: true });

      const compressedSlice = zipBuf.subarray(dataStart, dataEnd);
      let entryBytes = 0;
      let actualCrc = 0;

      const source = Readable.from(sliceBufferChunks(compressedSlice, 65536));
      const limiter = new Transform({
        transform(chunk, _encoding, callback) {
          entryBytes += chunk.length;
          totalExtractedBytes += chunk.length;
          if (entryBytes > MAX_ZIP_ENTRY_BYTES) {
            callback(
              new Error(
                `[安全护栏] 压缩包条目 ${entry.name} 实际解压大小超过单文件上限 (${MAX_ZIP_ENTRY_BYTES} 字节)，已中止解压`
              )
            );
            return;
          }
          if (totalExtractedBytes > MAX_ZIP_TOTAL_BYTES) {
            callback(
              new Error(
                `[安全护栏] 压缩包实际总解压大小超过上限 (${MAX_ZIP_TOTAL_BYTES} 字节)，已中止解压`
              )
            );
            return;
          }
          actualCrc = crc32Update(actualCrc, chunk);
          callback(null, chunk);
        },
      });
      const writer = createWriteStream(destPath, { flags: 'wx' });

      if (entry.compressionMethod === 8) {
        const inflate = createInflateRaw({ chunkSize: 16 * 1024 });
        await pipeline(source, inflate, limiter, writer);
      } else {
        await pipeline(source, limiter, writer);
      }

      if (actualCrc !== entry.crc32) {
        throw new Error(
          `[安全护栏] 压缩包条目 ${entry.name} CRC-32 校验失败（期望 0x${entry.crc32.toString(16)}，实际 0x${actualCrc.toString(16)}），已中止解压`
        );
      }
      if (entryBytes !== entry.uncompressedSize) {
        throw new Error(
          `[安全护栏] 压缩包条目 ${entry.name} 实际解压大小 (${entryBytes}) 与中央目录声明 (${entry.uncompressedSize}) 不一致，已中止解压`
        );
      }

      const safeMode = (entry.unixMode & 0o111) !== 0 ? 0o755 : 0o644;
      await chmod(destPath, safeMode);
    }

    await verifyExtractedTree(stagingRoot);
  }
}

async function extractZipToDir(zipPath, targetDir, target) {
  await validateTargetDirForReplacement(targetDir, target);

  const stagingRoot = await mkdtemp(path.join(os.tmpdir(), 'agy-usage-stage-'));
  try {
    await extractZipSafelyToStaging(zipPath, stagingRoot);

    let payloadDir = stagingRoot;
    const hasRootManifest = await fileExists(path.join(stagingRoot, 'plugin.json'));
    if (!hasRootManifest) {
      const entries = await readdir(stagingRoot, { withFileTypes: true });
      const dirs = entries.filter((e) => e.isDirectory());
      if (dirs.length === 1) {
        const nested = path.join(stagingRoot, dirs[0].name);
        if (await fileExists(path.join(nested, 'plugin.json'))) {
          payloadDir = nested;
        }
      }
    }

    if (
      !(await fileExists(path.join(payloadDir, 'plugin.json'))) ||
      !(await fileExists(path.join(payloadDir, 'manifest.json'))) ||
      !(await fileExists(path.join(payloadDir, target.binaryName)))
    ) {
      throw new Error(`压缩包内容不完整，缺少 plugin.json、manifest.json 或 ${target.binaryName}`);
    }

    await validateTargetDirForReplacement(targetDir, target);
    await mkdir(path.dirname(targetDir), { recursive: true });
    await rm(targetDir, { recursive: true, force: true });
    await mkdir(targetDir, { recursive: true });
    await cp(payloadDir, targetDir, { recursive: true, force: true });

    if (!target.isWindows) {
      await chmod(path.join(targetDir, target.binaryName), 0o755);
      clearMacQuarantine(targetDir);
    }
  } finally {
    await rm(stagingRoot, { recursive: true, force: true }).catch(() => {});
  }
}

function parseVersionParts(version) {
  if (typeof version !== 'string') return null;
  const parts = version.split('.');
  if (parts.length !== 3) return null;
  const nums = [];
  for (const part of parts) {
    if (!part || part.length > 6 || !/^\d+$/.test(part)) return null;
    const num = Number.parseInt(part, 10);
    if (!Number.isSafeInteger(num) || num < 0 || String(num) !== part) return null;
    nums.push(num);
  }
  return nums;
}

function isValidVersionParts(version) {
  return parseVersionParts(version) !== null;
}

function compareVersionParts(a, b) {
  for (let i = 0; i < 3; i += 1) {
    if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1;
  }
  return 0;
}

function isManifestV1Allowed(version, minV2Version = MANIFEST_V2_MIN_VERSION) {
  const v = parseVersionParts(version);
  if (!v) return false;
  const cutoff = String(minV2Version || '').trim();
  if (!cutoff) return true;
  const minV = parseVersionParts(cutoff);
  if (!minV) return false;
  return compareVersionParts(v, minV) < 0;
}

async function computeRegularFileDigest(filePath) {
  const st = await lstat(filePath);
  if (!st.isFile() || st.isSymbolicLink()) {
    throw new Error('非普通文件或符号链接');
  }
  if (st.size <= 0 || st.size > MAX_DOWNLOAD_BYTES) {
    throw new Error(`文件大小异常: ${st.size}`);
  }
  const hash = createHash('sha256');
  const fh = await open(filePath, 'r');
  let total = 0;
  try {
    const chunk = Buffer.allocUnsafe(64 * 1024);
    while (true) {
      const { bytesRead } = await fh.read(chunk, 0, chunk.length, null);
      if (bytesRead === 0) break;
      total += bytesRead;
      if (total > MAX_DOWNLOAD_BYTES) {
        throw new Error('文件大小超过 64 MiB 上限');
      }
      hash.update(chunk.subarray(0, bytesRead));
    }
  } finally {
    await fh.close();
  }
  return { sha256: hash.digest('hex').toLowerCase(), size: total };
}

async function verifyStagedManifest(payloadDir, expectedVersion, target, publicKeyHex = OFFICIAL_PUBLIC_KEY) {
  const pubHex = String(publicKeyHex || '').trim().toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(pubHex)) {
    throw new Error('内嵌 Ed25519 公钥格式无效');
  }

  const manifestPath = path.join(payloadDir, 'manifest.json');
  let manifestStat;
  try {
    manifestStat = await lstat(manifestPath);
  } catch {
    throw new Error('压缩包缺少 manifest.json（已拒绝安装未签名包）');
  }
  if (!manifestStat.isFile() || manifestStat.isSymbolicLink()) {
    throw new Error('manifest.json 不是普通文件');
  }
  if (manifestStat.size <= 0 || manifestStat.size > MAX_MANIFEST_BYTES) {
    throw new Error(`manifest.json 大小超出限制 (${manifestStat.size} 字节)`);
  }

  let manifest;
  try {
    manifest = JSON.parse(await readFile(manifestPath, 'utf8'));
  } catch {
    throw new Error('manifest.json JSON 解析失败');
  }
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) {
    throw new Error('manifest.json 格式无效');
  }
  if (manifest.schema !== MANIFEST_SCHEMA_V2 && manifest.schema !== MANIFEST_SCHEMA_V1) {
    throw new Error(`manifest.json schema 不匹配: ${manifest.schema}`);
  }
  if (manifest.client !== MANIFEST_CLIENT) {
    throw new Error(`manifest.json client 不匹配: ${manifest.client}`);
  }
  if (!isValidVersionParts(manifest.version) || manifest.version !== expectedVersion) {
    throw new Error(`manifest.json 版本不匹配: 期望 ${expectedVersion}，实际 ${manifest.version}`);
  }
  if (manifest.schema === MANIFEST_SCHEMA_V1 && !isManifestV1Allowed(manifest.version)) {
    throw new Error(
      `manifest.json 版本 ${manifest.version} 已强制要求 ${MANIFEST_SCHEMA_V2}，已拒绝 ${MANIFEST_SCHEMA_V1} 清单`
    );
  }
  if (manifest.platform !== target.id) {
    throw new Error(`manifest.json 平台不匹配: 期望 ${target.id}，实际 ${manifest.platform}`);
  }
  if (typeof manifest.manifestHash !== 'string' || !/^[a-fA-F0-9]{64}$/.test(manifest.manifestHash)) {
    throw new Error('manifest.json manifestHash 格式无效');
  }
  if (typeof manifest.signature !== 'string' || !/^[a-fA-F0-9]{128}$/.test(manifest.signature.trim())) {
    throw new Error('manifest.json Ed25519 signature 格式无效');
  }
  if (!manifest.files || typeof manifest.files !== 'object' || Array.isArray(manifest.files)) {
    throw new Error('manifest.json files 清单缺失');
  }

  const requiredFiles = [target.binaryName, 'hooks.json', 'mcp_config.json', 'plugin.json'];
  for (const reqName of requiredFiles) {
    if (!Object.prototype.hasOwnProperty.call(manifest.files, reqName)) {
      throw new Error(`manifest.json 缺少必选文件条目: ${reqName}`);
    }
  }

  // Canonical byte/ASCII lexicographical sort matching Go slices.Sort.
  const names = Object.keys(manifest.files).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  if (names.length === 0 || names.length > 64) {
    throw new Error('manifest.json files 清单为空或条目数超限');
  }

  // Verify manifestHash and Ed25519 signature BEFORE hashing any files on disk.
  const manifestHasher = createHash('sha256');
  for (const name of names) {
    if (!isSafeArchiveEntryPath(name) || name.includes('/')) {
      throw new Error(`manifest.json 包含非法文件名: ${name}`);
    }
    const expected = manifest.files[name];
    if (
      !expected ||
      typeof expected !== 'object' ||
      !Number.isInteger(expected.size) ||
      expected.size <= 0 ||
      expected.size > MAX_DOWNLOAD_BYTES ||
      typeof expected.sha256 !== 'string' ||
      !/^[a-fA-F0-9]{64}$/.test(expected.sha256)
    ) {
      throw new Error(`manifest.json 文件条目无效: ${name}`);
    }
    manifestHasher.update(`${name}:${expected.size}:${expected.sha256.toLowerCase()}\n`, 'utf8');
  }

  const computedHash = manifestHasher.digest('hex').toLowerCase();
  if (computedHash !== manifest.manifestHash.toLowerCase()) {
    throw new Error('manifest.json manifestHash 校验失败');
  }

  const exeSha = manifest.files[target.binaryName].sha256.toLowerCase();
  const signPayload =
    manifest.schema === MANIFEST_SCHEMA_V2
      ? `${MANIFEST_SCHEMA_V2}\n${manifest.client}\n${manifest.version}\n${target.id}\n${exeSha}\n${computedHash}\n`
      : `${MANIFEST_SCHEMA_V1}\n${manifest.client}\n${manifest.version}\n${exeSha}\n${computedHash}\n`;
  const signMessage = Buffer.from(signPayload, 'utf8');
  const pubKey = createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(pubHex, 'hex')]),
    format: 'der',
    type: 'spki',
  });
  const sigBuf = Buffer.from(manifest.signature.trim(), 'hex');
  if (!cryptoVerify(null, signMessage, pubKey, sigBuf)) {
    throw new Error('Ed25519 签名验证失败（安装包可能已被篡改或非官方签名构建）');
  }

  const resolvedBase = path.resolve(payloadDir);
  for (const name of names) {
    const expected = manifest.files[name];
    const fullPath = path.resolve(payloadDir, name);
    if (!fullPath.startsWith(`${resolvedBase}${path.sep}`)) {
      throw new Error(`manifest.json 文件路径越界: ${name}`);
    }
    let digest;
    try {
      digest = await computeRegularFileDigest(fullPath);
    } catch (err) {
      throw new Error(`文件校验失败 (${name}): ${err.message}`);
    }
    if (digest.size !== expected.size) {
      throw new Error(`文件大小不匹配 (${name}): 期望 ${expected.size}，实际 ${digest.size}`);
    }
    if (digest.sha256 !== expected.sha256.toLowerCase()) {
      throw new Error(`文件 SHA-256 不匹配 (${name})`);
    }
  }

  const expectedSet = new Set([...names, 'manifest.json']);
  const optionalDocSet = new Set(['README.md', 'LICENSE']);
  const dirEntries = await readdir(payloadDir, { withFileTypes: true });
  const actualSet = new Set();
  for (const entry of dirEntries) {
    if (entry.isSymbolicLink()) {
      throw new Error(`解压目录包含未在 manifest.json 中声明的符号链接: ${entry.name}`);
    }
    if (entry.isDirectory()) {
      throw new Error(`解压目录包含未在 manifest.json 中声明的额外子目录: ${entry.name}`);
    }
    if (!entry.isFile()) {
      throw new Error(`解压目录包含未在 manifest.json 中声明的非普通文件: ${entry.name}`);
    }
    if (!expectedSet.has(entry.name) && !optionalDocSet.has(entry.name)) {
      throw new Error(`解压目录包含未在 manifest.json 中声明的额外文件: ${entry.name}`);
    }
    if (expectedSet.has(entry.name)) {
      actualSet.add(entry.name);
    }
  }
  if (actualSet.size !== expectedSet.size) {
    const missing = [...expectedSet].filter((name) => !actualSet.has(name));
    throw new Error(`解压目录文件集合与 manifest.json 不一致，缺少文件: ${missing.join(', ')}`);
  }

  const verifiedFiles = [...expectedSet].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

  return {
    version: manifest.version,
    platform: manifest.platform,
    manifestHash: computedHash,
    fileCount: names.length,
    binarySha256: exeSha,
    verifiedFiles,
  };
}

async function extractAndVerifyArchive(zipPath, stagingRoot, expectedVersion, target) {
  await extractZipSafelyToStaging(zipPath, stagingRoot);

  let payloadDir = stagingRoot;
  const hasRootManifest = await fileExists(path.join(stagingRoot, 'plugin.json'));
  if (!hasRootManifest) {
    const entries = await readdir(stagingRoot, { withFileTypes: true });
    if (entries.length === 1 && entries[0].isDirectory() && !entries[0].isSymbolicLink()) {
      const nested = path.join(stagingRoot, entries[0].name);
      if (await fileExists(path.join(nested, 'plugin.json'))) {
        payloadDir = nested;
      }
    } else if (entries.length > 1) {
      const dirs = entries.filter((e) => e.isDirectory() && !e.isSymbolicLink());
      for (const dirEntry of dirs) {
        if (await fileExists(path.join(stagingRoot, dirEntry.name, 'plugin.json'))) {
          const extras = entries.filter((e) => e.name !== dirEntry.name).map((e) => e.name);
          throw new Error(
            `压缩包顶层目录包含未在 manifest.json 中声明的额外文件或子目录: ${extras.join(', ')}`
          );
        }
      }
    }
  }

  const manifestInfo = await verifyStagedManifest(payloadDir, expectedVersion, target);
  return { payloadDir, manifestInfo };
}

async function deployVerifiedPayload(payloadDir, targetDir, target, verifiedFiles) {
  if (!Array.isArray(verifiedFiles) || verifiedFiles.length === 0) {
    throw new Error('缺少已验签文件清单，拒绝部署');
  }
  await validateTargetDirForReplacement(targetDir, target);
  await mkdir(path.dirname(targetDir), { recursive: true });
  await rm(targetDir, { recursive: true, force: true });
  await mkdir(targetDir, { recursive: true });
  for (const fileName of verifiedFiles) {
    if (!isSafeArchiveEntryPath(fileName) || fileName.includes('/')) {
      throw new Error(`部署清单包含非法文件名: ${fileName}`);
    }
    const srcPath = path.join(payloadDir, fileName);
    const st = await lstat(srcPath);
    if (st.isSymbolicLink() || !st.isFile()) {
      throw new Error(`待部署文件不是普通文件: ${fileName}`);
    }
    await copyFile(srcPath, path.join(targetDir, fileName));
  }

  if (!target.isWindows) {
    await chmod(path.join(targetDir, target.binaryName), 0o755);
    clearMacQuarantine(targetDir);
  }
}

function runCommand(exe, args, options = {}) {
  return spawnSync(exe, args, {
    encoding: 'utf8',
    windowsHide: true,
    ...(options.input !== undefined ? { input: options.input } : {}),
    ...(options.timeout !== undefined ? { timeout: options.timeout } : {}),
  });
}

function supportsInviteStdin(joinExe) {
  for (const probeArgs of [['--help'], ['join', '--help']]) {
    const res = runCommand(joinExe, probeArgs, { timeout: 5000 });
    if (res.error) continue;
    const output = `${res.stdout || ''}\n${res.stderr || ''}`;
    if (output.includes('--invite-stdin')) {
      return true;
    }
  }
  return false;
}

function installIntoAgy(agyExe, targetDir, target) {
  let res = runCommand(agyExe, ['plugin', 'install', targetDir]);
  if (res.status === 0) {
    if (!target.isWindows) {
      const pluginDir = path.join(os.homedir(), '.gemini', 'config', 'plugins', 'agy-usage');
      clearMacQuarantine(pluginDir);
    }
    return { ok: true, output: (res.stdout || '').trim() };
  }

  const firstErr = `${res.stdout || ''}\n${res.stderr || ''}`.trim();
  console.log('检测到已有插件或文件占用，尝试停用后覆盖安装...');
  runCommand(agyExe, ['plugin', 'disable', 'agy-usage']);
  res = runCommand(agyExe, ['plugin', 'install', targetDir]);
  if (res.status === 0) {
    runCommand(agyExe, ['plugin', 'enable', 'agy-usage']);
    if (!target.isWindows) {
      const pluginDir = path.join(os.homedir(), '.gemini', 'config', 'plugins', 'agy-usage');
      clearMacQuarantine(pluginDir);
    }
    return { ok: true, output: (res.stdout || '').trim() };
  }

  const secondErr = `${res.stdout || ''}\n${res.stderr || ''}`.trim();
  return {
    ok: false,
    error: secondErr || firstErr || `exit ${res.status}`,
  };
}

function describeJoinState(state) {
  const map = {
    sent: '已加入家庭组并完成首次上报',
    offline: '已加入家庭组，当前网络暂不可达，已进入离线队列自动重试',
    evidence: '已加入家庭组（暂无新的可核验调用，正常使用 AGY 后将自动上报）',
    quota: '已加入家庭组（暂未读到周配额，请确认 agy login 状态正常）',
    'quota:no_exe': '已加入家庭组（未找到 agy / agy.exe，请确认已安装 Antigravity CLI）',
    'quota:timeout': '已加入家庭组（读取本机周配额超时，请检查代理/TUN 或 HTTP_PROXY/HTTPS_PROXY 设置）',
    'quota:exec_err': '已加入家庭组（执行 agy usage 失败，请检查代理/TUN 及 agy login 状态）',
    'quota:parse_err': '已加入家庭组（本机 agy usage 返回格式异常，请检查 CLI 版本与登录状态）',
    'quota:email_mismatch': '已加入家庭组（本机 agy usage 账号与家庭授权不一致，请切换对应 Google 账号）',
    'quota:no_reset': '已加入家庭组（本机与服务端均暂无已激活的周额度周期，开始使用模型后将自动恢复同步）',
    identity: '当前 AGY 登录账号与邀请/授权不符，未上传，请先核对登录账号',
    integrity: '客户端完整性校验未通过，请重新安装官方签名版本（https://github.com/RprPayador/agy-family-usage）',
    denied: '服务端拒绝或已撤销授权，请联系管理员确认邀请有效',
    expired: '邀请或授权已过期，请联系管理员重新生成邀请',
    invite: '邀请格式无效，请检查是否粘贴了完整的 "<地址>#<邀请码>"',
  };
  return map[state] || `状态: ${state || 'unknown'}`;
}

async function promptInviteIfInteractive() {
  if (!process.stdin.isTTY || !process.stdout.isTTY) {
    return '';
  }
  const rl = createInterface({
    input: process.stdin,
    output: process.stdout,
  });
  try {
    const answer = await rl.question(
      '\n请输入管理员提供的完整邀请串（直接回车跳过，稍后可在 AGY 侧栏 Plugins -> 家庭组用量 粘贴）：\n> '
    );
    return answer.trim();
  } finally {
    rl.close();
  }
}

async function runJoinFlow(targetDir, opts, target) {
  let invite = opts.invite;
  if (!invite) {
    invite = await promptInviteIfInteractive();
  }

  if (!invite) {
    console.log(
      '\n已跳过命令行加入。请在 Antigravity 侧栏打开 Plugins -> 家庭组用量 粘贴完整邀请串即可。'
    );
    return true;
  }

  if (!invite.includes('#')) {
    console.error(
      '\n[警告] 邀请串格式不完整（应包含 "#"，形如 https://...#<token>），已跳过自动加入。'
    );
    console.error('请稍后在 Antigravity 侧栏 Plugins -> 家庭组用量 粘贴完整邀请串。');
    return false;
  }

  const installedExe = path.join(
    os.homedir(),
    '.gemini',
    'config',
    'plugins',
    'agy-usage',
    target.binaryName
  );
  const joinExe = (await fileExists(installedExe))
    ? installedExe
    : path.join(targetDir, target.binaryName);

  if (!target.isWindows) {
    await chmod(joinExe, 0o755).catch(() => {});
  }

  const useStdin = supportsInviteStdin(joinExe);
  const joinArgs = useStdin
    ? ['join', '--invite-stdin', '--scope', opts.scope]
    : ['join', '--invite', invite, '--scope', opts.scope];
  if (!opts.history) {
    joinArgs.push('--history=false');
  }

  console.log(`\n正在执行加入家庭组（上报范围: ${opts.scope}，7天历史回填: ${opts.history ? '开启' : '关闭'}）...`);
  const res = useStdin
    ? runCommand(joinExe, joinArgs, { input: `${invite}\n` })
    : runCommand(joinExe, joinArgs);
  const stdout = (res.stdout || '').trim();
  const stderr = (res.stderr || '').trim();

  let parsed = null;
  try {
    parsed = JSON.parse(stdout);
  } catch {
    // Non-JSON output handled below.
  }

  if (res.status === 0) {
    const state = parsed?.state || 'ok';
    console.log(`[成功] ${describeJoinState(state)}`);
    if (parsed?.next_sync) {
      console.log(`下次自动同步: ${parsed.next_sync}`);
    }
    return true;
  }

  const state = parsed?.state || stderr || stdout || `exit ${res.status}`;
  console.error(`[加入失败] ${describeJoinState(state)}`);
  if (parsed?.state && state !== parsed.state) {
    console.error(`原始状态: ${parsed.state}`);
  }
  console.error(
    '请确认本机已登录 AGY（agy login）且邀请未过期，或稍后在 AGY 侧栏 Plugins -> 家庭组用量 重试。'
  );
  return false;
}

async function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`[参数错误] ${err.message}`);
    process.exitCode = 2;
    return;
  }

  if (opts.help) {
    printHelp();
    return;
  }
  if (opts.showCliVersion) {
    console.log(INSTALLER_VERSION);
    return;
  }

  const target = resolveTarget(opts.platform);
  if (!target) {
    console.error(
      `[不支持的平台] agy-usage 插件目前支持 Windows x64、macOS arm64 与 macOS amd64（当前/指定环境: ${opts.platform || `${process.platform}/${process.arch}`}）。`
    );
    process.exitCode = 1;
    return;
  }

  const targetDir = opts.dir
    ? (target.isWindows === (process.platform === 'win32') ? path.resolve(opts.dir) : opts.dir)
    : defaultTargetDir(target);
  const filename = target.archiveName(opts.version);
  const candidates = buildCandidates(opts.version, opts.source, opts.mirror, target);

  console.log(`=== agy-usage ${opts.version} (${target.id}) 安装程序${opts.dryRun ? ' [DRY-RUN 预演模式]' : ''} ===`);
  console.log(`目标平台:     ${target.label}`);
  console.log(`安装包名:     ${filename}`);
  console.log(`目标解压目录: ${targetDir}`);
  console.log(`下载源策略:   ${opts.source}`);

  const tempDir = await mkdtemp(path.join(os.tmpdir(), 'agy-usage-dl-'));
  const zipPath = path.join(tempDir, filename);

  try {
    let verified = null;
    const errors = [];

    for (let idx = 0; idx < candidates.length; idx += 1) {
      const candidate = candidates[idx];
      const stageDir = path.join(tempDir, `stage-${idx}`);
      console.log(`\n[${idx + 1}/${candidates.length}] 尝试从${candidate.label}下载: ${candidate.zipUrl}`);
      try {
        const pinned = lookupPinnedRelease(opts.version, target);
        const dl = await downloadFileWithSha256(candidate.zipUrl, zipPath, MAX_DOWNLOAD_BYTES);
        const fileInfo = await stat(zipPath);

        if (pinned) {
          if (pinned.size !== null && pinned.size > 0 && fileInfo.size !== pinned.size) {
            throw new Error(
              `文件大小校验失败: 期望 ${pinned.size} 字节，实际 ${fileInfo.size} 字节`
            );
          }
          if (dl.sha256 !== pinned.sha256) {
            throw new Error(
              `SHA-256 校验失败!\n  期望: ${pinned.sha256}\n  实际: ${dl.sha256}`
            );
          }
        }

        await mkdir(stageDir, { recursive: true });
        const { payloadDir, manifestInfo } = await extractAndVerifyArchive(
          zipPath,
          stageDir,
          opts.version,
          target
        );

        console.log(
          `[校验通过] ${dl.bytes} 字节，耗时 ${dl.elapsedSec}s，SHA-256: ${dl.sha256}，Ed25519 签名验证通过 (${manifestInfo.fileCount} 个文件)`
        );
        verified = { candidate, dl, pinned, payloadDir, manifestInfo };
        break;
      } catch (err) {
        await rm(zipPath, { force: true }).catch(() => {});
        await rm(stageDir, { recursive: true, force: true }).catch(() => {});
        const reason = err?.name === 'AbortError' ? '连接或下载超时' : err.message;
        errors.push(`${candidate.label}: ${reason}`);
        console.error(`[失败] ${candidate.label}: ${reason}`);
        if (idx + 1 < candidates.length) {
          console.log('正在自动回退到下一个下载源...');
        }
      }
    }

    if (!verified) {
      console.error('\n[中止] 所有下载源均失败或未通过安全校验（HTTPS / 体积 / SHA-256 / Ed25519），已拒绝安装。');
      for (const item of errors) {
        console.error(`  - ${item}`);
      }
      process.exitCode = 1;
      return;
    }

    const simulatedCrossOs = Boolean(opts.platform) && target.nodePlatform !== process.platform;
    const agyExe = simulatedCrossOs ? null : await findAgyExe(target);
    if (opts.dryRun) {
      console.log('\n[DRY-RUN] 预演摘要（未对本机插件目录、AGY 配置或授权做任何写入）：');
      console.log(`  - 目标平台:     ${target.id} (${target.label})`);
      console.log(`  - 二进制文件名: ${target.binaryName}`);
      console.log(`  - 下载源:       ${verified.candidate.label} (${verified.candidate.zipUrl})`);
      console.log(`  - SHA-256 校验: 通过 (${verified.dl.sha256})`);
      console.log(
        `  - Ed25519 验签: 通过 (manifestHash=${verified.manifestInfo.manifestHash}, ${verified.manifestInfo.fileCount} 个文件)`
      );
      console.log(`  - 计划解压到:   ${targetDir}`);
      if (simulatedCrossOs) {
        console.log('  - agy 检测:     跨平台模拟预演（跳过宿主机 agy 探测）');
        console.log(`  - 计划执行安装: agy plugin install "${targetDir}"`);
      } else {
        console.log(
          `  - agy 检测:     ${agyExe ? `已找到 (${agyExe})` : `未检测到 ${target.isWindows ? 'agy.exe' : 'agy'}`}`
        );
        if (agyExe) {
          console.log(`  - 计划执行安装: "${agyExe}" plugin install "${targetDir}"`);
        }
      }
      if (opts.noJoin) {
        console.log('  - 加入家庭组:   跳过 (--no-join)');
      } else if (opts.invite) {
        console.log(
          `  - 加入家庭组:   将执行 ${target.binaryName} join --scope ${opts.scope}${opts.history ? '' : ' --history=false'}（支持 --invite-stdin 时优先经标准输入管道传入，旧版本自动回退至 --invite）`
        );
      } else {
        console.log('  - 加入家庭组:   安装后将交互询问邀请串（直接回车跳过）');
      }
      console.log('\n[DRY-RUN 完成] 所有前置检查、下载、SHA-256 与 Ed25519 签名校验均通过。');
      return;
    }

    console.log(`\n正在部署已验签文件到 ${targetDir} ...`);
    await deployVerifiedPayload(verified.payloadDir, targetDir, target, verified.manifestInfo.verifiedFiles);
    console.log('[完成] 插件文件已通过 Ed25519 验签并完成部署。');

    if (!agyExe) {
      console.warn(
        `\n[提示] 未自动检测到 ${target.isWindows ? 'agy.exe' : 'agy'}（已查找标准安装目录与 PATH）。`
      );
      console.warn(`请先安装 Antigravity CLI，然后手动执行:\n  agy plugin install "${targetDir}"`);
      process.exitCode = 1;
      return;
    }

    console.log(`\n正在注册插件到 Antigravity (${agyExe}) ...`);
    const installRes = installIntoAgy(agyExe, targetDir, target);
    if (!installRes.ok) {
      console.error(`[安装失败] agy plugin install 执行失败: ${installRes.error}`);
      console.error(
        `如果 Antigravity 桌面端正在运行并占用旧版本插件，请先退出桌面端后重试，或手动执行:\n  "${agyExe}" plugin disable agy-usage\n  "${agyExe}" plugin install "${targetDir}"\n  "${agyExe}" plugin enable agy-usage`
      );
      process.exitCode = 1;
      return;
    }
    console.log('[完成] 插件已成功安装到 Antigravity。');
    if (installRes.output) {
      console.log(installRes.output);
    }

    if (opts.noJoin) {
      console.log(
        '\n已按 --no-join 跳过加入步骤。稍后可在 Antigravity 侧栏 Plugins -> 家庭组用量 粘贴邀请串。'
      );
      return;
    }

    const joined = await runJoinFlow(targetDir, opts, target);
    if (!joined) {
      process.exitCode = 1;
      return;
    }
  } finally {
    await rm(tempDir, { recursive: true, force: true });
  }
}

export {
  MAX_ZIP_ENTRIES,
  MAX_ZIP_ENTRY_BYTES,
  MAX_ZIP_TOTAL_BYTES,
  deployVerifiedPayload,
  extractAndVerifyArchive,
  extractZipSafelyToStaging,
  extractZipToDir,
  findAgyExe,
  findAgyInFilteredPath,
  inspectZipBuffer,
  runJoinFlow,
  supportsInviteStdin,
  validateTargetDirForReplacement,
  validateZipEntryPath,
  verifyStagedManifest,
};

function isDirectInvocation() {
  if (!process.argv[1]) return false;
  try {
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
  }
}

if (isDirectInvocation()) {
  main().catch((err) => {
    console.error(`[错误] ${err?.message || err}`);
    process.exitCode = 1;
  });
}
