#!/usr/bin/env node
import { createHash, createPublicKey, verify as cryptoVerify } from 'node:crypto';
import { createWriteStream } from 'node:fs';
import {
  access,
  chmod,
  cp,
  lstat,
  mkdir,
  mkdtemp,
  open,
  readdir,
  readFile,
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

const INSTALLER_VERSION = '0.4.20';
const DEFAULT_VERSION = '0.4.20';
const DEFAULT_MIRROR_URL = (process.env.AGY_USAGE_MIRROR_URL || '').trim();
const GITHUB_RELEASE_BASE =
  'https://github.com/RprPayador/agy-family-usage/releases/download';

// Official 32-byte Ed25519 public key (hex) matching build.ps1 UpdatePublicKey.
const OFFICIAL_PUBLIC_KEY =
  '3878f705a8b1f3c95e4b1436de7f3092c5d61b46d2a039bf8011835ef786da2e';
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const MANIFEST_SCHEMA = 'agy-family-usage/manifest/v1';
const MANIFEST_CLIENT = 'agy';
const MAX_DOWNLOAD_BYTES = 64 * 1024 * 1024; // 64 MiB (aligned with internal/update/release.go Limit)
const MAX_METADATA_BYTES = 1 * 1024 * 1024; // 1 MiB
const MAX_MANIFEST_BYTES = 32 * 1024; // 32 KiB (aligned with internal/update/manifest.go)
const MAX_EXTRACTED_BYTES = 128 * 1024 * 1024; // 128 MiB zip-bomb guard
const MAX_REDIRECTS = 5;

// Built-in pinned release digests for offline-safe SHA-256 verification.
// Legacy versions (<= 0.4.15) are flat Windows x64 entries; newer releases may
// nest per-platform digests under keys such as "windows-amd64", "darwin-arm64",
// and "darwin-amd64".
const KNOWN_RELEASES = Object.freeze({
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
    throw new Error(`无效的版本号格式: ${opts.version}（应为如 0.4.20）`);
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

function getAgyCandidates(target) {
  const home = os.homedir();
  if (target.isWindows) {
    const localAppData =
      process.env.LOCALAPPDATA || path.join(home, 'AppData', 'Local');
    return [
      path.join(localAppData, 'agy', 'bin', 'agy.exe'),
      path.join(home, '.local', 'bin', 'agy.exe'),
    ];
  }
  return [
    path.join(home, '.local', 'bin', 'agy'),
    '/opt/homebrew/bin/agy',
    '/usr/local/bin/agy',
    '/Applications/Antigravity.app/Contents/MacOS/agy',
    '/Applications/Antigravity.app/Contents/Resources/app/bin/agy',
    '/Applications/Antigravity - Insiders.app/Contents/MacOS/agy',
    '/Applications/Antigravity - Insiders.app/Contents/Resources/app/bin/agy',
    path.join(home, 'Applications', 'Antigravity.app', 'Contents', 'MacOS', 'agy'),
    path.join(home, 'Applications', 'Antigravity.app', 'Contents', 'Resources', 'app', 'bin', 'agy'),
  ];
}

async function findAgyExe(target) {
  for (const candidate of getAgyCandidates(target)) {
    if (await fileExists(candidate)) {
      return candidate;
    }
  }

  if (target.isWindows && process.platform === 'win32') {
    const where = spawnSync('where.exe', ['agy'], {
      encoding: 'utf8',
      windowsHide: true,
    });
    if (where.status === 0 && where.stdout) {
      const first = where.stdout
        .split(/\r?\n/)
        .map((s) => s.trim())
        .find(Boolean);
      if (first && (await fileExists(first))) {
        return first;
      }
    }
  } else if (!target.isWindows && process.platform !== 'win32') {
    const which = spawnSync('which', ['agy'], { encoding: 'utf8' });
    if (which.status === 0 && which.stdout) {
      const first = which.stdout
        .split(/\r?\n/)
        .map((s) => s.trim())
        .find(Boolean);
      if (first && (await fileExists(first))) {
        return first;
      }
    }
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
  if (!entryName || entryName.includes('\0')) return false;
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

async function validateZipArchiveSafety(zipPath) {
  const buf = await readFile(zipPath);
  if (buf.length < 22) {
    throw new Error('无效的 ZIP 压缩包（文件过小）');
  }
  const minOffset = Math.max(0, buf.length - 65557);
  let eocdOffset = -1;
  for (let i = buf.length - 22; i >= minOffset; i -= 1) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      const commentLen = buf.readUInt16LE(i + 20);
      if (i + 22 + commentLen === buf.length) {
        eocdOffset = i;
        break;
      }
    }
  }
  if (eocdOffset < 0) {
    throw new Error('无效的 ZIP 压缩包（未找到中央目录结尾标识）');
  }
  const entryCount = buf.readUInt16LE(eocdOffset + 10);
  const cdSize = buf.readUInt32LE(eocdOffset + 12);
  const cdOffset = buf.readUInt32LE(eocdOffset + 16);
  if (cdOffset + cdSize > buf.length) {
    throw new Error('无效的 ZIP 压缩包（中央目录越界）');
  }

  let offset = cdOffset;
  let totalUncompressed = 0;
  for (let i = 0; i < entryCount; i += 1) {
    if (offset + 46 > cdOffset + cdSize || buf.readUInt32LE(offset) !== 0x02014b50) {
      throw new Error('无效的 ZIP 压缩包（中央目录条目损坏）');
    }
    const versionMadeBy = buf.readUInt16LE(offset + 4);
    const uncompressedSize = buf.readUInt32LE(offset + 24);
    const nameLen = buf.readUInt16LE(offset + 28);
    const extraLen = buf.readUInt16LE(offset + 30);
    const commentLen = buf.readUInt16LE(offset + 32);
    const externalAttr = buf.readUInt32LE(offset + 38);
    const nameStart = offset + 46;
    const nameEnd = nameStart + nameLen;
    if (nameEnd > buf.length) {
      throw new Error('无效的 ZIP 压缩包（条目文件名越界）');
    }
    const entryName = buf.subarray(nameStart, nameEnd).toString('utf8');
    if (!isSafeArchiveEntryPath(entryName)) {
      throw new Error(`压缩包包含不安全路径条目（拒绝解压）: ${entryName}`);
    }
    const hostOs = versionMadeBy >> 8;
    const unixMode = (externalAttr >>> 16) & 0o170000;
    if (unixMode === 0o120000 || (hostOs === 3 && unixMode === 0o120000)) {
      throw new Error(`压缩包包含符号链接条目（拒绝解压）: ${entryName}`);
    }
    totalUncompressed += uncompressedSize;
    if (totalUncompressed > MAX_EXTRACTED_BYTES) {
      throw new Error(`压缩包解压后总大小超过安全上限 (${MAX_EXTRACTED_BYTES} 字节)`);
    }
    offset = nameEnd + extraLen + commentLen;
  }
}

async function assertNoSymlinksRecursive(dirPath) {
  const entries = await readdir(dirPath, { withFileTypes: true });
  for (const entry of entries) {
    const fullPath = path.join(dirPath, entry.name);
    const st = await lstat(fullPath);
    if (st.isSymbolicLink()) {
      throw new Error(`检测到非法符号链接（已拒绝）: ${entry.name}`);
    }
    if (st.isDirectory()) {
      await assertNoSymlinksRecursive(fullPath);
    }
  }
}

function isValidVersionParts(version) {
  if (typeof version !== 'string') return false;
  const parts = version.split('.');
  if (parts.length !== 3) return false;
  for (const part of parts) {
    if (!part || part.length > 6 || !/^\d+$/.test(part)) return false;
    const num = Number.parseInt(part, 10);
    if (!Number.isSafeInteger(num) || num < 0 || String(num) !== part) return false;
  }
  return true;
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
  if (manifest.schema !== MANIFEST_SCHEMA) {
    throw new Error(`manifest.json schema 不匹配: ${manifest.schema}`);
  }
  if (manifest.client !== MANIFEST_CLIENT) {
    throw new Error(`manifest.json client 不匹配: ${manifest.client}`);
  }
  if (!isValidVersionParts(manifest.version) || manifest.version !== expectedVersion) {
    throw new Error(`manifest.json 版本不匹配: 期望 ${expectedVersion}，实际 ${manifest.version}`);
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
  if (names.length === 0) {
    throw new Error('manifest.json files 清单为空');
  }

  const resolvedBase = path.resolve(payloadDir);
  const manifestHasher = createHash('sha256');
  const actualFiles = new Map();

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
      typeof expected.sha256 !== 'string' ||
      !/^[a-fA-F0-9]{64}$/.test(expected.sha256)
    ) {
      throw new Error(`manifest.json 文件条目无效: ${name}`);
    }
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
    actualFiles.set(name, digest);
    manifestHasher.update(`${name}:${digest.size}:${digest.sha256}\n`, 'utf8');
  }

  const computedHash = manifestHasher.digest('hex').toLowerCase();
  if (computedHash !== manifest.manifestHash.toLowerCase()) {
    throw new Error('manifest.json manifestHash 校验失败');
  }

  const exeDigest = actualFiles.get(target.binaryName);
  const signMessage = Buffer.from(
    `${MANIFEST_SCHEMA}\n${manifest.client}\n${manifest.version}\n${exeDigest.sha256}\n${computedHash}\n`,
    'utf8'
  );
  const pubKey = createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(pubHex, 'hex')]),
    format: 'der',
    type: 'spki',
  });
  const sigBuf = Buffer.from(manifest.signature.trim(), 'hex');
  if (!cryptoVerify(null, signMessage, pubKey, sigBuf)) {
    throw new Error('Ed25519 签名验证失败（安装包可能已被篡改或非官方签名构建）');
  }

  return {
    version: manifest.version,
    platform: manifest.platform,
    manifestHash: computedHash,
    fileCount: names.length,
    binarySha256: exeDigest.sha256,
  };
}

async function extractAndVerifyArchive(zipPath, stagingRoot, expectedVersion, target) {
  await validateZipArchiveSafety(zipPath);

  if (process.platform === 'win32') {
    const psScript = [
      '$ErrorActionPreference = "Stop"',
      'Add-Type -AssemblyName System.IO.Compression.FileSystem',
      '[System.IO.Compression.ZipFile]::ExtractToDirectory($env:AGY_ZIP_SRC, $env:AGY_ZIP_DST)',
    ].join('; ');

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
    let res = spawnSync('unzip', ['-q', '-o', zipPath, '-d', stagingRoot], {
      encoding: 'utf8',
    });
    if (res.error || res.status !== 0) {
      res = spawnSync('ditto', ['-x', '-k', zipPath, stagingRoot], {
        encoding: 'utf8',
      });
    }
    if (res.status !== 0) {
      const detail = (res.stderr || res.stdout || res.error?.message || '').trim();
      throw new Error(`解压 zip 失败: ${detail || `exit ${res.status}`}`);
    }
  }

  await assertNoSymlinksRecursive(stagingRoot);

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

  const manifestInfo = await verifyStagedManifest(payloadDir, expectedVersion, target);
  return { payloadDir, manifestInfo };
}

async function deployVerifiedPayload(payloadDir, targetDir, target) {
  await mkdir(path.dirname(targetDir), { recursive: true });
  await rm(targetDir, { recursive: true, force: true });
  await mkdir(targetDir, { recursive: true });
  await cp(payloadDir, targetDir, { recursive: true, force: true });

  if (!target.isWindows) {
    await chmod(path.join(targetDir, target.binaryName), 0o755);
    clearMacQuarantine(targetDir);
  }
}

function runCommand(exe, args) {
  return spawnSync(exe, args, {
    encoding: 'utf8',
    windowsHide: true,
  });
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

  const joinArgs = ['join', '--invite', invite, '--scope', opts.scope];
  if (!opts.history) {
    joinArgs.push('--history=false');
  }

  console.log(`\n正在执行加入家庭组（上报范围: ${opts.scope}，7天历史回填: ${opts.history ? '开启' : '关闭'}）...`);
  const res = runCommand(joinExe, joinArgs);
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
          `  - 加入家庭组:   将执行 ${target.binaryName} join --invite <已隐藏> --scope ${opts.scope}${opts.history ? '' : ' --history=false'}`
        );
      } else {
        console.log('  - 加入家庭组:   安装后将交互询问邀请串（直接回车跳过）');
      }
      console.log('\n[DRY-RUN 完成] 所有前置检查、下载、SHA-256 与 Ed25519 签名校验均通过。');
      return;
    }

    console.log(`\n正在部署已验签文件到 ${targetDir} ...`);
    await deployVerifiedPayload(verified.payloadDir, targetDir, target);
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

main().catch((err) => {
  console.error(`[错误] ${err?.message || err}`);
  process.exitCode = 1;
});
