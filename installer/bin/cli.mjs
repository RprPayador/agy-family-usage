#!/usr/bin/env node
import { createHash } from 'node:crypto';
import { createWriteStream } from 'node:fs';
import {
  access,
  cp,
  mkdir,
  mkdtemp,
  readdir,
  rm,
  stat,
} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import process from 'node:process';
import { spawnSync } from 'node:child_process';
import { createInterface } from 'node:readline/promises';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';

const INSTALLER_VERSION = '0.4.15';
const DEFAULT_VERSION = '0.4.15';
const DEFAULT_MIRROR_URL = (process.env.AGY_USAGE_MIRROR_URL || '').trim();
const GITHUB_RELEASE_BASE =
  'https://github.com/RprPayador/agy-family-usage/releases/download';

// Built-in pinned release digests for offline-safe SHA-256 verification.
const KNOWN_RELEASES = Object.freeze({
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

function printHelp() {
  console.log(`agy-usage-installer v${INSTALLER_VERSION}
Windows x64 一键安装 Antigravity 家庭组用量插件 (agy-usage)

用法:
  npx agy-usage-installer [选项]
  node install.mjs [选项]

选项:
  --invite "<邀请串>"     安装完成后自动调用 agy-usage.exe join 加入家庭组
  --source <auto|github|mirror>
                          下载源策略，默认 auto（默认 GitHub Release；若配置了 --mirror 则优先镜像并自动回退 GitHub）
  --version <版本号>      指定插件版本，默认 ${DEFAULT_VERSION}
  --mirror <URL>          可选自定义镜像基地址（也可通过环境变量 AGY_USAGE_MIRROR_URL 指定）
  --dir <目标目录>        解压目录，默认 %LOCALAPPDATA%\\agy-usage-plugin\\agy-usage
  --scope <范围>          加入时上报范围，默认 cli,desktop
  --no-history            加入时不回填最近 7 天历史记录（默认开启 7 天历史回填）
  --no-join               仅安装插件，不执行 join（也不交互询问邀请串）
  --dry-run               仅实测下载、SHA-256 校验与环境检测，不改动本机插件与授权
  -h, --help              显示此帮助信息
  -v, --cli-version       显示安装器版本

示例:
  npx agy-usage-installer
  npx agy-usage-installer --invite "https://server/#<邀请码>"
  npx agy-usage-installer --dry-run`);
}

function parseArgs(argv) {
  const opts = {
    invite: process.env.AGY_USAGE_INVITE || '',
    source: (process.env.AGY_USAGE_SOURCE || 'auto').toLowerCase(),
    version: process.env.AGY_USAGE_VERSION || DEFAULT_VERSION,
    mirror: DEFAULT_MIRROR_URL,
    dir: process.env.AGY_USAGE_DIR || '',
    scope: 'cli,desktop',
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
    throw new Error(`无效的版本号格式: ${opts.version}（应为如 0.4.15）`);
  }
  opts.mirror = opts.mirror.trim().replace(/\/+$/, '');
  if (opts.source === 'mirror' && !opts.mirror) {
    throw new Error('使用 --source mirror 时必须同时指定 --mirror <URL> 或环境变量 AGY_USAGE_MIRROR_URL');
  }
  return opts;
}

function defaultTargetDir() {
  const localAppData =
    process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
  return path.join(localAppData, 'agy-usage-plugin', 'agy-usage');
}

function buildCandidates(version, source, mirrorBase) {
  const filename = `agy-usage-${version}.zip`;
  const githubItem = {
    id: 'github',
    label: 'GitHub Release',
    zipUrl: `${GITHUB_RELEASE_BASE}/v${version}/${filename}`,
    sumsUrl: `${GITHUB_RELEASE_BASE}/v${version}/SHA256SUMS.txt`,
  };
  const mirrorItem = mirrorBase
    ? {
        id: 'mirror',
        label: '自定义镜像源',
        zipUrl: `${mirrorBase}/${filename}`,
        sumsUrl: `${mirrorBase}/SHA256SUMS.txt`,
      }
    : null;

  if (source === 'mirror') return mirrorItem ? [mirrorItem] : [];
  if (source === 'github') return [githubItem];
  return mirrorItem ? [mirrorItem, githubItem] : [githubItem];
}

async function fetchText(url, timeoutMs = 15000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      redirect: 'follow',
      signal: controller.signal,
      headers: { 'User-Agent': `agy-usage-installer/${INSTALLER_VERSION}` },
    });
    if (!res.ok) {
      throw new Error(`HTTP ${res.status} ${res.statusText}`);
    }
    return await res.text();
  } finally {
    clearTimeout(timer);
  }
}

function parseChecksumText(content, filename) {
  const lines = content.split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const match = trimmed.match(/^([a-fA-F0-9]{64})\s+\*?(.+)$/);
    if (match && path.basename(match[2].trim()) === filename) {
      return match[1].toLowerCase();
    }
  }
  return '';
}

async function resolveExpectedSha256(version, filename, candidate) {
  const pinned = KNOWN_RELEASES[version];
  if (pinned && /^[a-fA-F0-9]{64}$/.test(pinned.sha256)) {
    return { sha256: pinned.sha256, size: pinned.size || null, from: 'built-in' };
  }
  try {
    const text = await fetchText(candidate.sumsUrl, 15000);
    const parsed = parseChecksumText(text, filename);
    if (parsed) {
      return { sha256: parsed, size: null, from: candidate.sumsUrl };
    }
  } catch {
    // Fall through to strict refusal below.
  }
  throw new Error(
    `未找到版本 ${version} 的受信任 SHA-256 校验值（已拒绝安装未校验包）`
  );
}

async function downloadFileWithSha256(url, destPath, connectTimeoutMs = 20000, totalTimeoutMs = 180000) {
  const controller = new AbortController();
  let timer = setTimeout(() => controller.abort(), connectTimeoutMs);
  const start = Date.now();
  try {
    const res = await fetch(url, {
      redirect: 'follow',
      signal: controller.signal,
      headers: { 'User-Agent': `agy-usage-installer/${INSTALLER_VERSION}` },
    });
    if (!res.ok) {
      throw new Error(`HTTP ${res.status} ${res.statusText}`);
    }
    if (!res.body) {
      throw new Error('响应体为空');
    }

    clearTimeout(timer);
    timer = setTimeout(() => controller.abort(), totalTimeoutMs);

    const hash = createHash('sha256');
    let bytes = 0;
    const nodeStream = Readable.fromWeb(res.body);
    nodeStream.on('data', (chunk) => {
      bytes += chunk.length;
      hash.update(chunk);
    });

    await pipeline(nodeStream, createWriteStream(destPath));
    const elapsedSec = ((Date.now() - start) / 1000).toFixed(2);
    return {
      sha256: hash.digest('hex').toLowerCase(),
      bytes,
      elapsedSec,
    };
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

async function findAgyExe() {
  const localAppData =
    process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
  const candidates = [
    path.join(localAppData, 'agy', 'bin', 'agy.exe'),
    path.join(os.homedir(), '.local', 'bin', 'agy.exe'),
  ];

  for (const candidate of candidates) {
    if (await fileExists(candidate)) {
      return candidate;
    }
  }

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
  return null;
}

async function extractZipToDir(zipPath, targetDir) {
  const stagingRoot = await mkdtemp(path.join(os.tmpdir(), 'agy-usage-stage-'));
  try {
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
      !(await fileExists(path.join(payloadDir, 'agy-usage.exe')))
    ) {
      throw new Error('压缩包内容不完整，缺少 plugin.json、manifest.json 或 agy-usage.exe');
    }

    await mkdir(path.dirname(targetDir), { recursive: true });
    await rm(targetDir, { recursive: true, force: true });
    await mkdir(targetDir, { recursive: true });
    await cp(payloadDir, targetDir, { recursive: true, force: true });
  } finally {
    await rm(stagingRoot, { recursive: true, force: true });
  }
}

function runCommand(exe, args) {
  return spawnSync(exe, args, {
    encoding: 'utf8',
    windowsHide: true,
  });
}

function installIntoAgy(agyExe, targetDir) {
  let res = runCommand(agyExe, ['plugin', 'install', targetDir]);
  if (res.status === 0) {
    return { ok: true, output: (res.stdout || '').trim() };
  }

  const firstErr = `${res.stdout || ''}\n${res.stderr || ''}`.trim();
  console.log('检测到已有插件或文件占用，尝试停用后覆盖安装...');
  runCommand(agyExe, ['plugin', 'disable', 'agy-usage']);
  res = runCommand(agyExe, ['plugin', 'install', targetDir]);
  if (res.status === 0) {
    runCommand(agyExe, ['plugin', 'enable', 'agy-usage']);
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
    'quota:no_exe': '已加入家庭组（未找到 agy.exe，请确认已安装 Antigravity CLI）',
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

async function runJoinFlow(targetDir, opts) {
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
    'agy-usage.exe'
  );
  const joinExe = (await fileExists(installedExe))
    ? installedExe
    : path.join(targetDir, 'agy-usage.exe');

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

  if (process.platform !== 'win32' || process.arch !== 'x64') {
    console.error(
      `[不支持的平台] agy-usage 插件目前仅支持 Windows x64（当前环境: ${process.platform}/${process.arch}）。`
    );
    process.exitCode = 1;
    return;
  }

  const targetDir = path.resolve(opts.dir || defaultTargetDir());
  const filename = `agy-usage-${opts.version}.zip`;
  const candidates = buildCandidates(opts.version, opts.source, opts.mirror);

  console.log(`=== agy-usage ${opts.version} 安装程序${opts.dryRun ? ' [DRY-RUN 预演模式]' : ''} ===`);
  console.log(`目标解压目录: ${targetDir}`);
  console.log(`下载源策略:   ${opts.source}`);

  const tempDir = await mkdtemp(path.join(os.tmpdir(), 'agy-usage-dl-'));
  const zipPath = path.join(tempDir, filename);

  try {
    let verified = null;
    const errors = [];

    for (let idx = 0; idx < candidates.length; idx += 1) {
      const candidate = candidates[idx];
      console.log(`\n[${idx + 1}/${candidates.length}] 尝试从${candidate.label}下载: ${candidate.zipUrl}`);
      try {
        const expected = await resolveExpectedSha256(opts.version, filename, candidate);
        const dl = await downloadFileWithSha256(candidate.zipUrl, zipPath);
        const fileInfo = await stat(zipPath);

        if (expected.size !== null && expected.size > 0 && fileInfo.size !== expected.size) {
          throw new Error(
            `文件大小校验失败: 期望 ${expected.size} 字节，实际 ${fileInfo.size} 字节`
          );
        }
        if (dl.sha256 !== expected.sha256) {
          throw new Error(
            `SHA-256 校验失败!\n  期望: ${expected.sha256}\n  实际: ${dl.sha256}`
          );
        }

        console.log(
          `[校验通过] ${dl.bytes} 字节，耗时 ${dl.elapsedSec}s，SHA-256: ${dl.sha256}`
        );
        verified = { candidate, dl, expected };
        break;
      } catch (err) {
        await rm(zipPath, { force: true });
        const reason = err?.name === 'AbortError' ? '连接或下载超时' : err.message;
        errors.push(`${candidate.label}: ${reason}`);
        console.error(`[失败] ${candidate.label}: ${reason}`);
        if (idx + 1 < candidates.length) {
          console.log('正在自动回退到下一个下载源...');
        }
      }
    }

    if (!verified) {
      console.error('\n[中止] 所有下载源均失败或未通过 SHA-256 校验，已拒绝安装。');
      for (const item of errors) {
        console.error(`  - ${item}`);
      }
      process.exitCode = 1;
      return;
    }

    const agyExe = await findAgyExe();
    if (opts.dryRun) {
      console.log('\n[DRY-RUN] 预演摘要（未对本机插件目录、AGY 配置或授权做任何写入）：');
      console.log(`  - 下载源:       ${verified.candidate.label} (${verified.candidate.zipUrl})`);
      console.log(`  - SHA-256 校验: 通过 (${verified.dl.sha256})`);
      console.log(`  - 计划解压到:   ${targetDir}`);
      console.log(
        `  - agy.exe 检测: ${agyExe ? `已找到 (${agyExe})` : '未检测到 agy.exe'}`
      );
      if (agyExe) {
        console.log(`  - 计划执行安装: "${agyExe}" plugin install "${targetDir}"`);
      }
      if (opts.noJoin) {
        console.log('  - 加入家庭组:   跳过 (--no-join)');
      } else if (opts.invite) {
        console.log(
          `  - 加入家庭组:   将执行 agy-usage.exe join --invite <已隐藏> --scope ${opts.scope}${opts.history ? '' : ' --history=false'}`
        );
      } else {
        console.log('  - 加入家庭组:   安装后将交互询问邀请串（直接回车跳过）');
      }
      console.log('\n[DRY-RUN 完成] 所有前置检查与下载校验均通过。');
      return;
    }

    console.log(`\n正在解压到 ${targetDir} ...`);
    await extractZipToDir(zipPath, targetDir);
    console.log('[完成] 插件文件已解压。');

    if (!agyExe) {
      console.warn('\n[提示] 未自动检测到 agy.exe（已查找 %LOCALAPPDATA%\\agy\\bin\\agy.exe 与 PATH）。');
      console.warn(`请先安装 Antigravity CLI，然后手动执行:\n  agy plugin install "${targetDir}"`);
      process.exitCode = 1;
      return;
    }

    console.log(`\n正在注册插件到 Antigravity (${agyExe}) ...`);
    const installRes = installIntoAgy(agyExe, targetDir);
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

    const joined = await runJoinFlow(targetDir, opts);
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
