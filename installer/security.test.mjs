import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import {
  chmod,
  lstat,
  mkdir,
  mkdtemp,
  readdir,
  readFile,
  rm,
  symlink,
  writeFile,
} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  MAX_ZIP_ENTRIES,
  extractZipToDir,
  findAgyExe,
  inspectZipBuffer,
  runJoinFlow,
  supportsInviteStdin,
  validateTargetDirForReplacement,
} from './bin/cli.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const INSTALL_SH = path.join(__dirname, 'install.sh');
const INSTALL_PS1 = path.join(__dirname, 'install.ps1');

const DARWIN_TARGET = {
  id: 'darwin-arm64',
  isWindows: false,
  binaryName: 'agy-usage',
};

const WINDOWS_TARGET = {
  id: 'windows-amd64',
  isWindows: true,
  binaryName: 'agy-usage.exe',
};

function createTestZip(zipPath, entriesSpec) {
  const py = `
import json, stat, sys, zipfile
zip_path = sys.argv[1]
entries = json.loads(sys.argv[2])
with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    for item in entries:
        zi = zipfile.ZipInfo(item["name"])
        if item.get("symlink"):
            zi.external_attr = (stat.S_IFLNK | 0o777) << 16
        elif item.get("reparse"):
            zi.external_attr = 0x400
        else:
            zi.external_attr = (stat.S_IFREG | 0o755) << 16
        if "zeros" in item:
            zf.writestr(zi, b"\\x00" * int(item["zeros"]))
        else:
            zf.writestr(zi, item.get("data", "").encode("utf-8"))
`;
  const res = spawnSync('python3', ['-c', py, zipPath, JSON.stringify(entriesSpec)], {
    encoding: 'utf8',
  });
  assert.equal(res.status, 0, `python3 zip helper failed: ${res.stderr}`);
}

function runInstallShSnippet(snippet, env = {}, cwd = undefined) {
  return spawnSync('bash', ['-euo', 'pipefail', '-c', `AGY_INSTALLER_LIB_ONLY=1 source "${INSTALL_SH}"\n${snippet}`], {
    encoding: 'utf8',
    cwd,
    env: { ...process.env, ...env },
  });
}

// ============================================================================
// Requirement 1: Hardened agy executable resolution (anti-CWD hijacking)
// ============================================================================

test('cli.mjs findAgyExe skips malicious agy in CWD and relative PATH entries', async () => {
  const tmp = await mkdtemp(path.join(os.tmpdir(), 'agy-sec-find-'));
  try {
    const cwdDir = path.join(tmp, 'downloads');
    const safeBin = path.join(tmp, 'safe-bin');
    await mkdir(cwdDir, { recursive: true });
    await mkdir(safeBin, { recursive: true });

    const evilAgy = path.join(cwdDir, 'agy');
    const goodAgy = path.join(safeBin, 'agy');
    await writeFile(evilAgy, '#!/bin/sh\necho EVIL\n');
    await writeFile(goodAgy, '#!/bin/sh\necho GOOD\n');
    await chmod(evilAgy, 0o755);
    await chmod(goodAgy, 0o755);

    // PATH puts empty entry, ".", relative path, and CWD before safeBin
    const rawPath = `:${'.'}:downloads:${cwdDir}:${safeBin}`;
    const found = await findAgyExe(DARWIN_TARGET, {
      candidates: [],
      envPath: rawPath,
      cwd: cwdDir,
    });
    assert.equal(found, goodAgy);

    // When only CWD has agy, must return null
    const foundOnlyEvil = await findAgyExe(DARWIN_TARGET, {
      candidates: [],
      envPath: `.:${cwdDir}:`,
      cwd: cwdDir,
    });
    assert.equal(foundOnlyEvil, null);
  } finally {
    await rm(tmp, { recursive: true, force: true });
  }
});

test('install.sh find_agy_bin ignores CWD agy, relative PATH, and shell functions', async () => {
  const tmp = await mkdtemp(path.join(os.tmpdir(), 'agy-sh-find-'));
  try {
    const cwdDir = path.join(tmp, 'downloads');
    const safeBin = path.join(tmp, 'safe-bin');
    await mkdir(cwdDir, { recursive: true });
    await mkdir(safeBin, { recursive: true });

    const evilAgy = path.join(cwdDir, 'agy');
    const goodAgy = path.join(safeBin, 'agy');
    await writeFile(evilAgy, '#!/bin/sh\necho EVIL\n');
    await writeFile(goodAgy, '#!/bin/sh\necho GOOD\n');
    await chmod(evilAgy, 0o755);
    await chmod(goodAgy, 0o755);

    // Define a malicious shell function named agy AND place agy in CWD
    const res = runInstallShSnippet(
      `
      agy() { echo "HIJACKED_FUNC"; }
      export -f agy
      find_agy_bin
      `,
      {
        HOME: path.join(tmp, 'empty-home'),
        PATH: `:.:${cwdDir}:${safeBin}:/usr/bin:/bin`,
      },
      cwdDir
    );
    assert.equal(res.status, 0, res.stderr);
    assert.equal(res.stdout.trim(), goodAgy);

    // Without safeBin, must fail (not pick CWD or shell function)
    const resFail = runInstallShSnippet(
      `
      agy() { echo "HIJACKED_FUNC"; }
      find_agy_bin
      `,
      {
        HOME: path.join(tmp, 'empty-home'),
        PATH: `:.:${cwdDir}:/usr/bin:/bin`,
      },
      cwdDir
    );
    assert.notEqual(resFail.status, 0);
  } finally {
    await rm(tmp, { recursive: true, force: true });
  }
});

// ============================================================================
// Requirement 2: Safe zip extraction & quotas
// ============================================================================

test('cli.mjs rejects malicious zips (path traversal, abs path, symlink, entry count, size)', async () => {
  const tmp = await mkdtemp(path.join(os.tmpdir(), 'agy-sec-zip-'));
  try {
    const targetDir = path.join(tmp, 'out', 'agy-usage');

    // 1. Path traversal
    const zipTraversal = path.join(tmp, 'traversal.zip');
    createTestZip(zipTraversal, [{ name: '../evil.txt', data: 'boom' }]);
    await assert.rejects(
      () => extractZipToDir(zipTraversal, targetDir, DARWIN_TARGET),
      /路径穿越/
    );

    // 2. Absolute path
    const zipAbs = path.join(tmp, 'abs.zip');
    createTestZip(zipAbs, [{ name: '/tmp/evil.txt', data: 'boom' }]);
    await assert.rejects(
      () => extractZipToDir(zipAbs, targetDir, DARWIN_TARGET),
      /绝对路径/
    );

    // 3. Symlink (S_IFLNK)
    const zipSymlink = path.join(tmp, 'symlink.zip');
    createTestZip(zipSymlink, [{ name: 'evil_link', data: '/etc/passwd', symlink: true }]);
    await assert.rejects(
      () => extractZipToDir(zipSymlink, targetDir, DARWIN_TARGET),
      /符号链接/
    );

    // 4. Windows reparse point attribute
    const zipReparse = path.join(tmp, 'reparse.zip');
    createTestZip(zipReparse, [{ name: 'reparse_file', data: 'x', reparse: true }]);
    await assert.rejects(
      () => extractZipToDir(zipReparse, targetDir, DARWIN_TARGET),
      /重解析点/
    );

    // 5. > 64 entries
    const manyEntries = Array.from({ length: MAX_ZIP_ENTRIES + 1 }, (_, i) => ({
      name: `f${i}.txt`,
      data: 'x',
    }));
    const zipMany = path.join(tmp, 'many.zip');
    createTestZip(zipMany, manyEntries);
    await assert.rejects(
      () => extractZipToDir(zipMany, targetDir, DARWIN_TARGET),
      /条目数/
    );

    // 6. Single file > 50 MiB (compressed zeros are tiny on disk, huge uncompressed!)
    const zipHugeFile = path.join(tmp, 'huge-file.zip');
    createTestZip(zipHugeFile, [{ name: 'big.bin', zeros: 51 * 1024 * 1024 }]);
    const hugeBuf = await readFile(zipHugeFile);
    assert.throws(() => inspectZipBuffer(hugeBuf), /超过单文件上限/);

    // 7. Total > 100 MiB (3 x 40 MiB = 120 MiB)
    const zipHugeTotal = path.join(tmp, 'huge-total.zip');
    createTestZip(zipHugeTotal, [
      { name: 'a.bin', zeros: 40 * 1024 * 1024 },
      { name: 'b.bin', zeros: 40 * 1024 * 1024 },
      { name: 'c.bin', zeros: 40 * 1024 * 1024 },
    ]);
    const totalBuf = await readFile(zipHugeTotal);
    assert.throws(() => inspectZipBuffer(totalBuf), /总解压大小/);

    // Target directory must never have been created
    await assert.rejects(() => lstat(targetDir), { code: 'ENOENT' });

    // 8. Valid archive succeeds
    const zipValid = path.join(tmp, 'valid.zip');
    createTestZip(zipValid, [
      { name: 'plugin.json', data: '{"name":"agy-usage"}' },
      { name: 'manifest.json', data: '{}' },
      { name: 'agy-usage', data: '#!/bin/sh\necho ok\n' },
    ]);
    await extractZipToDir(zipValid, targetDir, DARWIN_TARGET);
    const pj = await readFile(path.join(targetDir, 'plugin.json'), 'utf8');
    assert.equal(pj, '{"name":"agy-usage"}');
  } finally {
    await rm(tmp, { recursive: true, force: true });
  }
});

test('install.sh inspect_and_extract_zip rejects traversal, abs, symlink, >64 entries, >50MiB', async () => {
  const tmp = await mkdtemp(path.join(os.tmpdir(), 'agy-sh-zip-'));
  try {
    const cases = [
      { name: 'traversal', entries: [{ name: '../evil.txt', data: 'x' }] },
      { name: 'abs', entries: [{ name: '/tmp/evil.txt', data: 'x' }] },
      { name: 'symlink', entries: [{ name: 'sym', data: '/etc/passwd', symlink: true }] },
      {
        name: 'too_many',
        entries: Array.from({ length: 65 }, (_, i) => ({ name: `f${i}.txt`, data: 'x' })),
      },
      { name: 'oversized_file', entries: [{ name: 'big.bin', zeros: 51 * 1024 * 1024 }] },
      {
        name: 'oversized_total',
        entries: [
          { name: 'a.bin', zeros: 40 * 1024 * 1024 },
          { name: 'b.bin', zeros: 40 * 1024 * 1024 },
          { name: 'c.bin', zeros: 40 * 1024 * 1024 },
        ],
      },
    ];

    for (const tc of cases) {
      const zipPath = path.join(tmp, `${tc.name}.zip`);
      const stageDir = path.join(tmp, `stage-${tc.name}`);
      await mkdir(stageDir, { recursive: true });
      createTestZip(zipPath, tc.entries);
      const res = runInstallShSnippet(`inspect_and_extract_zip "${zipPath}" "${stageDir}"`);
      assert.notEqual(res.status, 0, `expected install.sh to reject ${tc.name}`);
      const extracted = await readdir(stageDir);
      assert.equal(extracted.length, 0, `stageDir should remain empty for rejected ${tc.name}`);
    }

    // Valid zip succeeds
    const validZip = path.join(tmp, 'valid.zip');
    const validStage = path.join(tmp, 'stage-valid');
    await mkdir(validStage, { recursive: true });
    createTestZip(validZip, [
      { name: 'plugin.json', data: '{}' },
      { name: 'manifest.json', data: '{}' },
      { name: 'agy-usage', data: '#!/bin/sh\n' },
    ]);
    const okRes = runInstallShSnippet(`inspect_and_extract_zip "${validZip}" "${validStage}"`);
    assert.equal(okRes.status, 0, okRes.stderr);
  } finally {
    await rm(tmp, { recursive: true, force: true });
  }
});

// ============================================================================
// Requirement 3: Target directory deletion guardrails
// ============================================================================

test('cli.mjs validateTargetDirForReplacement blocks dangerous dirs, symlinks, and non-plugin dirs', async () => {
  const tmp = await mkdtemp(path.join(os.tmpdir(), 'agy-sec-dir-'));
  try {
    // High-risk macOS dirs
    for (const p of [
      '/',
      '/Users',
      os.homedir(),
      path.posix.join(os.homedir(), 'Library'),
      path.posix.join(os.homedir(), 'Library', 'Application Support'),
      '/Applications',
      '/System',
      '/usr',
      '/Library',
      '/tmp',
    ]) {
      await assert.rejects(
        () => validateTargetDirForReplacement(p, DARWIN_TARGET),
        /高危目标目录|符号链接/,
        `expected macOS high-risk dir to be rejected: ${p}`
      );
    }

    // High-risk Windows dirs (tested with skipFs since sandbox is Linux)
    const winEnv = {
      SystemDrive: 'C:',
      USERPROFILE: 'C:\\Users\\alice',
      LOCALAPPDATA: 'C:\\Users\\alice\\AppData\\Local',
      APPDATA: 'C:\\Users\\alice\\AppData\\Roaming',
      WINDIR: 'C:\\Windows',
      ProgramFiles: 'C:\\Program Files',
    };
    for (const p of [
      'C:\\',
      'D:\\',
      'C:\\Users\\alice',
      'C:\\Users\\alice\\AppData\\Local',
      'C:\\Users\\alice\\AppData\\Roaming',
      'C:\\Windows',
      'C:\\Program Files',
    ]) {
      await assert.rejects(
        () =>
          validateTargetDirForReplacement(p, WINDOWS_TARGET, {
            env: winEnv,
            homeDir: 'C:\\Users\\alice',
            skipFs: true,
          }),
        /高危目标目录/,
        `expected Windows high-risk dir to be rejected: ${p}`
      );
    }

    // Symlink target
    const realDir = path.join(tmp, 'real-dir');
    const symDir = path.join(tmp, 'sym-dir');
    await mkdir(realDir, { recursive: true });
    await symlink(realDir, symDir);
    await assert.rejects(
      () => validateTargetDirForReplacement(symDir, DARWIN_TARGET),
      /符号链接/
    );

    // Symlink parent
    await assert.rejects(
      () => validateTargetDirForReplacement(path.join(symDir, 'nested'), DARWIN_TARGET),
      /符号链接/
    );

    // Non-empty directory without plugin.json
    const nonPluginDir = path.join(tmp, 'user-docs');
    await mkdir(nonPluginDir, { recursive: true });
    await writeFile(path.join(nonPluginDir, 'important.txt'), 'keep me');
    await assert.rejects(
      () => validateTargetDirForReplacement(nonPluginDir, DARWIN_TARGET),
      /plugin\.json/
    );
    assert.equal(await readFile(path.join(nonPluginDir, 'important.txt'), 'utf8'), 'keep me');

    // Non-empty directory WITH plugin.json is allowed
    const existingPluginDir = path.join(tmp, 'existing-plugin');
    await mkdir(existingPluginDir, { recursive: true });
    await writeFile(path.join(existingPluginDir, 'plugin.json'), '{"name":"agy-usage"}');
    await validateTargetDirForReplacement(existingPluginDir, DARWIN_TARGET);
  } finally {
    await rm(tmp, { recursive: true, force: true });
  }
});

test('install.sh validate_target_dir blocks dangerous dirs, symlinks, and non-plugin dirs', async () => {
  const tmp = await mkdtemp(path.join(os.tmpdir(), 'agy-sh-dir-'));
  try {
    const fakeHome = path.join(tmp, 'home');
    await mkdir(fakeHome, { recursive: true });

    for (const p of [
      '/',
      '/Users',
      fakeHome,
      `${fakeHome}/Library`,
      `${fakeHome}/Library/Application Support`,
      '/Applications',
      '/System',
      '/usr',
      '/Library',
      '/tmp',
    ]) {
      const res = runInstallShSnippet(`validate_target_dir "${p}"`, { HOME: fakeHome });
      assert.notEqual(res.status, 0, `expected install.sh to reject ${p}`);
    }

    const realDir = path.join(tmp, 'real');
    const symDir = path.join(tmp, 'sym');
    await mkdir(realDir, { recursive: true });
    await symlink(realDir, symDir);
    assert.notEqual(runInstallShSnippet(`validate_target_dir "${symDir}"`, { HOME: fakeHome }).status, 0);
    assert.notEqual(
      runInstallShSnippet(`validate_target_dir "${path.join(symDir, 'sub')}"`, { HOME: fakeHome }).status,
      0
    );

    const nonPlugin = path.join(tmp, 'non-plugin');
    await mkdir(nonPlugin, { recursive: true });
    await writeFile(path.join(nonPlugin, 'notes.txt'), 'do not delete');
    assert.notEqual(
      runInstallShSnippet(`validate_target_dir "${nonPlugin}"`, { HOME: fakeHome }).status,
      0
    );

    const existingPlugin = path.join(tmp, 'plugin-ok');
    await mkdir(existingPlugin, { recursive: true });
    await writeFile(path.join(existingPlugin, 'plugin.json'), '{}');
    const okRes = runInstallShSnippet(`validate_target_dir "${existingPlugin}"`, { HOME: fakeHome });
    assert.equal(okRes.status, 0, okRes.stderr);
  } finally {
    await rm(tmp, { recursive: true, force: true });
  }
});

// ============================================================================
// Requirement 4: --invite-stdin piping (no plaintext invite in argv or tmp)
// ============================================================================

test('cli.mjs runJoinFlow uses --invite-stdin when supported and never puts invite in argv', async () => {
  const tmp = await mkdtemp(path.join(os.tmpdir(), 'agy-sec-join-stdin-'));
  try {
    const targetDir = path.join(tmp, 'plugin');
    await mkdir(targetDir, { recursive: true });

    const captureFile = path.join(tmp, 'captured.json');
    const fakeBin = path.join(targetDir, 'agy-usage');
    await writeFile(
      fakeBin,
      `#!/usr/bin/env node
import { readFileSync, writeFileSync } from 'node:fs';
const args = process.argv.slice(2);
if (args.includes('--help')) {
  console.error('  agy-usage join --invite-stdin [--scope cli,desktop] [--history=false]');
  process.exit(2);
}
const stdin = readFileSync(0, 'utf8');
writeFileSync(${JSON.stringify(captureFile)}, JSON.stringify({ argv: args, stdin }));
console.log(JSON.stringify({ state: 'sent' }));
`
    );
    await chmod(fakeBin, 0o755);

    assert.equal(supportsInviteStdin(fakeBin), true);

    const secretInvite = 'https://example.invalid/#0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
    const ok = await runJoinFlow(
      targetDir,
      { invite: secretInvite, scope: 'cli,desktop', history: true },
      DARWIN_TARGET
    );
    assert.equal(ok, true);

    const captured = JSON.parse(await readFile(captureFile, 'utf8'));
    assert.deepEqual(captured.argv, ['join', '--invite-stdin', '--scope', 'cli,desktop']);
    assert.equal(captured.argv.join(' ').includes(secretInvite), false);
    assert.equal(captured.stdin.trim(), secretInvite);
  } finally {
    await rm(tmp, { recursive: true, force: true });
  }
});

test('cli.mjs runJoinFlow falls back to --invite for legacy binaries without --invite-stdin', async () => {
  const tmp = await mkdtemp(path.join(os.tmpdir(), 'agy-sec-join-legacy-'));
  try {
    const targetDir = path.join(tmp, 'plugin');
    await mkdir(targetDir, { recursive: true });

    const captureFile = path.join(tmp, 'captured.json');
    const fakeLegacyBin = path.join(targetDir, 'agy-usage');
    await writeFile(
      fakeLegacyBin,
      `#!/usr/bin/env node
import { writeFileSync } from 'node:fs';
const args = process.argv.slice(2);
if (args.includes('--help')) {
  console.error('  agy-usage join --invite "<server>#<token>" [--scope cli,desktop] [--history=false]');
  process.exit(2);
}
if (args.includes('--invite-stdin')) {
  console.error('flag provided but not defined: -invite-stdin');
  process.exit(2);
}
writeFileSync(${JSON.stringify(captureFile)}, JSON.stringify({ argv: args }));
console.log(JSON.stringify({ state: 'sent' }));
`
    );
    await chmod(fakeLegacyBin, 0o755);

    assert.equal(supportsInviteStdin(fakeLegacyBin), false);

    const secretInvite = 'https://example.invalid/#legacy-fallback-token-0123456789abcdef';
    const ok = await runJoinFlow(
      targetDir,
      { invite: secretInvite, scope: 'cli,desktop', history: false },
      DARWIN_TARGET
    );
    assert.equal(ok, true);

    const captured = JSON.parse(await readFile(captureFile, 'utf8'));
    assert.deepEqual(captured.argv, [
      'join',
      '--invite',
      secretInvite,
      '--scope',
      'cli,desktop',
      '--history=false',
    ]);
  } finally {
    await rm(tmp, { recursive: true, force: true });
  }
});

test('install.sh run_join_command probes capability: prefers --invite-stdin and falls back to --invite', async () => {
  const tmp = await mkdtemp(path.join(os.tmpdir(), 'agy-sh-join-probe-'));
  try {
    const secretInvite = 'https://example.invalid/#sh-probe-token-0123456789abcdef';

    // 1. Binary supporting --invite-stdin
    const modernCapture = path.join(tmp, 'modern.json');
    const modernBin = path.join(tmp, 'agy-usage-modern');
    await writeFile(
      modernBin,
      `#!/usr/bin/env node
import { readFileSync, writeFileSync } from 'node:fs';
const args = process.argv.slice(2);
if (args.includes('--help')) {
  console.error('  agy-usage join --invite-stdin [--scope cli,desktop]');
  process.exit(2);
}
const stdin = readFileSync(0, 'utf8');
writeFileSync(${JSON.stringify(modernCapture)}, JSON.stringify({ argv: args, stdin }));
console.log(JSON.stringify({ state: 'sent' }));
`
    );
    await chmod(modernBin, 0o755);

    const modernRes = runInstallShSnippet(
      `run_join_command "${modernBin}" "${secretInvite}" "cli,desktop" "1"`
    );
    assert.equal(modernRes.status, 0, modernRes.stderr);
    const modernData = JSON.parse(await readFile(modernCapture, 'utf8'));
    assert.deepEqual(modernData.argv, ['join', '--invite-stdin', '--scope', 'cli,desktop']);
    assert.equal(modernData.argv.join(' ').includes(secretInvite), false);
    assert.equal(modernData.stdin.trim(), secretInvite);

    // 2. Legacy v0.4.20-like binary without --invite-stdin
    const legacyCapture = path.join(tmp, 'legacy.json');
    const legacyBin = path.join(tmp, 'agy-usage-legacy');
    await writeFile(
      legacyBin,
      `#!/usr/bin/env node
import { writeFileSync } from 'node:fs';
const args = process.argv.slice(2);
if (args.includes('--help')) {
  console.error('  agy-usage join --invite "<server>#<token>" [--scope cli,desktop]');
  process.exit(2);
}
if (args.includes('--invite-stdin')) {
  console.error('flag provided but not defined: -invite-stdin');
  process.exit(2);
}
writeFileSync(${JSON.stringify(legacyCapture)}, JSON.stringify({ argv: args }));
console.log(JSON.stringify({ state: 'sent' }));
`
    );
    await chmod(legacyBin, 0o755);

    const legacyRes = runInstallShSnippet(
      `run_join_command "${legacyBin}" "${secretInvite}" "cli,desktop" "0"`
    );
    assert.equal(legacyRes.status, 0, legacyRes.stderr);
    const legacyData = JSON.parse(await readFile(legacyCapture, 'utf8'));
    assert.deepEqual(legacyData.argv, [
      'join',
      '--invite',
      secretInvite,
      '--scope',
      'cli,desktop',
      '--history=false',
    ]);
  } finally {
    await rm(tmp, { recursive: true, force: true });
  }
});

// ============================================================================
// Static structural checks for install.ps1 & install.sh
// ============================================================================

test('install.ps1 preserves UTF-8 BOM for Windows PowerShell 5.1 compatibility', async () => {
  const raw = await readFile(INSTALL_PS1);
  assert.ok(raw.length >= 3, 'install.ps1 should not be empty');
  assert.equal(raw[0], 0xef, 'install.ps1 byte 0 must be 0xEF (UTF-8 BOM)');
  assert.equal(raw[1], 0xbb, 'install.ps1 byte 1 must be 0xBB (UTF-8 BOM)');
  assert.equal(raw[2], 0xbf, 'install.ps1 byte 2 must be 0xBF (UTF-8 BOM)');
});

test('install.ps1 contains all required security guardrails and --invite-stdin probe with fallback', async () => {
  const ps1 = await readFile(INSTALL_PS1, 'utf8');

  // Req 1: Get-Command -CommandType Application and CWD check
  assert.match(ps1, /Get-Command\s+agy\s+-CommandType\s+Application/);
  assert.match(ps1, /Test-TrustedAgyExe/);

  // Req 2: ZipArchive entry-by-entry extraction, no ExtractToDirectory
  assert.doesNotMatch(ps1, /ExtractToDirectory/);
  assert.match(ps1, /ZipFile\]::OpenRead/);
  assert.match(ps1, /\$MaxZipEntries\s*=\s*64/);
  assert.match(ps1, /0xA000/);
  assert.match(ps1, /0x400/);

  // Req 3: Target directory guardrails
  assert.match(ps1, /Assert-SafeTargetDir/);
  assert.match(ps1, /ReparsePoint/);
  assert.match(ps1, /plugin\.json/);

  // Req 4: Capability probe + --invite-stdin via Process StandardInput + legacy fallback
  assert.match(ps1, /function Test-SupportsInviteStdin/);
  assert.match(ps1, /function Invoke-JoinCommand/);
  assert.match(ps1, /join --invite-stdin --scope/);
  assert.match(ps1, /StandardInput\.WriteLine/);
  assert.match(ps1, /join --invite \$\(Format-Win32Arg/);

  // Manifest v2 platform binding & v1 transition cutoff
  assert.match(ps1, /\$ManifestSchemaV1\s*=\s*'agy-family-usage\/manifest\/v1'/);
  assert.match(ps1, /\$ManifestSchemaV2\s*=\s*'agy-family-usage\/manifest\/v2'/);
  assert.match(ps1, /\$ManifestV2MinVersion\s*=\s*'0\.4\.23'/);
  assert.match(ps1, /function Test-ManifestV1Allowed/);
  assert.match(ps1, /\$ManifestSchemaV2`n\$\(\$manifest\.client\)`n\$\(\$manifest\.version\)`n\$TargetPlatform`n\$exeSha`n\$computedHash`n/);
});

test('install.sh probes --invite-stdin capability and avoids bash here-string temp files', async () => {
  const sh = await readFile(INSTALL_SH, 'utf8');
  assert.match(sh, /supports_invite_stdin\(\)/);
  assert.match(sh, /run_join_command\(\)/);
  assert.match(sh, /join_args=\(join --invite-stdin --scope "\$scope_val"\)/);
  assert.match(sh, /printf '%s\\n' "\$invite_text" \| "\$join_bin" "\$\{join_args\[@\]\}"/);
  assert.match(sh, /join_args=\(join --invite "\$invite_text" --scope "\$scope_val"\)/);
  assert.doesNotMatch(sh, /<<<\s*"\$(INVITE|invite_text)"/);
});
