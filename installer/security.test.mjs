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
  MAX_ZIP_ENTRY_BYTES,
  MAX_ZIP_TOTAL_BYTES,
  extractZipSafelyToStaging,
  extractZipToDir,
  findAgyExe,
  inspectZipBuffer,
  runJoinFlow,
  supportsInviteStdin,
  validateTargetDirForReplacement,
} from './bin/cli.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_MJS = path.join(__dirname, 'bin', 'cli.mjs');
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

function createForgedZipBomb(zipPath, entriesSpec) {
  const py = `
import json, stat, struct, sys, zipfile
zip_path = sys.argv[1]
entries = json.loads(sys.argv[2])
with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    for item in entries:
        zi = zipfile.ZipInfo(item["name"])
        zi.compress_type = zipfile.ZIP_DEFLATED
        zi.external_attr = (stat.S_IFREG | 0o644) << 16
        zf.writestr(zi, b"\\x00" * int(item["actualZeros"]))

raw = bytearray(open(zip_path, "rb").read())
eocd = raw.rfind(b"PK\\x05\\x06")
assert eocd >= 0
cd_count = struct.unpack_from("<H", raw, eocd + 10)[0]
cd_offset = struct.unpack_from("<I", raw, eocd + 16)[0]
off = cd_offset
for idx in range(cd_count):
    assert raw[off:off+4] == b"PK\\x01\\x02"
    declared = int(entries[idx]["declaredSize"])
    lh_off = struct.unpack_from("<I", raw, off + 42)[0]
    name_len, extra_len, comment_len = struct.unpack_from("<HHH", raw, off + 28)
    # Forge uncompressedSize in both Central Directory and Local File Header
    struct.pack_into("<I", raw, off + 24, declared)
    assert raw[lh_off:lh_off+4] == b"PK\\x03\\x04"
    struct.pack_into("<I", raw, lh_off + 22, declared)
    off += 46 + name_len + extra_len + comment_len

with open(zip_path, "wb") as f:
    f.write(raw)
`;
  const res = spawnSync('python3', ['-c', py, zipPath, JSON.stringify(entriesSpec)], {
    encoding: 'utf8',
  });
  assert.equal(res.status, 0, `python3 forged zip bomb helper failed: ${res.stderr}`);
}

async function measureDirBytes(rootDir) {
  let total = 0;
  async function walk(dir) {
    let items;
    try {
      items = await readdir(dir);
    } catch {
      return;
    }
    for (const item of items) {
      const full = path.join(dir, item);
      const st = await lstat(full);
      if (st.isDirectory()) {
        await walk(full);
      } else if (st.isFile()) {
        total += st.size;
      }
    }
  }
  await walk(rootDir);
  return total;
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

test('cli.mjs streaming zlib extraction blocks forged-CD Zip Bombs (single entry & multi-entry) and restores safe permissions', async () => {
  const tmp = await mkdtemp(path.join(os.tmpdir(), 'agy-sec-bomb-cli-'));
  try {
    // 1. Single-file forged-CD Zip Bomb: CD declares 1024 bytes, DEFLATE inflates to 55 MiB zeros
    const singleBombZip = path.join(tmp, 'forged-single.zip');
    createForgedZipBomb(singleBombZip, [
      { name: 'bomb.bin', declaredSize: 1024, actualZeros: 55 * 1024 * 1024 },
    ]);
    // Header-only inspection passes because CD was forged to 1024 bytes
    const singleMeta = inspectZipBuffer(await readFile(singleBombZip));
    assert.equal(singleMeta.totalBytes, 1024);

    const singleStage = path.join(tmp, 'stage-single');
    await mkdir(singleStage, { recursive: true });
    await assert.rejects(
      () => extractZipSafelyToStaging(singleBombZip, singleStage),
      /实际解压大小超过单文件上限/
    );
    const singleWritten = await measureDirBytes(singleStage);
    assert.ok(
      singleWritten <= MAX_ZIP_ENTRY_BYTES + 65536,
      `single-file bomb wrote too many bytes: ${singleWritten}`
    );

    const targetDir = path.join(tmp, 'target-untouched');
    await assert.rejects(
      () => extractZipToDir(singleBombZip, targetDir, DARWIN_TARGET),
      /实际解压大小超过单文件上限/
    );
    await assert.rejects(() => lstat(targetDir), { code: 'ENOENT' });

    // 2a. Multi-file forged-CD Zip Bomb (declared total < 10 MiB): 3 entries declaring 1024 bytes each, inflating to 40 MiB each (120 MiB total)
    const multiBombZip = path.join(tmp, 'forged-multi.zip');
    createForgedZipBomb(multiBombZip, [
      { name: 'part1.bin', declaredSize: 1024, actualZeros: 40 * 1024 * 1024 },
      { name: 'part2.bin', declaredSize: 1024, actualZeros: 40 * 1024 * 1024 },
      { name: 'part3.bin', declaredSize: 1024, actualZeros: 40 * 1024 * 1024 },
    ]);
    const multiMeta = inspectZipBuffer(await readFile(multiBombZip));
    assert.equal(multiMeta.totalBytes, 3072);

    const multiStage = path.join(tmp, 'stage-multi');
    await mkdir(multiStage, { recursive: true });
    await assert.rejects(
      () => extractZipSafelyToStaging(multiBombZip, multiStage),
      /实际总解压大小超过上限|与中央目录声明.*不一致/
    );
    const multiWritten = await measureDirBytes(multiStage);
    assert.ok(
      multiWritten <= MAX_ZIP_TOTAL_BYTES + 65536,
      `multi-file bomb wrote too many bytes: ${multiWritten}`
    );

    await assert.rejects(
      () => extractZipToDir(multiBombZip, targetDir, DARWIN_TARGET),
      /实际总解压大小超过上限|与中央目录声明.*不一致/
    );
    await assert.rejects(() => lstat(targetDir), { code: 'ENOENT' });

    // 2b. Multi-file streaming MAX_ZIP_TOTAL_BYTES abort: two honest 40 MiB entries + one forged-CD 40 MiB entry (declared 1024)
    const totalLimitBombZip = path.join(tmp, 'forged-total-limit.zip');
    createForgedZipBomb(totalLimitBombZip, [
      { name: 'ok1.bin', declaredSize: 40 * 1024 * 1024, actualZeros: 40 * 1024 * 1024 },
      { name: 'ok2.bin', declaredSize: 40 * 1024 * 1024, actualZeros: 40 * 1024 * 1024 },
      { name: 'overflow.bin', declaredSize: 1024, actualZeros: 40 * 1024 * 1024 },
    ]);
    const totalLimitStage = path.join(tmp, 'stage-total-limit');
    await mkdir(totalLimitStage, { recursive: true });
    await assert.rejects(
      () => extractZipSafelyToStaging(totalLimitBombZip, totalLimitStage),
      /实际总解压大小超过上限/
    );
    const totalLimitWritten = await measureDirBytes(totalLimitStage);
    assert.ok(
      totalLimitWritten <= MAX_ZIP_TOTAL_BYTES + 65536,
      `total-limit bomb wrote too many bytes: ${totalLimitWritten}`
    );
    await assert.rejects(
      () => extractZipToDir(totalLimitBombZip, targetDir, DARWIN_TARGET),
      /实际总解压大小超过上限/
    );
    await assert.rejects(() => lstat(targetDir), { code: 'ENOENT' });

    // 3. Valid archive with Store + Deflate, regular 0644, executable 0755, and setuid 4755 (must be stripped)
    const validZip = path.join(tmp, 'valid-perms.zip');
    const pyValid = `
import stat, sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w") as zf:
    z1 = zipfile.ZipInfo("plugin.json")
    z1.compress_type = zipfile.ZIP_STORED
    z1.external_attr = (stat.S_IFREG | 0o644) << 16
    zf.writestr(z1, b'{"name":"agy-usage"}')

    z2 = zipfile.ZipInfo("manifest.json")
    z2.compress_type = zipfile.ZIP_DEFLATED
    z2.external_attr = (stat.S_IFREG | 0o644) << 16
    zf.writestr(z2, b'{"schema":"v1"}')

    z3 = zipfile.ZipInfo("agy-usage")
    z3.compress_type = zipfile.ZIP_DEFLATED
    z3.external_attr = (stat.S_IFREG | 0o4755) << 16
    zf.writestr(z3, b'#!/bin/sh\\necho ok\\n')
`;
    const pyRes = spawnSync('python3', ['-c', pyValid, validZip], { encoding: 'utf8' });
    assert.equal(pyRes.status, 0, pyRes.stderr);

    const okTarget = path.join(tmp, 'ok-target');
    await extractZipToDir(validZip, okTarget, DARWIN_TARGET);
    assert.equal(await readFile(path.join(okTarget, 'plugin.json'), 'utf8'), '{"name":"agy-usage"}');
    assert.equal(await readFile(path.join(okTarget, 'manifest.json'), 'utf8'), '{"schema":"v1"}');
    assert.equal(await readFile(path.join(okTarget, 'agy-usage'), 'utf8'), '#!/bin/sh\necho ok\n');
    const pjMode = (await lstat(path.join(okTarget, 'plugin.json'))).mode & 0o7777;
    const binMode = (await lstat(path.join(okTarget, 'agy-usage'))).mode & 0o7777;
    assert.equal(pjMode, 0o644, `plugin.json should be 0644, got 0o${pjMode.toString(8)}`);
    assert.equal(binMode, 0o755, `agy-usage should be 0755 without setuid, got 0o${binMode.toString(8)}`);

    // 4. Static check: cli.mjs must not invoke unzip or ditto
    const cliSrc = await readFile(CLI_MJS, 'utf8');
    assert.doesNotMatch(cliSrc, /spawnSync\(\s*['"]unzip['"]/);
    assert.doesNotMatch(cliSrc, /spawnSync\(\s*['"]ditto['"]/);
  } finally {
    await rm(tmp, { recursive: true, force: true });
  }
});

test('install.sh prefers python3 over unzip, and blocks forged-CD Zip Bombs across python3, node, and bounded unzip -p backends', async () => {
  const tmp = await mkdtemp(path.join(os.tmpdir(), 'agy-sec-bomb-sh-'));
  try {
    const singleBombZip = path.join(tmp, 'forged-single.zip');
    createForgedZipBomb(singleBombZip, [
      { name: 'bomb.bin', declaredSize: 1024, actualZeros: 55 * 1024 * 1024 },
    ]);

    const multiBombZip = path.join(tmp, 'forged-multi.zip');
    createForgedZipBomb(multiBombZip, [
      { name: 'part1.bin', declaredSize: 1024, actualZeros: 40 * 1024 * 1024 },
      { name: 'part2.bin', declaredSize: 1024, actualZeros: 40 * 1024 * 1024 },
      { name: 'part3.bin', declaredSize: 1024, actualZeros: 40 * 1024 * 1024 },
    ]);

    const validZip = path.join(tmp, 'valid.zip');
    const pyValid = `
import stat, sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w", compression=zipfile.ZIP_DEFLATED) as zf:
    z1 = zipfile.ZipInfo("plugin.json")
    z1.external_attr = (stat.S_IFREG | 0o644) << 16
    zf.writestr(z1, b'{"name":"agy-usage"}')

    z2 = zipfile.ZipInfo("manifest.json")
    z2.external_attr = (stat.S_IFREG | 0o644) << 16
    zf.writestr(z2, b'{"schema":"v1"}')

    z3 = zipfile.ZipInfo("agy-usage")
    z3.external_attr = (stat.S_IFREG | 0o4755) << 16
    zf.writestr(z3, b'#!/bin/sh\\necho ok\\n')
`;
    const pyRes = spawnSync('python3', ['-c', pyValid, validZip], { encoding: 'utf8' });
    assert.equal(pyRes.status, 0, pyRes.stderr);

    const makeBinDir = async (tools) => {
      const binDir = await mkdtemp(path.join(tmp, 'bin-'));
      for (const tool of tools) {
        let target = '';
        if (tool === 'python3') {
          const r = spawnSync('python3', ['-c', 'import sys; print(sys.executable)'], { encoding: 'utf8' });
          if (r.status === 0) target = r.stdout.trim();
        } else {
          const r = spawnSync('bash', ['-c', `command -v ${tool}`], { encoding: 'utf8' });
          if (r.status === 0) target = r.stdout.trim();
        }
        if (target) {
          await symlink(target, path.join(binDir, tool)).catch(() => {});
        }
      }
      return binDir;
    };

    const coreTools = ['bash', 'find', 'wc', 'tr', 'mkdir', 'rm', 'dirname', 'chmod', 'head', 'awk', 'cat'];

    // Backend 1: python3 preferred even when unzip is present (stubbed unzip fails if called)
    const pyBinDir = await makeBinDir([...coreTools, 'python3']);
    const failUnzip = path.join(pyBinDir, 'unzip');
    await writeFile(failUnzip, '#!/bin/sh\necho "UNZIP_SHOULD_NOT_BE_CALLED" >&2\nexit 99\n');
    await chmod(failUnzip, 0o755);

    // Backend 2: node fallback when python3 is absent (stubbed unzip fails if called)
    const nodeBinDir = await makeBinDir([...coreTools, 'node']);
    const failUnzip2 = path.join(nodeBinDir, 'unzip');
    await writeFile(failUnzip2, '#!/bin/sh\necho "UNZIP_SHOULD_NOT_BE_CALLED" >&2\nexit 99\n');
    await chmod(failUnzip2, 0o755);

    // Backend 3: bounded unzip -p fallback when both python3 and node are absent
    const unzipBinDir = await makeBinDir([...coreTools, 'unzip']);

    const backends = [
      { name: 'python3', pathEnv: pyBinDir },
      { name: 'node', pathEnv: nodeBinDir },
      { name: 'unzip-bounded', pathEnv: unzipBinDir },
    ];

    for (const backend of backends) {
      // Valid zip succeeds & preserves safe permissions (0644 / 0755, no setuid)
      const validStage = path.join(tmp, `stage-valid-${backend.name}`);
      await mkdir(validStage, { recursive: true });
      const okRes = runInstallShSnippet(
        `inspect_and_extract_zip "${validZip}" "${validStage}"`,
        { PATH: backend.pathEnv }
      );
      assert.equal(okRes.status, 0, `${backend.name} valid zip failed: ${okRes.stderr}`);
      assert.equal(await readFile(path.join(validStage, 'plugin.json'), 'utf8'), '{"name":"agy-usage"}');
      const pjMode = (await lstat(path.join(validStage, 'plugin.json'))).mode & 0o7777;
      const binMode = (await lstat(path.join(validStage, 'agy-usage'))).mode & 0o7777;
      assert.equal(pjMode, 0o644, `${backend.name} plugin.json mode should be 0644`);
      assert.equal(binMode, 0o755, `${backend.name} agy-usage mode should be 0755 without setuid`);

      // Single-file forged-CD Zip Bomb (55 MiB)
      const singleStage = path.join(tmp, `stage-single-${backend.name}`);
      await mkdir(singleStage, { recursive: true });
      const singleRes = runInstallShSnippet(
        `inspect_and_extract_zip "${singleBombZip}" "${singleStage}"`,
        { PATH: backend.pathEnv }
      );
      assert.notEqual(singleRes.status, 0, `${backend.name} must reject 55 MiB forged-CD Zip Bomb`);
      const singleWritten = await measureDirBytes(singleStage);
      assert.ok(
        singleWritten <= MAX_ZIP_ENTRY_BYTES + 65536,
        `${backend.name} single-file bomb wrote too many bytes: ${singleWritten}`
      );

      // Multi-file forged-CD Zip Bomb (120 MiB)
      const multiStage = path.join(tmp, `stage-multi-${backend.name}`);
      await mkdir(multiStage, { recursive: true });
      const multiRes = runInstallShSnippet(
        `inspect_and_extract_zip "${multiBombZip}" "${multiStage}"`,
        { PATH: backend.pathEnv }
      );
      assert.notEqual(multiRes.status, 0, `${backend.name} must reject 120 MiB multi-file forged-CD Zip Bomb`);
      const multiWritten = await measureDirBytes(multiStage);
      assert.ok(
        multiWritten <= MAX_ZIP_TOTAL_BYTES + 65536,
        `${backend.name} multi-file bomb wrote too many bytes: ${multiWritten}`
      );
    }

    // Static check: install.sh must not contain unbounded unzip -q -o
    const shSrc = await readFile(INSTALL_SH, 'utf8');
    assert.doesNotMatch(shSrc, /unzip\s+-q\s+-o/);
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
