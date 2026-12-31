import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(__dirname, 'bin', 'cli.mjs');
const SH_PATH = path.join(__dirname, 'install.sh');
const PS1_PATH = path.join(__dirname, 'install.ps1');
const BUILD_SH_PATH = path.join(REPO_ROOT, 'build.sh');
const OFFICIAL_PUB_KEY = '3878f705a8b1f3c95e4b1436de7f3092c5d61b46d2a039bf8011835ef786da2e';

let tmpRoot;
let caCertPath;
let testKeyFile;
let testPubKey;
let patchedCliPath;
let patchedShPath;
let httpsServer;
let httpServer;
let httpsBaseUrl;
let httpBaseUrl;
let serverRoutes = new Map();

function runCmd(cmd, args, opts = {}) {
  return spawnSync(cmd, args, {
    encoding: 'utf8',
    timeout: 60000,
    ...opts,
  });
}

function runAsync(cmd, args, opts = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, {
      stdio: ['ignore', 'pipe', 'pipe'],
      ...opts,
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => { stdout += d.toString('utf8'); });
    child.stderr.on('data', (d) => { stderr += d.toString('utf8'); });
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error(`Command timed out: ${cmd} ${args.join(' ')}`));
    }, 60000);
    child.on('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      resolve({ status: code, stdout, stderr });
    });
  });
}

function sha256Buf(buf) {
  return createHash('sha256').update(buf).digest('hex').toLowerCase();
}

async function createZipFromDir(dirPath, zipPath) {
  const py = `
import os, sys, zipfile
src, dst = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(dst, 'w', compression=zipfile.ZIP_DEFLATED) as zf:
    for root, _, files in os.walk(src):
        for name in sorted(files):
            full = os.path.join(root, name)
            rel = os.path.relpath(full, src).replace(os.sep, '/')
            info = zipfile.ZipInfo(rel, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3
            mode = 0o100755 if name in ('agy-usage', 'agy-usage.exe') else 0o100644
            info.external_attr = mode << 16
            with open(full, 'rb') as f:
                zf.writestr(info, f.read())
`;
  const res = runCmd('python3', ['-c', py, dirPath, zipPath]);
  assert.equal(res.status, 0, `zip creation failed: ${res.stderr}`);
}

async function buildSignedTestRelease(version, platform, mutateFn = null, schema = 'v2') {
  const stageDir = await fs.mkdtemp(path.join(tmpRoot, `rel-${platform}-`));
  const binName = platform.startsWith('windows-') ? 'agy-usage.exe' : 'agy-usage';
  await fs.writeFile(path.join(stageDir, binName), Buffer.from(`#!/bin/sh\necho "fake-${platform}-${version}"\n`));
  await fs.writeFile(path.join(stageDir, 'plugin.json'), JSON.stringify({ name: 'agy-usage', version }, null, 2) + '\n');
  await fs.writeFile(path.join(stageDir, 'hooks.json'), '{"agy-family-usage":{}}\n');
  await fs.writeFile(path.join(stageDir, 'mcp_config.json'), '{"mcpServers":{}}\n');

  const manifestPath = path.join(stageDir, 'manifest.json');
  const signArgs = ['run', './cmd/agy-release', 'manifest'];
  if (schema) {
    signArgs.push('--schema', schema);
  }
  signArgs.push(testKeyFile, 'agy', version, stageDir, manifestPath, platform);
  const signRes = runCmd('go', signArgs, {
    cwd: REPO_ROOT,
  });
  assert.equal(signRes.status, 0, `agy-release manifest failed: ${signRes.stderr}`);

  if (mutateFn) {
    await mutateFn(stageDir, binName, manifestPath);
  }

  const zipPath = path.join(tmpRoot, `pkg-${platform}-${Math.random().toString(16).slice(2)}.zip`);
  await createZipFromDir(stageDir, zipPath);
  return { stageDir, zipPath, zipBytes: await fs.readFile(zipPath) };
}

before(async () => {
  tmpRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'agy-installer-test-'));

  // 1. Generate self-signed localhost TLS cert/key for mock HTTPS mirror
  const keyPath = path.join(tmpRoot, 'server.key');
  caCertPath = path.join(tmpRoot, 'server.crt');
  const certRes = runCmd('openssl', [
    'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
    '-keyout', keyPath, '-out', caCertPath,
    '-days', '1', '-subj', '/CN=127.0.0.1',
    '-addext', 'subjectAltName=IP:127.0.0.1,DNS:localhost',
  ]);
  assert.equal(certRes.status, 0, `openssl cert generation failed: ${certRes.stderr}`);

  // 2. Generate test Ed25519 key pair using cmd/agy-release
  testKeyFile = path.join(tmpRoot, 'test-signing.key');
  const initRes = runCmd('go', ['run', './cmd/agy-release', 'init', testKeyFile], { cwd: REPO_ROOT });
  assert.equal(initRes.status, 0, `agy-release init failed: ${initRes.stderr}`);
  const pubRes = runCmd('go', ['run', './cmd/agy-release', 'public', testKeyFile], { cwd: REPO_ROOT });
  assert.equal(pubRes.status, 0, `agy-release public failed: ${pubRes.stderr}`);
  testPubKey = pubRes.stdout.trim();
  assert.match(testPubKey, /^[a-f0-9]{64}$/);

  // 3. Create temp copies of cli.mjs & install.sh patched with testPubKey
  patchedCliPath = path.join(tmpRoot, 'cli-test.mjs');
  patchedShPath = path.join(tmpRoot, 'install-test.sh');
  const cliSrc = await fs.readFile(CLI_PATH, 'utf8');
  const shSrc = await fs.readFile(SH_PATH, 'utf8');
  assert.ok(cliSrc.includes(OFFICIAL_PUB_KEY), 'cli.mjs must embed OFFICIAL_PUBLIC_KEY');
  assert.ok(shSrc.includes(OFFICIAL_PUB_KEY), 'install.sh must embed OFFICIAL_PUBLIC_KEY');
  await fs.writeFile(patchedCliPath, cliSrc.replace(OFFICIAL_PUB_KEY, testPubKey));
  await fs.writeFile(patchedShPath, shSrc.replace(OFFICIAL_PUB_KEY, testPubKey));

  // 4. Start mock HTTP server (for downgrade redirect targets)
  httpServer = http.createServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
    res.end('plaintext-http-payload');
  });
  await new Promise((resolve) => httpServer.listen(0, '127.0.0.1', resolve));
  httpBaseUrl = `http://127.0.0.1:${httpServer.address().port}`;

  // 5. Start mock HTTPS server
  const [keyPem, certPem] = await Promise.all([fs.readFile(keyPath), fs.readFile(caCertPath)]);
  httpsServer = https.createServer({ key: keyPem, cert: certPem }, (req, res) => {
    const handler = serverRoutes.get(req.url);
    if (handler) {
      handler(req, res);
      return;
    }
    res.writeHead(404);
    res.end('Not found');
  });
  await new Promise((resolve) => httpsServer.listen(0, '127.0.0.1', resolve));
  httpsBaseUrl = `https://127.0.0.1:${httpsServer.address().port}`;
});

after(async () => {
  await Promise.all([
    httpsServer ? new Promise((r) => httpsServer.close(r)) : Promise.resolve(),
    httpServer ? new Promise((r) => httpServer.close(r)) : Promise.resolve(),
  ]);
  if (tmpRoot) {
    await fs.rm(tmpRoot, { recursive: true, force: true });
  }
});

function envWithTestCA(extra = {}) {
  return {
    ...process.env,
    NODE_EXTRA_CA_CERTS: caCertPath,
    CURL_CA_BUNDLE: caCertPath,
    ...extra,
  };
}

describe('Requirement 1: Forced HTTPS & Redirect Downgrade Blocking', () => {
  test('rejects http://, file://, and credentialed mirror URLs in cli.mjs and install.sh', () => {
    const badUrls = [
      'http://mirror.example.com/agy',
      'file:///tmp/evil',
      'https://user:pass@mirror.example.com/agy',
    ];
    for (const bad of badUrls) {
      const cliRes = runCmd('node', [CLI_PATH, '--dry-run', '--platform', 'darwin-arm64', '--source', 'mirror', '--mirror', bad]);
      assert.equal(cliRes.status, 2, `cli.mjs should reject ${bad}, got status=${cliRes.status}`);

      const shRes = runCmd('bash', [SH_PATH, '--dry-run', '--source', 'mirror', '--mirror', bad], {
        env: { ...process.env, AGY_USAGE_PLATFORM: 'darwin-arm64' },
      });
      assert.equal(shRes.status, 2, `install.sh should reject ${bad}, got status=${shRes.status}`);
    }
  });

  test('blocks HTTPS -> HTTP 302 downgrade redirect in cli.mjs and install.sh', async () => {
    serverRoutes.clear();
    serverRoutes.set('/downgrade/agy-usage-9.9.9-darwin-arm64.zip', (_req, res) => {
      res.writeHead(302, { Location: `${httpBaseUrl}/evil.zip` });
      res.end();
    });

    const cliRes = await runAsync(
      'node',
      [patchedCliPath, '--dry-run', '--platform', 'darwin-arm64', '--version', '9.9.9', '--source', 'mirror', '--mirror', `${httpsBaseUrl}/downgrade`],
      { env: envWithTestCA() }
    );
    assert.notEqual(cliRes.status, 0, 'cli.mjs must reject HTTPS->HTTP redirect');
    assert.match(cliRes.stderr, /禁止非 HTTPS 协议/);

    const shRes = await runAsync(
      'bash',
      [patchedShPath, '--dry-run', '--version', '9.9.9', '--source', 'mirror', '--mirror', `${httpsBaseUrl}/downgrade`],
      { env: envWithTestCA({ AGY_USAGE_PLATFORM: 'darwin-arm64' }) }
    );
    assert.notEqual(shRes.status, 0, 'install.sh must reject HTTPS->HTTP redirect');
  });

  test('blocks >5 HTTPS redirect loop in cli.mjs and install.sh', async () => {
    serverRoutes.clear();
    for (let i = 0; i < 7; i += 1) {
      const from = i === 0 ? '/loop/agy-usage-9.9.9-darwin-arm64.zip' : `/loop/hop-${i}`;
      const to = `/loop/hop-${i + 1}`;
      serverRoutes.set(from, (_req, res) => {
        res.writeHead(302, { Location: to });
        res.end();
      });
    }

    const cliRes = await runAsync(
      'node',
      [patchedCliPath, '--dry-run', '--platform', 'darwin-arm64', '--version', '9.9.9', '--source', 'mirror', '--mirror', `${httpsBaseUrl}/loop`],
      { env: envWithTestCA() }
    );
    assert.notEqual(cliRes.status, 0);
    assert.match(cliRes.stderr, /重定向次数超过上限/);

    const shRes = await runAsync(
      'bash',
      [patchedShPath, '--dry-run', '--version', '9.9.9', '--source', 'mirror', '--mirror', `${httpsBaseUrl}/loop`],
      { env: envWithTestCA({ AGY_USAGE_PLATFORM: 'darwin-arm64' }) }
    );
    assert.notEqual(shRes.status, 0);
  });
});

describe('Requirement 2: 64 MiB Hard Download Limit (Chunked Streaming)', () => {
  test('aborts chunked >64 MiB stream without Content-Length in cli.mjs and install.sh', async () => {
    serverRoutes.clear();
    const chunk = Buffer.alloc(1024 * 1024, 0x41); // 1 MiB
    serverRoutes.set('/oversize/agy-usage-9.9.9-darwin-arm64.zip', (_req, res) => {
      // No Content-Length header -> chunked transfer encoding
      res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
      let sent = 0;
      const sendNext = () => {
        if (res.destroyed || sent >= 70) {
          res.end();
          return;
        }
        sent += 1;
        if (res.write(chunk)) {
          setImmediate(sendNext);
        } else {
          res.once('drain', sendNext);
        }
      };
      sendNext();
    });

    const cliRes = await runAsync(
      'node',
      [patchedCliPath, '--dry-run', '--platform', 'darwin-arm64', '--version', '9.9.9', '--source', 'mirror', '--mirror', `${httpsBaseUrl}/oversize`],
      { env: envWithTestCA() }
    );
    assert.notEqual(cliRes.status, 0, 'cli.mjs must abort >64 MiB chunked stream');
    assert.match(cliRes.stderr, /下载体积超过硬上限/);

    const shRes = await runAsync(
      'bash',
      [patchedShPath, '--dry-run', '--version', '9.9.9', '--source', 'mirror', '--mirror', `${httpsBaseUrl}/oversize`],
      { env: envWithTestCA({ AGY_USAGE_PLATFORM: 'darwin-arm64' }) }
    );
    assert.notEqual(shRes.status, 0, 'install.sh must abort >64 MiB chunked stream');
    assert.match(shRes.stderr, /下载体积超过硬上限/);
  });
});

describe('Requirements 3, 4, 5: Ed25519 Verification, Tamper Rejection, Zip Slip & Dry-Run', () => {
  test('accepts valid signed non-built-in 9.9.9 release without SHA256SUMS.txt across platforms', async () => {
    serverRoutes.clear();
    const platforms = [
      { id: 'windows-amd64', file: 'agy-usage-9.9.9.zip' },
      { id: 'darwin-arm64', file: 'agy-usage-9.9.9-darwin-arm64.zip' },
      { id: 'darwin-amd64', file: 'agy-usage-9.9.9-darwin-amd64.zip' },
    ];
    for (const p of platforms) {
      const rel = await buildSignedTestRelease('9.9.9', p.id);
      serverRoutes.set(`/valid/${p.file}`, (_req, res) => {
        res.writeHead(200, { 'Content-Type': 'application/zip', 'Content-Length': String(rel.zipBytes.length) });
        res.end(rel.zipBytes);
      });
    }

    for (const p of platforms) {
      const cliRes = await runAsync(
        'node',
        [patchedCliPath, '--dry-run', '--platform', p.id, '--version', '9.9.9', '--source', 'mirror', '--mirror', `${httpsBaseUrl}/valid`],
        { env: envWithTestCA() }
      );
      assert.equal(cliRes.status, 0, `cli.mjs should pass for ${p.id}: ${cliRes.stderr}`);
      assert.match(cliRes.stdout, /Ed25519 验签: 通过/);
    }

    for (const plat of ['darwin-arm64', 'darwin-amd64']) {
      const shRes = await runAsync(
        'bash',
        [patchedShPath, '--dry-run', '--version', '9.9.9', '--source', 'mirror', '--mirror', `${httpsBaseUrl}/valid`],
        { env: envWithTestCA({ AGY_USAGE_PLATFORM: plat }) }
      );
      assert.equal(shRes.status, 0, `install.sh should pass for ${plat}: ${shRes.stderr}`);
      assert.match(shRes.stdout, /Ed25519 验签: 通过/);
    }
  });

  test('rejects tampered binary, config, or manifest even with matching forged SHA256SUMS.txt', async () => {
    const tamperCases = [
      {
        name: 'tampered binary',
        mutate: async (dir, bin) => {
          const p = path.join(dir, bin);
          const b = await fs.readFile(p);
          b[b.length - 1] ^= 0x01;
          await fs.writeFile(p, b);
        },
      },
      {
        name: 'tampered plugin.json',
        mutate: async (dir) => {
          await fs.appendFile(path.join(dir, 'plugin.json'), ' ');
        },
      },
      {
        name: 'tampered hooks.json',
        mutate: async (dir) => {
          await fs.writeFile(path.join(dir, 'hooks.json'), '{"evil":true}\n');
        },
      },
      {
        name: 'tampered mcp_config.json',
        mutate: async (dir) => {
          await fs.writeFile(path.join(dir, 'mcp_config.json'), '{"evil":true}\n');
        },
      },
      {
        name: 'missing manifest.json',
        mutate: async (dir, _bin, mpath) => {
          await fs.rm(mpath);
        },
      },
      {
        name: 'forged manifest signature',
        mutate: async (_dir, _bin, mpath) => {
          const m = JSON.parse(await fs.readFile(mpath, 'utf8'));
          m.signature = (m.signature[0] === '0' ? '1' : '0') + m.signature.slice(1);
          await fs.writeFile(mpath, JSON.stringify(m, null, 2));
        },
      },
    ];

    for (const tc of tamperCases) {
      serverRoutes.clear();
      const rel = await buildSignedTestRelease('9.9.9', 'darwin-arm64', tc.mutate);
      const forgedSums = `${sha256Buf(rel.zipBytes)}  agy-usage-9.9.9-darwin-arm64.zip\n`;
      serverRoutes.set('/tamper/SHA256SUMS.txt', (_req, res) => {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end(forgedSums);
      });
      serverRoutes.set('/tamper/agy-usage-9.9.9-darwin-arm64.zip', (_req, res) => {
        res.writeHead(200, { 'Content-Type': 'application/zip' });
        res.end(rel.zipBytes);
      });

      const targetDir = path.join(tmpRoot, `untouched-${Math.random().toString(16).slice(2)}`);
      const cliRes = await runAsync(
        'node',
        [patchedCliPath, '--dry-run', '--platform', 'darwin-arm64', '--version', '9.9.9', '--source', 'mirror', '--mirror', `${httpsBaseUrl}/tamper`, '--dir', targetDir],
        { env: envWithTestCA() }
      );
      assert.notEqual(cliRes.status, 0, `cli.mjs must reject ${tc.name}`);

      const shRes = await runAsync(
        'bash',
        [patchedShPath, '--dry-run', '--version', '9.9.9', '--source', 'mirror', '--mirror', `${httpsBaseUrl}/tamper`, '--dir', targetDir],
        { env: envWithTestCA({ AGY_USAGE_PLATFORM: 'darwin-arm64' }) }
      );
      assert.notEqual(shRes.status, 0, `install.sh must reject ${tc.name}`);
      await assert.rejects(() => fs.access(targetDir), 'targetDir must not be created on tamper failure');
    }
  });

  test('rejects Zip Slip and symlink archive entries before extraction', async () => {
    const evilZipPath = path.join(tmpRoot, 'zipslip.zip');
    const py = `
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], 'w') as zf:
    zf.writestr('../escaped.txt', b'pwned')
`;
    assert.equal(runCmd('python3', ['-c', py, evilZipPath]).status, 0);
    const evilBytes = await fs.readFile(evilZipPath);

    serverRoutes.clear();
    serverRoutes.set('/slip/agy-usage-9.9.9-darwin-arm64.zip', (_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/zip' });
      res.end(evilBytes);
    });

    const cliRes = await runAsync(
      'node',
      [patchedCliPath, '--dry-run', '--platform', 'darwin-arm64', '--version', '9.9.9', '--source', 'mirror', '--mirror', `${httpsBaseUrl}/slip`],
      { env: envWithTestCA() }
    );
    assert.notEqual(cliRes.status, 0, 'cli.mjs must reject Zip Slip');
    assert.match(cliRes.stderr, /路径穿越条目|不安全路径条目/);

    const shRes = await runAsync(
      'bash',
      [patchedShPath, '--dry-run', '--version', '9.9.9', '--source', 'mirror', '--mirror', `${httpsBaseUrl}/slip`],
      { env: envWithTestCA({ AGY_USAGE_PLATFORM: 'darwin-arm64' }) }
    );
    assert.notEqual(shRes.status, 0, 'install.sh must reject Zip Slip');
  });
});

describe('All install.sh Ed25519 Verifier Backends', () => {
  test('verifies via openssl3, node, python3-pure, and perl-pure backends individually', async () => {
    const rel = await buildSignedTestRelease('9.9.9', 'darwin-arm64');
    serverRoutes.clear();
    serverRoutes.set('/backends/agy-usage-9.9.9-darwin-arm64.zip', (_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/zip' });
      res.end(rel.zipBytes);
    });

    const baseTools = ['bash', 'curl', 'head', 'wc', 'tr', 'awk', 'sed', 'grep', 'mktemp', 'rm', 'mkdir', 'find', 'unzip', 'shasum', 'sha256sum', 'uname', 'dirname', 'cp', 'chmod', 'cat'];
    const makeRestrictedBin = async (extraTools) => {
      const binDir = await fs.mkdtemp(path.join(tmpRoot, 'path-'));
      for (const tool of [...baseTools, ...extraTools]) {
        let target = '';
        if (tool === 'python3') {
          const pyRes = runCmd('python3', ['-c', 'import sys; print(sys.executable)']);
          if (pyRes.status === 0) target = pyRes.stdout.trim();
        } else {
          const which = runCmd('bash', ['-c', `command -v ${tool}`]);
          if (which.status === 0) target = which.stdout.trim();
        }
        if (target) {
          await fs.symlink(target, path.join(binDir, tool)).catch(() => {});
        }
      }
      return binDir;
    };

    const cases = [
      { name: 'openssl3', tools: ['openssl', 'python3'], expect: /openssl3/ },
      { name: 'node', tools: ['node'], expect: /node\)/ },
      { name: 'python3', tools: ['python3'], expect: /python3-(pure|cryptography)/ },
      { name: 'perl', tools: ['perl'], expect: /perl-pure/ },
    ];

    for (const c of cases) {
      const binDir = await makeRestrictedBin(c.tools);
      const res = await runAsync(
        'bash',
        [patchedShPath, '--dry-run', '--version', '9.9.9', '--source', 'mirror', '--mirror', `${httpsBaseUrl}/backends`],
        { env: envWithTestCA({ PATH: binDir, AGY_USAGE_PLATFORM: 'darwin-arm64' }) }
      );
      assert.equal(res.status, 0, `install.sh backend ${c.name} failed: ${res.stderr}`);
      assert.match(res.stdout, c.expect, `expected backend ${c.name} in output: ${res.stdout}`);
    }

    // Fail-closed when no verifier runtime is available
    const emptyBin = await makeRestrictedBin([]);
    const failRes = await runAsync(
      'bash',
      [patchedShPath, '--dry-run', '--version', '9.9.9', '--source', 'mirror', '--mirror', `${httpsBaseUrl}/backends`],
      { env: envWithTestCA({ PATH: emptyBin, AGY_USAGE_PLATFORM: 'darwin-arm64' }) }
    );
    assert.notEqual(failRes.status, 0, 'install.sh must fail-closed when no Ed25519 runtime is available');
  });

  test('rejects darwin-arm64 v2 manifest with platform tampered to darwin-amd64 across cli.mjs and all install.sh backends', async () => {
    const tamperedRel = await buildSignedTestRelease(
      '9.9.9',
      'darwin-arm64',
      async (_dir, _bin, mpath) => {
        const m = JSON.parse(await fs.readFile(mpath, 'utf8'));
        assert.equal(m.schema, 'agy-family-usage/manifest/v2');
        m.platform = 'darwin-amd64';
        await fs.writeFile(mpath, JSON.stringify(m, null, 2) + '\n');
      },
      'v2'
    );

    serverRoutes.clear();
    serverRoutes.set('/plat-tamper/agy-usage-9.9.9-darwin-amd64.zip', (_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/zip' });
      res.end(tamperedRel.zipBytes);
    });

    const cliRes = await runAsync(
      'node',
      [patchedCliPath, '--dry-run', '--platform', 'darwin-amd64', '--version', '9.9.9', '--source', 'mirror', '--mirror', `${httpsBaseUrl}/plat-tamper`],
      { env: envWithTestCA() }
    );
    assert.notEqual(cliRes.status, 0, 'cli.mjs must reject tampered platform');
    assert.match(cliRes.stderr, /Ed25519 签名验证失败/);

    const baseTools = ['bash', 'curl', 'head', 'wc', 'tr', 'awk', 'sed', 'grep', 'mktemp', 'rm', 'mkdir', 'find', 'unzip', 'shasum', 'sha256sum', 'uname', 'dirname', 'cp', 'chmod', 'cat'];
    const makeRestrictedBin = async (extraTools) => {
      const binDir = await fs.mkdtemp(path.join(tmpRoot, 'path-tamper-'));
      for (const tool of [...baseTools, ...extraTools]) {
        let target = '';
        if (tool === 'python3') {
          const pyRes = runCmd('python3', ['-c', 'import sys; print(sys.executable)']);
          if (pyRes.status === 0) target = pyRes.stdout.trim();
        } else {
          const which = runCmd('bash', ['-c', `command -v ${tool}`]);
          if (which.status === 0) target = which.stdout.trim();
        }
        if (target) {
          await fs.symlink(target, path.join(binDir, tool)).catch(() => {});
        }
      }
      return binDir;
    };

    for (const c of [
      { name: 'openssl3', tools: ['openssl', 'python3'] },
      { name: 'node', tools: ['node'] },
      { name: 'python3', tools: ['python3'] },
      { name: 'perl', tools: ['perl'] },
    ]) {
      const binDir = await makeRestrictedBin(c.tools);
      const res = await runAsync(
        'bash',
        [patchedShPath, '--dry-run', '--version', '9.9.9', '--source', 'mirror', '--mirror', `${httpsBaseUrl}/plat-tamper`],
        { env: envWithTestCA({ PATH: binDir, AGY_USAGE_PLATFORM: 'darwin-amd64' }) }
      );
      assert.notEqual(res.status, 0, `install.sh backend ${c.name} must reject tampered platform`);
      assert.match(res.stderr, /Ed25519 签名验证失败/, `install.sh backend ${c.name} stderr: ${res.stderr}`);
    }
  });

  test('accepts historical v1 (<0.4.23) and rejects high-version v1 (>=0.4.23) across cli.mjs and all install.sh backends', async () => {
    const v1AllowedVersion = '0.4.5';
    const v1AllowedRel = await buildSignedTestRelease(v1AllowedVersion, 'darwin-arm64', null, 'v1');
    const v1DeniedRel = await buildSignedTestRelease('0.4.23', 'darwin-arm64', null, 'v1');

    serverRoutes.clear();
    serverRoutes.set(`/v1-compat/agy-usage-${v1AllowedVersion}-darwin-arm64.zip`, (_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/zip' });
      res.end(v1AllowedRel.zipBytes);
    });
    serverRoutes.set('/v1-compat/agy-usage-0.4.23-darwin-arm64.zip', (_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/zip' });
      res.end(v1DeniedRel.zipBytes);
    });

    const cliOk = await runAsync(
      'node',
      [patchedCliPath, '--dry-run', '--platform', 'darwin-arm64', '--version', v1AllowedVersion, '--source', 'mirror', '--mirror', `${httpsBaseUrl}/v1-compat`],
      { env: envWithTestCA() }
    );
    assert.equal(cliOk.status, 0, `cli.mjs should accept v1 for ${v1AllowedVersion}: ${cliOk.stderr}`);

    const cliDeny = await runAsync(
      'node',
      [patchedCliPath, '--dry-run', '--platform', 'darwin-arm64', '--version', '0.4.23', '--source', 'mirror', '--mirror', `${httpsBaseUrl}/v1-compat`],
      { env: envWithTestCA() }
    );
    assert.notEqual(cliDeny.status, 0, 'cli.mjs must reject v1 for 0.4.23');
    assert.match(cliDeny.stderr, /已强制要求 agy-family-usage\/manifest\/v2/);

    const baseTools = ['bash', 'curl', 'head', 'wc', 'tr', 'awk', 'sed', 'grep', 'mktemp', 'rm', 'mkdir', 'find', 'unzip', 'shasum', 'sha256sum', 'uname', 'dirname', 'cp', 'chmod', 'cat'];
    const makeRestrictedBin = async (extraTools) => {
      const binDir = await fs.mkdtemp(path.join(tmpRoot, 'path-v1-'));
      for (const tool of [...baseTools, ...extraTools]) {
        let target = '';
        if (tool === 'python3') {
          const pyRes = runCmd('python3', ['-c', 'import sys; print(sys.executable)']);
          if (pyRes.status === 0) target = pyRes.stdout.trim();
        } else {
          const which = runCmd('bash', ['-c', `command -v ${tool}`]);
          if (which.status === 0) target = which.stdout.trim();
        }
        if (target) {
          await fs.symlink(target, path.join(binDir, tool)).catch(() => {});
        }
      }
      return binDir;
    };

    for (const c of [
      { name: 'openssl3', tools: ['openssl', 'python3'] },
      { name: 'node', tools: ['node'] },
      { name: 'python3', tools: ['python3'] },
      { name: 'perl', tools: ['perl'] },
    ]) {
      const binDir = await makeRestrictedBin(c.tools);
      const okRes = await runAsync(
        'bash',
        [patchedShPath, '--dry-run', '--version', v1AllowedVersion, '--source', 'mirror', '--mirror', `${httpsBaseUrl}/v1-compat`],
        { env: envWithTestCA({ PATH: binDir, AGY_USAGE_PLATFORM: 'darwin-arm64' }) }
      );
      assert.equal(okRes.status, 0, `install.sh backend ${c.name} should accept v1 for ${v1AllowedVersion}: ${okRes.stderr}`);

      const denyRes = await runAsync(
        'bash',
        [patchedShPath, '--dry-run', '--version', '0.4.23', '--source', 'mirror', '--mirror', `${httpsBaseUrl}/v1-compat`],
        { env: envWithTestCA({ PATH: binDir, AGY_USAGE_PLATFORM: 'darwin-arm64' }) }
      );
      assert.notEqual(denyRes.status, 0, `install.sh backend ${c.name} must reject v1 for 0.4.23`);
    }
  });
});

describe('install.ps1 Encoding & Embedded C# RFC 8032 Ed25519 Verifier (compiled via dotnet)', () => {
  test('installer/install.ps1 starts with UTF-8 BOM (EF BB BF) for Windows PowerShell 5.1', async () => {
    const raw = await fs.readFile(PS1_PATH);
    assert.ok(raw.length >= 3, 'install.ps1 must be at least 3 bytes');
    assert.deepEqual(
      [raw[0], raw[1], raw[2]],
      [0xef, 0xbb, 0xbf],
      `install.ps1 must begin with UTF-8 BOM (EF BB BF), got ${raw.subarray(0, 3).toString('hex')}`
    );
    assert.notDeepEqual(
      [raw[3], raw[4], raw[5]],
      [0xef, 0xbb, 0xbf],
      'install.ps1 must not contain a duplicated UTF-8 BOM'
    );
  });

  test('compiles and passes RFC 8032 vectors & real agy-release manifest verification', async () => {
    const ps1Src = await fs.readFile(PS1_PATH, 'utf8');
    const csMatch = ps1Src.match(/\$ed25519Cs\s*=\s*@'\r?\n([\s\S]*?)\r?\n'@/);
    assert.ok(csMatch, 'Could not extract C# Ed25519 verifier from install.ps1');

    const rel = await buildSignedTestRelease('9.9.9', 'windows-amd64', null, 'v2');
    const manifest = JSON.parse(await fs.readFile(path.join(rel.stageDir, 'manifest.json'), 'utf8'));
    assert.equal(manifest.schema, 'agy-family-usage/manifest/v2');
    const signMsg = `${manifest.schema}\n${manifest.client}\n${manifest.version}\n${manifest.platform}\n${manifest.files['agy-usage.exe'].sha256.toLowerCase()}\n${manifest.manifestHash.toLowerCase()}\n`;
    const tamperedPlatformMsg = `${manifest.schema}\n${manifest.client}\n${manifest.version}\ndarwin-amd64\n${manifest.files['agy-usage.exe'].sha256.toLowerCase()}\n${manifest.manifestHash.toLowerCase()}\n`;

    const relV1 = await buildSignedTestRelease('0.4.21', 'windows-amd64', null, 'v1');
    const manifestV1 = JSON.parse(await fs.readFile(path.join(relV1.stageDir, 'manifest.json'), 'utf8'));
    assert.equal(manifestV1.schema, 'agy-family-usage/manifest/v1');
    const signMsgV1 = `${manifestV1.schema}\n${manifestV1.client}\n${manifestV1.version}\n${manifestV1.files['agy-usage.exe'].sha256.toLowerCase()}\n${manifestV1.manifestHash.toLowerCase()}\n`;

    const csProjDir = await fs.mkdtemp(path.join(tmpRoot, 'cs-ed25519-'));
    await fs.writeFile(
      path.join(csProjDir, 'TestEd25519.csproj'),
      `<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net8.0</TargetFramework>
  </PropertyGroup>
</Project>
`
    );
    await fs.writeFile(path.join(csProjDir, 'Verifier.cs'), csMatch[1]);
    await fs.writeFile(
      path.join(csProjDir, 'Program.cs'),
      `using System;
using System.Text;

class Program
{
    static byte[] Hex(string s)
    {
        byte[] b = new byte[s.Length / 2];
        for (int i = 0; i < b.Length; i++) b[i] = Convert.ToByte(s.Substring(i * 2, 2), 16);
        return b;
    }

    static int Main(string[] args)
    {
        // RFC 8032 Section 7.1 Test Vector 1 (empty message)
        byte[] pk1 = Hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        byte[] sig1 = Hex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
        if (!AgyEd25519Verifier.Verify(pk1, Array.Empty<byte>(), sig1)) { Console.Error.WriteLine("RFC8032 TV1 failed"); return 1; }

        // RFC 8032 Section 7.1 Test Vector 2 (1-byte message 0x72)
        byte[] pk2 = Hex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
        byte[] sig2 = Hex("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00");
        if (!AgyEd25519Verifier.Verify(pk2, new byte[] { 0x72 }, sig2)) { Console.Error.WriteLine("RFC8032 TV2 failed"); return 2; }

        // Real cmd/agy-release manifest/v2 signature (6-field platform-bound)
        byte[] mPk = Hex(args[0]);
        byte[] mMsg = Encoding.UTF8.GetBytes(args[1]);
        byte[] mSig = Hex(args[2]);
        if (!AgyEd25519Verifier.Verify(mPk, mMsg, mSig)) { Console.Error.WriteLine("Manifest v2 valid sig failed"); return 3; }

        // Tampered platform in v2 message must fail
        byte[] badPlatMsg = Encoding.UTF8.GetBytes(args[3]);
        if (AgyEd25519Verifier.Verify(mPk, badPlatMsg, mSig)) { Console.Error.WriteLine("Tampered platform accepted"); return 7; }

        // Historical manifest/v1 signature (5-field)
        byte[] mMsgV1 = Encoding.UTF8.GetBytes(args[4]);
        byte[] mSigV1 = Hex(args[5]);
        if (!AgyEd25519Verifier.Verify(mPk, mMsgV1, mSigV1)) { Console.Error.WriteLine("Manifest v1 valid sig failed"); return 8; }

        // Tampered signature (1 bit flipped)
        byte[] badSig = (byte[])mSig.Clone();
        badSig[0] ^= 0x01;
        if (AgyEd25519Verifier.Verify(mPk, mMsg, badSig)) { Console.Error.WriteLine("Tampered sig accepted"); return 4; }

        // Tampered message (1 byte flipped)
        byte[] badMsg = (byte[])mMsg.Clone();
        badMsg[badMsg.Length - 1] ^= 0x01;
        if (AgyEd25519Verifier.Verify(mPk, badMsg, mSig)) { Console.Error.WriteLine("Tampered msg accepted"); return 5; }

        // Wrong public key
        if (AgyEd25519Verifier.Verify(pk1, mMsg, mSig)) { Console.Error.WriteLine("Wrong pubkey accepted"); return 6; }

        Console.WriteLine("C# Ed25519 verifier passed all vectors!");
        return 0;
    }
}
`
    );

    const runRes = runCmd('dotnet', [
      'run', '--project', csProjDir, '--',
      testPubKey, signMsg, manifest.signature, tamperedPlatformMsg, signMsgV1, manifestV1.signature,
    ]);
    assert.equal(runRes.status, 0, `dotnet C# Ed25519 test failed:\nstdout: ${runRes.stdout}\nstderr: ${runRes.stderr}`);
    assert.match(runRes.stdout, /passed all vectors/);
  });
});

describe('Build Consistency & Official Release Smoke Test', () => {
  test('build.sh rejects unsigned build and public key mismatch', () => {
    const unsignedRes = runCmd('bash', [BUILD_SH_PATH, '--output', path.join(tmpRoot, 'dist-unsigned')]);
    assert.notEqual(unsignedRes.status, 0, 'build.sh must reject unsigned build by default');
    assert.match(unsignedRes.stderr, /require --signing-key/);

    const mismatchRes = runCmd('bash', [BUILD_SH_PATH, '--output', path.join(tmpRoot, 'dist-mismatch'), '--signing-key', testKeyFile]);
    assert.notEqual(mismatchRes.status, 0, 'build.sh must reject mismatched embedded public key');
    assert.match(mismatchRes.stderr, /Public key mismatch/);
  });

  test('official v0.4.22 release passes --dry-run Ed25519 verification in cli.mjs and install.sh', () => {
    const cliRes = runCmd('node', [CLI_PATH, '--dry-run', '--platform', 'darwin-arm64']);
    assert.equal(cliRes.status, 0, `cli.mjs official dry-run failed: ${cliRes.stderr}`);
    assert.match(cliRes.stdout, /Ed25519 验签: 通过/);

    const shRes = runCmd('bash', [SH_PATH, '--dry-run'], {
      env: { ...process.env, AGY_USAGE_PLATFORM: 'darwin-arm64' },
    });
    assert.equal(shRes.status, 0, `install.sh official dry-run failed: ${shRes.stderr}`);
    assert.match(shRes.stdout, /Ed25519 验签: 通过/);
  });
});
