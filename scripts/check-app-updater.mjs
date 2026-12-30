import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtemp, mkdir, readFile, rm, writeFile, access } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createUpdateChecker } from './app-updates.mjs';
import {
  consumeUpdateResumeToken,
  createAppUpdater,
  downloadFileWithResume,
} from './app-updater.mjs';
import {
  generateUpdateKeyPair,
  sha256Buffer,
  signManifest,
  verifyManifestSignature,
} from './update-crypto.mjs';
import {
  createTarGz,
  extractTarGzSafe,
  sanitizeArchiveEntryPath,
} from './update-archive.mjs';
import { computeNativeFingerprint } from './native-fingerprint.mjs';
import { fileURLToPath } from 'node:url';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const repository = 'community/EnvGuardCC';
const fpSame = '0123456789abcdef0123456789abcdef';
const fpDifferent = 'fedcba9876543210fedcba9876543210';

function makeManifest({ tag = 'v0.4.0', version = '0.4.0', fp = fpSame, coreSha = 'a'.repeat(64), coreSize = 2400000 } = {}) {
  const url = (name) => `https://github.com/${repository}/releases/download/${encodeURIComponent(tag)}/${encodeURIComponent(name)}`;
  return {
    schemaVersion: 1,
    version,
    tag,
    repository,
    publishedAt: '2026-12-24T00:00:00.000Z',
    notes: 'Test release',
    platforms: {
      'win32-x64': {
        hostAbi: 1,
        nativeFingerprint: fp,
        core: { file: `EnvGuardCC-core-${version}-Windows-x64.tar.gz`, size: coreSize, sha256: coreSha, url: url(`EnvGuardCC-core-${version}-Windows-x64.tar.gz`) },
        installer: { file: `EnvGuardCC-Setup-${version}.exe`, size: 28000000, sha256: 'b'.repeat(64), url: url(`EnvGuardCC-Setup-${version}.exe`) },
        portable: { file: 'EnvGuardCC-Windows-x64.zip', size: 44000000, sha256: 'c'.repeat(64), url: url('EnvGuardCC-Windows-x64.zip') },
      },
      'darwin-arm64': {
        hostAbi: 1,
        nativeFingerprint: fp,
        core: { file: `EnvGuardCC-core-${version}-macOS-arm64.tar.gz`, size: coreSize, sha256: coreSha, url: url(`EnvGuardCC-core-${version}-macOS-arm64.tar.gz`) },
        installer: { file: `EnvGuardCC-${version}-arm64.dmg`, size: 30000000, sha256: 'd'.repeat(64), url: url(`EnvGuardCC-${version}-arm64.dmg`) },
        portable: { file: 'EnvGuardCC-macOS-arm64.zip', size: 41000000, sha256: 'e'.repeat(64), url: url('EnvGuardCC-macOS-arm64.zip') },
      },
    },
  };
}

function makeRelease(manifest, signature, extra = {}) {
  const tag = manifest.tag;
  const asset = (name, size = 1024) => ({
    name,
    state: 'uploaded',
    size,
    browser_download_url: `https://github.com/${repository}/releases/download/${encodeURIComponent(tag)}/${encodeURIComponent(name)}`,
  });
  return {
    tag_name: tag,
    draft: false,
    prerelease: false,
    body: manifest.notes,
    assets: [
      asset(`EnvGuardCC-Setup-${manifest.version}.exe`, 28000000),
      asset('EnvGuardCC-Windows-x64.zip', 44000000),
      asset(`EnvGuardCC-core-${manifest.version}-Windows-x64.tar.gz`, 2400000),
      asset(`EnvGuardCC-${manifest.version}-arm64.dmg`, 30000000),
      asset('EnvGuardCC-macOS-arm64.zip', 41000000),
      asset(`EnvGuardCC-core-${manifest.version}-macOS-arm64.tar.gz`, 2400000),
      asset('update-manifest.json', 2048),
      ...(signature ? [asset('update-manifest.json.sig', 128)] : []),
    ],
    ...extra,
  };
}

test('Ed25519 签名验证通过且能检测任意字段篡改', () => {
  const { publicKey, privateKey } = generateUpdateKeyPair();
  const manifest = makeManifest();
  const sig = signManifest(manifest, privateKey);
  assert.equal(verifyManifestSignature(manifest, sig, publicKey), true);

  const tampered = structuredClone(manifest);
  tampered.platforms['win32-x64'].core.sha256 = 'f'.repeat(64);
  assert.equal(verifyManifestSignature(tampered, sig, publicKey), false);
  assert.equal(verifyManifestSignature(manifest, 'invalid-signature', publicKey), false);
});

test('双层更新路由：指纹一致走 L1 核心热更，不一致按安装形态自动切换 L2，并强制校签', async () => {
  const { publicKey, privateKey } = generateUpdateKeyPair();
  const manifest = makeManifest({ fp: fpSame });
  const sig = signManifest(manifest, privateKey);
  const rel = makeRelease(manifest, sig, {
    mirror_downloads: {
      [`EnvGuardCC-core-${manifest.version}-Windows-x64.tar.gz`]: 'https://mirror.example.org/core.tar.gz',
    },
  });

  const baseOpts = {
    currentVersion: '0.3.9',
    repository,
    endpoint: null,
    publicKey,
    loadRelease: async () => rel,
    loadAssetJson: async () => manifest,
    loadAssetText: async () => sig,
  };

  // Same fingerprint -> L1 core update for both Windows NSIS and Windows portable and macOS.
  for (const [platform, arch, installMode] of [
    ['win32', 'x64', 'windows-nsis'],
    ['win32', 'x64', 'windows-portable'],
    ['darwin', 'arm64', 'macos-app'],
  ]) {
    const res = await createUpdateChecker({ ...baseOpts, platform, arch, installMode, nativeFingerprint: fpSame }).check();
    assert.equal(res.status, 'available');
    assert.equal(res.strategy, 'core');
    assert.equal(res.canAutoUpdate, true);
    assert.equal(res.signatureVerified, true);
    assert.ok(res.packageSize < res.fullPackageSize);
    if (platform === 'win32') {
      assert.equal(res.candidateUrls[0], 'https://mirror.example.org/core.tar.gz');
      assert.match(res.candidateUrls[1], /^https:\/\/github\.com\//);
    }
  }

  // Different fingerprint -> L2 full package matched to installMode.
  const nsisRes = await createUpdateChecker({ ...baseOpts, platform: 'win32', arch: 'x64', installMode: 'windows-nsis', nativeFingerprint: fpDifferent }).check();
  assert.equal(nsisRes.strategy, 'nsis');
  assert.equal(nsisRes.assetName, 'EnvGuardCC-Setup-0.4.0.exe');
  assert.equal(nsisRes.canAutoUpdate, true);

  const portableRes = await createUpdateChecker({ ...baseOpts, platform: 'win32', arch: 'x64', installMode: 'windows-portable', nativeFingerprint: fpDifferent }).check();
  assert.equal(portableRes.strategy, 'portable');
  assert.equal(portableRes.assetName, 'EnvGuardCC-Windows-x64.zip');
  assert.equal(portableRes.canAutoUpdate, true);

  const macRes = await createUpdateChecker({ ...baseOpts, platform: 'darwin', arch: 'arm64', installMode: 'macos-app', nativeFingerprint: fpDifferent }).check();
  assert.equal(macRes.strategy, 'macos-app');
  assert.equal(macRes.assetName, 'EnvGuardCC-macOS-arm64.zip');
  assert.equal(macRes.canAutoUpdate, true);

  // Tampered signature must disable auto update when public key is configured.
  const badSigRes = await createUpdateChecker({
    ...baseOpts,
    platform: 'win32',
    arch: 'x64',
    installMode: 'windows-portable',
    nativeFingerprint: fpSame,
    loadAssetText: async () => Buffer.alloc(64, 7).toString('base64'),
  }).check();
  assert.equal(badSigRes.signatureVerified, false);
  assert.equal(badSigRes.canAutoUpdate, false);
  assert.match(badSigRes.signatureWarning, /签名/);
});

test('TAR.GZ 打包与安全解压支持长路径并拦截路径穿越', async t => {
  for (const bad of ['../escape.txt', 'a/../../escape.txt', '/etc/passwd', 'C:\\Windows\\win.ini', 'foo\0bar']) {
    assert.throws(() => sanitizeArchiveEntryPath(bad), /路径/);
  }
  const work = await mkdtemp(path.join(tmpdir(), 'envguardcc-tar-'));
  t.after(() => rm(work, { recursive: true, force: true }));
  const src = path.join(work, 'src');
  const longDir = path.join(src, 'out', '_next', 'static', 'chunks', 'a'.repeat(60), 'b'.repeat(60));
  await mkdir(longDir, { recursive: true });
  await writeFile(path.join(longDir, 'deep-chunk.js'), 'console.log("ok");');
  await writeFile(path.join(src, 'package.json'), JSON.stringify({ version: '0.4.0' }));

  const archive = path.join(work, 'core.tar.gz');
  const packed = await createTarGz(src, archive);
  assert.equal(packed.fileCount, 2);
  assert.match(packed.sha256, /^[a-f0-9]{64}$/);

  const extracted = path.join(work, 'out');
  const unpacked = await extractTarGzSafe(archive, extracted);
  assert.equal(unpacked.fileCount, 2);
  assert.equal(await readFile(path.join(extracted, 'out/_next/static/chunks', 'a'.repeat(60), 'b'.repeat(60), 'deep-chunk.js'), 'utf8'), 'console.log("ok");');
});

test('宿主原生指纹稳定可复现', async () => {
  const fp1 = await computeNativeFingerprint({ root: repoRoot, platform: 'win32', arch: 'x64' });
  const fp2 = await computeNativeFingerprint({ root: repoRoot, platform: 'win32', arch: 'x64' });
  assert.match(fp1, /^[a-f0-9]{32}$/);
  assert.equal(fp1, fp2);
});

test('下载器支持故障转移、Range 断点续传与 SHA-256 严格校验', async t => {
  const work = await mkdtemp(path.join(tmpdir(), 'envguardcc-dl-'));
  t.after(() => rm(work, { recursive: true, force: true }));
  const payload = Buffer.from('EnvGuardCC-update-payload-'.repeat(400), 'utf8');
  const expectedSha = sha256Buffer(payload);
  let rangeSeen = false;

  const server = http.createServer((req, res) => {
    if (req.url === '/broken') {
      res.writeHead(502);
      res.end('mirror down');
      return;
    }
    if (req.url === '/file') {
      const range = req.headers.range;
      if (range && range.startsWith('bytes=')) {
        rangeSeen = true;
        const start = Number(range.slice(6).split('-')[0]);
        const slice = payload.subarray(start);
        res.writeHead(206, {
          'Content-Length': slice.length,
          'Content-Range': `bytes ${start}-${payload.length - 1}/${payload.length}`,
        });
        res.end(slice);
        return;
      }
      res.writeHead(200, { 'Content-Length': payload.length });
      res.end(payload);
      return;
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const base = `http://127.0.0.1:${server.address().port}`;
  const dest = path.join(work, 'pkg.bin');
  // Seed a partial file to verify Range resumption.
  await writeFile(`${dest}.part`, payload.subarray(0, 512));

  const requestFn = (url, options, onResponse) => http.request(url, options, onResponse);
  const downloaded = await downloadFileWithResume(
    [`${base}/broken`, `${base}/file`],
    dest,
    { expectedSize: payload.length, expectedSha256: expectedSha, requestFn, allowHttpLocalhost: true },
  );
  assert.equal(rangeSeen, true);
  assert.equal(downloaded.sha256, expectedSha);
  assert.deepEqual(await readFile(dest), payload);

  // Tampered expected hash must reject and remove partial file.
  await assert.rejects(
    downloadFileWithResume(`${base}/file`, path.join(work, 'bad.bin'), {
      expectedSize: payload.length,
      expectedSha256: '0'.repeat(64),
      requestFn,
      allowHttpLocalhost: true,
    }),
    /SHA-256/,
  );
});

test('保护态安全交接：后台下载验签 -> 写恢复意图 -> 关 Claude -> 恢复配置 -> 移交宿主', async t => {
  const work = await mkdtemp(path.join(tmpdir(), 'envguardcc-e2e-upd-'));
  t.after(() => rm(work, { recursive: true, force: true }));
  const userData = path.join(work, 'user');
  const stateDir = path.join(userData, 'state');
  const bundled = path.join(work, 'bundled');
  await mkdir(path.join(bundled, 'node_modules/yaml'), { recursive: true });
  await mkdir(path.join(bundled, 'runtime'), { recursive: true });
  await writeFile(path.join(bundled, 'node_modules/yaml/index.js'), 'export default {};');
  await writeFile(path.join(bundled, 'runtime/marker.txt'), 'runtime-ok');

  // Build a real core update archive for v0.4.0.
  const coreSrc = path.join(work, 'core-src');
  await mkdir(path.join(coreSrc, 'desktop'), { recursive: true });
  await mkdir(path.join(coreSrc, 'out'), { recursive: true });
  await writeFile(path.join(coreSrc, 'desktop/backend.mjs'), '// v0.4.0 backend');
  await writeFile(path.join(coreSrc, 'out/index.html'), '<html>v0.4.0</html>');
  await writeFile(path.join(coreSrc, 'package.json'), JSON.stringify({ version: '0.4.0' }));
  await writeFile(path.join(coreSrc, 'runtime-manifest.json'), JSON.stringify({ version: '0.4.0', nativeFingerprint: fpSame }));
  const archiveFile = path.join(work, 'EnvGuardCC-core-0.4.0-Windows-x64.tar.gz');
  const packed = await createTarGz(coreSrc, archiveFile);
  const archiveBytes = await readFile(archiveFile);

  const server = http.createServer((req, res) => {
    res.writeHead(200, { 'Content-Length': archiveBytes.length });
    res.end(archiveBytes);
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const downloadUrl = `http://127.0.0.1:${server.address().port}/core.tar.gz`;

  const timeline = [];
  let appliedPlan = null;
  const updater = createAppUpdater({
    userData,
    stateDir,
    bundledBackendDir: bundled,
    currentVersion: '0.3.9',
    nativeFingerprint: fpSame,
    installMode: 'windows-portable',
    platform: 'win32',
    allowHttpLocalhost: true,
    requestFn: (url, options, onResponse) => http.request(url, options, onResponse),
    checkUpdates: async () => ({
      status: 'available',
      latestVersion: '0.4.0',
      assetName: 'EnvGuardCC-core-0.4.0-Windows-x64.tar.gz',
      strategy: 'core',
      canAutoUpdate: true,
      packageSize: packed.size,
      fullPackageSize: 44000000,
      sha256: packed.sha256,
      downloadUrl,
      candidateUrls: [downloadUrl],
      signatureVerified: true,
      signatureRequired: true,
    }),
    getProtectionState: async () => { timeline.push('check_protection'); return { enabled: true, desiredEnabled: true }; },
    prepareRuntimeForUpdate: async () => { timeline.push('close_claude'); return { ok: true, claudeClosed: true }; },
    shutdownBackend: async () => { timeline.push('restore_config'); return { restored: true }; },
    requestHostApply: async (plan) => { timeline.push('host_apply'); appliedPlan = plan; return { scheduled: true }; },
  });

  await assert.rejects(updater.startUpdate({ confirmed: false }), /确认/);
  await updater.startUpdate({ confirmed: true });
  // Poll until async pipeline completes.
  for (let i = 0; i < 100 && updater.getStatus().busy; i++) {
    await new Promise(resolve => setTimeout(resolve, 25));
  }
  const finalStatus = updater.getStatus();
  assert.equal(finalStatus.phase, 'handing_off', finalStatus.error || 'unexpected phase');
  assert.deepEqual(timeline, ['check_protection', 'close_claude', 'restore_config', 'host_apply']);
  assert.equal(appliedPlan.mode, 'core');
  assert.equal(appliedPlan.version, '0.4.0');
  assert.equal(appliedPlan.resumeProtection, true);
  await access(path.join(appliedPlan.slotDir, 'desktop/backend.mjs'));
  await access(path.join(appliedPlan.slotDir, 'node_modules/yaml/index.js'));

  // Verify restart resume token is consumed exactly once.
  const token = await consumeUpdateResumeToken(stateDir);
  assert.equal(token.resumeProtection, true);
  assert.equal(token.targetVersion, '0.4.0');
  assert.equal(await consumeUpdateResumeToken(stateDir), null);
});

test('关闭本机 Claude 失败时中止更新，不拆防护、不移交宿主、不留恢复令牌', async t => {
  const work = await mkdtemp(path.join(tmpdir(), 'envguardcc-abort-upd-'));
  t.after(() => rm(work, { recursive: true, force: true }));
  const userData = path.join(work, 'user');
  const stateDir = path.join(userData, 'state');
  const bundled = path.join(work, 'bundled');
  await mkdir(path.join(bundled, 'node_modules'), { recursive: true });
  await mkdir(path.join(bundled, 'runtime'), { recursive: true });

  const coreSrc = path.join(work, 'core-src');
  await mkdir(path.join(coreSrc, 'desktop'), { recursive: true });
  await mkdir(path.join(coreSrc, 'out'), { recursive: true });
  await writeFile(path.join(coreSrc, 'desktop/backend.mjs'), '// v0.4.0');
  await writeFile(path.join(coreSrc, 'out/index.html'), '<html></html>');
  await writeFile(path.join(coreSrc, 'package.json'), JSON.stringify({ version: '0.4.0' }));
  await writeFile(path.join(coreSrc, 'runtime-manifest.json'), JSON.stringify({ version: '0.4.0', nativeFingerprint: fpSame }));
  const archiveFile = path.join(work, 'core.tar.gz');
  const packed = await createTarGz(coreSrc, archiveFile);
  const archiveBytes = await readFile(archiveFile);

  const server = http.createServer((req, res) => { res.writeHead(200, { 'Content-Length': archiveBytes.length }); res.end(archiveBytes); });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const downloadUrl = `http://127.0.0.1:${server.address().port}/core.tar.gz`;

  let shutdownCalled = false;
  let hostCalled = false;
  const updater = createAppUpdater({
    userData,
    stateDir,
    bundledBackendDir: bundled,
    currentVersion: '0.3.9',
    nativeFingerprint: fpSame,
    installMode: 'windows-portable',
    allowHttpLocalhost: true,
    requestFn: (url, options, onResponse) => http.request(url, options, onResponse),
    checkUpdates: async () => ({
      status: 'available',
      latestVersion: '0.4.0',
      assetName: 'EnvGuardCC-core-0.4.0-Windows-x64.tar.gz',
      strategy: 'core',
      canAutoUpdate: true,
      packageSize: packed.size,
      sha256: packed.sha256,
      downloadUrl,
      candidateUrls: [downloadUrl],
    }),
    getProtectionState: async () => ({ enabled: true, desiredEnabled: true }),
    prepareRuntimeForUpdate: async () => { throw new Error('仍有 Claude 桌面进程未退出，请手动退出后重试。'); },
    shutdownBackend: async () => { shutdownCalled = true; },
    requestHostApply: async () => { hostCalled = true; },
  });

  await updater.startUpdate({ confirmed: true });
  for (let i = 0; i < 100 && updater.getStatus().busy; i++) {
    await new Promise(resolve => setTimeout(resolve, 25));
  }
  const status = updater.getStatus();
  assert.equal(status.phase, 'error');
  assert.match(status.error, /Claude/);
  assert.equal(shutdownCalled, false);
  assert.equal(hostCalled, false);
  assert.equal(await consumeUpdateResumeToken(stateDir), null);
});
