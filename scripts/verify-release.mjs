import { readFile, writeFile, stat } from 'node:fs/promises';
import path from 'node:path';
import {
  resolveUpdatePublicKey,
  sha256File,
  signManifest,
  verifyManifestSignature,
} from './update-crypto.mjs';

const manifest = JSON.parse(await readFile(new URL('../package.json', import.meta.url), 'utf8'));
const version = manifest.version;
const tag = `v${version}`;
if (process.env.RELEASE_TAG !== tag) throw new Error('Release tag does not match package.json');

const repository = (process.env.GITHUB_REPOSITORY || 'AACS111/EnvGuardCC').trim();
const directory = path.resolve(process.argv[2] || 'release-assets');

const assetLayout = {
  'win32-x64': {
    buildMeta: 'tauri-build-Windows-x64.json',
    installer: `EnvGuardCC-Setup-${version}.exe`,
    portable: 'EnvGuardCC-Windows-x64.zip',
    core: `EnvGuardCC-core-${version}-Windows-x64.tar.gz`,
  },
  'darwin-arm64': {
    buildMeta: 'tauri-build-macOS-arm64.json',
    installer: `EnvGuardCC-${version}-arm64.dmg`,
    portable: 'EnvGuardCC-macOS-arm64.zip',
    core: `EnvGuardCC-core-${version}-macOS-arm64.tar.gz`,
  },
};

const downloadUrl = (file) =>
  `https://github.com/${repository}/releases/download/${encodeURIComponent(tag)}/${encodeURIComponent(file)}`;

async function inspectAsset(file) {
  const fullPath = path.join(directory, file);
  const info = await stat(fullPath);
  if (!info.size) throw new Error('Empty release asset: ' + file);
  const sha256 = await sha256File(fullPath);
  return { file, size: info.size, sha256, url: downloadUrl(file) };
}

const checksums = [];
const platforms = {};

for (const [platformKey, spec] of Object.entries(assetLayout)) {
  const metaPath = path.join(directory, spec.buildMeta);
  const buildMeta = JSON.parse(await readFile(metaPath, 'utf8'));
  if (buildMeta.version !== version) {
    throw new Error(`Build metadata version mismatch for ${platformKey}: ${buildMeta.version} !== ${version}`);
  }
  if (typeof buildMeta.nativeFingerprint !== 'string' || !/^[a-f0-9]{32}$/.test(buildMeta.nativeFingerprint)) {
    throw new Error(`Invalid nativeFingerprint in ${spec.buildMeta}`);
  }
  const installer = await inspectAsset(spec.installer);
  const portable = await inspectAsset(spec.portable);
  const core = await inspectAsset(spec.core);
  if (buildMeta.core?.sha256 && buildMeta.core.sha256 !== core.sha256) {
    throw new Error(`Core archive checksum mismatch for ${platformKey}`);
  }
  for (const item of [installer, portable, core]) {
    checksums.push(`${item.sha256}  ${item.file}`);
  }
  platforms[platformKey] = {
    hostAbi: buildMeta.hostAbi ?? 1,
    nativeFingerprint: buildMeta.nativeFingerprint,
    core,
    installer,
    portable,
  };
}

let notes = '';
try {
  notes = (await readFile(new URL(`../docs/releases/${tag}.md`, import.meta.url), 'utf8')).slice(0, 20000);
} catch {
  notes = '';
}

const updateManifest = {
  schemaVersion: 1,
  version,
  tag,
  repository,
  publishedAt: new Date().toISOString(),
  notes,
  platforms,
};

const manifestPath = path.join(directory, 'update-manifest.json');
await writeFile(manifestPath, JSON.stringify(updateManifest, null, 2) + '\n');
const manifestHash = await sha256File(manifestPath);
checksums.push(`${manifestHash}  update-manifest.json`);

const privateKey = process.env.ENVGUARD_UPDATE_PRIVATE_KEY?.trim();
if (privateKey) {
  const signature = signManifest(updateManifest, privateKey);
  const { publicKey } = resolveUpdatePublicKey({ packageManifest: manifest });
  if (publicKey && !verifyManifestSignature(updateManifest, signature, publicKey)) {
    throw new Error('Ed25519 signature verification failed against configured public key.');
  }
  const sigPath = path.join(directory, 'update-manifest.json.sig');
  await writeFile(sigPath, signature + '\n');
  checksums.push(`${await sha256File(sigPath)}  update-manifest.json.sig`);
  console.log('Signed update-manifest.json with Ed25519 key.');
} else {
  console.warn('Warning: ENVGUARD_UPDATE_PRIVATE_KEY is not set; update-manifest.json was published unsigned.');
}

await writeFile(path.join(directory, 'SHA256SUMS.txt'), checksums.join('\n') + '\n');
console.log('Verified all six Windows/macOS release assets and update manifest for ' + tag);
