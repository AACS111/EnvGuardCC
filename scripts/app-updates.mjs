import { readFileSync } from 'node:fs';
import { transportRequest } from './gateway-diagnostics.mjs';
import { resolveUpdatePublicKey, verifyManifestSignature } from './update-crypto.mjs';

const defaultRepository = 'AACS111/EnvGuardCC';
const defaultUpdateEndpoint = 'https://updates.zhengfp.cn:8448/envguardcc/latest';

function runtimeManifest() {
  try { return JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')); }
  catch { return null; }
}

function runtimeBuildManifest() {
  try { return JSON.parse(readFileSync(new URL('../runtime-manifest.json', import.meta.url), 'utf8')); }
  catch { return null; }
}

function runtimeVersion() {
  return runtimeManifest()?.version ?? null;
}

function runtimeNativeFingerprint() {
  const fromEnv = process.env.CHECKCC_NATIVE_FINGERPRINT?.trim();
  if (fromEnv && /^[a-f0-9]{32}$/.test(fromEnv)) return fromEnv;
  const fromFile = runtimeBuildManifest()?.nativeFingerprint;
  return typeof fromFile === 'string' && /^[a-f0-9]{32}$/.test(fromFile) ? fromFile : null;
}

function runtimeInstallMode(platform = process.platform) {
  const fromEnv = process.env.CHECKCC_INSTALL_MODE?.trim();
  if (['windows-nsis', 'windows-portable', 'macos-app', 'dev'].includes(fromEnv)) return fromEnv;
  if (process.env.CHECKCC_DESKTOP_DEV_URL) return 'dev';
  if (platform === 'darwin') return 'macos-app';
  if (platform === 'win32') return 'windows-portable';
  return 'unknown';
}

function runtimeEndpoint() {
  const configured = runtimeManifest()?.envguardcc?.updateEndpoint;
  return typeof configured === 'string' && configured.trim() ? configured.trim() : null;
}

function normalizeEndpoint(value) {
  if (value === undefined || value === null) return null;
  if (typeof value !== 'string') return false;
  const trimmed = value.trim();
  if (!trimmed || ['off', 'none', 'disabled', 'false'].includes(trimmed.toLowerCase())) return null;
  try {
    const parsed = new URL(trimmed);
    if (!['https:', 'http:'].includes(parsed.protocol) || parsed.username || parsed.password || parsed.hash) return false;
    return parsed;
  } catch { return false; }
}

function normalizeMirrorUrl(value) {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed);
    if (!['https:', 'http:'].includes(parsed.protocol) || parsed.username || parsed.password || parsed.hash) return null;
    if (parsed.protocol === 'http:' && !['127.0.0.1', 'localhost'].includes(parsed.hostname)) return null;
    return parsed.toString();
  } catch {
    return null;
  }
}

function versionParts(value) {
  if (typeof value !== 'string' || value.length > 128) return null;
  const match = /^v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([\da-zA-Z-]+(?:\.[\da-zA-Z-]+)*))?(?:\+[\da-zA-Z-]+(?:\.[\da-zA-Z-]+)*)?$/.exec(value);
  if (!match) return null;
  const pre = match[4]?.split('.') ?? [];
  if (pre.some(part => /^\d+$/.test(part) && part.length > 1 && part[0] === '0')) return null;
  return { core: match.slice(1, 4).map(BigInt), pre };
}

// SemVer precedence, including development builds; build metadata does not affect ordering.
export function compareVersions(left, right) {
  const a = versionParts(left), b = versionParts(right);
  if (!a || !b) return null;
  for (let i = 0; i < 3; i++) if (a.core[i] !== b.core[i]) return a.core[i] > b.core[i] ? 1 : -1;
  if (!a.pre.length || !b.pre.length) return a.pre.length === b.pre.length ? 0 : a.pre.length ? -1 : 1;
  for (let i = 0; i < Math.max(a.pre.length, b.pre.length); i++) {
    const x = a.pre[i], y = b.pre[i];
    if (x === undefined || y === undefined) return x === y ? 0 : x === undefined ? -1 : 1;
    if (x === y) continue;
    const xn = /^\d+$/.test(x), yn = /^\d+$/.test(y);
    if (xn && yn) return BigInt(x) > BigInt(y) ? 1 : -1;
    if (xn !== yn) return xn ? -1 : 1;
    return x > y ? 1 : -1;
  }
  return 0;
}

function fetchBuffer(url, headers, timeoutMs = 10000, maxBytes = 512 * 1024, redirects = 0) {
  return new Promise((resolve, reject) => {
    const target = url instanceof URL ? url : new URL(url);
    const request = transportRequest(target, {
      method: 'GET', signal: AbortSignal.timeout(timeoutMs), headers,
    }, response => {
      if ([301, 302, 303, 307, 308].includes(response.statusCode) && response.headers.location) {
        response.resume();
        if (redirects >= 5) { reject(new Error('network')); return; }
        let next;
        try { next = new URL(response.headers.location, target); }
        catch { reject(new Error('network')); return; }
        if (!['https:', 'http:'].includes(next.protocol)) { reject(new Error('network')); return; }
        fetchBuffer(next, headers, timeoutMs, maxBytes, redirects + 1).then(resolve, reject);
        return;
      }
      if (response.statusCode === 404) { response.resume(); resolve(null); return; }
      if (response.statusCode !== 200) {
        response.resume();
        reject(new Error([403, 429].includes(response.statusCode) ? 'rate-limit' : 'network'));
        return;
      }
      const chunks = [];
      let size = 0;
      response.on('data', chunk => {
        size += chunk.length;
        if (size > maxBytes) { reject(new Error('invalid-release')); response.destroy(); return; }
        chunks.push(chunk);
      });
      response.on('end', () => resolve(Buffer.concat(chunks)));
      response.on('error', () => reject(new Error('network')));
      response.on('aborted', () => reject(new Error('network')));
    });
    request.on('error', () => reject(new Error('network')));
    request.end();
  });
}

async function fetchJson(url, headers, timeoutMs = 10000) {
  const buf = await fetchBuffer(url, headers, timeoutMs, 512 * 1024);
  if (buf === null) return null;
  try { return JSON.parse(buf.toString('utf8')); }
  catch { throw new Error('invalid-release'); }
}

async function fetchText(url, headers, timeoutMs = 10000) {
  const buf = await fetchBuffer(url, headers, timeoutMs, 16 * 1024);
  return buf === null ? null : buf.toString('utf8');
}

function fetchLatestRelease(repository) {
  return fetchJson(new URL(`https://api.github.com/repos/${repository}/releases/latest`), {
    Accept: 'application/vnd.github+json',
    'User-Agent': 'EnvGuardCC-Update-Check',
    'X-GitHub-Api-Version': '2022-11-28',
  });
}

function fetchRelayRelease(endpointUrl, { installedVersion, platform, arch }) {
  const url = new URL(endpointUrl.toString());
  if (installedVersion) url.searchParams.set('v', installedVersion);
  if (platform) url.searchParams.set('platform', platform);
  if (arch) url.searchParams.set('arch', arch);
  const uaVersion = installedVersion || 'unknown';
  return fetchJson(url, {
    Accept: 'application/json',
    'User-Agent': `EnvGuardCC-Update-Check/${uaVersion} (${platform}; ${arch})`,
  }, 6000);
}

function isValidAssetSpec(spec) {
  return Boolean(
    spec && typeof spec === 'object'
    && typeof spec.file === 'string' && spec.file && !spec.file.includes('/') && !spec.file.includes('\\')
    && Number.isSafeInteger(spec.size) && spec.size > 0
    && typeof spec.sha256 === 'string' && /^[a-f0-9]{64}$/i.test(spec.sha256)
    && typeof spec.url === 'string'
  );
}

function buildMirrorCandidates(release, assetName, canonicalUrl) {
  const urls = [];
  const mirrorMap = release?.mirror_downloads || release?.mirrorDownloads;
  if (mirrorMap && typeof mirrorMap === 'object' && typeof mirrorMap[assetName] === 'string') {
    const valid = normalizeMirrorUrl(mirrorMap[assetName]);
    if (valid) urls.push(valid);
  }
  const mirrorBase = process.env.CHECKCC_UPDATE_MIRROR?.trim()
    || release?.mirror_base_url
    || release?.mirrorBaseUrl;
  if (typeof mirrorBase === 'string' && mirrorBase.trim()) {
    const validBase = normalizeMirrorUrl(mirrorBase);
    if (validBase) {
      const joined = validBase.endsWith('/') ? `${validBase}${encodeURIComponent(assetName)}` : `${validBase}/${encodeURIComponent(assetName)}`;
      if (!urls.includes(joined)) urls.push(joined);
    }
  }
  if (canonicalUrl && !urls.includes(canonicalUrl)) urls.push(canonicalUrl);
  return urls;
}

export function selectUpdatePlan({
  manifest,
  signatureVerified,
  signatureRequired,
  platform,
  arch,
  installMode,
  nativeFingerprint,
  repository,
  tag,
  release,
}) {
  const key = `${platform}-${arch}`;
  const platformSpec = manifest?.platforms?.[key];
  if (!platformSpec || typeof platformSpec !== 'object') return null;

  const verifyUrl = (assetSpec) => {
    if (!isValidAssetSpec(assetSpec)) return false;
    const expected = `https://github.com/${repository}/releases/download/${encodeURIComponent(tag)}/${encodeURIComponent(assetSpec.file)}`;
    return assetSpec.url === expected;
  };

  const fullAsset = installMode === 'windows-nsis'
    ? platformSpec.installer
    : platformSpec.portable;
  const fullPackageSize = verifyUrl(fullAsset) ? fullAsset.size : (verifyUrl(platformSpec.installer) ? platformSpec.installer.size : undefined);

  const canUseCore = Boolean(
    nativeFingerprint
    && typeof platformSpec.nativeFingerprint === 'string'
    && platformSpec.nativeFingerprint === nativeFingerprint
    && verifyUrl(platformSpec.core)
    && installMode !== 'dev'
  );

  let strategy = 'manual';
  let chosen = null;
  if (canUseCore) {
    strategy = 'core';
    chosen = platformSpec.core;
  } else if (installMode === 'windows-nsis' && verifyUrl(platformSpec.installer)) {
    strategy = 'nsis';
    chosen = platformSpec.installer;
  } else if (installMode === 'windows-portable' && verifyUrl(platformSpec.portable)) {
    strategy = 'portable';
    chosen = platformSpec.portable;
  } else if (installMode === 'macos-app' && verifyUrl(platformSpec.portable)) {
    strategy = 'macos-app';
    chosen = platformSpec.portable;
  } else if (verifyUrl(platformSpec.installer)) {
    chosen = platformSpec.installer;
  } else if (verifyUrl(platformSpec.portable)) {
    chosen = platformSpec.portable;
  }

  if (!chosen) return null;
  const signatureOk = !signatureRequired || signatureVerified;
  const canAutoUpdate = Boolean(strategy !== 'manual' && installMode !== 'dev' && signatureOk);
  const candidateUrls = buildMirrorCandidates(release, chosen.file, chosen.url);

  return {
    strategy,
    canAutoUpdate,
    assetName: chosen.file,
    downloadUrl: chosen.url,
    candidateUrls,
    packageSize: chosen.size,
    fullPackageSize: fullPackageSize ?? chosen.size,
    sha256: chosen.sha256.toLowerCase(),
    targetNativeFingerprint: platformSpec.nativeFingerprint,
    signatureVerified,
    signatureRequired,
  };
}

export function createUpdateChecker({
  currentVersion,
  nativeFingerprint,
  installMode,
  publicKey,
  repository = process.env.CHECKCC_UPDATE_REPOSITORY || defaultRepository,
  endpoint,
  platform = process.platform, arch = process.arch,
  loadRelease = fetchLatestRelease,
  loadRelayRelease = fetchRelayRelease,
  loadAssetJson = (url) => fetchJson(url, { Accept: 'application/json', 'User-Agent': 'EnvGuardCC-Update-Check' }, 8000),
  loadAssetText = (url) => fetchText(url, { Accept: 'text/plain', 'User-Agent': 'EnvGuardCC-Update-Check' }, 8000),
  now = Date.now,
  cacheMs = 30 * 60 * 1000, retryMs = 60 * 1000,
} = {}) {
  let cached = null, inFlight = null;
  const validRepository = typeof repository === 'string' && /^[\w.-]+\/[\w.-]+$/.test(repository) && !repository.split('/').some(part => /^\.+$/.test(part));
  const configuredEndpoint = endpoint !== undefined
    || process.env.CHECKCC_UPDATE_ENDPOINT !== undefined
    || Boolean(runtimeEndpoint());
  const effectiveEndpoint = endpoint !== undefined
    ? endpoint
    : (process.env.CHECKCC_UPDATE_ENDPOINT !== undefined ? process.env.CHECKCC_UPDATE_ENDPOINT : (runtimeEndpoint() ?? defaultUpdateEndpoint));
  const normalizedEndpoint = normalizeEndpoint(effectiveEndpoint);
  const useRelay = Boolean(normalizedEndpoint) && (repository === defaultRepository || configuredEndpoint);
  const releasesUrl = validRepository ? `https://github.com/${repository}/releases` : null;

  const loadManifestBundle = async (release, tag) => {
    let manifest = release?.update_manifest ?? release?.updateManifest ?? null;
    let signature = release?.update_manifest_signature ?? release?.updateManifestSignature ?? null;
    const expectedManifestUrl = `https://github.com/${repository}/releases/download/${encodeURIComponent(tag)}/update-manifest.json`;
    const expectedSigUrl = `https://github.com/${repository}/releases/download/${encodeURIComponent(tag)}/update-manifest.json.sig`;

    if (!manifest) {
      const asset = release.assets.find(item => item?.name === 'update-manifest.json' && item.state === 'uploaded' && Number.isFinite(item.size) && item.size > 0 && item.browser_download_url === expectedManifestUrl);
      if (asset) {
        manifest = await loadAssetJson(expectedManifestUrl).catch(() => null);
      }
    }
    if (manifest && !signature) {
      const sigAsset = release.assets.find(item => item?.name === 'update-manifest.json.sig' && item.state === 'uploaded' && Number.isFinite(item.size) && item.size > 0 && item.browser_download_url === expectedSigUrl);
      if (sigAsset) {
        signature = await loadAssetText(expectedSigUrl).catch(() => null);
      }
    }
    if (!manifest || typeof manifest !== 'object' || manifest.schemaVersion !== 1 || manifest.tag !== tag) {
      return null;
    }
    return { manifest, signature: typeof signature === 'string' ? signature.trim() : null };
  };

  const inspect = async (release, installedVersion) => {
    if (release === null) return { status: 'no-release' };
    const tag = release?.tag_name;
    const parsed = versionParts(tag);
    if (!parsed || !Array.isArray(release.assets) || typeof release.draft !== 'boolean' || typeof release.prerelease !== 'boolean') throw new Error('invalid-release');
    if (release.draft || release.prerelease || parsed.pre.length) return { status: 'no-release' };
    const latestVersion = tag.replace(/^v/, '');
    const resolvedInstallMode = installMode ?? runtimeInstallMode(platform);
    const resolvedFingerprint = nativeFingerprint !== undefined ? nativeFingerprint : runtimeNativeFingerprint();
    const info = {
      latestVersion,
      releaseUrl: `${releasesUrl}/tag/${encodeURIComponent(tag)}`,
      notes: typeof release.body === 'string' ? release.body.slice(0, 20000) : '',
      installMode: resolvedInstallMode,
    };
    if (compareVersions(latestVersion, installedVersion) <= 0) return { ...info, status: 'current' };

    const names = platform === 'win32' && arch === 'x64'
      ? (resolvedInstallMode === 'windows-portable'
        ? ['EnvGuardCC-Windows-x64.zip', `EnvGuardCC-Setup-${latestVersion}.exe`]
        : [`EnvGuardCC-Setup-${latestVersion}.exe`, 'EnvGuardCC-Windows-x64.zip'])
      : platform === 'darwin' && arch === 'arm64'
        ? [`EnvGuardCC-${latestVersion}-arm64.dmg`, 'EnvGuardCC-macOS-arm64.zip'] : [];
    if (!names.length) return { ...info, status: 'unsupported' };

    const keyInfo = publicKey !== undefined
      ? { publicKey: publicKey || null, source: publicKey ? 'option' : 'none' }
      : resolveUpdatePublicKey({ packageManifest: runtimeManifest() });
    const signatureRequired = Boolean(keyInfo.publicKey);

    const bundle = await loadManifestBundle(release, tag);
    if (bundle) {
      const signatureVerified = signatureRequired
        ? verifyManifestSignature(bundle.manifest, bundle.signature, keyInfo.publicKey)
        : false;
      const plan = selectUpdatePlan({
        manifest: bundle.manifest,
        signatureVerified,
        signatureRequired,
        platform,
        arch,
        installMode: resolvedInstallMode,
        nativeFingerprint: resolvedFingerprint,
        repository,
        tag,
        release,
      });
      if (plan) {
        return {
          ...info,
          status: 'available',
          downloadUrl: plan.downloadUrl,
          assetName: plan.assetName,
          strategy: plan.strategy,
          canAutoUpdate: plan.canAutoUpdate,
          packageSize: plan.packageSize,
          fullPackageSize: plan.fullPackageSize,
          sha256: plan.sha256,
          candidateUrls: plan.candidateUrls,
          signatureVerified: plan.signatureVerified,
          signatureRequired: plan.signatureRequired,
          ...(signatureRequired && !signatureVerified ? { signatureWarning: '更新清单签名校验未通过，已禁止自动安装，请核实发布页。' } : {}),
        };
      }
    }

    for (const name of names) {
      const downloadUrl = `https://github.com/${repository}/releases/download/${encodeURIComponent(tag)}/${encodeURIComponent(name)}`;
      const asset = release.assets.find(asset => asset?.name === name && asset.state === 'uploaded' && Number.isFinite(asset.size) && asset.size > 0 && asset.browser_download_url === downloadUrl);
      if (asset) {
        return {
          ...info,
          status: 'available',
          downloadUrl,
          assetName: name,
          strategy: 'manual',
          canAutoUpdate: false,
          packageSize: asset.size,
          fullPackageSize: asset.size,
          candidateUrls: buildMirrorCandidates(release, name, downloadUrl),
          signatureVerified: false,
          signatureRequired,
        };
      }
    }
    return { ...info, status: 'pending' };
  };
  return {
    check({ force = false } = {}) {
      if (inFlight) return inFlight;
      const age = cached ? now() - cached.at : Infinity;
      if (cached && age >= 0 && age < (force || cached.value.status === 'error' ? retryMs : cacheMs)) return Promise.resolve(cached.value);
      inFlight = (async () => {
        // Metadata is read only when checking updates; a missing file must not
        // prevent the gateway or its configuration-restoration path from starting.
        const installedVersion = currentVersion ?? runtimeVersion();
        let result;
        try {
          if (!validRepository || !versionParts(installedVersion) || normalizedEndpoint === false) throw new Error('configuration');
          if (useRelay) {
            try {
              const relayRelease = await loadRelayRelease(normalizedEndpoint, { repository, installedVersion, platform, arch });
              if (relayRelease === null) throw new Error('network');
              result = await inspect(relayRelease, installedVersion);
            } catch {
              // Relay errors, 404/null responses, or invalid payloads transparently fall back to GitHub Releases.
              result = await inspect(await loadRelease(repository), installedVersion);
            }
          } else {
            result = await inspect(await loadRelease(repository), installedVersion);
          }
        } catch (error) {
          result = { status: 'error', error: ['rate-limit', 'invalid-release', 'configuration'].includes(error.message) ? error.message : 'network' };
        }
        const at = now();
        const value = { currentVersion: installedVersion, platform, arch, releasesUrl, ...result, checkedAt: new Date(at).toISOString() };
        cached = { at, value };
        return value;
      })().finally(() => { inFlight = null; });
      return inFlight;
    },
  };
}
