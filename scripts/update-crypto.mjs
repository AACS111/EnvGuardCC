import { createHash, generateKeyPairSync, sign, verify } from 'node:crypto';
import { createReadStream, readFileSync } from 'node:fs';

function sortKeys(value) {
  if (Array.isArray(value)) return value.map(sortKeys);
  if (value && typeof value === 'object') {
    const sorted = {};
    for (const key of Object.keys(value).sort()) {
      if (value[key] !== undefined) sorted[key] = sortKeys(value[key]);
    }
    return sorted;
  }
  return value;
}

export function canonicalizeManifest(manifest) {
  return JSON.stringify(sortKeys(manifest));
}

export function generateUpdateKeyPair() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  return { publicKey, privateKey };
}

export function normalizePemKey(raw) {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  return trimmed.includes('\\n') && !trimmed.includes('\n')
    ? trimmed.replaceAll('\\n', '\n')
    : trimmed;
}

export function signManifest(manifest, privateKeyPem) {
  const pem = normalizePemKey(privateKeyPem);
  if (!pem) throw new Error('缺少 Ed25519 私钥，无法签名更新清单。');
  const payload = Buffer.from(canonicalizeManifest(manifest), 'utf8');
  return sign(null, payload, pem).toString('base64');
}

export function verifyManifestSignature(manifest, signatureBase64, publicKeyPem) {
  const pem = normalizePemKey(publicKeyPem);
  if (!pem || typeof signatureBase64 !== 'string' || !signatureBase64.trim()) return false;
  try {
    const signature = Buffer.from(signatureBase64.trim(), 'base64');
    if (signature.length !== 64) return false;
    const payload = Buffer.from(canonicalizeManifest(manifest), 'utf8');
    return verify(null, payload, pem, signature);
  } catch {
    return false;
  }
}

export function sha256Buffer(buffer) {
  return createHash('sha256').update(buffer).digest('hex');
}

export function sha256File(filePath) {
  return new Promise((resolve, reject) => {
    const hash = createHash('sha256');
    const stream = createReadStream(filePath);
    stream.on('data', chunk => hash.update(chunk));
    stream.on('error', reject);
    stream.on('end', () => resolve(hash.digest('hex')));
  });
}

export function resolveUpdatePublicKey({
  env = process.env,
  packageManifest = null,
  keyFileUrl = new URL('./update-public-key.json', import.meta.url),
} = {}) {
  const fromEnv = normalizePemKey(env?.CHECKCC_UPDATE_PUBLIC_KEY);
  if (fromEnv) return { publicKey: fromEnv, source: 'env' };
  const fromPkg = normalizePemKey(packageManifest?.envguardcc?.updatePublicKey);
  if (fromPkg) return { publicKey: fromPkg, source: 'package' };
  try {
    const raw = JSON.parse(readFileSync(keyFileUrl, 'utf8'));
    const fromFile = normalizePemKey(raw?.publicKey);
    if (fromFile) return { publicKey: fromFile, source: 'config' };
  } catch {
    // Optional for self-hosted builds without an embedded key.
  }
  return { publicKey: null, source: 'none' };
}
