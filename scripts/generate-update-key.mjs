import { writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { generateUpdateKeyPair } from './update-crypto.mjs';

const writeConfig = process.argv.includes('--write-public-key');
const { publicKey, privateKey } = generateUpdateKeyPair();

if (writeConfig) {
  const target = path.resolve(path.dirname(fileURLToPath(import.meta.url)), 'update-public-key.json');
  await writeFile(target, JSON.stringify({
    algorithm: 'Ed25519',
    publicKey,
    note: 'Open-source self-hosting: replace this public key with your own key pair and set ENVGUARD_UPDATE_PRIVATE_KEY in CI secrets.',
  }, null, 2) + '\n');
  console.log(`已写入公钥至：${target}`);
}

console.log('\n=== ENVGUARD_UPDATE_PUBLIC_KEY (可提交到仓库或注入 CHECKCC_UPDATE_PUBLIC_KEY) ===\n');
console.log(publicKey.trim());
console.log('\n=== ENVGUARD_UPDATE_PRIVATE_KEY (仅保存到 GitHub Actions Secret，严禁提交到仓库) ===\n');
console.log(privateKey.trim());
