import { createHash } from 'node:crypto';
import { readdir, readFile } from 'node:fs/promises';
import path from 'node:path';

export const HOST_ABI_VERSION = 1;

async function collectSortedFiles(dir, baseDir) {
  let entries;
  try {
    entries = await readdir(dir, { withFileTypes: true });
  } catch (error) {
    if (error.code === 'ENOENT') return [];
    throw error;
  }
  const files = [];
  for (const entry of entries.sort((a, b) => a.name.localeCompare(b.name))) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...await collectSortedFiles(full, baseDir));
    } else if (entry.isFile()) {
      files.push({ rel: path.relative(baseDir, full).replaceAll('\\', '/'), full });
    }
  }
  return files;
}

export async function computeNativeFingerprint({
  root,
  platform = process.platform,
  arch = process.arch,
}) {
  const hash = createHash('sha256');
  hash.update(`host-abi:${HOST_ABI_VERSION}\nplatform:${platform}\narch:${arch}\n`);

  const fixedFiles = [
    'src-tauri/Cargo.toml',
    'src-tauri/Cargo.lock',
    'src-tauri/tauri.conf.json',
    'src-tauri/permissions/desktop.toml',
    'src-tauri/build.rs',
    'scripts/node-runtime-manifest.json',
  ];
  if (platform === 'win32') {
    fixedFiles.push('desktop/windows/GuardService.cs', 'scripts/windows-tun-firewall.cs');
  } else if (platform === 'darwin') {
    fixedFiles.push('src-tauri/tauri.macos.conf.json', 'src-tauri/Info.plist');
  }

  for (const rel of fixedFiles.sort()) {
    try {
      const content = await readFile(path.join(root, rel));
      hash.update(`file:${rel}\n`);
      hash.update(content);
      hash.update('\n');
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
    }
  }

  const dirs = ['src-tauri/src'];
  if (platform === 'darwin') dirs.push('desktop/macos/timezone-service');
  for (const dir of dirs) {
    for (const file of await collectSortedFiles(path.join(root, dir), root)) {
      const content = await readFile(file.full);
      hash.update(`file:${file.rel}\n`);
      hash.update(content);
      hash.update('\n');
    }
  }

  // Native/runtime dependencies copied into backend/node_modules also belong to the native layer.
  const pkg = JSON.parse(await readFile(path.join(root, 'package.json'), 'utf8'));
  const nativeDeps = {
    'classic-level': pkg.dependencies?.['classic-level'] ?? null,
    yaml: pkg.dependencies?.yaml ?? null,
    typescript: pkg.devDependencies?.typescript ?? null,
  };
  hash.update(`deps:${JSON.stringify(nativeDeps)}\n`);

  return hash.digest('hex').slice(0, 32);
}
