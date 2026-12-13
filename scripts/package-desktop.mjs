import { spawn } from 'node:child_process';
import { mkdtemp, cp, symlink, unlink, rm, readFile, writeFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const buildRoot = await mkdtemp(path.join(root, '.checkcc-desktop-build-source-'));
const link = path.join(buildRoot, 'node_modules');
await writeFile(path.join(buildRoot, '.checkcc-build-owned'), root);
for (const name of ['src', 'public', 'package.json', 'tsconfig.json', 'next-env.d.ts', 'next.config.ts', 'postcss.config.mjs']) {
  try { await cp(path.join(root, name), path.join(buildRoot, name), { recursive: true }); }
  catch (error) { if (error.code !== 'ENOENT' || !['public', 'next-env.d.ts'].includes(name)) throw error; }
}
let linkedDependencies = false;
try {
  await symlink(path.join(root, 'node_modules'), link, 'junction');
  linkedDependencies = true;
} catch (error) {
  if (error.code !== 'EPERM' && error.code !== 'EACCES') throw error;
  // The isolated source is a direct child of root, so Node/webpack can also
  // resolve the existing dependencies from its parent without a junction.
  console.warn('Temporary dependency link unavailable; using parent project dependencies.');
}
const run = (args, env, cwd = root) => new Promise((resolve, reject) => {
  const child = spawn(process.execPath, args, { cwd, env, windowsHide: true, stdio: 'inherit' });
  child.once('error', reject); child.once('exit', code => code === 0 ? resolve() : reject(new Error(`Build failed: ${code}`)));
});
const exportRoot = path.join(buildRoot, 'export');
// With output:export, Next treats custom distDir as the export destination.
// An isolated source copy keeps the dev server's .next untouched.
try {
await run([path.join(root, 'node_modules/next/dist/bin/next'), 'build', buildRoot, '--webpack'], { ...process.env, CHECKCC_BUILD_DIR: 'export' }, buildRoot);
// Verify the exported CSS itself, not just JSX class names in JavaScript chunks.
const exportedHtml = await readFile(path.join(exportRoot, 'index.html'), 'utf8');
const cssAssets = [...exportedHtml.matchAll(/<link[^>]*href="([^" ]+\.css(?:\?[^" ]*)?)"[^>]*>/g)].map(match => match[1].split('?')[0]);
const exportedCss = (await Promise.all(cssAssets.map(asset => readFile(path.join(exportRoot, asset), 'utf8')))).join('\n');
for (const selector of ['.check-workspace', '.workspace-sidebar', '.workspace-content', '.signal-card__values', '.workspace-meter__track']) {
  if (!exportedCss.includes(selector)) throw new Error('工作台样式未进入构建产物，已拒绝打包：' + selector);
}
const sources = {};
for (const file of ['src/app/globals.css', 'src/components/detector/workspace.css', 'src/detection/local-helper.ts', 'src/components/detector/Detector.tsx', 'src/components/detector/ProtectionWorkspace.tsx', 'src/components/detector/RepairDialog.tsx', 'src/components/detector/ExternalProxyPanel.tsx']) sources[file] = createHash('sha256').update(await readFile(path.join(buildRoot, file))).digest('hex');
await writeFile(path.join(exportRoot, 'checkcc-build.json'), JSON.stringify({ builtAt: new Date().toISOString(), sources }, null, 2));
await run([path.join(root, 'scripts/build-desktop.mjs')], { ...process.env, CHECKCC_EXPORT_DIR: exportRoot });
} finally {
  if (linkedDependencies) await unlink(link).catch(() => {});
  await rm(buildRoot, { recursive: true, force: true });
}
