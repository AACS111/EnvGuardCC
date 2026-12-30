import { createHash } from 'node:crypto';
import { mkdir, readdir, readFile, stat, writeFile, chmod } from 'node:fs/promises';
import path from 'node:path';
import { gunzipSync, gzipSync, inflateRawSync } from 'node:zlib';

const MAX_ARCHIVE_FILES = 20000;
const MAX_ARCHIVE_BYTES = 512 * 1024 * 1024;
const TAR_BLOCK_SIZE = 512;

export function sanitizeArchiveEntryPath(rawName) {
  if (typeof rawName !== 'string' || !rawName || rawName.includes('\0')) {
    throw new Error(`压缩包包含非法路径条目：${String(rawName)}`);
  }
  const normalized = rawName.replaceAll('\\', '/').replace(/^\.\//, '');
  if (normalized.startsWith('/') || /^[a-zA-Z]:/.test(normalized)) {
    throw new Error(`压缩包禁止绝对路径：${rawName}`);
  }
  const parts = normalized.split('/').filter(Boolean);
  if (!parts.length) return '';
  for (const part of parts) {
    if (part === '..' || part === '.') {
      throw new Error(`压缩包存在路径穿越风险：${rawName}`);
    }
  }
  return parts.join('/');
}

function resolveInside(destDir, relPath) {
  const root = path.resolve(destDir);
  const resolved = path.resolve(root, relPath);
  if (resolved !== root && !resolved.startsWith(root + path.sep)) {
    throw new Error(`解压目标超出安全目录：${relPath}`);
  }
  return resolved;
}

function formatOctal(value, length) {
  const digits = Math.max(0, Math.floor(value)).toString(8);
  return digits.padStart(length - 1, '0').slice(-(length - 1)) + '\0';
}

function buildTarHeader({ name, mode, size, mtime, typeflag }) {
  const header = Buffer.alloc(TAR_BLOCK_SIZE, 0);
  Buffer.from(name, 'utf8').copy(header, 0, 0, 100);
  Buffer.from(formatOctal(mode, 8), 'ascii').copy(header, 100);
  Buffer.from(formatOctal(0, 8), 'ascii').copy(header, 108);
  Buffer.from(formatOctal(0, 8), 'ascii').copy(header, 116);
  Buffer.from(formatOctal(size, 12), 'ascii').copy(header, 124);
  Buffer.from(formatOctal(mtime, 12), 'ascii').copy(header, 136);
  header.fill(0x20, 148, 156);
  header[156] = typeflag.charCodeAt(0);
  Buffer.from('ustar\0', 'ascii').copy(header, 257);
  Buffer.from('00', 'ascii').copy(header, 263);
  let checksum = 0;
  for (let i = 0; i < TAR_BLOCK_SIZE; i++) checksum += header[i];
  Buffer.from(checksum.toString(8).padStart(6, '0') + '\0 ', 'ascii').copy(header, 148);
  return header;
}

function buildPaxRecord(key, value) {
  const payload = `${key}=${value}\n`;
  let totalLen = Buffer.byteLength(payload) + 1;
  while (true) {
    const candidate = `${totalLen} ${payload}`;
    const actualLen = Buffer.byteLength(candidate);
    if (actualLen === totalLen) return Buffer.from(candidate, 'utf8');
    totalLen = actualLen;
  }
}

function padTarBlock(buffer) {
  const rem = buffer.length % TAR_BLOCK_SIZE;
  if (rem === 0) return buffer;
  return Buffer.concat([buffer, Buffer.alloc(TAR_BLOCK_SIZE - rem, 0)]);
}

async function collectFiles(baseDir, currentDir, entries, filter) {
  const list = (await readdir(currentDir, { withFileTypes: true })).sort((a, b) => a.name.localeCompare(b.name));
  for (const dirent of list) {
    const fullPath = path.join(currentDir, dirent.name);
    const relPath = path.relative(baseDir, fullPath).replaceAll('\\', '/');
    if (filter && !filter(relPath, fullPath, dirent)) continue;
    if (dirent.isSymbolicLink()) {
      throw new Error(`核心热更新包不允许包含符号链接：${relPath}`);
    }
    if (dirent.isDirectory()) {
      entries.push({ relPath, fullPath, type: 'dir' });
      await collectFiles(baseDir, fullPath, entries, filter);
    } else if (dirent.isFile()) {
      entries.push({ relPath, fullPath, type: 'file' });
    }
  }
}

export async function createTarGz(sourceDir, outFile, { filter } = {}) {
  const entries = [];
  await collectFiles(sourceDir, sourceDir, entries, filter);
  const chunks = [];
  let fileCount = 0;
  const fixedMtime = 1700000000;
  for (const entry of entries) {
    const safePath = sanitizeArchiveEntryPath(entry.relPath);
    if (!safePath) continue;
    if (entry.type === 'dir') {
      const dirName = safePath.endsWith('/') ? safePath : `${safePath}/`;
      if (Buffer.byteLength(dirName) > 99) {
        const paxData = buildPaxRecord('path', dirName);
        chunks.push(buildTarHeader({ name: 'PaxHeader', mode: 0o644, size: paxData.length, mtime: fixedMtime, typeflag: 'x' }));
        chunks.push(padTarBlock(paxData));
      }
      chunks.push(buildTarHeader({ name: dirName.slice(0, 99), mode: 0o755, size: 0, mtime: fixedMtime, typeflag: '5' }));
      continue;
    }
    const content = await readFile(entry.fullPath);
    const info = await stat(entry.fullPath);
    const mode = (info.mode & 0o111) ? 0o755 : 0o644;
    if (Buffer.byteLength(safePath) > 99) {
      const paxData = buildPaxRecord('path', safePath);
      chunks.push(buildTarHeader({ name: 'PaxHeader', mode: 0o644, size: paxData.length, mtime: fixedMtime, typeflag: 'x' }));
      chunks.push(padTarBlock(paxData));
    }
    chunks.push(buildTarHeader({ name: safePath.slice(0, 99), mode, size: content.length, mtime: fixedMtime, typeflag: '0' }));
    if (content.length > 0) chunks.push(padTarBlock(content));
    fileCount++;
  }
  chunks.push(Buffer.alloc(TAR_BLOCK_SIZE * 2, 0));
  const tarBuffer = Buffer.concat(chunks);
  const gzBuffer = gzipSync(tarBuffer, { level: 9 });
  await mkdir(path.dirname(outFile), { recursive: true });
  await writeFile(outFile, gzBuffer);
  const sha256 = createHash('sha256').update(gzBuffer).digest('hex');
  return { size: gzBuffer.length, sha256, fileCount };
}

function parseOctal(buffer, start, end) {
  const raw = buffer.subarray(start, end).toString('ascii').replace(/\0.*$/, '').trim();
  if (!raw) return 0;
  const parsed = Number.parseInt(raw, 8);
  if (!Number.isFinite(parsed) || parsed < 0) throw new Error('TAR 头数值字段无效。');
  return parsed;
}

function parsePaxHeaders(buffer) {
  const result = {};
  let offset = 0;
  while (offset < buffer.length) {
    const space = buffer.indexOf(0x20, offset);
    if (space < 0) break;
    const len = Number.parseInt(buffer.subarray(offset, space).toString('ascii'), 10);
    if (!Number.isInteger(len) || len <= 0 || offset + len > buffer.length) break;
    const record = buffer.subarray(space + 1, offset + len).toString('utf8').replace(/\n$/, '');
    const eq = record.indexOf('=');
    if (eq > 0) result[record.slice(0, eq)] = record.slice(eq + 1);
    offset += len;
  }
  return result;
}

export async function extractTarGzSafe(archivePath, destDir) {
  const compressed = await readFile(archivePath);
  const tar = gunzipSync(compressed, { maxOutputLength: MAX_ARCHIVE_BYTES + 16 * 1024 * 1024 });
  await mkdir(destDir, { recursive: true });
  let offset = 0;
  let pendingPax = null;
  let totalBytes = 0;
  let fileCount = 0;

  while (offset + TAR_BLOCK_SIZE <= tar.length) {
    const header = tar.subarray(offset, offset + TAR_BLOCK_SIZE);
    offset += TAR_BLOCK_SIZE;
    if (header.every(byte => byte === 0)) break;

    const storedChecksum = parseOctal(header, 148, 156);
    let computed = 0;
    for (let i = 0; i < TAR_BLOCK_SIZE; i++) computed += (i >= 148 && i < 156) ? 0x20 : header[i];
    if (storedChecksum !== computed) throw new Error('TAR 校验和损坏。');

    const typeflag = String.fromCharCode(header[156] || 48);
    const size = parseOctal(header, 124, 136);
    const mode = parseOctal(header, 100, 108) & 0o777;
    const nameField = header.subarray(0, 100).toString('utf8').replace(/\0.*$/, '');
    const prefixField = header.subarray(345, 500).toString('utf8').replace(/\0.*$/, '');
    const defaultName = prefixField ? `${prefixField}/${nameField}` : nameField;

    const dataEnd = offset + size;
    if (dataEnd > tar.length) throw new Error('TAR 文件内容被截断。');
    const data = tar.subarray(offset, dataEnd);
    offset += Math.ceil(size / TAR_BLOCK_SIZE) * TAR_BLOCK_SIZE;

    if (typeflag === 'x') {
      pendingPax = parsePaxHeaders(data);
      continue;
    }
    if (typeflag === 'g') continue;
    const entryName = pendingPax?.path ?? defaultName;
    pendingPax = null;

    if (typeflag === '2' || typeflag === '1' || typeflag === '3' || typeflag === '4' || typeflag === '6') {
      throw new Error(`核心热更新包包含禁止的特殊条目类型（${typeflag}）：${entryName}`);
    }
    const safePath = sanitizeArchiveEntryPath(entryName);
    if (!safePath) continue;
    const target = resolveInside(destDir, safePath);

    if (typeflag === '5') {
      await mkdir(target, { recursive: true });
      continue;
    }
    if (typeflag !== '0' && typeflag !== '\0') {
      throw new Error(`核心热更新包包含不支持的条目类型（${typeflag}）：${entryName}`);
    }
    fileCount++;
    totalBytes += size;
    if (fileCount > MAX_ARCHIVE_FILES || totalBytes > MAX_ARCHIVE_BYTES) {
      throw new Error('更新包文件数量或解压体积超过安全上限。');
    }
    await mkdir(path.dirname(target), { recursive: true });
    await writeFile(target, data);
    if (process.platform !== 'win32' && mode) {
      await chmod(target, mode & 0o755).catch(() => {});
    }
  }
  return { fileCount, totalBytes };
}

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    table[i] = c >>> 0;
  }
  return table;
})();

function crc32(buffer) {
  let c = 0xffffffff;
  for (let i = 0; i < buffer.length; i++) c = CRC32_TABLE[(c ^ buffer[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

export function inspectZipEntries(zipBuffer) {
  let eocd = -1;
  const minPos = Math.max(0, zipBuffer.length - 65557);
  for (let pos = zipBuffer.length - 22; pos >= minPos; pos--) {
    if (zipBuffer.readUInt32LE(pos) === 0x06054b50) {
      eocd = pos;
      break;
    }
  }
  if (eocd < 0) throw new Error('无效的 ZIP 压缩包：缺少目录尾记录。');
  const entryCount = zipBuffer.readUInt16LE(eocd + 10);
  const cdSize = zipBuffer.readUInt32LE(eocd + 12);
  const cdOffset = zipBuffer.readUInt32LE(eocd + 16);
  if (cdOffset + cdSize > zipBuffer.length) throw new Error('ZIP 中央目录越界。');

  const entries = [];
  let cursor = cdOffset;
  let totalUncompressed = 0;
  for (let i = 0; i < entryCount; i++) {
    if (cursor + 46 > zipBuffer.length || zipBuffer.readUInt32LE(cursor) !== 0x02014b50) {
      throw new Error('ZIP 中央目录条目损坏。');
    }
    const versionMadeBy = zipBuffer.readUInt16LE(cursor + 4);
    const flags = zipBuffer.readUInt16LE(cursor + 8);
    const method = zipBuffer.readUInt16LE(cursor + 10);
    const expectedCrc = zipBuffer.readUInt32LE(cursor + 16);
    const compressedSize = zipBuffer.readUInt32LE(cursor + 20);
    const uncompressedSize = zipBuffer.readUInt32LE(cursor + 24);
    const nameLen = zipBuffer.readUInt16LE(cursor + 28);
    const extraLen = zipBuffer.readUInt16LE(cursor + 30);
    const commentLen = zipBuffer.readUInt16LE(cursor + 32);
    const externalAttrs = zipBuffer.readUInt32LE(cursor + 38);
    const localHeaderOffset = zipBuffer.readUInt32LE(cursor + 42);

    const rawName = zipBuffer.subarray(cursor + 46, cursor + 46 + nameLen).toString('utf8');
    cursor += 46 + nameLen + extraLen + commentLen;

    const isUnix = (versionMadeBy >> 8) === 3;
    const unixMode = (externalAttrs >>> 16) & 0xffff;
    const isSymlink = isUnix && ((unixMode & 0o170000) === 0o120000);
    const isDir = rawName.endsWith('/') || rawName.endsWith('\\');
    const safePath = sanitizeArchiveEntryPath(rawName);
    totalUncompressed += uncompressedSize;
    if (entries.length >= MAX_ARCHIVE_FILES || totalUncompressed > MAX_ARCHIVE_BYTES) {
      throw new Error('ZIP 压缩包体积或条目数超过安全上限。');
    }
    entries.push({
      rawName,
      safePath,
      isDir,
      isSymlink,
      flags,
      method,
      expectedCrc,
      compressedSize,
      uncompressedSize,
      unixMode: isUnix ? (unixMode & 0o777) : 0,
      localHeaderOffset,
    });
  }
  return entries;
}

export async function extractZipSafe(zipPath, destDir, { allowSymlinks = false } = {}) {
  const zipBuffer = await readFile(zipPath);
  const entries = inspectZipEntries(zipBuffer);
  await mkdir(destDir, { recursive: true });
  let fileCount = 0;
  let totalBytes = 0;

  for (const entry of entries) {
    if (entry.isSymlink && !allowSymlinks) {
      throw new Error(`ZIP 更新包包含禁止的符号链接：${entry.rawName}`);
    }
    if (!entry.safePath) continue;
    const target = resolveInside(destDir, entry.safePath);
    if (entry.isDir) {
      await mkdir(target, { recursive: true });
      continue;
    }
    const lh = entry.localHeaderOffset;
    if (lh + 30 > zipBuffer.length || zipBuffer.readUInt32LE(lh) !== 0x04034b50) {
      throw new Error(`ZIP 本地文件头损坏：${entry.rawName}`);
    }
    const localNameLen = zipBuffer.readUInt16LE(lh + 26);
    const localExtraLen = zipBuffer.readUInt16LE(lh + 28);
    const dataStart = lh + 30 + localNameLen + localExtraLen;
    const dataEnd = dataStart + entry.compressedSize;
    if (dataEnd > zipBuffer.length) throw new Error(`ZIP 文件数据越界：${entry.rawName}`);
    const compressed = zipBuffer.subarray(dataStart, dataEnd);
    let content;
    if (entry.method === 0) content = compressed;
    else if (entry.method === 8) content = inflateRawSync(compressed, { maxOutputLength: entry.uncompressedSize + 1024 });
    else throw new Error(`ZIP 不支持的压缩方式（${entry.method}）：${entry.rawName}`);

    if (content.length !== entry.uncompressedSize || crc32(content) !== entry.expectedCrc) {
      throw new Error(`ZIP 文件校验失败：${entry.rawName}`);
    }
    await mkdir(path.dirname(target), { recursive: true });
    await writeFile(target, content);
    if (process.platform !== 'win32' && entry.unixMode) {
      await chmod(target, entry.unixMode & 0o755).catch(() => {});
    }
    fileCount++;
    totalBytes += content.length;
  }
  return { fileCount, totalBytes };
}
