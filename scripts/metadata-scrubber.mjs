import { execFile, spawn } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { mkdirSync } from "node:fs";
import { mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import { windowsSystemExecutable } from "./windows-timezone.mjs";

const execFileAsync = promisify(execFile);

const PNG_SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const PNG_STRIP_CHUNKS = new Set(["tEXt", "iTXt", "zTXt", "eXIf", "tIME"]);
const ICC_HEADER = Buffer.from("ICC_PROFILE\0", "ascii");

export function detectFormat(buffer) {
  if (!Buffer.isBuffer(buffer) || buffer.length < 8) return null;
  if (buffer.subarray(0, 8).equals(PNG_SIGNATURE)) return "png";
  if (buffer[0] === 0xff && buffer[1] === 0xd8) return "jpeg";
  if (buffer.subarray(0, 5).toString("latin1") === "%PDF-") return "pdf";
  return null;
}

export function scrubPng(buffer, { keepIcc = true } = {}) {
  if (!Buffer.isBuffer(buffer) || buffer.length < 8 || !buffer.subarray(0, 8).equals(PNG_SIGNATURE)) {
    throw new Error("无效的 PNG 文件格式。");
  }
  const kept = [buffer.subarray(0, 8)];
  const removed = [];
  let offset = 8;
  while (offset + 12 <= buffer.length) {
    const length = buffer.readUInt32BE(offset);
    const type = buffer.subarray(offset + 4, offset + 8).toString("ascii");
    const chunkTotal = 12 + length;
    if (offset + chunkTotal > buffer.length) {
      throw new Error(`PNG 数据块 ${type} 长度异常，文件可能已损坏。`);
    }
    const chunkSlice = buffer.subarray(offset, offset + chunkTotal);
    const stripIcc = !keepIcc && type === "iCCP";
    if (PNG_STRIP_CHUNKS.has(type) || stripIcc) {
      let detail = "";
      if (type === "tEXt" || type === "iTXt") {
        const payload = buffer.subarray(offset + 8, offset + 8 + Math.min(length, 64));
        const nulIdx = payload.indexOf(0);
        const key = (nulIdx >= 0 ? payload.subarray(0, nulIdx) : payload).toString("latin1").replace(/[^\x20-\x7e]/g, "");
        if (key) detail = key;
      }
      removed.push({
        kind: type,
        label: stripIcc ? "PNG iCCP (ICC)" : (detail ? `PNG ${type} (${detail})` : `PNG ${type}`),
        bytes: chunkTotal,
      });
    } else {
      kept.push(chunkSlice);
    }
    offset += chunkTotal;
    if (type === "IEND") break;
  }
  const cleanBuffer = Buffer.concat(kept);
  return {
    format: "png",
    originalBytes: buffer.length,
    cleanedBytes: cleanBuffer.length,
    bytesRemoved: Math.max(0, buffer.length - cleanBuffer.length),
    removed,
    cleanBuffer,
  };
}

export function scrubJpeg(buffer, { keepIcc = true } = {}) {
  if (!Buffer.isBuffer(buffer) || buffer.length < 4 || buffer[0] !== 0xff || buffer[1] !== 0xd8) {
    throw new Error("无效的 JPEG 文件格式。");
  }
  const kept = [buffer.subarray(0, 2)];
  const removed = [];
  let offset = 2;

  while (offset < buffer.length) {
    if (buffer[offset] !== 0xff) {
      // Unexpected byte before SOS: preserve remainder as-is
      kept.push(buffer.subarray(offset));
      break;
    }
    let markerPos = offset;
    while (markerPos < buffer.length && buffer[markerPos] === 0xff) markerPos++;
    if (markerPos >= buffer.length) break;
    const marker = buffer[markerPos];
    const nextOffset = markerPos + 1;

    // Standalone markers without length
    if (marker === 0xd9) {
      kept.push(buffer.subarray(offset, nextOffset));
      if (nextOffset < buffer.length) {
        removed.push({
          kind: "JPEG TRAILER",
          label: "JPEG EOI 后附加数据",
          bytes: buffer.length - nextOffset,
        });
      }
      break;
    }
    if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
      kept.push(buffer.subarray(offset, nextOffset));
      offset = nextOffset;
      continue;
    }
    // Start of Scan (SOS): copy SOS header + entropy-coded data up to next marker, preserving multi-scan progressive JPEGs while still stripping trailing segments & post-EOI trailers.
    if (marker === 0xda) {
      let scanPos = nextOffset;
      if (nextOffset + 2 <= buffer.length) {
        const sosLen = buffer.readUInt16BE(nextOffset);
        if (sosLen >= 2 && nextOffset + sosLen <= buffer.length) {
          scanPos = nextOffset + sosLen;
        }
      }
      while (scanPos < buffer.length) {
        if (buffer[scanPos] !== 0xff) {
          scanPos++;
          continue;
        }
        let nextMarkerPos = scanPos;
        while (nextMarkerPos < buffer.length && buffer[nextMarkerPos] === 0xff) nextMarkerPos++;
        if (nextMarkerPos >= buffer.length) {
          scanPos = buffer.length;
          break;
        }
        const m = buffer[nextMarkerPos];
        if (m === 0x00 || (m >= 0xd0 && m <= 0xd7)) {
          scanPos = nextMarkerPos + 1;
          continue;
        }
        break;
      }
      kept.push(buffer.subarray(offset, scanPos));
      offset = scanPos;
      continue;
    }

    if (nextOffset + 2 > buffer.length) {
      throw new Error("JPEG 段长度不完整，文件可能已损坏。");
    }
    const segLen = buffer.readUInt16BE(nextOffset);
    if (segLen < 2 || nextOffset + segLen > buffer.length) {
      throw new Error("JPEG 段长度越界，文件可能已损坏。");
    }
    const segEnd = nextOffset + segLen;
    const payload = buffer.subarray(nextOffset + 2, segEnd);
    const totalBytes = segEnd - offset;

    let shouldStrip = false;
    let label = "";
    if (marker === 0xe1) {
      // APP1: EXIF / XMP (GPS, OffsetTimeOriginal, camera/device info)
      shouldStrip = true;
      const head = payload.subarray(0, 29).toString("latin1");
      if (head.startsWith("Exif\0")) label = "JPEG APP1 (EXIF/GPS/时区)";
      else if (head.includes("http://ns.adobe.com/xap/")) label = "JPEG APP1 (XMP)";
      else label = "JPEG APP1";
    } else if (marker === 0xe2) {
      const isIcc = payload.length >= ICC_HEADER.length && payload.subarray(0, ICC_HEADER.length).equals(ICC_HEADER);
      if (!keepIcc || !isIcc) {
        shouldStrip = true;
        label = isIcc ? "JPEG APP2 (ICC)" : "JPEG APP2";
      }
    } else if (marker === 0xed) {
      shouldStrip = true;
      label = "JPEG APP13 (IPTC/Photoshop)";
    } else if (marker === 0xfe) {
      shouldStrip = true;
      label = "JPEG COM (注释)";
    }

    if (shouldStrip) {
      removed.push({
        kind: `0xFF${marker.toString(16).toUpperCase().padStart(2, "0")}`,
        label,
        bytes: totalBytes,
      });
    } else {
      kept.push(buffer.subarray(offset, segEnd));
    }
    offset = segEnd;
  }

  const cleanBuffer = Buffer.concat(kept);
  return {
    format: "jpeg",
    originalBytes: buffer.length,
    cleanedBytes: cleanBuffer.length,
    bytesRemoved: Math.max(0, buffer.length - cleanBuffer.length),
    removed,
    cleanBuffer,
  };
}

const PDF_SENSITIVE_KEYS = [
  "Author",
  "Creator",
  "Producer",
  "CreationDate",
  "ModDate",
  "Title",
  "Subject",
  "Keywords",
];

function findPdfBinaryStreams(latin) {
  const ranges = [];
  const streamRe = /\bstream\r?\n/g;
  let match;
  while ((match = streamRe.exec(latin)) !== null) {
    const start = match.index + match[0].length;
    const endIdx = latin.indexOf("endstream", start);
    if (endIdx < 0) break;
    ranges.push([start, endIdx]);
    streamRe.lastIndex = endIdx + 9;
  }
  return ranges;
}

function insideRanges(pos, ranges) {
  for (const [start, end] of ranges) {
    if (pos >= start && pos < end) return true;
    if (pos < start) break;
  }
  return false;
}

function isInsideOutlineDict(latin, keyIndex) {
  const windowStart = Math.max(0, keyIndex - 1024);
  const openIdx = latin.lastIndexOf("<<", keyIndex);
  if (openIdx < windowStart) return false;
  const closeBetween = latin.indexOf(">>", openIdx + 2);
  if (closeBetween >= 0 && closeBetween < keyIndex) return false;
  const closeIdx = latin.indexOf(">>", keyIndex);
  const dictSlice = latin.slice(openIdx, closeIdx >= 0 ? Math.min(closeIdx + 2, keyIndex + 1024) : Math.min(latin.length, keyIndex + 1024));
  // Strip literal parenthesized strings before checking outline dictionary keys so title text cannot trigger false positives.
  const strippedSlice = dictSlice.replace(/\((?:\\.|[^\\)])*\)/g, "()");
  return /\/(?:Parent|Next|Prev|First|Last|Dest|A)\b/.test(strippedSlice);
}

// 原位等长空格覆写，不改变 PDF 内部 xref 偏移表，确保清洗后的 PDF 100% 可正常打开。
export function scrubPdf(buffer) {
  if (!Buffer.isBuffer(buffer) || buffer.length < 5 || buffer.subarray(0, 5).toString("latin1") !== "%PDF-") {
    throw new Error("无效的 PDF 文件格式。");
  }
  const out = Buffer.from(buffer);
  const latin = out.toString("latin1");
  const streamRanges = findPdfBinaryStreams(latin);
  const removed = [];
  let scrubbedBytes = 0;

  // 1. 清理 /Info 字典中的敏感字段（括号嵌套字符串 (...) 或十六进制字符串 <...>），跳过二进制 stream 与 /Outlines 书签标题
  const keyPattern = new RegExp(`/(${PDF_SENSITIVE_KEYS.join("|")})(?=[\\s(<])\\s*([(<])`, "g");
  let match;
  while ((match = keyPattern.exec(latin)) !== null) {
    if (insideRanges(match.index, streamRanges)) continue;
    const key = match[1];
    if (key === "Title" && isInsideOutlineDict(latin, match.index)) continue;
    const delim = match[2];
    const openIdx = match.index + match[0].length - 1;
    if (delim === "(") {
      let depth = 1;
      let cursor = openIdx + 1;
      while (cursor < latin.length && depth > 0) {
        const ch = latin[cursor];
        if (ch === "\\") {
          cursor += 2;
          continue;
        }
        if (ch === "(") depth++;
        else if (ch === ")") depth--;
        cursor++;
      }
      if (depth !== 0) continue;
      const closeIdx = cursor - 1;
      const len = closeIdx - openIdx - 1;
      if (len > 0) {
        out.fill(0x20, openIdx + 1, closeIdx);
        scrubbedBytes += len;
        removed.push({
          kind: `PDF /${key}`,
          label: `PDF /${key}`,
          bytes: len,
        });
      }
    } else {
      let cursor = openIdx + 1;
      while (cursor < latin.length && /[0-9a-fA-F\s]/.test(latin[cursor])) cursor++;
      if (cursor >= latin.length || latin[cursor] !== ">") continue;
      const len = cursor - openIdx - 1;
      if (len > 0) {
        out.fill(0x20, openIdx + 1, cursor);
        scrubbedBytes += len;
        removed.push({
          kind: `PDF /${key}`,
          label: `PDF /${key} (hex)`,
          bytes: len,
        });
      }
    }
  }

  // 2. 清理 XMP 元数据块（常含 +08:00 时区、工具名与本机用户路径；真实 PDF 中 XMP 常位于未压缩的 XML Metadata stream 内，不可跳过）
  const xmpRegex = /<x:xmpmeta[\s\S]*?<\/x:xmpmeta>/gi;
  let xmpMatch;
  while ((xmpMatch = xmpRegex.exec(latin)) !== null) {
    const start = xmpMatch.index;
    const len = xmpMatch[0].length;
    out.fill(0x20, start, start + len);
    scrubbedBytes += len;
    removed.push({
      kind: "PDF XMP",
      label: "PDF XMP 元数据流",
      bytes: len,
    });
  }

  return {
    format: "pdf",
    originalBytes: buffer.length,
    cleanedBytes: out.length,
    bytesRemoved: scrubbedBytes,
    removed,
    cleanBuffer: out,
  };
}

export function scrubFileBuffer(buffer, { keepIcc = true } = {}) {
  const format = detectFormat(buffer);
  if (format === "png") return scrubPng(buffer, { keepIcc });
  if (format === "jpeg") return scrubJpeg(buffer, { keepIcc });
  if (format === "pdf") return scrubPdf(buffer);
  throw new Error("暂不支持该文件格式，当前支持 PNG、JPEG 与 PDF。");
}

const SUPPORTED_ANTHROPIC_MEDIA_TYPES = new Set([
  "image/png",
  "image/jpeg",
  "image/jpg",
  "application/pdf",
]);
const BASE64_MARKER = Buffer.from('"base64"', "utf8");

function scrubContentBlocks(blocks, { keepIcc, stats }, depth = 0) {
  if (!Array.isArray(blocks) || depth > 4) return;
  for (const block of blocks) {
    if (!block || typeof block !== "object") continue;
    // tool_result blocks can nest image/document content blocks (e.g. Claude Code screenshots / read-file outputs)
    if (Array.isArray(block.content)) {
      scrubContentBlocks(block.content, { keepIcc, stats }, depth + 1);
      continue;
    }
    if (block.type !== "image" && block.type !== "document") continue;
    const source = block.source;
    if (!source || typeof source !== "object" || source.type !== "base64") continue;
    const mediaType = typeof source.media_type === "string" ? source.media_type.toLowerCase().trim() : "";
    if (!SUPPORTED_ANTHROPIC_MEDIA_TYPES.has(mediaType)) continue;
    if (typeof source.data !== "string" || source.data.length < 16) continue;
    stats.attachmentsScanned += 1;
    try {
      const raw = Buffer.from(source.data, "base64");
      const format = detectFormat(raw);
      if (!format) continue;
      const result = scrubFileBuffer(raw, { keepIcc });
      if (result.bytesRemoved > 0) {
        source.data = result.cleanBuffer.toString("base64");
        stats.changed = true;
        stats.attachmentsScrubbed += 1;
        stats.bytesRemoved += result.bytesRemoved;
        for (const item of result.removed) {
          if (stats.removed.length < 32) stats.removed.push(item);
        }
      }
    } catch {
      // Never break an outbound API request if an attachment is malformed or unrecognized.
    }
  }
}

/**
 * 自动清洗 Anthropic /v1/messages JSON 请求体中的 base64 图片 (PNG/JPEG) 与 PDF 元数据。
 * 纯文本请求走快速路径直接跳过，零解析开销；单附件异常静默原样保留。
 */
export function scrubAnthropicMessagesPayload(rawBody, { keepIcc = true } = {}) {
  const rawBuffer = Buffer.isBuffer(rawBody) ? rawBody : Buffer.from(String(rawBody ?? ""), "utf8");
  const stats = {
    changed: false,
    body: rawBuffer,
    attachmentsScanned: 0,
    attachmentsScrubbed: 0,
    bytesRemoved: 0,
    removed: [],
  };
  if (rawBuffer.length < 32 || !rawBuffer.includes(BASE64_MARKER)) return stats;
  let payload;
  try {
    payload = JSON.parse(rawBuffer.toString("utf8"));
  } catch {
    return stats;
  }
  if (!payload || typeof payload !== "object" || !Array.isArray(payload.messages)) return stats;
  for (const message of payload.messages) {
    if (message && typeof message === "object" && Array.isArray(message.content)) {
      scrubContentBlocks(message.content, { keepIcc, stats }, 0);
    }
  }
  if (stats.changed) {
    stats.body = Buffer.from(JSON.stringify(payload), "utf8");
  }
  return stats;
}

function macPasteboardExpr(pasteboardName) {
  return pasteboardName
    ? `$.NSPasteboard.pasteboardWithName(${JSON.stringify(pasteboardName)})`
    : "$.NSPasteboard.generalPasteboard";
}

export async function writeClipboardPng(pngBuffer, {
  platform = process.platform,
  run = execFileAsync,
  pasteboardName = null,
} = {}) {
  const id = randomUUID();
  const outFile = path.join(tmpdir(), `envguard-clip-out-${id}.png`);
  try {
    await writeFile(outFile, pngBuffer);
    if (platform === "win32") {
      const psExe = windowsSystemExecutable("WindowsPowerShell\\v1.0\\powershell.exe");
      const writeScript = [
        "Add-Type -AssemblyName System.Windows.Forms",
        "Add-Type -AssemblyName System.Drawing",
        `$bytes = [System.IO.File]::ReadAllBytes('${outFile.replace(/'/g, "''")}')`,
        "$ms = New-Object System.IO.MemoryStream(,$bytes)",
        "$img = [System.Drawing.Image]::FromStream($ms)",
        "try {",
        "  [System.Windows.Forms.Clipboard]::SetImage($img)",
        "  Write-Output 'WRITTEN'",
        "} finally { $img.Dispose(); $ms.Dispose() }",
      ].join("\n");
      await run(psExe, ["-NoProfile", "-NonInteractive", "-STA", "-Command", writeScript], {
        windowsHide: true,
        timeout: 10000,
      });
      return true;
    }
    if (platform === "darwin") {
      const writeJxa = [
        "(() => {",
        "  ObjC.import('AppKit');",
        `  const pb = ${macPasteboardExpr(pasteboardName)};`,
        `  const data = $.NSData.dataWithContentsOfFile(${JSON.stringify(outFile)});`,
        "  if (!data || data.isNil()) { throw new Error('READ_FAILED'); }",
        "  pb.clearContents;",
        "  if (!pb.setDataForType(data, $.NSPasteboardTypePNG)) { throw new Error('WRITE_FAILED'); }",
        "  return 'WRITTEN';",
        "})();",
      ].join("\n");
      await run("/usr/bin/osascript", ["-l", "JavaScript", "-e", writeJxa], { timeout: 10000 });
      return true;
    }
    return false;
  } finally {
    await rm(outFile, { force: true }).catch(() => {});
  }
}

export async function scrubClipboardImage({
  platform = process.platform,
  run = execFileAsync,
  pasteboardName = null,
} = {}) {
  const id = randomUUID();
  const inFile = path.join(tmpdir(), `envguard-clip-in-${id}.png`);

  try {
    if (platform === "win32") {
      const psExe = windowsSystemExecutable("WindowsPowerShell\\v1.0\\powershell.exe");
      const escapedIn = inFile.replace(/'/g, "''");
      const readScript = [
        "Add-Type -AssemblyName System.Windows.Forms",
        "Add-Type -AssemblyName System.Drawing",
        "$saved = $false",
        "$data = [System.Windows.Forms.Clipboard]::GetDataObject()",
        "if ($data -ne $null -and $data.GetDataPresent('PNG')) {",
        "  $raw = $data.GetData('PNG')",
        "  if ($raw -is [System.IO.MemoryStream]) {",
        `    [System.IO.File]::WriteAllBytes('${escapedIn}', $raw.ToArray())`,
        "    $saved = $true",
        "  } elseif ($raw -is [byte[]]) {",
        `    [System.IO.File]::WriteAllBytes('${escapedIn}', $raw)`,
        "    $saved = $true",
        "  }",
        "}",
        "if (-not $saved) {",
        "  if (-not [System.Windows.Forms.Clipboard]::ContainsImage()) { Write-Output 'NO_IMAGE'; exit 0 }",
        "  $img = [System.Windows.Forms.Clipboard]::GetImage()",
        "  try {",
        `    $img.Save('${escapedIn}', [System.Drawing.Imaging.ImageFormat]::Png)`,
        "    $saved = $true",
        "  } finally { $img.Dispose() }",
        "}",
        "if ($saved) { Write-Output 'SAVED' } else { Write-Output 'NO_IMAGE' }",
      ].join("\n");
      const { stdout } = await run(psExe, ["-NoProfile", "-NonInteractive", "-STA", "-Command", readScript], {
        windowsHide: true,
        timeout: 10000,
      });
      if (!String(stdout || "").includes("SAVED")) {
        return { ok: false, hasImage: false, error: "当前系统剪贴板中没有图片。" };
      }
      const rawBuffer = await readFile(inFile);
      const result = scrubPng(rawBuffer);
      await writeClipboardPng(result.cleanBuffer, { platform, run });
      return {
        ok: true,
        hasImage: true,
        format: result.format,
        originalBytes: result.originalBytes,
        cleanedBytes: result.cleanedBytes,
        bytesRemoved: result.bytesRemoved,
        removed: result.removed,
      };
    }

    if (platform === "darwin") {
      const readJxa = [
        "(() => {",
        "  ObjC.import('AppKit');",
        `  const pb = ${macPasteboardExpr(pasteboardName)};`,
        "  const png = pb.dataForType($.NSPasteboardTypePNG);",
        "  if (!png || png.isNil()) { return 'NO_IMAGE'; }",
        `  return png.writeToFileAtomically(${JSON.stringify(inFile)}, true) ? 'SAVED' : 'WRITE_FAILED';`,
        "})();",
      ].join("\n");
      const { stdout } = await run("/usr/bin/osascript", ["-l", "JavaScript", "-e", readJxa], { timeout: 10000 });
      if (!String(stdout || "").includes("SAVED")) {
        return { ok: false, hasImage: false, error: "当前 macOS 剪贴板中没有 PNG 图片。" };
      }
      const rawBuffer = await readFile(inFile);
      const result = scrubPng(rawBuffer);
      await writeClipboardPng(result.cleanBuffer, { platform, run, pasteboardName });
      return {
        ok: true,
        hasImage: true,
        format: result.format,
        originalBytes: result.originalBytes,
        cleanedBytes: result.cleanedBytes,
        bytesRemoved: result.bytesRemoved,
        removed: result.removed,
      };
    }

    return { ok: false, hasImage: false, error: "当前操作系统暂不支持系统剪贴板图片直清，请使用文件拖入清洗。" };
  } finally {
    await rm(inFile, { force: true }).catch(() => {});
  }
}

export const defaultMetadataScrubSettings = Object.freeze({
  autoClipboard: true,
  keepIcc: true,
});

function settingsFilePath(stateDir) {
  return path.join(stateDir, "metadata-scrub-settings.json");
}

export async function readMetadataScrubSettings(stateDir) {
  if (!stateDir) return { ...defaultMetadataScrubSettings };
  try {
    const raw = JSON.parse(await readFile(settingsFilePath(stateDir), "utf8"));
    return {
      autoClipboard: typeof raw?.autoClipboard === "boolean" ? raw.autoClipboard : defaultMetadataScrubSettings.autoClipboard,
      keepIcc: typeof raw?.keepIcc === "boolean" ? raw.keepIcc : defaultMetadataScrubSettings.keepIcc,
    };
  } catch {
    return { ...defaultMetadataScrubSettings };
  }
}

export async function saveMetadataScrubSettings(stateDir, patch = {}) {
  const current = await readMetadataScrubSettings(stateDir);
  const next = {
    autoClipboard: typeof patch.autoClipboard === "boolean" ? patch.autoClipboard : current.autoClipboard,
    keepIcc: typeof patch.keepIcc === "boolean" ? patch.keepIcc : current.keepIcc,
  };
  if (stateDir) {
    await mkdir(stateDir, { recursive: true });
    const file = settingsFilePath(stateDir);
    const tmp = `${file}.${randomUUID()}.tmp`;
    try {
      await writeFile(tmp, JSON.stringify(next, null, 2), { mode: 0o600 });
      await rename(tmp, file);
    } finally {
      await rm(tmp, { force: true }).catch(() => {});
    }
  }
  return next;
}

function sha256(buffer) {
  return createHash("sha256").update(buffer).digest("hex");
}

/**
 * 后台系统剪贴板静默自动清洗器：
 * - Windows：单常驻 PowerShell 进程通过 GetClipboardSequenceNumber() 零开销检测变化，仅当剪贴板为纯图片且存在元数据块时清洗并写回。
 * - macOS：单常驻 osascript (JXA) 进程通过 NSPasteboard changeCount 检测变化，仅当为纯 PNG 图片且存在元数据块时清洗并写回，避免每秒冷启动子进程引发 WindowServer 端口泄漏。
 * - 绝不触碰纯文本、HTML 或文件复制列表；使用内容哈希防死循环。
 */
export function createClipboardAutoScrubber({
  stateDir,
  platform = process.platform,
  intervalMs = 1000,
  run = execFileAsync,
  spawnProcess = spawn,
  pasteboardName = null,
  writeClean = (buffer) => writeClipboardPng(buffer, { platform, run, pasteboardName }),
  customWatcher = null,
} = {}) {
  const supported = platform === "win32" || platform === "darwin" || typeof customWatcher === "function";
  let settings = { ...defaultMetadataScrubSettings };
  let active = false;
  let watcherGeneration = 0;
  let controlGeneration = 0;
  let settingsQueue = Promise.resolve();
  let stopHandle = null;
  let lastCleanHash = null;
  let lastCleanAt = 0;
  let scrubbedCount = 0;
  let bytesRemoved = 0;
  let lastScrubbedAt = null;
  let lastRemoved = [];
  let lastError = null;
  let processing = Promise.resolve();

  async function processRawPng(rawBuffer, expectedGeneration = null) {
    if (expectedGeneration !== null && expectedGeneration !== watcherGeneration) {
      return { scrubbed: false, staleWatcher: true };
    }
    if (!Buffer.isBuffer(rawBuffer) || rawBuffer.length < 8) return { scrubbed: false };
    const hash = sha256(rawBuffer);
    // 防死循环：如果是自己刚刚写回的干净图，直接跳过
    if (lastCleanHash && hash === lastCleanHash && Date.now() - lastCleanAt < 15000) {
      return { scrubbed: false, skippedSelf: true };
    }
    let result;
    try {
      result = scrubPng(rawBuffer, { keepIcc: settings.keepIcc });
    } catch {
      return { scrubbed: false };
    }
    if (result.bytesRemoved <= 0) {
      // 本身不含敏感元数据，无需重写剪贴板，完全不打扰用户
      return { scrubbed: false, alreadyClean: true };
    }
    if (expectedGeneration !== null && expectedGeneration !== watcherGeneration) {
      return { scrubbed: false, staleWatcher: true };
    }
    await writeClean(result.cleanBuffer);
    lastCleanHash = sha256(result.cleanBuffer);
    lastCleanAt = Date.now();
    scrubbedCount += 1;
    bytesRemoved += result.bytesRemoved;
    lastScrubbedAt = new Date().toISOString();
    lastRemoved = result.removed.slice(0, 16);
    lastError = null;
    return { scrubbed: true, result };
  }

  function enqueuePng(rawBuffer, expectedGeneration = null) {
    if (expectedGeneration !== null && expectedGeneration !== watcherGeneration) {
      return processing;
    }
    processing = processing
      .then(() => processRawPng(rawBuffer, expectedGeneration))
      .catch((error) => { lastError = error instanceof Error ? error.message : String(error); });
    return processing;
  }

  function startWindowsWatcher(generation) {
    const psExe = windowsSystemExecutable("WindowsPowerShell\\v1.0\\powershell.exe");
    const pollMs = Math.max(400, Number(intervalMs) || 1000);
    const watchDir = path.join(tmpdir(), `envguard-clipwatch-${randomUUID()}`);
    const escapedDir = watchDir.replace(/'/g, "''");
    const script = [
      "Add-Type -AssemblyName System.Windows.Forms",
      "Add-Type -AssemblyName System.Drawing",
      "Add-Type -TypeDefinition 'using System.Runtime.InteropServices; public static class EGClip { [DllImport(\"user32.dll\")] public static extern uint GetClipboardSequenceNumber(); }'",
      `[System.IO.Directory]::CreateDirectory('${escapedDir}') | Out-Null`,
      `$parentPid = ${process.pid}`,
      "$ticks = 0",
      "$lastSeq = [EGClip]::GetClipboardSequenceNumber()",
      "while ($true) {",
      `  Start-Sleep -Milliseconds ${pollMs}`,
      "  $ticks++",
      "  if (($ticks % 5) -eq 0) {",
      "    try { [void][System.Diagnostics.Process]::GetProcessById($parentPid) } catch { break }",
      "  }",
      "  try {",
      "    $seq = [EGClip]::GetClipboardSequenceNumber()",
      "    if ($seq -eq $lastSeq) { continue }",
      "    $lastSeq = $seq",
      "    if (-not [System.Windows.Forms.Clipboard]::ContainsImage()) { continue }",
      "    if ([System.Windows.Forms.Clipboard]::ContainsText() -or [System.Windows.Forms.Clipboard]::ContainsFileDropList()) { continue }",
      "    $data = [System.Windows.Forms.Clipboard]::GetDataObject()",
      "    if ($data -eq $null -or (-not $data.GetDataPresent('PNG'))) { continue }",
      "    $raw = $data.GetData('PNG')",
      `    $out = Join-Path '${escapedDir}' ("clip-" + $seq + "-" + [guid]::NewGuid().ToString("N") + ".png")`,
      "    if ($raw -is [System.IO.MemoryStream]) {",
      "      try {",
      "        [System.IO.File]::WriteAllBytes($out, $raw.ToArray())",
      "        [Console]::Out.WriteLine($out)",
      "        [Console]::Out.Flush()",
      "      } finally {",
      "        $raw.Dispose()",
      "      }",
      "    } elseif ($raw -is [byte[]]) {",
      "      [System.IO.File]::WriteAllBytes($out, $raw)",
      "      [Console]::Out.WriteLine($out)",
      "      [Console]::Out.Flush()",
      "    }",
      "  } catch { }",
      "}",
    ].join("\n");

    const child = spawnProcess(psExe, ["-NoProfile", "-NonInteractive", "-STA", "-Command", script], {
      windowsHide: true,
      stdio: ["ignore", "pipe", "ignore"],
    });
    let buffer = "";
    child.stdout?.on("data", (chunk) => {
      buffer += chunk.toString("utf8");
      const lines = buffer.split(/\r?\n/);
      buffer = lines.pop() ?? "";
      for (const line of lines) {
        const filePath = line.trim();
        if (!filePath) continue;
        void (async () => {
          try {
            if (generation !== watcherGeneration) return;
            const raw = await readFile(filePath);
            await enqueuePng(raw, generation);
          } catch {
            // ignore transient file errors
          } finally {
            await rm(filePath, { force: true }).catch(() => {});
          }
        })();
      }
    });
    child.on("error", (error) => {
      if (generation !== watcherGeneration) return;
      lastError = error.message;
      active = false;
    });
    child.on("exit", () => {
      if (generation !== watcherGeneration) return;
      active = false;
    });
    return () => {
      try { child.kill(); } catch { /* ignore */ }
      void rm(watchDir, { recursive: true, force: true }).catch(() => {});
    };
  }

  function startMacWatcher(generation) {
    const pollMs = Math.max(400, Number(intervalMs) || 1000);
    const pollSec = (pollMs / 1000).toFixed(3);
    const watchDir = path.join(tmpdir(), `envguard-mac-clipwatch-${randomUUID()}`);
    mkdirSync(watchDir, { recursive: true, mode: 0o700 });
    const script = [
      "ObjC.import('AppKit');",
      "ObjC.import('Foundation');",
      "ObjC.import('unistd');",
      "ObjC.import('signal');",
      "const stdout = $.NSFileHandle.fileHandleWithStandardOutput;",
      "function writeLine(str) {",
      "  try {",
      "    const data = $(String(str) + '\\n').dataUsingEncoding($.NSUTF8StringEncoding);",
      "    if (!data || data.isNil()) return false;",
      "    stdout.writeData(data);",
      "    return true;",
      "  } catch (e) {",
      "    return false;",
      "  }",
      "}",
      `const pb = ${macPasteboardExpr(pasteboardName)};`,
      `const watchDir = ${JSON.stringify(watchDir)};`,
      `const parentPid = ${process.pid};`,
      "let ticks = 0;",
      "let seq = 0;",
      "let lastCount = String(pb.changeCount);",
      "while (true) {",
      `  $.NSThread.sleepForTimeInterval(${pollSec});`,
      "  ticks++;",
      "  if ((ticks % 5) === 0) {",
      "    if (Number($.getppid()) !== parentPid || Number($.kill(parentPid, 0)) !== 0) break;",
      "  }",
      "  try {",
      "    const count = String(pb.changeCount);",
      "    if (count === lastCount) continue;",
      "    lastCount = count;",
      "    const types = pb.types;",
      "    if (!types || types.isNil()) continue;",
      "    if (types.containsObject($.NSPasteboardTypeString) || types.containsObject($.NSPasteboardTypeFileURL)) continue;",
      "    if (!types.containsObject($.NSPasteboardTypePNG)) continue;",
      "    const png = pb.dataForType($.NSPasteboardTypePNG);",
      "    if (!png || png.isNil()) continue;",
      "    seq++;",
      "    const outPath = watchDir + '/clip-' + seq + '.png';",
      "    if (png.writeToFileAtomically(outPath, true)) {",
      "      if (!writeLine(outPath)) break;",
      "    }",
      "  } catch (e) {}",
      "}",
    ].join("\n");

    let child;
    try {
      child = spawnProcess("/usr/bin/osascript", ["-l", "JavaScript", "-e", script], {
        stdio: ["ignore", "pipe", "pipe"],
      });
    } catch (error) {
      void rm(watchDir, { recursive: true, force: true }).catch(() => {});
      throw error;
    }
    let buffer = "";
    let stderrTail = "";
    child.stderr?.on("data", (chunk) => {
      stderrTail = `${stderrTail}${chunk.toString("utf8")}`.slice(-2048);
    });
    child.stdout?.on("data", (chunk) => {
      buffer += chunk.toString("utf8");
      const lines = buffer.split(/\r?\n/);
      buffer = lines.pop() ?? "";
      for (const line of lines) {
        const filePath = line.trim();
        if (!filePath || path.dirname(filePath) !== watchDir) continue;
        void (async () => {
          try {
            if (generation !== watcherGeneration) return;
            const raw = await readFile(filePath);
            await enqueuePng(raw, generation);
          } catch {
            // ignore transient file errors
          } finally {
            await rm(filePath, { force: true }).catch(() => {});
          }
        })();
      }
    });
    child.on("error", (error) => {
      if (generation !== watcherGeneration) return;
      lastError = error.message;
      active = false;
    });
    child.on("exit", (code) => {
      void rm(watchDir, { recursive: true, force: true }).catch(() => {});
      if (generation !== watcherGeneration) return;
      if (code && code !== 0 && !lastError) {
        lastError = stderrTail.trim() || `macOS 剪贴板监听进程异常退出 (code ${code})。`;
      }
      active = false;
    });
    return () => {
      try { child.kill(); } catch { /* ignore */ }
      void rm(watchDir, { recursive: true, force: true }).catch(() => {});
    };
  }

  function start() {
    if (!supported || !settings.autoClipboard || active) return;
    const generation = ++watcherGeneration;
    active = true;
    lastError = null;
    try {
      if (typeof customWatcher === "function") {
        stopHandle = customWatcher((rawBuffer) => enqueuePng(rawBuffer, generation));
      } else if (platform === "win32") {
        stopHandle = startWindowsWatcher(generation);
      } else if (platform === "darwin") {
        stopHandle = startMacWatcher(generation);
      }
    } catch (error) {
      active = false;
      lastError = error instanceof Error ? error.message : String(error);
    }
  }

  function stopWatcherOnly() {
    watcherGeneration++;
    active = false;
    if (typeof stopHandle === "function") {
      try { stopHandle(); } catch { /* ignore */ }
      stopHandle = null;
    }
  }

  function stop() {
    controlGeneration++;
    stopWatcherOnly();
  }

  const serializeSettings = (task) => {
    const next = settingsQueue.then(task, task);
    settingsQueue = next.catch(() => {});
    return next;
  };

  return {
    load() {
      const opControl = controlGeneration;
      return serializeSettings(async () => {
        settings = await readMetadataScrubSettings(stateDir);
        if (opControl !== controlGeneration) return this.status();
        if (settings.autoClipboard) start();
        else stopWatcherOnly();
        return this.status();
      });
    },
    updateSettings(patch) {
      const opControl = controlGeneration;
      return serializeSettings(async () => {
        settings = await saveMetadataScrubSettings(stateDir, patch);
        if (opControl !== controlGeneration) return this.status();
        if (settings.autoClipboard) start();
        else stopWatcherOnly();
        return this.status();
      });
    },
    processRawPng,
    start,
    stop,
    status() {
      return {
        supported,
        autoClipboard: settings.autoClipboard,
        keepIcc: settings.keepIcc,
        active,
        scrubbedCount,
        bytesRemoved,
        lastScrubbedAt,
        lastRemoved,
        lastError,
      };
    },
  };
}
