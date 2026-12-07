import { readFileSync } from 'node:fs';
import { transportRequest } from './gateway-diagnostics.mjs';

const defaultSubscriptionNotionUrl = 'https://transparent-fountain-7c3.notion.site/42f1a5274ffc80ab8820c831f943a158';
const maxResponseBytes = 1024 * 1024;

function runtimeManifest() {
  try { return JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')); }
  catch { return null; }
}

function runtimeSourceUrl() {
  const configured = runtimeManifest()?.envguardcc?.subscriptionNotionUrl;
  return typeof configured === 'string' && configured.trim() ? configured.trim() : null;
}

function formatUuid(hex32) {
  const clean = hex32.toLowerCase();
  return `${clean.slice(0, 8)}-${clean.slice(8, 12)}-${clean.slice(12, 16)}-${clean.slice(16, 20)}-${clean.slice(20)}`;
}

export function parseNotionSource(value) {
  if (value === undefined || value === null) return null;
  if (typeof value !== 'string') return false;
  const trimmed = value.trim();
  if (!trimmed || ['off', 'none', 'disabled', 'false'].includes(trimmed.toLowerCase())) return null;
  let parsed;
  try { parsed = new URL(trimmed); } catch { return false; }
  if (!['https:', 'http:'].includes(parsed.protocol) || parsed.username || parsed.password) return false;
  const dashed = parsed.pathname.match(/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/i);
  const compact = parsed.pathname.match(/([0-9a-f]{32})(?:[^0-9a-f]|$)/i);
  const pageId = dashed ? dashed[1].toLowerCase() : compact ? formatUuid(compact[1]) : null;
  if (!pageId) return false;
  return {
    sourceUrl: trimmed,
    origin: parsed.origin,
    endpoint: new URL('/api/v3/loadPageChunk', parsed.origin),
    pageId,
  };
}

function unwrapBlock(entry) {
  if (!entry || typeof entry !== 'object') return null;
  const first = entry.value;
  if (!first || typeof first !== 'object') return null;
  if (first.value && typeof first.value === 'object' && typeof first.value.type === 'string') return first.value;
  return typeof first.type === 'string' ? first : null;
}

function richTextToPlain(segments) {
  if (!Array.isArray(segments)) return '';
  return segments
    .map((segment) => (Array.isArray(segment) ? String(segment[0] ?? '') : ''))
    .join('')
    .trim();
}

export function parsePriceText(rawText) {
  const text = String(rawText ?? '').trim();
  if (!text) return { priceText: '', priceNumber: null, currency: '¥' };
  const currency = /US\$|\$|USD/i.test(text) ? 'US$' : /€|EUR/i.test(text) ? '€' : '¥';
  const match = text.replace(/,/g, '').match(/\d+(?:\.\d+)?/);
  if (!match) return { priceText: text, priceNumber: null, currency };
  const value = Number(match[0]);
  if (!Number.isFinite(value) || value < 0) return { priceText: text, priceNumber: null, currency };
  return { priceText: text, priceNumber: value, currency };
}

function resolveColumns(columnOrder, headerProps) {
  const keys = columnOrder.length ? columnOrder : Object.keys(headerProps || {});
  const byRole = { group: null, name: null, price: null, note: null };
  for (const key of keys) {
    const label = richTextToPlain(headerProps?.[key]);
    if (!byRole.group && /分组|分类|类别|group|tier|category/i.test(label)) byRole.group = key;
    else if (!byRole.name && /订阅名称|套餐|名称|方案|name|plan|title/i.test(label)) byRole.name = key;
    else if (!byRole.price && /价格|费用|报价|price|cost/i.test(label)) byRole.price = key;
    else if (!byRole.note && /备注|说明|描述|note|remark|desc/i.test(label)) byRole.note = key;
  }
  const used = new Set(Object.values(byRole).filter(Boolean));
  const fallback = (role, index) => {
    if (byRole[role]) return;
    const candidate = keys[index];
    if (candidate && !used.has(candidate)) {
      byRole[role] = candidate;
      used.add(candidate);
    }
  };
  fallback('group', 0);
  fallback('name', 1);
  fallback('price', 2);
  fallback('note', 3);
  return byRole;
}

export function parseNotionPageChunk(payload, pageId) {
  const rawBlocks = payload?.recordMap?.block;
  if (!rawBlocks || typeof rawBlocks !== 'object') {
    throw new Error('invalid-payload');
  }
  const blocks = new Map();
  for (const [id, entry] of Object.entries(rawBlocks)) {
    const block = unwrapBlock(entry);
    if (block) blocks.set(id, block);
  }
  const pageBlock = blocks.get(pageId) ?? [...blocks.values()].find((b) => b.type === 'page') ?? null;
  const pageTitle = richTextToPlain(pageBlock?.properties?.title) || '订阅';
  const lastEditedMs = typeof pageBlock?.last_edited_time === 'number' && Number.isFinite(pageBlock.last_edited_time)
    ? pageBlock.last_edited_time
    : null;
  const lastEditedAt = lastEditedMs ? new Date(lastEditedMs).toISOString() : null;

  let tableBlock = null;
  if (Array.isArray(pageBlock?.content)) {
    for (const childId of pageBlock.content) {
      const candidate = blocks.get(childId);
      if (candidate?.type === 'table') {
        tableBlock = candidate;
        break;
      }
    }
  }
  if (!tableBlock) {
    tableBlock = [...blocks.values()].find((b) => b.type === 'table') ?? null;
  }
  if (!tableBlock || !Array.isArray(tableBlock.content) || tableBlock.content.length === 0) {
    throw new Error('table-not-found');
  }

  const rowBlocks = tableBlock.content
    .map((rowId) => ({ id: rowId, block: blocks.get(rowId) }))
    .filter((entry) => entry.block?.type === 'table_row');
  if (rowBlocks.length === 0) {
    throw new Error('table-not-found');
  }

  const columnOrder = Array.isArray(tableBlock.format?.table_block_column_order)
    ? tableBlock.format.table_block_column_order
    : [];
  const columns = resolveColumns(columnOrder, rowBlocks[0].block.properties);
  const dataRows = rowBlocks.slice(1);

  const items = [];
  const groupMap = new Map();
  for (const { id, block } of dataRows) {
    const props = block.properties || {};
    const groupRaw = columns.group ? richTextToPlain(props[columns.group]) : '';
    const name = columns.name ? richTextToPlain(props[columns.name]) : '';
    const rawPrice = columns.price ? richTextToPlain(props[columns.price]) : '';
    const note = columns.note ? richTextToPlain(props[columns.note]) : '';
    if (!groupRaw && !name && !rawPrice && !note) continue;
    if (!name) continue;
    const group = groupRaw || '其他';
    const { priceText, priceNumber, currency } = parsePriceText(rawPrice);
    const item = { id, group, name, priceText, priceNumber, currency, note };
    items.push(item);
    if (!groupMap.has(group)) groupMap.set(group, []);
    groupMap.get(group).push(item);
  }

  const groups = [...groupMap.entries()].map(([name, groupItems]) => ({
    name,
    items: groupItems,
  }));

  return { pageTitle, lastEditedAt, groups, items };
}

function fetchViaTransport(source, payload, timeoutMs) {
  return new Promise((resolve, reject) => {
    const request = transportRequest(source.endpoint, {
      method: 'POST',
      signal: AbortSignal.timeout(timeoutMs),
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(payload),
        Accept: 'application/json',
        'User-Agent': 'EnvGuardCC-Subscription-Sync/1.0',
      },
    }, (response) => {
      if (response.statusCode !== 200) {
        response.resume();
        reject(new Error([403, 429].includes(response.statusCode) ? 'rate-limit' : 'network'));
        return;
      }
      const chunks = [];
      let size = 0;
      response.on('data', (chunk) => {
        size += chunk.length;
        if (size > maxResponseBytes) {
          reject(new Error('invalid-payload'));
          response.destroy();
          return;
        }
        chunks.push(chunk);
      });
      response.on('end', () => {
        try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))); }
        catch { reject(new Error('invalid-payload')); }
      });
      response.on('error', () => reject(new Error('network')));
      response.on('aborted', () => reject(new Error('network')));
    });
    request.on('error', () => reject(new Error('network')));
    request.write(payload);
    request.end();
  });
}

async function fetchDirect(source, payload, timeoutMs) {
  const response = await fetch(source.endpoint, {
    method: 'POST',
    signal: AbortSignal.timeout(timeoutMs),
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
      'User-Agent': 'EnvGuardCC-Subscription-Sync/1.0',
    },
    body: payload,
  });
  if (response.status !== 200) {
    throw new Error([403, 429].includes(response.status) ? 'rate-limit' : 'network');
  }
  const text = await response.text();
  if (Buffer.byteLength(text, 'utf8') > maxResponseBytes) throw new Error('invalid-payload');
  try { return JSON.parse(text); }
  catch { throw new Error('invalid-payload'); }
}

async function fetchNotionPageChunk(source, timeoutMs = 10000) {
  const payload = JSON.stringify({
    pageId: source.pageId,
    limit: 100,
    cursor: { stack: [] },
    chunkNumber: 0,
    verticalColumns: false,
  });
  try {
    return await fetchViaTransport(source, payload, timeoutMs);
  } catch (error) {
    if (error?.message !== 'network') throw error;
    return fetchDirect(source, payload, timeoutMs);
  }
}

function errorMessageFor(code) {
  if (code === 'configuration') return '订阅源地址配置无效。';
  if (code === 'rate-limit') return '订阅价格服务暂时限流，请稍后重试。';
  if (code === 'table-not-found') return '未读取到有效的订阅价格表。';
  if (code === 'invalid-payload') return '返回的订阅价格数据格式无法解析。';
  return '无法获取最新套餐价格，请检查当前网络或代理设置。';
}

export function createSubscriptionLoader({
  sourceUrl = process.env.CHECKCC_SUBSCRIPTION_NOTION_URL !== undefined
    ? process.env.CHECKCC_SUBSCRIPTION_NOTION_URL
    : (runtimeSourceUrl() ?? defaultSubscriptionNotionUrl),
  loadChunk = fetchNotionPageChunk,
  now = Date.now,
  cacheMs = 15 * 1000,
} = {}) {
  const parsed = parseNotionSource(sourceUrl);
  let cached = null;
  let cachedAt = 0;
  let lastSuccess = null;
  let inFlight = null;

  async function refresh() {
    const checkedAt = new Date(now()).toISOString();
    if (parsed === null) {
      return {
        status: 'disabled',
        stale: false,
        checkedAt,
        sourceUrl: null,
        pageTitle: null,
        lastEditedAt: null,
        groups: [],
        items: [],
      };
    }
    if (parsed === false) {
      return {
        status: 'error',
        stale: false,
        checkedAt,
        sourceUrl: typeof sourceUrl === 'string' ? sourceUrl : null,
        pageTitle: null,
        lastEditedAt: null,
        groups: [],
        items: [],
        error: 'configuration',
        errorMessage: errorMessageFor('configuration'),
      };
    }
    try {
      const chunk = await loadChunk(parsed);
      const result = parseNotionPageChunk(chunk, parsed.pageId);
      const snapshot = {
        status: 'ok',
        stale: false,
        checkedAt,
        sourceUrl: parsed.sourceUrl,
        pageTitle: result.pageTitle,
        lastEditedAt: result.lastEditedAt,
        groups: result.groups,
        items: result.items,
      };
      cached = snapshot;
      cachedAt = now();
      lastSuccess = snapshot;
      return snapshot;
    } catch (error) {
      const code = ['rate-limit', 'table-not-found', 'invalid-payload'].includes(error?.message)
        ? error.message
        : 'network';
      if (lastSuccess) {
        return {
          ...lastSuccess,
          stale: true,
          checkedAt,
          error: code,
          errorMessage: errorMessageFor(code),
        };
      }
      return {
        status: 'error',
        stale: false,
        checkedAt,
        sourceUrl: parsed.sourceUrl,
        pageTitle: null,
        lastEditedAt: null,
        groups: [],
        items: [],
        error: code,
        errorMessage: errorMessageFor(code),
      };
    }
  }

  return {
    async read({ force = false } = {}) {
      if (!force && cached && now() - cachedAt < cacheMs) return cached;
      if (!inFlight) {
        inFlight = refresh().finally(() => { inFlight = null; });
      }
      return inFlight;
    },
  };
}
