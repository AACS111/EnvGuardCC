import test from 'node:test';
import assert from 'node:assert/strict';
import { createSubscriptionLoader, parseNotionPageChunk, parseNotionSource, parsePriceText } from './claude-subscriptions.mjs';

function buildNotionChunk({ proNoKycPrice = '180', proKycPrice = '280', maxKycPrice = '', note = '即开即用', editedAt = 1796617751234 } = {}) {
  const pageId = '42f1a527-4ffc-80ab-8820-c831f943a158';
  const tableId = '42f1a527-4ffc-8083-b26f-dc285bf511db';
  return {
    recordMap: {
      block: {
        [pageId]: {
          value: {
            value: {
              id: pageId,
              type: 'page',
              properties: { title: [['订阅']] },
              content: [tableId],
              last_edited_time: editedAt,
            },
          },
        },
        [tableId]: {
          value: {
            value: {
              id: tableId,
              type: 'table',
              format: { table_block_column_order: ['c_group', 'c_name', 'c_price', 'c_note'] },
              content: ['row-head', 'row-1', 'row-2', 'row-3', 'row-4'],
            },
          },
        },
        'row-head': {
          value: {
            value: {
              id: 'row-head',
              type: 'table_row',
              properties: {
                c_group: [['分组']],
                c_name: [['订阅名称']],
                c_price: [['价格']],
                c_note: [['备注']],
              },
            },
          },
        },
        'row-1': {
          value: {
            value: {
              id: 'row-1',
              type: 'table_row',
              properties: {
                c_group: [['pro']],
                c_name: [['无kyc']],
                c_price: [[proNoKycPrice]],
                c_note: [[note]],
              },
            },
          },
        },
        'row-2': {
          value: {
            value: {
              id: 'row-2',
              type: 'table_row',
              properties: {
                c_group: [['pro']],
                c_name: [['包kyc']],
                c_price: [[proKycPrice]],
              },
            },
          },
        },
        'row-3': {
          value: {
            value: {
              id: 'row-3',
              type: 'table_row',
              properties: {
                c_group: [['max']],
                c_name: [['包kyc']],
                ...(maxKycPrice ? { c_price: [[maxKycPrice]] } : {}),
              },
            },
          },
        },
        'row-4': {
          value: {
            value: {
              id: 'row-4',
              type: 'table_row',
              properties: {
                c_group: [['pro']],
                c_name: [['过kyc成品号']],
                c_price: [['280']],
              },
            },
          },
        },
      },
    },
  };
}

test('parseNotionSource handles public site, embed, and disabled values', () => {
  const site = parseNotionSource('https://transparent-fountain-7c3.notion.site/ebd//42f1a5274ffc80ab8820c831f943a158');
  assert.equal(site.pageId, '42f1a527-4ffc-80ab-8820-c831f943a158');
  assert.equal(site.endpoint.toString(), 'https://transparent-fountain-7c3.notion.site/api/v3/loadPageChunk');
  assert.equal(parseNotionSource('off'), null);
  assert.equal(parseNotionSource('not-a-url'), false);
});

test('parsePriceText extracts numeric prices and currency without fabricating zero for blanks', () => {
  assert.deepEqual(parsePriceText('180'), { priceText: '180', priceNumber: 180, currency: '¥' });
  assert.deepEqual(parsePriceText('¥280/月'), { priceText: '¥280/月', priceNumber: 280, currency: '¥' });
  assert.deepEqual(parsePriceText('US$25'), { priceText: 'US$25', priceNumber: 25, currency: 'US$' });
  assert.deepEqual(parsePriceText(''), { priceText: '', priceNumber: null, currency: '¥' });
});

test('parseNotionPageChunk groups rows preserving order and keeping unpriced rows explicit', () => {
  const parsed = parseNotionPageChunk(buildNotionChunk(), '42f1a527-4ffc-80ab-8820-c831f943a158');
  assert.equal(parsed.pageTitle, '订阅');
  assert.equal(parsed.groups.length, 2);
  assert.equal(parsed.groups[0].name, 'pro');
  assert.equal(parsed.groups[0].items.length, 3);
  assert.equal(parsed.groups[0].items[0].priceNumber, 180);
  assert.equal(parsed.groups[0].items[0].note, '即开即用');
  assert.equal(parsed.groups[1].name, 'max');
  assert.equal(parsed.groups[1].items[0].priceNumber, null);
});

test('createSubscriptionLoader reflects live Notion edits on force refresh and falls back with stale flag on error', async () => {
  let calls = 0;
  let currentPrice = '180';
  let shouldFail = false;
  const loader = createSubscriptionLoader({
    sourceUrl: 'https://transparent-fountain-7c3.notion.site/42f1a5274ffc80ab8820c831f943a158',
    cacheMs: 60_000,
    loadChunk: async () => {
      calls += 1;
      if (shouldFail) throw new Error('network');
      return buildNotionChunk({ proNoKycPrice: currentPrice });
    },
  });

  const first = await loader.read();
  assert.equal(first.status, 'ok');
  assert.equal(first.stale, false);
  assert.equal(first.items[0].priceNumber, 180);
  assert.equal(calls, 1);

  currentPrice = '165';
  const cached = await loader.read({ force: false });
  assert.equal(cached.items[0].priceNumber, 180);
  assert.equal(calls, 1);

  const live = await loader.read({ force: true });
  assert.equal(live.items[0].priceNumber, 165);
  assert.equal(calls, 2);

  shouldFail = true;
  const stale = await loader.read({ force: true });
  assert.equal(stale.status, 'ok');
  assert.equal(stale.stale, true);
  assert.equal(stale.error, 'network');
  assert.equal(stale.items[0].priceNumber, 165);
});
