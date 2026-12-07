import { gatewayUrl } from './local-helper';

export type ClaudeSubscriptionItem = {
  id: string;
  group: string;
  name: string;
  priceText: string;
  priceNumber: number | null;
  currency: string;
  note: string;
};

export type ClaudeSubscriptionGroup = {
  name: string;
  items: ClaudeSubscriptionItem[];
};

export type ClaudeSubscriptionsSnapshot = {
  status: 'ok' | 'disabled' | 'error';
  stale: boolean;
  checkedAt: string;
  sourceUrl: string | null;
  pageTitle: string | null;
  lastEditedAt: string | null;
  groups: ClaudeSubscriptionGroup[];
  items: ClaudeSubscriptionItem[];
  error?: 'configuration' | 'rate-limit' | 'table-not-found' | 'invalid-payload' | 'network';
  errorMessage?: string;
};

export function formatPlanLabel(item: Pick<ClaudeSubscriptionItem, 'group' | 'name'>): string {
  const group = item.group.trim();
  const name = item.name.trim();
  if (!group) return name;
  if (name.toLowerCase().startsWith(group.toLowerCase())) return name;
  return `${group} ${name}`;
}

export function formatAmount(currency: string, value: number): string {
  const text = Number.isInteger(value) ? String(value) : value.toFixed(2).replace(/\.?0+$/, '');
  return `${currency}${text}`;
}

export function formatSubscriptionPrice(
  item: Pick<ClaudeSubscriptionItem, 'priceText' | 'priceNumber' | 'currency'>,
  zh: boolean,
): string {
  if (item.priceNumber !== null) return formatAmount(item.currency, item.priceNumber);
  if (item.priceText) return item.priceText;
  return zh ? '待定报价' : 'Price TBD';
}

export type SubscriptionSelectionSummary = {
  selectedItems: ClaudeSubscriptionItem[];
  totals: Array<{ currency: string; amount: number }>;
  totalText: string;
};

export function summarizeSubscriptionSelection(
  items: ClaudeSubscriptionItem[],
  selectedIds: Iterable<string>,
): SubscriptionSelectionSummary {
  const idSet = selectedIds instanceof Set ? selectedIds : new Set(selectedIds);
  const selectedItems = items.filter((item) => idSet.has(item.id) && item.priceNumber !== null);
  const totalsByCurrency = new Map<string, number>();
  for (const item of selectedItems) {
    const current = totalsByCurrency.get(item.currency) ?? 0;
    totalsByCurrency.set(item.currency, Math.round((current + (item.priceNumber ?? 0)) * 100) / 100);
  }
  const totals = [...totalsByCurrency.entries()].map(([currency, amount]) => ({ currency, amount }));
  const totalText = totals.map(({ currency, amount }) => formatAmount(currency, amount)).join(' + ');
  return { selectedItems, totals, totalText };
}

export function formatSelectionClipboard(summary: SubscriptionSelectionSummary, zh: boolean): string {
  if (!summary.selectedItems.length) return '';
  const lines = summary.selectedItems.map((item) => {
    const label = formatPlanLabel(item);
    const price = formatSubscriptionPrice(item, zh);
    if (!item.note) return zh ? `- ${label}：${price}` : `- ${label}: ${price}`;
    return zh ? `- ${label}：${price}（${item.note}）` : `- ${label}: ${price} (${item.note})`;
  });
  lines.push(zh ? `合计：${summary.totalText}` : `Total: ${summary.totalText}`);
  return lines.join('\n');
}

export async function readClaudeSubscriptions(force = false, zh = true): Promise<ClaudeSubscriptionsSnapshot> {
  const response = await fetch(`${gatewayUrl}/__checkcc/subscriptions${force ? '?force=1' : ''}`, {
    headers: { 'X-CheckCC-Client': 'gateway-ui' },
    signal: AbortSignal.timeout(15000),
    cache: 'no-store',
  });
  if (!response.ok) {
    throw new Error(zh ? '订阅价格服务暂不可用。' : 'Subscription pricing service is currently unavailable.');
  }
  return response.json();
}
