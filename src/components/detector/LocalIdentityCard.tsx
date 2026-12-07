"use client";

import type { LocalClaudeDeviceId, LocalClaudeIdentities } from '@/detection/session-monitor';
import type { LocaleCode } from '@/i18n/messages';

type Props = {
  identities: LocalClaudeIdentities | null | undefined;
  locale: LocaleCode;
  headingId?: string;
  embedded?: boolean;
  collapsibleDevices?: boolean;
};

const PRIMARY_DEVICE_KEYS = new Set<LocalClaudeDeviceId['key']>([
  'ant_did',
  'device_registry',
  'machine_id',
  'user_id',
]);

const DEVICE_ORDER: Record<LocalClaudeDeviceId['key'], number> = {
  ant_did: 0,
  device_registry: 1,
  machine_id: 2,
  user_id: 3,
  ccd_salt: 4,
  telemetry_salt: 5,
  msix_helium: 6,
  wsl_claude: 7,
};

export function LocalIdentityCard({ identities, locale, headingId, embedded = false, collapsibleDevices = false }: Props) {
  const zh = locale.startsWith('zh');
  const text = (cn: string, en: string) => (zh ? cn : en);

  const accounts = identities?.accounts ?? [];
  const allDeviceIds = [...(identities?.deviceIds ?? [])].sort(
    (a, b) => (DEVICE_ORDER[a.key] ?? 99) - (DEVICE_ORDER[b.key] ?? 99),
  );
  const primaryDeviceIds = allDeviceIds.filter((d) => PRIMARY_DEVICE_KEYS.has(d.key));
  const secondaryCount = allDeviceIds.length - primaryDeviceIds.length;
  const isClean = Boolean(identities?.clean);
  const multiAccount = accounts.length > 1;

  const badgeTone = !identities
    ? 'muted'
    : isClean
      ? 'ok'
      : multiAccount
        ? 'danger'
        : 'muted';

  const badgeText = !identities
    ? text('待采集', 'Pending')
    : isClean
      ? text('已清理干净', 'Clean (wiped)')
      : multiAccount
        ? text(`检测到 ${accounts.length} 个账号 · 多号风险`, `${accounts.length} accounts · Multi-account`)
        : text(
            `${accounts.length} 个账号 · ${primaryDeviceIds.length} 项核心设备 ID`,
            `${accounts.length} account(s) · ${primaryDeviceIds.length} core ID(s)`,
          );

  const WrapperTag = embedded ? 'div' : 'section';
  const wrapperClass = embedded
    ? 'workspace-identity-section workspace-identity-section--embedded'
    : 'workspace-panel workspace-identity-section';

  const renderDeviceList = (items: LocalClaudeDeviceId[]) => (
    <>
      <ul className="workspace-identity-list" style={{ marginTop: 8 }}>
        {items.map((dev) => (
          <li key={dev.id} className="workspace-identity-row" data-key={dev.key}>
            <div className="workspace-identity-row__top">
              <strong>{zh ? dev.label : dev.labelEn}</strong>
              <span className="workspace-identity-tag">{dev.source}</span>
            </div>
            <div className="workspace-identity-kv">
              <span>{text('标识值', 'ID')}</span>
              <code>{dev.value}</code>
            </div>
          </li>
        ))}
      </ul>
      {secondaryCount > 0 && (
        <p className="workspace-meta" style={{ margin: '6px 0 0' }}>
          {text(
            `另有 ${secondaryCount} 项次级遥测/容器痕迹已隐藏（重置清理时会一并清除）。`,
            `${secondaryCount} secondary telemetry/container trace(s) hidden (still wiped on reset).`,
          )}
        </p>
      )}
    </>
  );

  return (
    <WrapperTag className={wrapperClass} aria-labelledby={headingId}>
      <div className="workspace-section-heading">
        <div className="workspace-identity-head">
          {embedded ? (
            <h3 id={headingId}>{text('本机账号与核心设备标识', 'Local Accounts & Core Device IDs')}</h3>
          ) : (
            <h2 id={headingId}>{text('本机账号与核心设备标识', 'Local Accounts & Core Device IDs')}</h2>
          )}
          <span className="health-report__badge" data-tone={badgeTone}>
            {badgeText}
          </span>
        </div>
      </div>

      <p className="workspace-identity-desc">
        {text(
          '只读核对本机 Claude 账号与核心设备标识（不读取任何 Token、密钥或对话内容），用于换号或清理核验。',
          'Read-only view of local Claude accounts and core device IDs (never reads tokens, keys, or prompts) for cleanup verification.',
        )}
      </p>

      {!identities ? (
        <p className="workspace-meta">
          {text('正在读取本机账号与设备标识…', 'Reading local accounts and device identifiers…')}
        </p>
      ) : isClean ? (
        <div className="workspace-identity-clean" role="status">
          <strong>{text('未检测到本地账号与设备标识（已清理干净）', 'No local Claude accounts or device IDs found (clean)')}</strong>
          <span>
            {text(
              '当前未发现已登录账号、ant-did、设备公钥绑定或 machineID 残留。',
              'No logged-in accounts, ant-did, device registry bindings, or machineID remain on disk.',
            )}
          </span>
        </div>
      ) : (
        <div className="workspace-identity-groups">
          <div className="workspace-identity-group">
            <h4>
              {text('当前本机账号', 'Local Accounts')} ({accounts.length})
              {multiAccount && (
                <span className="workspace-identity-alert">
                  {text(' · 同机存在多个账号，切换前建议清理', ' · Multiple accounts on this machine')}
                </span>
              )}
            </h4>
            {accounts.length === 0 ? (
              <p className="workspace-meta">
                {text(
                  '未检测到已登录账号，但下方仍有设备标识残留。',
                  'No logged-in account found, but device identifiers remain below.',
                )}
              </p>
            ) : (
              <ul className="workspace-identity-list">
                {accounts.map((acct) => {
                  const titleParts = [acct.email, acct.displayName].filter(Boolean);
                  const tierParts = [acct.billingType, acct.seatTier].filter(Boolean);
                  return (
                    <li
                      key={acct.accountUuid}
                      className="workspace-identity-row"
                      data-alert={multiAccount ? 'true' : undefined}
                    >
                      <div className="workspace-identity-row__top">
                        <strong>
                          {titleParts.length > 0
                            ? titleParts.join(' · ')
                            : text('本地账号记录', 'Local account record')}
                        </strong>
                        {tierParts.length > 0 && (
                          <span className="workspace-identity-tag">{tierParts.join(' / ')}</span>
                        )}
                      </div>
                      <div className="workspace-identity-kv">
                        <span>Account UUID</span>
                        <code>{acct.accountUuid}</code>
                      </div>
                      {acct.organizationUuid && (
                        <div className="workspace-identity-kv">
                          <span>Org UUID</span>
                          <code>{acct.organizationUuid}</code>
                        </div>
                      )}
                      {acct.boundDeviceId && (
                        <div className="workspace-identity-kv">
                          <span>{text('绑定设备 ID', 'Bound device ID')}</span>
                          <code>{acct.boundDeviceId}</code>
                        </div>
                      )}
                    </li>
                  );
                })}
              </ul>
            )}
          </div>

          <div className="workspace-identity-group">
            {primaryDeviceIds.length === 0 ? (
              <>
                <h4>
                  {text('核心设备标识', 'Core Device IDs')} (0)
                </h4>
                <p className="workspace-meta">
                  {secondaryCount > 0
                    ? text(
                        `未检测到核心设备标识，另有 ${secondaryCount} 项次级痕迹残留。`,
                        `No core device IDs found; ${secondaryCount} secondary trace(s) remain.`,
                      )
                    : text('未检测到 ant-did 或持久化设备标识（已清理）。', 'No ant-did or persistent device IDs found (clean).')}
                </p>
              </>
            ) : (!embedded || collapsibleDevices) && !multiAccount ? (
              <details className="workspace-details">
                <summary>
                  {text(
                    `核心设备标识（${primaryDeviceIds.length} 项 · 点击展开）`,
                    `Core Device IDs (${primaryDeviceIds.length} · click to expand)`,
                  )}
                </summary>
                {renderDeviceList(primaryDeviceIds)}
              </details>
            ) : (
              <>
                <h4>
                  {text('核心设备标识', 'Core Device IDs')} ({primaryDeviceIds.length})
                </h4>
                {renderDeviceList(primaryDeviceIds)}
              </>
            )}
          </div>
        </div>
      )}
    </WrapperTag>
  );
}
