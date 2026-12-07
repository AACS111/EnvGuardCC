'use client';

import { useEffect, useState } from 'react';
import {
  metadataScrubStatusRequest,
  updateMetadataScrubSettingsRequest,
  type MetadataScrubStatusResponse,
} from '@/detection/anti-ban';
import type { LocaleCode } from '@/i18n/messages';

type Props = {
  locale: LocaleCode;
  connected: boolean;
};

function formatBytes(value: number) {
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KB`;
  return `${(value / (1024 * 1024)).toFixed(2)} MB`;
}

export function AutoMetadataScrubSettings({ locale, connected }: Props) {
  const zh = locale.startsWith('zh');
  const text = (cn: string, en: string) => (zh ? cn : en);
  const [status, setStatus] = useState<MetadataScrubStatusResponse | null>(null);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    if (!connected) return;
    let alive = true;
    void metadataScrubStatusRequest()
      .then((res) => {
        if (alive) setStatus(res);
      })
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, [connected]);

  async function toggleAutoClipboard(nextEnabled: boolean) {
    if (!connected || saving) return;
    setSaving(true);
    setError('');
    try {
      const updated = await updateMetadataScrubSettingsRequest({ autoClipboard: nextEnabled });
      setStatus((prev) => ({
        clipboard: updated.clipboard,
        gateway: prev?.gateway ?? null,
      }));
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : String(failure));
    } finally {
      setSaving(false);
    }
  }

  return (
    <section className="workspace-settings-group">
      <h3>{text('无感自动元数据清洗', 'Automatic Metadata Scrubbing')}</h3>
      <p>
        {text(
          '在图片或 PDF 发往 Claude 前自动剥离地理、时区与设备元数据，无需手动操作。',
          'Automatically strips geo, timezone, and device metadata from images and PDFs before they reach Claude.',
        )}
      </p>
      <dl className="workspace-fields">
        <div>
          <dt>{text('Claude Code 网关自动清洗', 'Gateway auto-scrub')}</dt>
          <dd>
            {status?.gateway
              ? status.gateway.enabled
                ? text(
                    `运行中 · 已扫描 ${status.gateway.scannedCount} 个附件，清洗 ${status.gateway.scrubbedCount} 个（移除 ${formatBytes(status.gateway.bytesRemoved)}）`,
                    `Active · Scanned ${status.gateway.scannedCount}, scrubbed ${status.gateway.scrubbedCount} (${formatBytes(status.gateway.bytesRemoved)} removed)`,
                  )
                : text('随模拟保护暂停（开启环境防护后自动恢复）', 'Paused while cloak protection is off')
              : text('随本地网关自动运行，转发 /v1/messages 前自动清洗附件', 'Runs automatically on the local gateway before forwarding /v1/messages')}
          </dd>
        </div>
        <div>
          <dt>{text('系统剪贴板静默自动清洗', 'Clipboard auto-scrub')}</dt>
          <dd>
            <label className="workspace-monitor">
              <input
                type="checkbox"
                role="switch"
                aria-label={text('系统剪贴板静默自动清洗', 'Clipboard auto-scrub')}
                checked={status?.clipboard.autoClipboard ?? true}
                disabled={!connected || saving || status?.clipboard.supported === false}
                onChange={(event) => void toggleAutoClipboard(event.target.checked)}
              />
              <span>
                {status?.clipboard.supported === false
                  ? text('当前系统暂不支持', 'Unsupported on this OS')
                  : status?.clipboard.autoClipboard === false
                    ? text('已关闭', 'Off')
                    : text(
                        `监听中 · 已清洗 ${status?.clipboard.scrubbedCount ?? 0} 次（移除 ${formatBytes(status?.clipboard.bytesRemoved ?? 0)}）`,
                        `Watching · Scrubbed ${status?.clipboard.scrubbedCount ?? 0}x (${formatBytes(status?.clipboard.bytesRemoved ?? 0)} removed)`,
                      )}
              </span>
            </label>
          </dd>
        </div>
      </dl>
      {error && <p className="workspace-alert" data-tone="error" role="alert" style={{ marginTop: 10 }}>{error}</p>}
    </section>
  );
}
