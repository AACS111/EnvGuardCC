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
  const [prevConnected, setPrevConnected] = useState(connected);
  const [status, setStatus] = useState<MetadataScrubStatusResponse | null>(null);
  const [loadError, setLoadError] = useState('');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');

  if (prevConnected !== connected) {
    setPrevConnected(connected);
    setStatus(null);
    setLoadError('');
    setError('');
  }

  useEffect(() => {
    if (!connected) return;
    let alive = true;
    void metadataScrubStatusRequest()
      .then((res) => {
        if (alive) {
          setStatus(res);
          setLoadError('');
        }
      })
      .catch((failure) => {
        if (alive) setLoadError(failure instanceof Error ? failure.message : String(failure));
      });
    return () => {
      alive = false;
    };
  }, [connected]);

  const effectiveStatus = connected ? status : null;
  const effectiveLoadError = connected ? loadError : '';
  const clipboard = effectiveStatus?.clipboard ?? null;
  const gateway = effectiveStatus?.gateway ?? null;
  const displayError = error || effectiveLoadError || (clipboard?.lastError ? text(`剪贴板清洗异常：${clipboard.lastError}`, `Clipboard scrub error: ${clipboard.lastError}`) : '');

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
            {!connected
              ? text('本机服务未连接', 'Local service disconnected')
              : effectiveLoadError && !effectiveStatus
                ? text('无法读取清洗状态', 'Failed to read scrub status')
                : !effectiveStatus
                  ? text('正在读取清洗状态…', 'Reading scrub status…')
                  : gateway
                    ? gateway.enabled
                      ? text(
                          `运行中 · 已扫描 ${gateway.scannedCount} 个附件，清洗 ${gateway.scrubbedCount} 个（移除 ${formatBytes(gateway.bytesRemoved)}）`,
                          `Active · Scanned ${gateway.scannedCount}, scrubbed ${gateway.scrubbedCount} (${formatBytes(gateway.bytesRemoved)} removed)`,
                        )
                      : text('随模拟保护暂停（开启环境防护后自动恢复）', 'Paused while cloak protection is off')
                    : text('网关状态未知（尚未收到网关统计）', 'Gateway stats unavailable')}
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
                checked={Boolean(clipboard?.autoClipboard)}
                disabled={!connected || saving || !clipboard || clipboard.supported === false}
                onChange={(event) => void toggleAutoClipboard(event.target.checked)}
              />
              <span>
                {!connected
                  ? text('本机服务未连接', 'Local service disconnected')
                  : effectiveLoadError && !clipboard
                    ? text('无法读取剪贴板状态', 'Failed to read clipboard status')
                    : !clipboard
                      ? text('读取中…', 'Loading…')
                      : clipboard.supported === false
                        ? text('当前系统暂不支持', 'Unsupported on this OS')
                        : !clipboard.autoClipboard
                          ? text('已关闭', 'Off')
                          : !clipboard.active
                            ? text('已开启但监听未运行', 'Enabled but watcher inactive')
                            : text(
                                `监听中 · 已清洗 ${clipboard.scrubbedCount} 次（移除 ${formatBytes(clipboard.bytesRemoved)}）`,
                                `Watching · Scrubbed ${clipboard.scrubbedCount}x (${formatBytes(clipboard.bytesRemoved)} removed)`,
                              )}
              </span>
            </label>
            {connected && clipboard?.autoClipboard && !clipboard.active && (
              <button
                type="button"
                className="repair-button repair-button--quiet"
                style={{ marginLeft: 8 }}
                disabled={saving}
                onClick={() => void toggleAutoClipboard(true)}
              >
                {text('重试监听', 'Retry watcher')}
              </button>
            )}
          </dd>
        </div>
      </dl>
      {displayError && <p className="workspace-alert" data-tone="error" role="alert" style={{ marginTop: 10 }}>{displayError}</p>}
    </section>
  );
}
