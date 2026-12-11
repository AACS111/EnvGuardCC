'use client';

import { useEffect, useRef, useState } from 'react';
import {
  guardServiceActionRequest,
  guardServiceStatusRequest,
  type GuardServiceStatus,
} from '@/detection/local-helper';
import type { LocaleCode } from '@/i18n/messages';

type Props = {
  locale: LocaleCode;
  connected: boolean;
  busy: boolean;
};

export function GuardServiceSettings({ locale, connected, busy }: Props) {
  const zh = locale.startsWith('zh');
  const text = (cn: string, en: string) => (zh ? cn : en);
  const [status, setStatus] = useState<GuardServiceStatus | null>(null);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState('');
  const epochRef = useRef(0);
  const actionIdRef = useRef(0);

  useEffect(() => {
    const opEpoch = ++epochRef.current;
    if (!connected) return;
    let alive = true;
    void guardServiceStatusRequest()
      .then((next) => {
        if (!alive || epochRef.current !== opEpoch) return;
        setStatus(next);
        setError('');
      })
      .catch((failure) => {
        if (!alive || epochRef.current !== opEpoch) return;
        setError(failure instanceof Error ? failure.message : String(failure));
      });
    return () => {
      alive = false;
    };
  }, [connected]);

  async function runAction(action: 'install' | 'uninstall') {
    if (!connected || pending || busy) return;
    const opEpoch = epochRef.current;
    const actionId = ++actionIdRef.current;
    setPending(true);
    setError('');
    try {
      const next = await guardServiceActionRequest(action);
      if (epochRef.current !== opEpoch) return;
      setStatus(next);
    } catch (failure) {
      if (epochRef.current !== opEpoch) return;
      setError(failure instanceof Error ? failure.message : String(failure));
      try {
        const refreshed = await guardServiceStatusRequest();
        if (epochRef.current !== opEpoch) return;
        setStatus(refreshed);
      } catch {
        // 保留已捕获错误
      }
    } finally {
      if (actionIdRef.current === actionId) {
        setPending(false);
      }
    }
  }

  const activeStatus = connected ? status : null;
  const activeError = connected ? error : '';

  if (activeStatus && !activeStatus.supported) return null;
  if (!activeStatus && !activeError) return null;

  const isReady = activeStatus?.state === 'ready';
  const needsUpdate = activeStatus?.state === 'updateRequired';
  const isInstalled = isReady || needsUpdate || activeStatus?.state === 'unavailable';
  const badgeText = isReady
    ? text(`已就绪 v${activeStatus?.installedVersion || ''}`, `Ready v${activeStatus?.installedVersion || ''}`)
    : needsUpdate
      ? text('版本更新，需重新授权', 'Update requires re-auth')
      : activeStatus?.state === 'unavailable'
        ? text('服务不可达', 'Unavailable')
        : text('未安装', 'Not installed');

  return (
    <section className="workspace-settings-group">
      <div className="workspace-settings-group__heading">
        <div>
          <h3>{text('Windows 持久化防误连服务', 'Windows Persistent Guard Service')}</h3>
          <p>
            {activeStatus?.detail || text(
              '仅需授权安装一次，后续开关保护与重启软件均无需重复 UAC 确认；每次软件更新后都会强制校验版本号并重新授权。',
              'Authorize once to avoid repeated UAC prompts on protection toggles and app restarts; every new app version forces fresh re-authorization.',
            )}
          </p>
        </div>
        <span className="netcore-pill" data-tone={isReady ? 'ok' : needsUpdate || activeStatus?.state === 'unavailable' ? 'warn' : 'muted'}>
          {badgeText}
        </span>
      </div>
      {activeStatus && (
        <dl className="workspace-fields">
          <div>
            <dt>{text('版本绑定状态', 'Version binding')}</dt>
            <dd>
              {activeStatus.installedVersion
                ? text(
                    `已授权版本 ${activeStatus.installedVersion} · 当前应用版本 ${activeStatus.currentVersion ?? '未知'}`,
                    `Authorized v${activeStatus.installedVersion} · Current app v${activeStatus.currentVersion ?? 'unknown'}`,
                  )
                : text(
                    `当前应用版本 ${activeStatus.currentVersion ?? '未知'}（尚未安装常驻服务）`,
                    `Current app v${activeStatus.currentVersion ?? 'unknown'} (persistent service not installed)`,
                  )}
            </dd>
          </div>
          <div>
            <dt>{text('系统服务操作', 'Service actions')}</dt>
            <dd>
              <div className="workspace-proxy-actions" style={{ marginBlock: 0 }}>
                <button
                  type="button"
                  className="repair-button"
                  disabled={!connected || pending || busy}
                  onClick={() => void runAction('install')}
                >
                  {pending
                    ? text('处理中…', 'Working…')
                    : needsUpdate
                      ? text('重新授权并升级服务', 'Re-authorize & update')
                      : isReady
                        ? text('重新授权校准', 'Re-authorize')
                        : text('安装持久化服务（仅授权一次）', 'Install persistent service')}
                </button>
                {isInstalled && (
                  <button
                    type="button"
                    className="repair-button repair-button--quiet"
                    disabled={!connected || pending || busy}
                    onClick={() => void runAction('uninstall')}
                  >
                    {text('卸载服务', 'Uninstall')}
                  </button>
                )}
              </div>
            </dd>
          </div>
        </dl>
      )}
      {activeError && <p className="repair-error">{activeError}</p>}
    </section>
  );
}
