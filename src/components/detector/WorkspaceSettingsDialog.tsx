"use client";

import { useEffect, useRef, useState } from 'react';
import type { LocaleCode } from '@/i18n/messages';
import type { ProtectionReport } from '@/detection/protection';
import { AutoMetadataScrubSettings } from './AutoMetadataScrubSettings';
import { ClashOverrideSettings } from './ClashOverrideSettings';
import { DesktopSettingsFields } from './DesktopSettingsFields';
import { ExitPolicySettings } from './ExitPolicySettings';
import { ExternalProxyPanel } from './ExternalProxyPanel';
import { GuardServiceSettings } from './GuardServiceSettings';
import { GuardSitesSettings } from './GuardSitesSettings';
import { WorkspaceIcon, type WorkspaceIconName } from './WorkspaceIcon';
import { isDialogBackdropEvent } from './RepairDialog';

type SettingsTab = 'guard' | 'network' | 'app';

type Props = {
  locale: LocaleCode; onClose: () => void;
  report: ProtectionReport | null; connected: boolean; busy: boolean;
  onMonitor: (enabled: boolean, intervalMs: number) => void;
  onProxyAddress: (address: string | null) => void;
  onProxyChanged: () => void;
  dismissedNoticeCount: number; onRestoreNotices: () => void;
  repositoryUrl: string; onOpenDocs: () => void;
};

export function WorkspaceSettingsDialog({ locale, onClose, report, connected, busy, onMonitor, onProxyAddress, onProxyChanged, dismissedNoticeCount, onRestoreNotices, repositoryUrl, onOpenDocs }: Props) {
  const zh = locale.startsWith('zh');
  const text = (cn: string, en: string) => zh ? cn : en;
  const dialog = useRef<HTMLDialogElement>(null);
  const bodyRef = useRef<HTMLDivElement>(null);
  const backdropPointerDown = useRef(false);
  const [settingsTab, setSettingsTab] = useState<SettingsTab>('guard');
  const intervalMs = report?.intervalMs ?? 60000;
  const tabs: ReadonlyArray<{ id: SettingsTab; icon: WorkspaceIconName; label: string }> = [
    { id: 'guard', icon: 'shield', label: text('防护与自动化', 'Guard & Auto') },
    { id: 'network', icon: 'network', label: text('网络与代理', 'Network & Proxy') },
    { id: 'app', icon: 'monitor', label: text('桌面与关于', 'Desktop & About') },
  ];
  const selectTab = (nextTab: SettingsTab) => {
    setSettingsTab(nextTab);
    if (bodyRef.current) bodyRef.current.scrollTop = 0;
  };
  useEffect(() => {
    const element = dialog.current;
    if (!element) return;
    const previousFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    if (!element.open) element.showModal();
    return () => {
      if (element.open) element.close();
      previousFocus?.focus({ preventScroll: true });
    };
  }, []);

  return <dialog ref={dialog} className="repair-dialog workspace-settings workspace-settings--tabbed" aria-labelledby="workspace-settings-title" aria-describedby="workspace-settings-description"
    onCancel={event => { event.preventDefault(); onClose(); }}
    onPointerDown={event => { backdropPointerDown.current = isDialogBackdropEvent(event); }}
    onClick={event => { if (backdropPointerDown.current && isDialogBackdropEvent(event)) onClose(); backdropPointerDown.current = false; }}>
    <header className="repair-dialog__header">
      <div><h2 id="workspace-settings-title"><WorkspaceIcon name="settings" />{text('设置', 'Settings')}</h2><p id="workspace-settings-description">{text('管理防护自动化、网络出口与桌面应用行为', 'Manage protection automation, network exit, and desktop behavior')}</p></div>
      <button type="button" className="repair-button repair-button--quiet" onClick={onClose} aria-label={text('关闭设置', 'Close settings')}>×</button>
    </header>
    <div className="workspace-settings__layout">
      <nav className="workspace-settings__nav" aria-label={text('设置分类', 'Settings categories')}>
        <div className="workspace-tabs workspace-settings__tabs" role="tablist" aria-orientation="vertical" aria-label={text('设置分类', 'Settings categories')}>
          {tabs.map((item, index) => (
            <button
              key={item.id}
              id={`settings-tab-${item.id}`}
              type="button"
              role="tab"
              aria-selected={settingsTab === item.id}
              aria-controls={`settings-panel-${item.id}`}
              tabIndex={settingsTab === item.id ? 0 : -1}
              onClick={() => selectTab(item.id)}
              onKeyDown={(event) => {
                const next = event.key === 'ArrowDown' || event.key === 'ArrowRight'
                  ? (index + 1) % tabs.length
                  : event.key === 'ArrowUp' || event.key === 'ArrowLeft'
                    ? (index + tabs.length - 1) % tabs.length
                    : event.key === 'Home'
                      ? 0
                      : event.key === 'End'
                        ? tabs.length - 1
                        : null;
                if (next !== null) {
                  event.preventDefault();
                  const nextId = tabs[next].id;
                  selectTab(nextId);
                  document.getElementById(`settings-tab-${nextId}`)?.focus();
                }
              }}
            >
              <WorkspaceIcon name={item.icon} />
              <span className="workspace-tab-label">{item.label}</span>
            </button>
          ))}
        </div>
      </nav>
      <div ref={bodyRef} className="repair-dialog__body workspace-settings__body">
        <div id="settings-panel-guard" role="tabpanel" aria-labelledby="settings-tab-guard" className="workspace-settings__panel" hidden={settingsTab !== 'guard'}>
          <GuardSitesSettings locale={locale} connected={connected} busy={busy} />
          <GuardServiceSettings locale={locale} connected={connected} busy={busy} />
          <AutoMetadataScrubSettings locale={locale} connected={connected} />
          <section className="workspace-settings-group"><h3>{text('自动检测', 'Automatic checks')}</h3><p>{text('定期检查当前环境，保留最新检测结果。', 'Check the current environment periodically and keep the latest results.')}</p>
            <dl className="workspace-fields">
              <div><dt>{text('实时检测', 'Monitoring')}</dt><dd><label className="workspace-monitor"><input type="checkbox" role="switch" aria-label={text('实时检测', 'Monitoring')} checked={connected && Boolean(report?.monitoring)} disabled={busy || !connected || !report} onChange={event => onMonitor(event.target.checked, intervalMs)} /><span className="sr-only">{text('实时检测', 'Monitoring')}</span></label></dd></div>
              <div><dt>{text('自动检测间隔', 'Automatic test interval')}</dt><dd><select className="workspace-interval" aria-label={text('自动检测间隔', 'Automatic test interval')} value={intervalMs} disabled={busy || !connected || !report} onChange={event => onMonitor(Boolean(report?.monitoring), Number(event.target.value))}>{[[30000, text('每30秒', 'Every 30 seconds')], [60000, text('每分钟', 'Every minute')], [300000, text('每5分钟', 'Every 5 minutes')], [600000, text('每10分钟', 'Every 10 minutes')]].map(([value, label]) => <option key={value} value={value}>{label}</option>)}</select></dd></div>
            </dl>
          </section>
        </div>
        <div id="settings-panel-network" role="tabpanel" aria-labelledby="settings-tab-network" className="workspace-settings__panel" hidden={settingsTab !== 'network'}>
          <ExternalProxyPanel locale={locale} connected={connected} busy={busy} monitoring={Boolean(report?.nextTestAt)} onAddress={onProxyAddress} onChanged={onProxyChanged} />
          <ExitPolicySettings locale={locale} connected={connected} busy={busy} />
          <ClashOverrideSettings locale={locale} />
        </div>
        <div id="settings-panel-app" role="tabpanel" aria-labelledby="settings-tab-app" className="workspace-settings__panel" hidden={settingsTab !== 'app'}>
          <section className="workspace-settings-group"><h3>{text('桌面应用', 'Desktop application')}</h3><p>{text('自启动和客户端恢复初始化仅在桌面应用中可用。', 'Startup behavior and client reset are available in the desktop app.')}</p><dl className="workspace-fields"><DesktopSettingsFields locale={locale} protectionEnabled={Boolean(report?.enabled)} /></dl></section>
          <section className="workspace-settings-group"><div className="workspace-settings-group__heading"><div><h3>{text('运行提醒', 'Runtime notices')}</h3><p>{dismissedNoticeCount ? text(`已隐藏 ${dismissedNoticeCount} 项提醒，可恢复显示。`, `${dismissedNoticeCount} notices hidden; restore them here.`) : text('当前没有已隐藏的提醒。', 'No notices are hidden.')}</p></div><button type="button" className="repair-button" disabled={!dismissedNoticeCount} onClick={onRestoreNotices}>{text('恢复提醒', 'Restore notices')}</button></div></section>
          <section className="workspace-settings-group">
            <div className="workspace-settings-group__heading">
              <div>
                <h3>{text('文档与项目', 'Documentation & repository')}</h3>
                <p>{text('查看使用说明或访问开源项目仓库。', 'Read the user guide or visit the open-source repository.')}</p>
              </div>
              <div className="workspace-proxy-actions" style={{ marginBlock: 0 }}>
                <button type="button" className="repair-button" onClick={onOpenDocs}>
                  <WorkspaceIcon name="document" />{text('使用文档', 'Documentation')}
                </button>
                <a className="repair-button" href={repositoryUrl} target="_blank" rel="noreferrer">
                  <WorkspaceIcon name="github" />{text('项目地址', 'Repository')}
                </a>
              </div>
            </div>
          </section>
        </div>
      </div>
    </div>
  </dialog>;
}
