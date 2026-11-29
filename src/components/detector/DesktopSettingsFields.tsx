"use client";
import { useEffect, useState } from 'react';
import type { LocaleCode } from '@/i18n/messages';
import { observeDesktopSettings } from '@/detection/desktop-connection';
import {
  ClaudeResetDialog,
  type ResetExecutionResult,
  type ResetPreviewResponse,
  type ResetScope,
} from './ClaudeResetDialog';

type Settings = { openAtLogin: boolean; autoStartProtection: boolean; canOpenAtLogin: boolean; loginStatus: string | null };
type Bridge = {
  getSettings: () => Promise<Settings>;
  updateSettings: (patch: Partial<Pick<Settings, 'openAtLogin' | 'autoStartProtection'>>) => Promise<Settings>;
  previewResetClaude?: () => Promise<ResetPreviewResponse>;
  resetClaude: (options?: { confirmed: true; scope: ResetScope; previewToken?: string }) => Promise<ResetExecutionResult>;
  exportNodeSetupScript?: () => Promise<{ saved: boolean }>;
};
declare global { interface Window { envGuardDesktop?: Bridge } }

export function DesktopSettingsFields({ locale }: { locale: LocaleCode; protectionEnabled?: boolean }) {
  const zh = locale.startsWith('zh');
  const text = (cn: string, en: string) => zh ? cn : en;
  const [settings, setSettings] = useState<Settings | null>(null);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');
  const [resetting, setResetting] = useState(false);
  const [resetDialogOpen, setResetDialogOpen] = useState(false);
  const [resetMessage, setResetMessage] = useState('');

  const openResetClaude = async () => {
    if (resetting || !window.envGuardDesktop?.resetClaude) return;
    if (window.envGuardDesktop.previewResetClaude) {
      setError('');
      setResetMessage('');
      setResetDialogOpen(true);
      return;
    }
    setResetting(true); setError(''); setResetMessage('');
    try {
      const result = await window.envGuardDesktop.resetClaude();
      if (result.error) setError(result.error + (result.cleared?.length ? text(`（已清理 ${result.cleared.length} 个位置，其余未完成）`, ` (${result.cleared.length} locations cleared; remaining locations were not reset)`) : ''));
      else if (!result.cancelled) setResetMessage(result.message || text('本地数据重置完成。', 'Local data reset completed.'));
    } catch (failure) { setError(failure instanceof Error ? failure.message : String(failure)); }
    finally { setResetting(false); }
  };

  useEffect(() => {
    return observeDesktopSettings<Settings>({ target: window,
      onSettings: value => { setSettings(value); setError(''); },
      onError: setError,
    });
  }, []);

  const update = async (key: 'openAtLogin' | 'autoStartProtection', value: boolean) => {
    if (saving || !window.envGuardDesktop) return;
    setSaving(true); setError('');
    try { setSettings(await window.envGuardDesktop.updateSettings({ [key]: value })); }
    catch (failure) { setError(failure instanceof Error ? failure.message : String(failure)); }
    finally { setSaving(false); }
  };

  const rows = [
    ['openAtLogin', text('开机自启动', 'Launch at login'), text('登录系统后在后台启动，需使用已安装的桌面版。', 'Start in the background after login; requires an installed desktop app.')],
    ['autoStartProtection', text('启动后自动开启保护', 'Enable protection on startup'), text('下次启动应用时生效。', 'Applies on the next app launch.')],
  ] as const;

  return <>{rows.map(([key, label, hint]) => <div key={key}>
    <dt title={hint}>{label}</dt>
    <dd><label className="workspace-monitor" title={!settings ? text('仅桌面应用可设置', 'Available in the desktop app') : hint}>
      <input type="checkbox" role="switch" aria-label={label} checked={Boolean(settings?.[key])}
        disabled={!settings || saving || resetting || key === 'openAtLogin' && !settings.canOpenAtLogin}
        onChange={event => void update(key, event.target.checked)} />
      <span className="sr-only">{label}</span>
    </label></dd>
  </div>)}
    <div><dt>{text('Claude 恢复初始化', 'Reset Claude data')}</dt><dd><button className="repair-button" type="button" disabled={!settings || saving || resetting} aria-busy={resetting} onClick={() => void openResetClaude()} title={text('保护开启时也可执行；点击后可查看并勾选浏览器、Claude 客户端与 Claude Code 的详细清理目录。', 'Available even while protection is active; review and select browser, Claude Desktop, and Claude Code targets in the confirmation dialog.')}>
      {resetting ? text('正在处理…', 'Processing…') : text('恢复初始化', 'Reset local data')}
    </button></dd></div>
    {resetMessage && <div><dt>{text('初始化结果', 'Reset result')}</dt><dd role="status">{resetMessage}</dd></div>}
    {settings?.loginStatus === 'requires-approval' && <div><dt>{text('自启动状态', 'Login status')}</dt><dd>{text('请在系统登录项中允许应用启动', 'Allow the app in system login items')}</dd></div>}
    {error && <div><dt>{text('设置状态', 'Settings status')}</dt><dd role="alert">{error}</dd></div>}
    {resetDialogOpen && window.envGuardDesktop?.previewResetClaude && window.envGuardDesktop?.resetClaude && (
      <ClaudeResetDialog
        locale={locale}
        onClose={() => setResetDialogOpen(false)}
        onComplete={message => {
          setResetDialogOpen(false);
          setResetMessage(message);
          setError('');
        }}
        previewReset={() => window.envGuardDesktop!.previewResetClaude!()}
        executeReset={options => window.envGuardDesktop!.resetClaude(options)}
      />
    )}
  </>;
}
