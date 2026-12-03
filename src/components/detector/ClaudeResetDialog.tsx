"use client";

import { useCallback, useEffect, useRef, useState } from 'react';
import type { LocaleCode } from '@/i18n/messages';
import { isDialogBackdropEvent } from './RepairDialog';

export type ResetCategoryKey = 'browser' | 'claudeDesktop' | 'claudeCode';
export type ResetScope = Record<ResetCategoryKey, boolean> & {
  resetMsixApp: boolean;
  wslClaudeCode: boolean;
};
export type ResetPreviewItem = { kind: 'path' | 'browser-sql' | 'credential' | 'registry'; label: string; detail: string };
export type ManualReminder = {
  id: string;
  category: string;
  title: string;
  detail: string;
  path?: string;
};
export type ResetCategoryPreview = {
  paths: string[];
  items: ResetPreviewItem[];
  runningProcesses: string[];
};
export type MsixPackageInfo = {
  installed: boolean;
  packageFamilyName?: string | null;
  packageFullName?: string | null;
  version?: string | null;
};
export type ResetPreviewResponse = {
  previewToken?: string;
  categories?: Record<ResetCategoryKey, ResetCategoryPreview>;
  skippedSymlinks?: string[];
  manualReminders?: ManualReminder[];
  msixPackage?: MsixPackageInfo;
  msixResetAvailable?: boolean;
  wslDistros?: string[];
  hasTargets?: boolean;
  platform?: string;
  error?: string;
};
export type ResetExecutionResult = {
  cancelled?: boolean;
  complete?: boolean;
  running?: boolean;
  cleared?: string[];
  manualReminders?: ManualReminder[];
  msixReset?: { attempted: boolean; succeeded: boolean; error?: string | null };
  wslReset?: { attempted: boolean; clearedDistros: string[]; failedDistros: { distro: string; error: string }[] };
  message?: string;
  error?: string;
};

type Props = {
  locale: LocaleCode;
  onClose: () => void;
  onComplete: (message: string) => void;
  previewReset: () => Promise<ResetPreviewResponse>;
  executeReset: (options: { confirmed: true; scope: ResetScope; previewToken?: string }) => Promise<ResetExecutionResult>;
};

const CATEGORY_ORDER: ResetCategoryKey[] = ['browser', 'claudeDesktop', 'claudeCode'];

export function ClaudeResetDialog({ locale, onClose, onComplete, previewReset, executeReset }: Props) {
  const zh = locale.startsWith('zh');
  const text = (cn: string, en: string) => zh ? cn : en;
  const dialog = useRef<HTMLDialogElement>(null);
  const backdropPointerDown = useRef(false);
  const previewResetRef = useRef(previewReset);
  const executeResetRef = useRef(executeReset);
  useEffect(() => {
    previewResetRef.current = previewReset;
    executeResetRef.current = executeReset;
  }, [previewReset, executeReset]);

  const [scope, setScope] = useState<ResetScope>({
    browser: true,
    claudeDesktop: true,
    claudeCode: true,
    resetMsixApp: false,
    wslClaudeCode: false,
  });
  const [loading, setLoading] = useState(true);
  const [executing, setExecuting] = useState(false);
  const [preview, setPreview] = useState<ResetPreviewResponse | null>(null);
  const [completedResult, setCompletedResult] = useState<ResetExecutionResult | null>(null);
  const [error, setError] = useState('');

  const loadPreview = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const result = await previewResetRef.current();
      if (result.error) setError(result.error);
      setPreview(result);
      setScope(prev => ({
        ...prev,
        resetMsixApp: Boolean(result.msixPackage?.installed),
        wslClaudeCode: (result.wslDistros?.length ?? 0) > 0 ? prev.wslClaudeCode : false,
      }));
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : String(failure));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const element = dialog.current;
    if (!element) return;
    const previousFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    if (!element.open) element.showModal();
    void loadPreview();
    return () => {
      if (element.open) element.close();
      previousFocus?.focus({ preventScroll: true });
    };
  }, [loadPreview]);

  const categories = preview?.categories;
  const msixInstalled = Boolean(preview?.msixPackage?.installed);
  const wslDistros = preview?.wslDistros ?? [];
  const effectiveMsixChecked = msixInstalled && scope.resetMsixApp;
  const effectiveWslChecked = wslDistros.length > 0 && scope.wslClaudeCode;

  const selectedItemCount = categories
    ? CATEGORY_ORDER.reduce((sum, key) => sum + (scope[key] ? (categories[key]?.items.length ?? 0) : 0), 0)
      + (effectiveMsixChecked ? 1 : 0)
      + (effectiveWslChecked ? wslDistros.length : 0)
    : 0;
  const selectedRunning = categories
    ? [...new Set([
      ...CATEGORY_ORDER.flatMap(key => (scope[key] ? (categories[key]?.runningProcesses ?? []) : [])),
      ...(effectiveMsixChecked ? (categories.claudeDesktop?.runningProcesses ?? []) : []),
    ])]
    : [];
  const anySelected = CATEGORY_ORDER.some(key => scope[key]) || effectiveMsixChecked || effectiveWslChecked;

  const meta: Record<ResetCategoryKey, { title: string; desc: string }> = {
    browser: {
      title: text('浏览器', 'Browsers'),
      desc: text(
        '清理 EnvGuardCC 受管浏览器；对曾访问过 Claude 的本机常规浏览器配置，精准删除 Claude / Anthropic / Stripe 站点 Cookie 与 IndexedDB，并清理该配置共用的 Local Storage / Session Storage / Service Worker（保留书签、密码、浏览历史及其他网站 Cookie）。',
        'Clears EnvGuardCC managed browsers; for local browser profiles that visited Claude, removes Claude / Anthropic / Stripe cookies and IndexedDB plus shared Local Storage / Session Storage / Service Worker (keeps bookmarks, passwords, history, and other sites\' cookies).',
      ),
    },
    claudeDesktop: {
      title: text('Claude 客户端', 'Claude Desktop'),
      desc: text(
        '清理 Claude 桌面客户端本地数据目录、登录态、缓存、MCP 配置与加密凭据。',
        'Clears Claude Desktop local profiles, sessions, caches, MCP configs, and stored credentials.',
      ),
    },
    claudeCode: {
      title: text('Claude Code', 'Claude Code'),
      desc: text(
        '清理 Claude Code CLI 配置、~/.claude.json 账号标识与备份、缓存目录及系统凭据库条目。',
        'Clears Claude Code CLI profiles, ~/.claude.json account identifiers/backups, caches, and system keychain/credential entries.',
      ),
    },
  };

  const handleConfirm = async () => {
    if (executing || loading || !anySelected || selectedItemCount === 0 || selectedRunning.length > 0) return;
    setExecuting(true);
    setError('');
    try {
      const effectiveScope: ResetScope = {
        ...scope,
        resetMsixApp: effectiveMsixChecked,
        wslClaudeCode: effectiveWslChecked,
      };
      const result = await executeResetRef.current({ confirmed: true, scope: effectiveScope, previewToken: preview?.previewToken });
      if (result.error) {
        setError(
          result.error + (result.cleared?.length
            ? text(`（已清理 ${result.cleared.length} 项，其余未完成）`, ` (${result.cleared.length} items cleared; remaining items were not reset)`)
            : ''),
        );
        await loadPreview();
      } else if (!result.cancelled) {
        const finalMessage = result.message || text('所选 Claude 本地数据已清理完成。', 'Selected Claude local data has been reset.');
        const reminders = result.manualReminders ?? preview?.manualReminders ?? [];
        const hasFallbackWarning = Boolean(
          (result.msixReset?.attempted && !result.msixReset.succeeded)
          || (result.wslReset?.failedDistros?.length ?? 0) > 0,
        );
        if (reminders.length > 0 || hasFallbackWarning) {
          setCompletedResult({ ...result, message: finalMessage, manualReminders: reminders });
        } else {
          onComplete(finalMessage);
        }
      }
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : String(failure));
      await loadPreview();
    } finally {
      setExecuting(false);
    }
  };

  const finishClose = () => {
    if (completedResult) {
      onComplete(completedResult.message || text('所选 Claude 本地数据已清理完成。', 'Selected Claude local data has been reset.'));
      return;
    }
    onClose();
  };

  const renderManualReminders = (reminders: ManualReminder[], afterReset: boolean) => {
    if (!reminders.length) return null;
    return (
      <section className="claude-reset-dialog__reminders" aria-label={text('需手动排查项', 'Manual follow-up checklist')}>
        <strong>
          {afterReset
            ? text('自动清理已完成，以下项目无法自动清理或已跳过，请手动核查：', 'Automatic reset finished. Please manually review the following items that could not be cleared automatically or were skipped:')
            : text('以下项目无法自动清理（或已跳过），清理后需手动核查：', 'The following items cannot be cleared automatically (or were skipped) and require manual review:')}
        </strong>
        <ul className="claude-reset-dialog__reminder-list">
          {reminders.map(item => (
            <li key={item.id}>
              <span className="claude-reset-dialog__reminder-title">{item.title}</span>
              <span className="claude-reset-dialog__reminder-detail">{item.detail}</span>
              {item.path ? <code>{item.path}</code> : null}
            </li>
          ))}
        </ul>
      </section>
    );
  };

  return (
    <dialog
      ref={dialog}
      className="repair-dialog claude-reset-dialog"
      aria-labelledby="claude-reset-dialog-title"
      aria-describedby="claude-reset-dialog-description"
      onCancel={event => {
        event.preventDefault();
        if (!executing) finishClose();
      }}
      onPointerDown={event => { backdropPointerDown.current = isDialogBackdropEvent(event); }}
      onClick={event => {
        if (!executing && backdropPointerDown.current && isDialogBackdropEvent(event)) finishClose();
        backdropPointerDown.current = false;
      }}
    >
      <header className="repair-dialog__header">
        <div>
          <h2 id="claude-reset-dialog-title">{text('Claude 恢复初始化', 'Reset Claude Data')}</h2>
          <p id="claude-reset-dialog-description">
            {text('选择要清理的数据范围。文件与目录会移至回收站/废纸篓，浏览器站点 Cookie、注册表协议项与系统凭据将被直接删除。', 'Choose what to clear. Files and folders move to Trash/Recycle Bin; browser site cookies, protocol registry keys, and system credentials are removed directly.')}
          </p>
        </div>
        <button type="button" className="repair-button repair-button--quiet" disabled={executing} onClick={finishClose} aria-label={text('关闭弹窗', 'Close dialog')}>×</button>
      </header>

      <div className="repair-dialog__body claude-reset-dialog__body">
        {completedResult ? (
          <>
            <div className="claude-reset-dialog__success" role="status">
              <strong>{text('清理已完成', 'Reset completed')}</strong>
              <p>{completedResult.message}</p>
              {completedResult.cleared && completedResult.cleared.length > 0 ? (
                <p className="claude-reset-dialog__cleared-count">
                  {text(`本次共清理 ${completedResult.cleared.length} 项本地数据。`, `Cleared ${completedResult.cleared.length} local item(s).`)}
                </p>
              ) : null}
            </div>
            {completedResult.msixReset?.attempted && !completedResult.msixReset.succeeded ? (
              <p className="claude-reset-dialog__alert" role="alert">
                {text(
                  `MSIX 应用沙箱自动重置未成功（${completedResult.msixReset.error || '当前系统版本不支持'}），已回退并保留下方手动重置提示。`,
                  `MSIX sandbox automatic reset failed (${completedResult.msixReset.error || 'unsupported on this Windows version'}); manual reset instructions are preserved below.`,
                )}
              </p>
            ) : null}
            {completedResult.wslReset?.failedDistros && completedResult.wslReset.failedDistros.length > 0 ? (
              <p className="claude-reset-dialog__alert" role="alert">
                {text(
                  `部分 WSL 发行版清理失败：${completedResult.wslReset.failedDistros.map(item => `${item.distro} (${item.error})`).join('；')}`,
                  `Some WSL distributions failed to clear: ${completedResult.wslReset.failedDistros.map(item => `${item.distro} (${item.error})`).join('; ')}`,
                )}
              </p>
            ) : null}
            {renderManualReminders(completedResult.manualReminders ?? [], true)}
          </>
        ) : (
          <>
            {loading && !categories ? (
              <p className="claude-reset-dialog__status" role="status">{text('正在扫描本机 Claude、Claude Code 与浏览器残留数据…', 'Scanning local Claude, Claude Code, and browser data…')}</p>
            ) : null}

            {error ? <p className="claude-reset-dialog__alert" role="alert">{error}</p> : null}

            {selectedRunning.length > 0 ? (
              <p className="claude-reset-dialog__alert" role="alert">
                {text(
                  `以下已勾选目标正在运行，请先完全退出后再点「重新扫描」：${selectedRunning.join('、')}`,
                  `Selected targets are currently running. Quit them and click Rescan: ${selectedRunning.join(', ')}`,
                )}
              </p>
            ) : null}

            {categories ? (
              <div className="claude-reset-dialog__groups">
                {CATEGORY_ORDER.map(key => {
                  const group = categories[key];
                  const checked = scope[key];
                  const items = group?.items ?? [];
                  const running = group?.runningProcesses ?? [];
                  return (
                    <section key={key} className={`claude-reset-group${checked ? ' claude-reset-group--checked' : ''}`}>
                      <label className="claude-reset-group__header">
                        <input
                          type="checkbox"
                          checked={checked}
                          disabled={executing}
                          onChange={event => setScope(prev => ({ ...prev, [key]: event.target.checked }))}
                        />
                        <span className="claude-reset-group__heading">
                          <strong>{meta[key].title}</strong>
                          <span className="claude-reset-group__count">
                            {items.length > 0
                              ? text(`检测到 ${items.length} 项`, `${items.length} item(s)`)
                              : text('未检测到残留', 'No data found')}
                          </span>
                        </span>
                      </label>
                      <p className="claude-reset-group__desc">{meta[key].desc}</p>
                      {running.length > 0 ? (
                        <p className="claude-reset-group__running">
                          {text(`正在运行：${running.join('、')}`, `Running: ${running.join(', ')}`)}
                        </p>
                      ) : null}
                      {items.length > 0 ? (
                        <ul className="claude-reset-group__list">
                          {items.map((item, idx) => (
                            <li key={`${item.kind}-${item.detail}-${idx}`}>
                              {item.kind === 'path' ? (
                                <code>{item.detail}</code>
                              ) : (
                                <>
                                  <span className="claude-reset-group__tag">{item.label}</span>
                                  {item.detail && item.detail !== item.label ? <code>{item.detail}</code> : null}
                                </>
                              )}
                            </li>
                          ))}
                        </ul>
                      ) : (
                        <p className="claude-reset-group__empty">{text('当前分类下未发现需要清理的文件、站点数据或凭据。', 'No files, site data, or credentials found in this category.')}</p>
                      )}
                    </section>
                  );
                })}

                {preview?.platform === 'win32' ? (
                  <>
                    <section className={`claude-reset-group${effectiveMsixChecked ? ' claude-reset-group--checked' : ''}`}>
                      <label className="claude-reset-group__header">
                        <input
                          type="checkbox"
                          checked={effectiveMsixChecked}
                          disabled={executing || !msixInstalled}
                          onChange={event => setScope(prev => ({ ...prev, resetMsixApp: event.target.checked }))}
                        />
                        <span className="claude-reset-group__heading">
                          <strong>{text('重置 Store 版 Claude MSIX 沙箱（Reset-AppxPackage）', 'Reset Store Claude MSIX Sandbox (Reset-AppxPackage)')}</strong>
                          <span className="claude-reset-group__count">
                            {msixInstalled
                              ? text(`已检测到 ${preview?.msixPackage?.packageFamilyName || 'Claude_pzs8sxrjxfjjc'}`, `Detected ${preview?.msixPackage?.packageFamilyName || 'Claude_pzs8sxrjxfjjc'}`)
                              : text('未检测到 Store 版包', 'Store package not detected')}
                          </span>
                        </span>
                      </label>
                      <p className="claude-reset-group__desc">
                        {text(
                          '授权后通过 PowerShell 执行 Get-AppxPackage -Name Claude | Reset-AppxPackage，清理 MSIX 沙箱、SystemAppData\\Helium\\User.dat 及联接残留并保留应用本体；若系统版本不支持将自动回退并保留手动重置提示。',
                          'With your confirmation, runs Get-AppxPackage -Name Claude | Reset-AppxPackage to clear the MSIX sandbox, SystemAppData\\Helium\\User.dat, and junctions while preserving the installed app; falls back to manual instructions if unsupported.',
                        )}
                      </p>
                      {msixInstalled && (categories.claudeDesktop?.runningProcesses?.length ?? 0) > 0 ? (
                        <p className="claude-reset-group__running">
                          {text(`正在运行：${categories.claudeDesktop.runningProcesses.join('、')}`, `Running: ${categories.claudeDesktop.runningProcesses.join(', ')}`)}
                        </p>
                      ) : null}
                      {msixInstalled ? (
                        <ul className="claude-reset-group__list">
                          <li>
                            <span className="claude-reset-group__tag">{text('PowerShell 应用包重置', 'PowerShell package reset')}</span>
                            <code>{preview?.msixPackage?.packageFamilyName || 'Claude_pzs8sxrjxfjjc'}</code>
                          </li>
                        </ul>
                      ) : (
                        <p className="claude-reset-group__empty">{text('仅在检测到已安装 Microsoft Store 版 Claude（Claude_pzs8sxrjxfjjc）时可用。', 'Enabled only when Microsoft Store Claude (Claude_pzs8sxrjxfjjc) is installed.')}</p>
                      )}
                    </section>

                    <section className={`claude-reset-group${effectiveWslChecked ? ' claude-reset-group--checked' : ''}`}>
                      <label className="claude-reset-group__header">
                        <input
                          type="checkbox"
                          checked={effectiveWslChecked}
                          disabled={executing || wslDistros.length === 0}
                          onChange={event => setScope(prev => ({ ...prev, wslClaudeCode: event.target.checked }))}
                        />
                        <span className="claude-reset-group__heading">
                          <strong>{text('清理 WSL 子系统中的 Claude Code（可选）', 'Clear Claude Code in WSL (Optional)')}</strong>
                          <span className="claude-reset-group__count">
                            {wslDistros.length > 0
                              ? text(`检测到 ${wslDistros.length} 个发行版`, `${wslDistros.length} distro(s)`)
                              : text('未检测到 WSL 发行版', 'No WSL distros found')}
                          </span>
                        </span>
                      </label>
                      <p className="claude-reset-group__desc">
                        {text(
                          '授权后枚举已安装的 WSL 发行版（自动跳过 docker-desktop*），仅删除各发行版主目录下的 ~/.claude 与 ~/.claude.json，不触碰任何用户项目代码。',
                          'With your confirmation, enumerates installed WSL distributions (excluding docker-desktop*) and deletes only ~/.claude and ~/.claude.json in each home directory without touching project files.',
                        )}
                      </p>
                      {wslDistros.length > 0 ? (
                        <ul className="claude-reset-group__list">
                          {wslDistros.map(distro => (
                            <li key={distro}>
                              <span className="claude-reset-group__tag">{distro}</span>
                              <code>~/.claude · ~/.claude.json</code>
                            </li>
                          ))}
                        </ul>
                      ) : (
                        <p className="claude-reset-group__empty">{text('未检测到可用的 WSL 发行版。', 'No usable WSL distributions detected.')}</p>
                      )}
                    </section>
                  </>
                ) : null}
              </div>
            ) : null}

            {renderManualReminders(preview?.manualReminders ?? [], false)}
          </>
        )}
      </div>

      <footer className="repair-dialog__footer">
        {completedResult ? (
          <div className="claude-reset-dialog__actions">
            <button type="button" className="repair-button repair-button--primary" onClick={finishClose}>
              {text('我已了解，完成', 'Done')}
            </button>
          </div>
        ) : (
          <>
            <button type="button" className="repair-button repair-button--quiet" disabled={loading || executing} onClick={() => void loadPreview()}>
              {loading ? text('扫描中…', 'Scanning…') : text('重新扫描', 'Rescan')}
            </button>
            <div className="claude-reset-dialog__actions">
              <button type="button" className="repair-button repair-button--quiet" disabled={executing} onClick={onClose}>
                {text('取消', 'Cancel')}
              </button>
              <button
                type="button"
                className="repair-button repair-button--primary"
                disabled={loading || executing || !anySelected || selectedItemCount === 0 || selectedRunning.length > 0}
                aria-busy={executing}
                onClick={() => void handleConfirm()}
              >
                {executing
                  ? text('正在清理…', 'Cleaning…')
                  : text(`确认清理（${selectedItemCount} 项）`, `Confirm reset (${selectedItemCount})`)}
              </button>
            </div>
          </>
        )}
      </footer>
    </dialog>
  );
}
