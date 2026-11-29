"use client";

import { useCallback, useEffect, useRef, useState } from 'react';
import type { LocaleCode } from '@/i18n/messages';
import { isDialogBackdropEvent } from './RepairDialog';

export type ResetCategoryKey = 'browser' | 'claudeDesktop' | 'claudeCode';
export type ResetScope = Record<ResetCategoryKey, boolean>;
export type ResetPreviewItem = { kind: 'path' | 'browser-sql' | 'credential'; label: string; detail: string };
export type ResetCategoryPreview = {
  paths: string[];
  items: ResetPreviewItem[];
  runningProcesses: string[];
};
export type ResetPreviewResponse = {
  previewToken?: string;
  categories?: Record<ResetCategoryKey, ResetCategoryPreview>;
  skippedSymlinks?: string[];
  hasTargets?: boolean;
  platform?: string;
  error?: string;
};
export type ResetExecutionResult = {
  cancelled?: boolean;
  complete?: boolean;
  running?: boolean;
  cleared?: string[];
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

  const [scope, setScope] = useState<ResetScope>({ browser: true, claudeDesktop: true, claudeCode: true });
  const [loading, setLoading] = useState(true);
  const [executing, setExecuting] = useState(false);
  const [preview, setPreview] = useState<ResetPreviewResponse | null>(null);
  const [error, setError] = useState('');

  const loadPreview = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const result = await previewResetRef.current();
      if (result.error) setError(result.error);
      setPreview(result);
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
  const selectedItemCount = categories
    ? CATEGORY_ORDER.reduce((sum, key) => sum + (scope[key] ? (categories[key]?.items.length ?? 0) : 0), 0)
    : 0;
  const selectedRunning = categories
    ? CATEGORY_ORDER.flatMap(key => (scope[key] ? (categories[key]?.runningProcesses ?? []) : []))
    : [];
  const anySelected = CATEGORY_ORDER.some(key => scope[key]);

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
      const result = await executeResetRef.current({ confirmed: true, scope, previewToken: preview?.previewToken });
      if (result.error) {
        setError(
          result.error + (result.cleared?.length
            ? text(`（已清理 ${result.cleared.length} 项，其余未完成）`, ` (${result.cleared.length} items cleared; remaining items were not reset)`)
            : ''),
        );
        await loadPreview();
      } else if (!result.cancelled) {
        onComplete(result.message || text('所选 Claude 本地数据已清理完成。', 'Selected Claude local data has been reset.'));
      }
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : String(failure));
      await loadPreview();
    } finally {
      setExecuting(false);
    }
  };

  return (
    <dialog
      ref={dialog}
      className="repair-dialog claude-reset-dialog"
      aria-labelledby="claude-reset-dialog-title"
      aria-describedby="claude-reset-dialog-description"
      onCancel={event => {
        event.preventDefault();
        if (!executing) onClose();
      }}
      onPointerDown={event => { backdropPointerDown.current = isDialogBackdropEvent(event); }}
      onClick={event => {
        if (!executing && backdropPointerDown.current && isDialogBackdropEvent(event)) onClose();
        backdropPointerDown.current = false;
      }}
    >
      <header className="repair-dialog__header">
        <div>
          <h2 id="claude-reset-dialog-title">{text('Claude 恢复初始化', 'Reset Claude Data')}</h2>
          <p id="claude-reset-dialog-description">
            {text('选择要清理的数据范围。文件与目录会移至回收站/废纸篓，浏览器站点 Cookie 与系统凭据将被直接删除。', 'Choose what to clear. Files and folders move to Trash/Recycle Bin; browser site cookies and system credentials are removed directly.')}
          </p>
        </div>
        <button type="button" className="repair-button repair-button--quiet" disabled={executing} onClick={onClose} aria-label={text('关闭弹窗', 'Close dialog')}>×</button>
      </header>

      <div className="repair-dialog__body claude-reset-dialog__body">
        {loading && !categories ? (
          <p className="claude-reset-dialog__status">{text('正在扫描本机 Claude、Claude Code 与浏览器残留数据…', 'Scanning local Claude, Claude Code, and browser data…')}</p>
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

        {preview?.skippedSymlinks && preview.skippedSymlinks.length > 0 ? (
          <div className="claude-reset-dialog__notice" role="status">
            <strong>{text('已自动跳过符号链接/目录联接（为防误删重定向目标）：', 'Skipped symlink/junction paths to protect redirected targets:')}</strong>
            <ul>
              {preview.skippedSymlinks.map(linkPath => <li key={linkPath}><code>{linkPath}</code></li>)}
            </ul>
          </div>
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
          </div>
        ) : null}
      </div>

      <footer className="repair-dialog__footer">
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
      </footer>
    </dialog>
  );
}
