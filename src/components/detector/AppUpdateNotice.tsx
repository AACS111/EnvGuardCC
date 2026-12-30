'use client';

import { useCallback, useEffect, useRef, useState } from 'react';
import appPackage from '../../../package.json';
import {
  cancelDesktopAppUpdate,
  dismissDesktopUpdateOutcome,
  hasDesktopUpdater,
  readAppUpdate,
  readDesktopUpdateStatus,
  startDesktopAppUpdate,
  type AppUpdate,
  type DesktopUpdateStatus,
  type UpdatePhase,
} from '@/detection/app-updates';
import { desktopReadyEvent } from '@/detection/desktop-connection';
import type { LocaleCode } from '@/i18n/messages';
import { isDialogBackdropEvent } from './RepairDialog';
import { WorkspaceIcon } from './WorkspaceIcon';
import { ReleaseNotes } from './ReleaseNotes';

const CHECK_INTERVAL = 6 * 60 * 60 * 1000;
const version = appPackage.version;

function formatBytes(bytes?: number): string {
  if (!bytes || !Number.isFinite(bytes) || bytes <= 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

const ACTIVE_PHASES: UpdatePhase[] = [
  'downloading',
  'verifying',
  'extracting',
  'pausing_protection',
  'closing_claude',
  'restoring_config',
  'handing_off',
];

const NON_CANCELABLE_PHASES: UpdatePhase[] = [
  'pausing_protection',
  'closing_claude',
  'restoring_config',
  'handing_off',
];

export function AppUpdateNotice({
  locale,
  connected,
  protectionEnabled = false,
}: {
  locale: LocaleCode;
  connected: boolean;
  protectionEnabled?: boolean;
}) {
  const [report, setReport] = useState<AppUpdate | null>(null);
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);
  const [errorCode, setErrorCode] = useState<AppUpdate['error'] | null>(null);
  const [open, setOpen] = useState(false);
  const [desktopReady, setDesktopReady] = useState(false);
  const [updateStatus, setUpdateStatus] = useState<DesktopUpdateStatus | null>(null);
  const inFlight = useRef(false);
  const lastAttempt = useRef(0);
  const mounted = useRef(false);

  const check = useCallback(async (force = false) => {
    if (inFlight.current) return;
    inFlight.current = true;
    lastAttempt.current = Date.now();
    setBusy(true);
    try {
      const value = await readAppUpdate(force);
      if (!mounted.current) return;
      setFailed(value.status === 'error');
      setErrorCode(value.status === 'error' ? (value.error ?? 'network') : null);
      // A failed recheck must not remove a previously discovered update.
      setReport(previous => value.status === 'error' && previous?.status === 'available' ? previous : value);
    } catch {
      if (mounted.current) { setFailed(true); setErrorCode('network'); }
    } finally {
      inFlight.current = false;
      if (mounted.current) setBusy(false);
    }
  }, []);

  const syncDesktopStatus = useCallback(async () => {
    if (!hasDesktopUpdater()) return;
    try {
      const status = await readDesktopUpdateStatus();
      if (mounted.current && status) setUpdateStatus(status);
    } catch {
      // Ignore transient bridge errors while restarting.
    }
  }, []);

  useEffect(() => {
    mounted.current = true;
    const onReady = () => {
      if (!mounted.current) return;
      setDesktopReady(hasDesktopUpdater());
      void syncDesktopStatus();
    };
    onReady();
    window.addEventListener(desktopReadyEvent, onReady);
    return () => {
      mounted.current = false;
      window.removeEventListener(desktopReadyEvent, onReady);
    };
  }, [syncDesktopStatus]);

  useEffect(() => {
    if (!connected) return;
    const tick = () => {
      if (!document.hidden && Date.now() - lastAttempt.current >= CHECK_INTERVAL) void check();
    };
    const initial = setTimeout(tick, 0);
    const timer = setInterval(tick, 60000);
    document.addEventListener('visibilitychange', tick);
    window.addEventListener('online', tick);
    return () => {
      clearTimeout(initial); clearInterval(timer);
      document.removeEventListener('visibilitychange', tick);
      window.removeEventListener('online', tick);
    };
  }, [connected, check]);

  const isUpdating = Boolean(updateStatus && (updateStatus.busy || ACTIVE_PHASES.includes(updateStatus.phase)));

  useEffect(() => {
    if (!desktopReady || (!open && !isUpdating)) return;
    void syncDesktopStatus();
    const timer = setInterval(() => { void syncDesktopStatus(); }, isUpdating ? 250 : 2500);
    return () => clearInterval(timer);
  }, [desktopReady, open, isUpdating, syncDesktopStatus]);

  const handleStartUpdate = useCallback(async () => {
    try {
      const next = await startDesktopAppUpdate();
      if (mounted.current) setUpdateStatus(next);
    } catch (error) {
      if (mounted.current) {
        setUpdateStatus(prev => ({
          phase: 'error',
          busy: false,
          canCancel: false,
          downloadedBytes: prev?.downloadedBytes ?? 0,
          totalBytes: prev?.totalBytes ?? 0,
          progress: prev?.progress ?? 0,
          speedBytesPerSec: 0,
          stepMessage: error instanceof Error ? error.message : '无法启动更新。',
          error: error instanceof Error ? error.message : '无法启动更新。',
          lastOutcome: prev?.lastOutcome ?? null,
        }));
      }
    }
  }, []);

  const handleCancelUpdate = useCallback(async () => {
    const next = await cancelDesktopAppUpdate().catch(() => null);
    if (mounted.current && next) setUpdateStatus(next);
  }, []);

  const handleDismissOutcome = useCallback(async () => {
    const next = await dismissDesktopUpdateOutcome().catch(() => null);
    if (mounted.current) {
      setUpdateStatus(next ?? (prev => prev ? { ...prev, lastOutcome: null } : null));
    }
  }, []);

  const zh = locale.startsWith('zh');
  const available = report?.status === 'available';
  const newer = available || report?.status === 'pending' || report?.status === 'unsupported';
  const label = isUpdating
    ? (zh ? '更新中' : 'Updating')
    : available ? (zh ? '可更新' : 'Update available')
      : newer ? (zh ? '新版本' : 'New release')
        : busy ? (zh ? '检查中' : 'Checking') : '';

  const outcome = updateStatus?.lastOutcome ?? null;

  return <>
    <div className="workspace-update">
      <button
        type="button"
        className="workspace-text-link workspace-update__button"
        aria-haspopup="dialog"
        onClick={() => { setOpen(true); void check(true); void syncDesktopStatus(); }}
      >
        <WorkspaceIcon name="refresh" /><span>{zh ? '检查更新' : 'Updates'}</span>
        {label && <span className="workspace-update__badge" data-available={available || isUpdating} role="status">{label}</span>}
      </button>
      <span className="workspace-update__version">v{report?.currentVersion ?? version}</span>
      {outcome && (
        <div className="workspace-update__outcome" data-status={outcome.status} role="status">
          <span>
            {outcome.status === 'updated'
              ? (zh
                ? `已更新至 v${outcome.version}${outcome.resumeProtection ? '，防护已自动恢复' : ''}`
                : `Updated to v${outcome.version}${outcome.resumeProtection ? ', protection resumed' : ''}`)
              : outcome.status === 'rolled_back'
                ? (zh
                  ? `v${outcome.failedVersion} 启动异常，已回滚至 v${outcome.restoredVersion}`
                  : `Rolled back to v${outcome.restoredVersion}`)
                : (zh
                  ? `更新失败：${outcome.error || '请重试'}`
                  : `Update failed: ${outcome.error || 'Please retry'}`)}
          </span>
          <button
            type="button"
            className="workspace-update__outcome-close"
            aria-label={zh ? '关闭提示' : 'Dismiss'}
            onClick={() => void handleDismissOutcome()}
          >×</button>
        </div>
      )}
    </div>
    {open && (
      <AppUpdateDialog
        locale={locale}
        report={report}
        busy={busy}
        failed={failed}
        errorCode={errorCode}
        protectionEnabled={protectionEnabled}
        desktopUpdaterAvailable={desktopReady}
        updateStatus={updateStatus}
        onCheck={() => void check(true)}
        onStartUpdate={() => void handleStartUpdate()}
        onCancelUpdate={() => void handleCancelUpdate()}
        onDismissOutcome={() => void handleDismissOutcome()}
        onClose={() => setOpen(false)}
      />
    )}
  </>;
}

export function AppUpdateDialog({
  locale,
  report,
  busy,
  failed,
  errorCode = null,
  protectionEnabled = false,
  desktopUpdaterAvailable = false,
  updateStatus = null,
  onCheck,
  onStartUpdate,
  onCancelUpdate,
  onDismissOutcome,
  onClose,
}: {
  locale: LocaleCode;
  report: AppUpdate | null;
  busy: boolean;
  failed: boolean;
  errorCode?: AppUpdate['error'] | null;
  protectionEnabled?: boolean;
  desktopUpdaterAvailable?: boolean;
  updateStatus?: DesktopUpdateStatus | null;
  onCheck: () => void;
  onStartUpdate?: () => void;
  onCancelUpdate?: () => void;
  onDismissOutcome?: () => void;
  onClose: () => void;
}) {
  const zh = locale.startsWith('zh');
  const text = (cn: string, en: string) => zh ? cn : en;
  const dialog = useRef<HTMLDialogElement>(null);
  const backdropPointerDown = useRef(false);
  const [confirming, setConfirming] = useState(false);

  const phase: UpdatePhase = updateStatus?.phase ?? 'idle';
  const isUpdating = Boolean(updateStatus && (updateStatus.busy || ACTIVE_PHASES.includes(phase)));
  const lockClose = NON_CANCELABLE_PHASES.includes(phase);

  useEffect(() => {
    const element = dialog.current;
    const previousFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    element?.showModal();
    return () => { element?.close(); previousFocus?.focus({ preventScroll: true }); };
  }, []);

  const available = report?.status === 'available';
  const canAuto = Boolean(available && report?.canAutoUpdate && desktopUpdaterAvailable);
  const isCore = report?.strategy === 'core';
  const savedBytes = (report?.fullPackageSize && report?.packageSize && report.fullPackageSize > report.packageSize)
    ? report.fullPackageSize - report.packageSize
    : 0;
  const savedPercent = (savedBytes > 0 && report?.fullPackageSize)
    ? Math.round((savedBytes / report.fullPackageSize) * 100)
    : 0;

  const title = isUpdating
    ? text(`正在更新至 v${updateStatus?.targetVersion ?? report?.latestVersion ?? ''}…`, `Updating to v${updateStatus?.targetVersion ?? report?.latestVersion ?? ''}…`)
    : available ? text(`发现新版本 v${report.latestVersion}`, `Version ${report.latestVersion} is available`)
      : busy ? text('正在检查更新…', 'Checking for updates…')
        : failed ? text('暂时无法检查更新', 'Unable to check for updates')
          : report?.status === 'current' ? text('当前已是最新版本', 'You are up to date')
            : report?.status === 'pending' ? text('新版本安装包尚未就绪', 'Release downloads are not ready')
              : report?.status === 'unsupported' ? text('发现新版本，请查看发布页', 'New release available; see the release page')
                : report?.status === 'no-release' ? text('尚无可用的正式版本', 'No stable release is available')
                  : text('检查应用更新', 'Check for app updates');

  const effectiveError = errorCode ?? report?.error ?? null;
  const error = effectiveError === 'rate-limit' ? text('GitHub 请求受限，请稍后重试。', 'GitHub is limiting requests. Please try again later.')
    : effectiveError === 'configuration' ? text('更新来源配置无效，请检查应用配置。', 'The update source is invalid. Check the app configuration.')
      : effectiveError === 'invalid-release' ? text('发布信息不完整，暂时无法确认版本。', 'Release information is incomplete; the version could not be verified.')
        : text('请检查网络连接，稍后重试。', 'Check your network connection and try again.');

  const stepOrder: { id: UpdatePhase; label: string }[] = [
    { id: 'downloading', label: text('后台下载并校验更新包（期间防护不中断）', 'Download & verify package (protection stays active)') },
    { id: 'pausing_protection', label: text('自动暂停当前环境防护', 'Pause active environment protection') },
    { id: 'closing_claude', label: text('关闭本机 Claude 进程与受管浏览器', 'Close local Claude & managed browser') },
    { id: 'restoring_config', label: text('恢复系统网络、代理与时区原始配置', 'Restore original network, proxy & timezone') },
    {
      id: 'handing_off',
      label: protectionEnabled || updateStatus?.wasProtected
        ? text('应用新版本、自动重启并重新开启环境防护', 'Apply update, relaunch & auto-resume protection')
        : text('应用新版本并自动重启', 'Apply update & relaunch automatically'),
    },
  ];

  const phaseRank = (p: UpdatePhase): number => {
    if (p === 'downloading' || p === 'verifying' || p === 'extracting') return 0;
    if (p === 'pausing_protection') return 1;
    if (p === 'closing_claude') return 2;
    if (p === 'restoring_config') return 3;
    if (p === 'handing_off') return 4;
    return -1;
  };
  const currentRank = phaseRank(phase);

  const strategyBadge = isCore
    ? text('极速核心更新（秒级热切换 · 崩溃自动回滚）', 'Fast Core Update (seconds · auto-rollback)')
    : report?.strategy === 'nsis'
      ? text('完整客户端自动更新（静默覆盖 · 保留配置）', 'Full Installer Auto-Update (silent in-place)')
      : report?.strategy === 'portable'
        ? text('便携版原地自动更新（原子替换 · 失败回滚）', 'Portable Auto-Update (atomic swap · rollback)')
        : report?.strategy === 'macos-app'
          ? text('macOS 应用包自动更新（原子替换 · 失败回滚）', 'macOS App Auto-Update (atomic swap · rollback)')
          : null;

  return <dialog
    ref={dialog}
    className="repair-dialog workspace-updates"
    aria-labelledby="workspace-updates-title"
    aria-describedby="workspace-updates-description"
    onCancel={event => { event.preventDefault(); if (!lockClose) onClose(); }}
    onPointerDown={event => { backdropPointerDown.current = isDialogBackdropEvent(event); }}
    onClick={event => { if (!lockClose && backdropPointerDown.current && isDialogBackdropEvent(event)) onClose(); backdropPointerDown.current = false; }}
  >
    <header className="repair-dialog__header">
      <div>
        <h2 id="workspace-updates-title"><WorkspaceIcon name="refresh" />{text('应用更新', 'App updates')}</h2>
        <p id="workspace-updates-description">{text('应用内自动更新与正式版本说明', 'In-app auto updates and release notes')}</p>
      </div>
      <button type="button" className="repair-button repair-button--quiet" disabled={lockClose} aria-label={text('关闭更新', 'Close updates')} onClick={onClose}>×</button>
    </header>
    <div className="repair-dialog__body workspace-updates__body">
      <h3 role="status">{title}</h3>

      {updateStatus?.lastOutcome && !isUpdating && (
        <div className="workspace-updates__banner" data-status={updateStatus.lastOutcome.status} role="status">
          <div>
            <strong>
              {updateStatus.lastOutcome.status === 'updated'
                ? text(`已成功更新至 v${updateStatus.lastOutcome.version}`, `Updated to v${updateStatus.lastOutcome.version}`)
                : updateStatus.lastOutcome.status === 'rolled_back'
                  ? text(`新版本 v${updateStatus.lastOutcome.failedVersion} 启动异常，已自动回滚至 v${updateStatus.lastOutcome.restoredVersion}`, `Auto-rolled back from v${updateStatus.lastOutcome.failedVersion} to v${updateStatus.lastOutcome.restoredVersion}`)
                  : text('上次自动更新未完成', 'Previous update did not complete')}
            </strong>
            <p>
              {updateStatus.lastOutcome.status === 'updated'
                ? (updateStatus.lastOutcome.resumeProtection
                  ? text('环境防护已按更新前状态自动重新开启。', 'Environment protection has been automatically resumed.')
                  : text('当前正在运行最新版本。', 'You are now running the latest version.'))
                : (updateStatus.lastOutcome.reason || updateStatus.lastOutcome.error || '')}
            </p>
          </div>
          {onDismissOutcome && (
            <button type="button" className="repair-button repair-button--quiet" onClick={onDismissOutcome}>
              {text('知道了', 'Dismiss')}
            </button>
          )}
        </div>
      )}

      <dl className="workspace-fields">
        <div><dt>{text('当前版本', 'Current version')}</dt><dd>v{report?.currentVersion ?? version}</dd></div>
        {report?.latestVersion && <div><dt>{text('最新正式版本', 'Latest stable version')}</dt><dd>v{report.latestVersion}</dd></div>}
        {available && report?.packageSize && (
          <div>
            <dt>{text('更新包大小', 'Package size')}</dt>
            <dd>
              {formatBytes(report.packageSize)}
              {isCore && savedPercent > 0 && (
                <span className="workspace-updates__saving">
                  {text(`（较完整包省 ${savedPercent}%）`, ` (${savedPercent}% smaller)`)}
                </span>
              )}
            </dd>
          </div>
        )}
        {report?.checkedAt && <div><dt>{text('上次检查', 'Last checked')}</dt><dd>{new Date(report.checkedAt).toLocaleString(zh ? 'zh-CN' : 'en-US')}</dd></div>}
      </dl>

      {available && strategyBadge && (
        <div className="workspace-updates__strategy" data-core={isCore}>
          <span className="workspace-updates__pill">{strategyBadge}</span>
          {report.signatureVerified && (
            <span className="workspace-updates__verified">{text('✓ Ed25519 签名已校验', '✓ Ed25519 signed')}</span>
          )}
        </div>
      )}

      {report?.signatureWarning && (
        <p className="workspace-updates__error" role="alert">{report.signatureWarning}</p>
      )}
      {failed && <p className="workspace-updates__error" role="alert">{error}{available && text(' 仍保留上次发现的新版本信息。', ' The previously discovered update is still shown.')}</p>}
      {phase === 'error' && updateStatus?.error && (
        <p className="workspace-updates__error" role="alert">{updateStatus.error}</p>
      )}

      {isUpdating && updateStatus && (
        <section className="workspace-updates__progress" aria-live="polite">
          <div className="workspace-updates__progress-head">
            <span>{updateStatus.stepMessage || text('正在准备更新…', 'Preparing update…')}</span>
            {phase === 'downloading' && (
              <span>
                {updateStatus.progress}% · {formatBytes(updateStatus.downloadedBytes)}
                {updateStatus.totalBytes > 0 ? ` / ${formatBytes(updateStatus.totalBytes)}` : ''}
                {updateStatus.speedBytesPerSec > 0 ? ` · ${formatBytes(updateStatus.speedBytesPerSec)}/s` : ''}
              </span>
            )}
          </div>
          <div className="workspace-updates__bar" role="progressbar" aria-valuenow={phase === 'downloading' ? updateStatus.progress : 100} aria-valuemin={0} aria-valuemax={100}>
            <div className="workspace-updates__bar-fill" style={{ width: `${phase === 'downloading' ? Math.max(4, updateStatus.progress) : 100}%` }} data-indeterminate={phase !== 'downloading'} />
          </div>
          <ol className="workspace-updates__steps">
            {stepOrder.map((step, index) => {
              const state = currentRank > index ? 'done' : currentRank === index ? 'active' : 'pending';
              return (
                <li key={step.id} data-state={state}>
                  <span className="workspace-updates__step-dot" aria-hidden="true">{state === 'done' ? '✓' : state === 'active' ? '●' : '○'}</span>
                  <span>{step.label}</span>
                </li>
              );
            })}
          </ol>
        </section>
      )}

      {!isUpdating && confirming && canAuto && (
        <section className="workspace-updates__confirm" role="region" aria-label={text('更新前确认', 'Confirm update')}>
          <h4>{text('确认开始应用内更新？', 'Confirm in-app update?')}</h4>
          <p>
            {protectionEnabled
              ? text('点击确认后，软件将先在后台下载并校验更新包，完成后自动执行以下安全交接流程：', 'Once confirmed, EnvGuardCC will download and verify the update first, then automatically run these safe handoff steps:')
              : text('点击确认后，软件将在后台下载校验更新包，随后自动完成关闭、更新与重启：', 'Once confirmed, EnvGuardCC will download, verify, apply the update, and relaunch automatically:')}
          </p>
          <ol className="workspace-updates__confirm-list">
            {protectionEnabled && <li>{text('暂停当前环境防护', 'Pause current environment protection')}</li>}
            <li>{text('关闭本机 Claude 桌面进程与受管浏览器', 'Close local Claude desktop processes and managed browser')}</li>
            <li>{text('恢复系统网络、代理与时区原始配置', 'Restore original system network, proxy, and timezone')}</li>
            <li>{isCore ? text('切换核心槽位并自动重启（约 2–4 秒，异常自动回滚）', 'Switch core slot and relaunch (~2–4s, auto-rollback on failure)') : text('原地替换新版本并自动重启（保留全部账号与配置）', 'Replace app in-place and relaunch (all settings preserved)')}</li>
            {protectionEnabled && <li>{text('重启完成后自动重新开启环境防护', 'Automatically re-enable environment protection after restart')}</li>}
          </ol>
          <div className="workspace-updates__confirm-actions">
            <button type="button" className="repair-button" onClick={() => setConfirming(false)}>{text('先不更新', 'Cancel')}</button>
            <button type="button" className="repair-button repair-button--primary" onClick={() => { setConfirming(false); onStartUpdate?.(); }}>
              {text('确认更新并重启', 'Confirm & update now')}
            </button>
          </div>
        </section>
      )}

      {report?.status === 'pending' && <p>{text('新版本已发布，当前平台的安装包仍待上传。稍后可再次检查。', 'A new release is published, but downloads for this platform are still pending. Check again later.')}</p>}
      {report?.status === 'unsupported' && <p>{text('当前系统或架构暂无匹配安装包，请到发布页查看。', 'No download matches this system or architecture. See the release page for details.')}</p>}
      {available && !canAuto && !isUpdating && (
        <p>{text('下载对应平台的安装包后，从托盘或应用菜单正常退出，等待配置恢复完成，再安装新版本。', 'Download the package for your platform, quit from the tray or app menu, wait for configuration restoration, then install the new version.')}</p>
      )}
      {report?.notes && !isUpdating && (
        <section className="workspace-updates__notes">
          <h4>{text('版本说明', 'Release notes')}</h4>
          <ReleaseNotes baseUrl={report.releaseUrl ?? report.releasesUrl ?? undefined}>{report.notes}</ReleaseNotes>
        </section>
      )}
      <p className="workspace-updates__hint">{text('启动后自动检查，运行期间每 6 小时复查正式版本。下载复用软件内置代理并自动校验 SHA-256。', 'Checks stable releases at startup and every 6 hours. Downloads reuse your configured proxy and verify SHA-256.')}</p>
      <div className="workspace-updates__actions">
        {isUpdating ? (
          updateStatus?.canCancel && onCancelUpdate ? (
            <button type="button" className="repair-button" onClick={onCancelUpdate}>{text('取消下载', 'Cancel download')}</button>
          ) : (
            <span className="workspace-updates__hint">{text('正在安全恢复配置并重启，请勿强行结束进程…', 'Safely restoring configuration and restarting…')}</span>
          )
        ) : (
          <>
            <button type="button" className="repair-button" disabled={busy} aria-busy={busy} onClick={onCheck}>{busy ? text('检查中…', 'Checking…') : text('重新检查', 'Check again')}</button>
            {(report?.releaseUrl || report?.releasesUrl) && (
              <a className="repair-button" href={report.releaseUrl || report.releasesUrl!} target="_blank" rel="noreferrer">{text('查看发布页', 'View release')}</a>
            )}
            {canAuto && !confirming && (
              <button type="button" className="repair-button repair-button--primary" onClick={() => setConfirming(true)}>
                {isCore ? text('立即极速更新', 'Fast update now') : text('立即更新并重启', 'Update & restart')}
              </button>
            )}
            {available && !canAuto && report.downloadUrl && (
              <a className="repair-button repair-button--primary" href={report.downloadUrl} target="_blank" rel="noreferrer">{text('手动下载新版本', 'Download update')}</a>
            )}
          </>
        )}
      </div>
    </div>
  </dialog>;
}
