"use client";

import { useEffect, useRef, useState } from 'react';
import { copyText } from '@/detection/local-helper';
import {
  formatMonitorDuration,
  resetSessionMonitorHistory,
  runRiskDomainCheck,
  type ClaudeAccountCheckResult,
  type HealthReportCategory,
  type HealthReportResponse,
  type NetworkInterceptionType,
  type RiskDomainCheckResult,
} from '@/detection/session-monitor';
import type { LocaleCode } from '@/i18n/messages';
import { ClaudeAccountCheckSection } from './ClaudeAccountCheckSection';
import { isDialogBackdropEvent } from './RepairDialog';

type InterceptionFilter = 'all' | NetworkInterceptionType;

type Props = {
  locale: LocaleCode;
  loading: boolean;
  error: string;
  data: HealthReportResponse | null;
  onReportUpdated?: (updated: HealthReportResponse) => void;
  onRefresh: () => void;
  onClose: () => void;
};

const formatTime = (value: string | null | undefined) =>
  value ? new Date(value).toLocaleString([], { hour12: false }) : '—';

export function HealthReportDialog({
  locale,
  loading,
  error,
  data,
  onReportUpdated,
  onRefresh,
  onClose,
}: Props) {
  const zh = locale.startsWith('zh');
  const text = (cn: string, en: string) => (zh ? cn : en);
  const dialog = useRef<HTMLDialogElement>(null);
  const backdropPointerDown = useRef(false);
  const copyTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const confirmResetTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const domainRequestRef = useRef(0);
  const [copied, setCopied] = useState<'idle' | 'ok' | 'failed'>('idle');
  const [reportTab, setReportTab] = useState<'summary' | 'details'>('summary');
  const [interceptionFilter, setInterceptionFilter] = useState<InterceptionFilter>('all');
  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({});
  const [domainCheckState, setDomainCheckState] = useState<{
    reportKey: string | null;
    result: RiskDomainCheckResult;
  } | null>(null);
  const [domainChecking, setDomainChecking] = useState(false);
  const [domainError, setDomainError] = useState('');
  const [localOverride, setLocalOverride] = useState<{
    baseData: HealthReportResponse | null;
    updated: HealthReportResponse;
  } | null>(null);
  const [resetting, setResetting] = useState(false);
  const [confirmReset, setConfirmReset] = useState(false);
  const [resetError, setResetError] = useState('');

  const handleResetHistory = async () => {
    if (resetting || loading) return;
    if (!confirmReset) {
      setConfirmReset(true);
      if (confirmResetTimer.current) clearTimeout(confirmResetTimer.current);
      confirmResetTimer.current = setTimeout(() => {
        setConfirmReset(false);
        confirmResetTimer.current = null;
      }, 4000);
      return;
    }
    if (confirmResetTimer.current) {
      clearTimeout(confirmResetTimer.current);
      confirmResetTimer.current = null;
    }
    setConfirmReset(false);
    setResetting(true);
    setResetError('');
    try {
      await resetSessionMonitorHistory();
      onRefresh();
    } catch (err) {
      setResetError(err instanceof Error ? err.message : String(err));
    } finally {
      setResetting(false);
    }
  };

  const effectiveData = localOverride && localOverride.baseData === data ? localOverride.updated : data;
  const report = effectiveData?.report ?? null;
  const snap = effectiveData?.snapshot ?? null;
  const reportKey = report?.generatedAt ?? null;
  const domainCheck = domainCheckState && domainCheckState.reportKey === reportKey ? domainCheckState.result : null;

  const handleDomainCheck = async () => {
    if (domainChecking) return;
    const reqId = ++domainRequestRef.current;
    const targetKey = reportKey;
    setDomainChecking(true);
    setDomainError('');
    setDomainCheckState(null);
    try {
      const res = await runRiskDomainCheck();
      if (reqId !== domainRequestRef.current) return;
      setDomainCheckState({ reportKey: targetKey, result: res });
    } catch (err) {
      if (reqId !== domainRequestRef.current) return;
      setDomainError(err instanceof Error ? err.message : String(err));
    } finally {
      if (reqId === domainRequestRef.current) setDomainChecking(false);
    }
  };

  const toggleExpanded = (id: string) => {
    setExpandedIds((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  useEffect(() => {
    const element = dialog.current;
    if (!element) return;
    const previousFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    if (!element.open) element.showModal();
    return () => {
      if (copyTimer.current) {
        clearTimeout(copyTimer.current);
        copyTimer.current = null;
      }
      if (confirmResetTimer.current) {
        clearTimeout(confirmResetTimer.current);
        confirmResetTimer.current = null;
      }
      if (element.open) element.close();
      previousFocus?.focus({ preventScroll: true });
    };
  }, []);

  // effectiveData/report/snap already computed above before handleDomainCheck
  const accountCheck: ClaudeAccountCheckResult | null = report?.accountCheck ?? snap?.accountCheck ?? null;
  const interceptions = report?.interceptions ?? snap?.interceptions ?? {
    counts: { total: 0, gatekeeper: 0, firewall_quic: 0, firewall_guard: 0, direct_bypass: 0 },
    items: [],
  };
  const filteredInterceptions = interceptionFilter === 'all'
    ? interceptions.items
    : interceptions.items.filter((item) => item.type === interceptionFilter);

  const interceptionTypeLabel = (type: NetworkInterceptionType) =>
    type === 'gatekeeper'
      ? text('本地门卫拦截', 'Local gatekeeper')
      : type === 'firewall_quic'
        ? text('防火墙 QUIC 拦截', 'Firewall QUIC')
        : type === 'firewall_guard'
          ? text('防火墙防误连拦截', 'Firewall guard')
          : text('绕过代理直连', 'Direct bypass');

  const interceptionTone = (type: NetworkInterceptionType) =>
    type === 'direct_bypass' ? 'danger' : type === 'gatekeeper' ? 'muted' : 'warn';

  const categoryGroup = (category?: HealthReportCategory): { key: 'network' | 'runtime' | 'identity' | 'history'; order: number; label: string } => {
    switch (category) {
      case 'desktop':
      case 'process':
      case 'power':
        return { key: 'runtime', order: 1, label: text('运行环境', 'Runtime') };
      case 'fingerprint':
      case 'account':
        return { key: 'identity', order: 2, label: text('账号与指纹', 'Account & Fingerprint') };
      case 'history':
        return { key: 'history', order: 3, label: text('历史溯源', 'History Audit') };
      case 'network':
      case 'tun':
      case 'firewall':
      default:
        return { key: 'network', order: 0, label: text('网络与防护', 'Network & Guard') };
    }
  };
  const severityRank = (severity: 'high' | 'medium' | 'info') =>
    severity === 'high' ? 0 : severity === 'medium' ? 1 : 2;
  const sortedFindings = report
    ? [...report.localFindings].sort((a, b) =>
        severityRank(a.severity) - severityRank(b.severity)
        || categoryGroup(a.category).order - categoryGroup(b.category).order)
    : [];
  const sortedPassedChecks = report
    ? [...report.passedChecks].sort((a, b) =>
        categoryGroup(a.category).order - categoryGroup(b.category).order)
    : [];

  const verdictLabel = !report
    ? ''
    : report.verdict === 'high_risk'
      ? text('发现本地高风险异常', 'High-risk local findings')
      : report.verdict === 'attention'
        ? text('存在需关注的本地提醒', 'Local items need attention')
        : text('本地环境核验通过', 'Local environment clean');

  const verdictTone = !report
    ? 'muted'
    : report.verdict === 'high_risk'
      ? 'danger'
      : report.verdict === 'attention'
        ? 'warn'
        : 'ok';

  const handleCopy = async () => {
    if (!report?.markdown) return;
    if (copyTimer.current) clearTimeout(copyTimer.current);
    const ok = await copyText(report.markdown);
    setCopied(ok ? 'ok' : 'failed');
    copyTimer.current = setTimeout(() => {
      setCopied('idle');
      copyTimer.current = null;
    }, 2500);
  };

  const severityLabel = (severity: 'high' | 'medium' | 'info') =>
    severity === 'high'
      ? text('高风险', 'High risk')
      : severity === 'medium'
        ? text('中风险', 'Medium')
        : text('提示', 'Info');

  const tunLabel = (state: string) =>
    state === 'ready'
      ? text('就绪', 'Ready')
      : state === 'missing'
        ? text('未就绪', 'Missing')
        : state === 'error'
          ? text('异常', 'Error')
          : state === 'checking'
            ? text('检测中', 'Checking')
            : text('未知', 'Unknown');

  const hasHighEnvRisk = Boolean(
    report?.localFindings?.some((f) => f.severity === 'high' && f.category !== 'account'),
  );

  return (
    <dialog
      ref={dialog}
      className="repair-dialog health-report-dialog"
      aria-labelledby="health-report-title"
      onCancel={(event) => {
        event.preventDefault();
        onClose();
      }}
      onPointerDown={(event) => {
        backdropPointerDown.current = isDialogBackdropEvent(event);
      }}
      onClick={(event) => {
        const shouldClose = backdropPointerDown.current && isDialogBackdropEvent(event);
        backdropPointerDown.current = false;
        if (shouldClose) onClose();
      }}
    >
      <div className="repair-dialog__header">
        <div>
          <h2 id="health-report-title">
            {text('健康检测与封号复盘报告', 'Health Check & Postmortem Report')}
          </h2>
          <p className="health-report__subtitle">
            {text(
              '基于本地实时监测与历史元数据生成，不包含对话内容、密钥或账号凭据。',
              'Generated from local runtime metadata and history files; excludes prompts, API keys, and tokens.',
            )}
          </p>
        </div>
        <button
          type="button"
          className="repair-button repair-button--quiet"
          aria-label={text('关闭弹窗', 'Close dialog')}
          onClick={onClose}
        >
          ×
        </button>
      </div>

      {report && snap && (
        <div className="workspace-settings__tabs-bar">
          <div className="workspace-segmented" role="tablist" aria-label={text('报告视图', 'Report views')}>
            <button type="button" role="tab" aria-selected={reportTab === 'summary'} onClick={() => setReportTab('summary')}>
              {text('检测结论', 'Summary')}
              {report.localFindings.length > 0 ? ` (${report.localFindings.length})` : ''}
            </button>
            <button type="button" role="tab" aria-selected={reportTab === 'details'} onClick={() => setReportTab('details')}>
              {text('详细排查与溯源', 'Forensics & Logs')}
            </button>
          </div>
        </div>
      )}

      <div className="repair-dialog__body health-report__body">
        {loading && !report && (
          <p className="workspace-meta" role="status">
            {text('正在采样本地环境并生成复盘报告…', 'Sampling local environment and building report…')}
          </p>
        )}

        {error && (
          <div className="health-report__verdict" data-tone="danger" role="alert">
            <strong>{text('无法生成健康检测报告', 'Could not generate health report')}</strong>
            <p>{error}</p>
          </div>
        )}

        {!loading && !error && !report && (
          <div className="health-report__verdict" data-tone="muted">
            <strong>{text('尚无可用复盘数据', 'No report data available yet')}</strong>
            <p>
              {text(
                '请点击下方「重新检测」立即采样当前本地环境并生成复盘报告。',
                'Click "Re-run check" below to sample the current environment and generate a report.',
              )}
            </p>
          </div>
        )}

        {report && snap && reportTab === 'summary' && (
          <>
            <section className="health-report__verdict" data-tone={verdictTone} aria-live="polite">
              <div className="health-report__verdict-head">
                <span className="health-report__badge" data-tone={verdictTone}>
                  {verdictLabel}
                </span>
                <time dateTime={report.generatedAt}>
                  {text('采样时间：', 'Sampled: ')}
                  {formatTime(report.generatedAt)}
                </time>
              </div>
              <p>{zh ? report.summary : (report.summaryEn || report.summary)}</p>
            </section>

            <dl className="health-report__metrics" aria-label={text('监测核心指标', 'Key monitoring metrics')}>
              <div>
                <dt>{text('监测时长', 'Duration')}</dt>
                <dd>{formatMonitorDuration(snap.durationMs, zh)}</dd>
              </div>
              <div>
                <dt>{text('出口漂移', 'Exit drift')}</dt>
                <dd data-alert={snap.exitChangeCount > 0 ? 'true' : undefined}>
                  {text(`${snap.exitChangeCount} 次`, `${snap.exitChangeCount}`)}
                  {snap.exitChangeCount > 0
                    ? text(' · 异常', ' · Drift')
                    : (snap.durationMs === 0 && !(snap.exitTrail?.length))
                      ? text(' · 暂无采样', ' · No samples')
                      : text(' · 稳定', ' · Stable')}
                </dd>
              </div>
              <div>
                <dt>{text('TUN 状态 / 掉线', 'TUN / drops')}</dt>
                <dd data-alert={snap.tunDropCount > 0 || snap.tunState === 'missing' ? 'true' : undefined}>
                  {tunLabel(snap.tunState)} · {text(`掉线 ${snap.tunDropCount} 次`, `${snap.tunDropCount} drops`)}
                </dd>
              </div>
              <div>
                <dt>{text('QUIC 防护', 'QUIC guard')}</dt>
                <dd>
                  {snap.quicBlockedPrograms > 0
                    ? text(`${snap.quicBlockedPrograms} 项已拦截`, `${snap.quicBlockedPrograms} blocked`)
                    : text('未生效', 'Inactive')}
                </dd>
              </div>
              <div>
                <dt>{text('并发进程 (现/峰)', 'Processes (cur/peak)')}</dt>
                <dd data-alert={snap.claudeProcessPeak >= 5 ? 'true' : undefined}>
                  {snap.claudeProcessCount} / {snap.claudeProcessPeak}
                  {snap.claudeInstances
                    ? text(
                        ` · 桌面 ${snap.claudeInstances.desktop} / Code ${snap.claudeInstances.claudeCode} / 网页 ${snap.claudeInstances.web}${
                          snap.claudePeakInstances && snap.claudeProcessPeak > snap.claudeProcessCount
                            ? `（峰：桌 ${snap.claudePeakInstances.desktop} / Code ${snap.claudePeakInstances.claudeCode} / 网 ${snap.claudePeakInstances.web}）`
                            : ''
                        }`,
                        ` · Desk ${snap.claudeInstances.desktop} / Code ${snap.claudeInstances.claudeCode} / Web ${snap.claudeInstances.web}${
                          snap.claudePeakInstances && snap.claudeProcessPeak > snap.claudeProcessCount
                            ? ` (peak: D ${snap.claudePeakInstances.desktop} / C ${snap.claudePeakInstances.claudeCode} / W ${snap.claudePeakInstances.web})`
                            : ''
                        }`,
                      )
                    : snap.claudeProcessPeak >= 5
                      ? text(' · 超阈值', ' · High')
                      : text(' · 正常', ' · Normal')}
                </dd>
              </div>
              <div>
                <dt>{text('本机账号指纹', 'Account fingerprints')}</dt>
                <dd data-alert={snap.fingerprintAccountsSeen > 1 ? 'true' : undefined}>
                  {text(`${snap.fingerprintAccountsSeen} 个`, `${snap.fingerprintAccountsSeen}`)}
                  {snap.fingerprintAccountsSeen > 1
                    ? text(' · 多号风险', ' · Multi-account')
                    : snap.fingerprintAccountsSeen === 1
                      ? text(' · 单号', ' · Single')
                      : text(' · 未检测到', ' · None detected')}
                </dd>
              </div>
            </dl>

            <details className="health-report__details" open={Boolean(accountCheck)}>
              <summary>
                <span>
                  {text('Claude 账号状态', 'Claude Account Status')}
                  {accountCheck && (
                    <span className="health-report__badge" data-tone={accountCheck.alive ? 'ok' : 'danger'} style={{ marginLeft: 8 }}>
                      {accountCheck.alive ? text(`存活 · ${accountCheck.plan}`, `Active · ${accountCheck.plan}`) : text('异常 / 受限', 'Restricted')}
                    </span>
                  )}
                </span>
              </summary>
              <div className="health-report__details-body">
                <ClaudeAccountCheckSection
                  locale={locale}
                  accountCheck={accountCheck}
                  disabled={loading}
                  hasHighEnvRisk={hasHighEnvRisk}
                  headingId="health-account-check-heading"
                  variant="health"
                  onResult={(updated) => {
                    setLocalOverride({ baseData: data, updated });
                    onReportUpdated?.(updated);
                  }}
                />
              </div>
            </details>

            <section className="health-report__section">
              <h3>
                {text('本地已确认风险与提醒', 'Confirmed Local Findings')} ({report.localFindings.length})
              </h3>
              {report.localFindings.length === 0 ? (
                <p className="workspace-meta">
                  {text(
                    '监测期间未发现本地环境异常、出口漂移或配置泄露证据。',
                    'No local environment anomalies, exit drift, or configuration leaks observed.',
                  )}
                </p>
              ) : (
                <ul className="health-report__list">
                  {sortedFindings.map((finding) => {
                    const expanded = Boolean(expandedIds[finding.id]);
                    const group = categoryGroup(finding.category);
                    const details = finding.evidenceList ?? [];
                    const hasDetails = details.length > 0;
                    return (
                      <li
                        key={finding.id}
                        className="health-report__item"
                        data-severity={finding.severity}
                      >
                        {hasDetails ? (
                          <button
                            type="button"
                            className="health-report__item-toggle"
                            aria-expanded={expanded}
                            onClick={() => toggleExpanded(finding.id)}
                          >
                            <div className="health-report__item-head">
                              <span
                                className="health-report__badge"
                                data-tone={finding.severity === 'high' ? 'danger' : finding.severity === 'medium' ? 'warn' : 'muted'}
                              >
                                {severityLabel(finding.severity)}
                              </span>
                              <span className="health-report__category-tag" data-category={group.key}>{group.label}</span>
                              <strong>{zh ? finding.title : (finding.titleEn || finding.title)}</strong>
                            </div>
                            <span className="health-report__toggle-hint">
                              {expanded ? text('收起明细', 'Hide details') : text('查看明细', 'View details')}
                            </span>
                          </button>
                        ) : (
                          <div className="health-report__item-head">
                            <span
                              className="health-report__badge"
                              data-tone={finding.severity === 'high' ? 'danger' : finding.severity === 'medium' ? 'warn' : 'muted'}
                            >
                              {severityLabel(finding.severity)}
                            </span>
                            <span className="health-report__category-tag" data-category={group.key}>{group.label}</span>
                            <strong>{zh ? finding.title : (finding.titleEn || finding.title)}</strong>
                          </div>
                        )}
                        <p>
                          <span>{text('证据：', 'Evidence: ')}</span>
                          {zh ? finding.evidence : (finding.evidenceEn || finding.evidence)}
                        </p>
                        <p>
                          <span>{text('建议：', 'Suggestion: ')}</span>
                          {zh ? finding.suggestion : (finding.suggestionEn || finding.suggestion)}
                        </p>
                        {hasDetails && expanded && (
                          <div className="health-report__detail-panel">
                            <ul className="health-report__detail-list">
                              {details.map((line, index) => (
                                <li key={`${finding.id}-ev-${index}`}>{line}</li>
                              ))}
                            </ul>
                          </div>
                        )}
                      </li>
                    );
                  })}
                </ul>
              )}
            </section>

            {((report.environmentConflicts ?? snap.environmentConflicts)?.length ?? 0) > 0 && (
              <section className="health-report__section" aria-labelledby="health-conflicts-heading">
                <h3 id="health-conflicts-heading">
                  {text('多网卡 / 代理环境提醒', 'Network & Proxy Environment Notices')}
                </h3>
                <div className="workspace-conflicts">
                  <ul>
                    {(report.environmentConflicts ?? snap.environmentConflicts ?? []).map((item) => (
                      <li key={item.id} data-level={item.level}>
                        <strong>{zh ? item.title : (item.titleEn || item.title)}</strong>
                        <span>{zh ? item.detail : (item.detailEn || item.detail)}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              </section>
            )}

            <details className="health-report__details">
              <summary>
                <span>{text('关联风控域分流一致性自检（5 个核心域）', 'Risk-Domain Routing Consistency Check (5 domains)')}</span>
                {domainCheck && (
                  <span className="health-report__badge" data-tone="muted">
                    {text('已探测', 'Checked')}
                  </span>
                )}
              </summary>
              <div className="health-report__details-body">
                <div className="health-report__section-head">
                  <p className="workspace-meta" style={{ margin: 0 }}>
                    {text(
                      '检查 api.anthropic.com、bridge.claudeusercontent.com、challenges.cloudflare.com、m.stripe.network、sentry.io 是否全部经代理出网。',
                      'Verify whether api.anthropic.com, bridge.claudeusercontent.com, challenges.cloudflare.com, m.stripe.network, and sentry.io route through TUN/proxy.',
                    )}
                  </p>
                  <button
                    type="button"
                    className="repair-button"
                    disabled={domainChecking}
                    aria-busy={domainChecking}
                    onClick={() => void handleDomainCheck()}
                  >
                    {domainChecking ? text('探测中…', 'Checking…') : text('立即自检', 'Run check')}
                  </button>
                </div>
                {domainError && <p className="workspace-identity-alert" role="alert">{domainError}</p>}
                {domainCheck && (
                  <ul className="health-report__domains">
                    {domainCheck.items.map((item) => (
                      <li key={item.domain} data-status={item.status}>
                        <div className="health-report__domain-head">
                          <code>{item.domain}</code>
                          <span
                            className="health-report__badge"
                            data-tone={
                              item.status === 'tun_fakeip' || item.status === 'proxy_configured'
                                ? 'ok'
                                : item.status === 'direct_risk'
                                  ? 'danger'
                                  : 'warn'
                            }
                          >
                            {item.status === 'tun_fakeip'
                              ? text('TUN 代理命中', 'TUN Fake-IP')
                              : item.status === 'proxy_configured'
                                ? text('显式代理模式', 'Proxy mode')
                                : item.status === 'direct_risk'
                                  ? text('可能直连', 'Direct risk')
                                  : text('不可达', 'Unreachable')}
                          </span>
                        </div>
                        <span>{zh ? item.detail : (item.detailEn || item.detail)}</span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </details>
          </>
        )}

        {report && snap && reportTab === 'details' && (
          <>
            <details className="health-report__details" open>
              <summary>
                <span>{text('已通过本地核验', 'Verified Passed Checks')} ({report.passedChecks.length})</span>
              </summary>
              <div className="health-report__details-body">
                {report.passedChecks.length === 0 ? (
                  <p className="workspace-meta" style={{ margin: 0 }}>
                    {text('暂无可确认通过的本地核验项。', 'No verified clean checks yet.')}
                  </p>
                ) : (
                  <ul className="health-report__passed">
                    {sortedPassedChecks.map((check) => {
                      const expanded = Boolean(expandedIds[check.id]);
                      const group = categoryGroup(check.category);
                      const details = check.evidenceList ?? [];
                      const hasDetails = details.length > 0;
                      return (
                        <li key={check.id}>
                          {hasDetails ? (
                            <button
                              type="button"
                              className="health-report__item-toggle"
                              aria-expanded={expanded}
                              onClick={() => toggleExpanded(check.id)}
                            >
                              <div className="health-report__item-head">
                                <span className="health-report__category-tag" data-category={group.key}>{group.label}</span>
                                <strong>{zh ? check.title : (check.titleEn || check.title)}</strong>
                              </div>
                              <span className="health-report__toggle-hint">
                                {expanded ? text('收起明细', 'Hide details') : text('查看明细', 'View details')}
                              </span>
                            </button>
                          ) : (
                            <div className="health-report__item-head">
                              <span className="health-report__category-tag" data-category={group.key}>{group.label}</span>
                              <strong>{zh ? check.title : (check.titleEn || check.title)}</strong>
                            </div>
                          )}
                          <span>{zh ? check.detail : (check.detailEn || check.detail)}</span>
                          {hasDetails && expanded && (
                            <div className="health-report__detail-panel">
                              <ul className="health-report__detail-list">
                                {details.map((line, index) => (
                                  <li key={`${check.id}-ev-${index}`}>{line}</li>
                                ))}
                              </ul>
                            </div>
                          )}
                        </li>
                      );
                    })}
                  </ul>
                )}
              </div>
            </details>

            {(report.claudeHistory ?? snap.claudeHistory) && (() => {
              const hist = (report.claudeHistory ?? snap.claudeHistory)!;
              const s = hist.sourcesScanned;
              const logTotal = (s?.desktopLogFiles || 0) + (s?.codeDebugFiles || 0);
              return (
                <details className="health-report__details">
                  <summary>
                    <span>
                      {text(`Claude 本地历史溯源（近 ${hist.windowDays} 天）`, `Claude Local History Audit (Past ${hist.windowDays} Days)`)}
                    </span>
                  </summary>
                  <div className="health-report__details-body">
                    {!hist.hasClaudeData ? (
                      <p className="workspace-meta" style={{ margin: 0 }}>
                        {text(
                          `近 ${hist.windowDays} 天未在本机检测到 Claude Desktop 日志、Claude Code 会话或历史备份文件。`,
                          `No Claude Desktop logs, Claude Code sessions, or backup files found within the past ${hist.windowDays} days.`,
                        )}
                      </p>
                    ) : (
                      <p className="workspace-meta" style={{ margin: 0 }}>
                        {text(
                          `已扫描：客户端日志 ${logTotal} 份 · Code 会话 ${s.codeSessionFiles} 个（并发峰值 ${hist.sessionStats.peakConcurrentSessions}）· 历史备份 ${s.codeBackupFiles} 份 · 活跃 ${hist.activitySpan.activeDays} 天 · 历史账号 ${hist.historicalAccounts.length} 个 · 风控/403/429 记录 ${hist.riskEvents.length} 条 · 网络错误 ${hist.networkErrorSummary.total} 次。`,
                          `Scanned: ${logTotal} client log(s) · ${s.codeSessionFiles} Code session(s) (peak concurrent ${hist.sessionStats.peakConcurrentSessions}) · ${s.codeBackupFiles} backup(s) · ${hist.activitySpan.activeDays} active day(s) · ${hist.historicalAccounts.length} historical account(s) · ${hist.riskEvents.length} risk/403/429 hit(s) · ${hist.networkErrorSummary.total} network error(s).`,
                        )}
                      </p>
                    )}
                  </div>
                </details>
              );
            })()}

            {((report.exitTrail ?? snap.exitTrail)?.length ?? 0) > 0 && (
              <details className="health-report__details">
                <summary>
                  <span>{text('出口 IP 稳定轨迹', 'Exit IP Stability Trail')} ({(report.exitTrail ?? snap.exitTrail ?? []).length})</span>
                </summary>
                <div className="health-report__details-body">
                  <ul className="health-report__trail">
                    {(report.exitTrail ?? snap.exitTrail ?? []).map((point, index) => (
                      <li key={`${point.at}-${point.ip}-${index}`}>
                        <time dateTime={point.at}>{formatTime(point.at)}</time>
                        <strong>{point.ip}</strong>
                        <span>
                          {[point.countryCode, point.city].filter(Boolean).join(' / ') || '—'}
                          {' · '}
                          {point.networkType === 'datacenter'
                            ? text('机房', 'Datacenter')
                            : point.networkType === 'residential'
                              ? text('住宅', 'Residential')
                              : text('未知类型', 'Unknown')}
                          {point.org ? ` · ${point.org}` : ''}
                        </span>
                      </li>
                    ))}
                  </ul>
                </div>
              </details>
            )}

            <details className="health-report__details">
              <summary>
                <span>{text('网络拦截与绕行明细', 'Network Interceptions & Bypass Details')} ({interceptions.counts.total})</span>
              </summary>
              <div className="health-report__details-body">
                <div
                  className="health-report__filters"
                  role="group"
                  aria-label={text('按拦截类型筛选', 'Filter by interception type')}
                >
                  {(
                    [
                      ['all', text('全部', 'All'), interceptions.counts.total],
                      ['gatekeeper', text('本地门卫拦截', 'Local gatekeeper'), interceptions.counts.gatekeeper],
                      ['firewall_quic', text('防火墙 QUIC 拦截', 'Firewall QUIC'), interceptions.counts.firewall_quic],
                      ['firewall_guard', text('防火墙防误连拦截', 'Firewall guard'), interceptions.counts.firewall_guard],
                      ['direct_bypass', text('绕过代理直连', 'Direct bypass'), interceptions.counts.direct_bypass],
                    ] as const
                  ).map(([key, label, count]) => (
                    <button
                      key={key}
                      type="button"
                      className="repair-button"
                      aria-pressed={interceptionFilter === key}
                      onClick={() => setInterceptionFilter(key)}
                    >
                      {label} ({count})
                    </button>
                  ))}
                </div>
                {filteredInterceptions.length === 0 ? (
                  <p className="workspace-meta" style={{ margin: 0 }}>
                    {interceptionFilter === 'all'
                      ? text('本轮监测暂未记录到网络拦截或绕过代理直连事件。', 'No network interceptions or direct bypass events recorded in this session.')
                      : text(`当前类型「${interceptionTypeLabel(interceptionFilter)}」暂无记录。`, `No records for "${interceptionTypeLabel(interceptionFilter)}".`)}
                  </p>
                ) : (
                  <ul className="health-report__interceptions">
                    {filteredInterceptions.map((item) => (
                      <li key={item.id} className="health-report__interception-row" data-type={item.type}>
                        <div className="health-report__interception-meta">
                          <time dateTime={item.at}>{formatTime(item.at)}</time>
                          <span className="health-report__badge" data-tone={interceptionTone(item.type)}>
                            {interceptionTypeLabel(item.type)}
                          </span>
                          <span className="health-report__proto">{item.proto}</span>
                          <strong className="health-report__target">{item.target}</strong>
                        </div>
                        <p className="health-report__interception-detail">
                          {item.detail}
                          {item.local ? ` (${text('本机', 'Local')}: ${item.local})` : ''}
                        </p>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </details>

            <details className="health-report__details">
              <summary>
                <span>{text('外部因素排查说明', 'External Factors Guidance')}</span>
              </summary>
              <div className="health-report__details-body">
                <p className="workspace-meta" style={{ margin: 0, lineHeight: 1.6 }}>
                  {zh
                    ? report.externalFactorsNote
                    : (report.externalFactorsNoteEn || report.externalFactorsNote)}
                </p>
              </div>
            </details>
          </>
        )}
      </div>

      <div className="repair-dialog__footer health-report__footer">
        <div className="health-report__footer-left">
          <button
            type="button"
            className="repair-button repair-button--primary"
            disabled={!report?.markdown}
            onClick={() => void handleCopy()}
          >
            {copied === 'ok'
              ? text('已复制 Markdown', 'Copied Markdown')
              : copied === 'failed'
                ? text('复制失败，请重试', 'Copy failed')
                : text('复制复盘报告 (Markdown)', 'Copy Report (Markdown)')}
          </button>
          <button
            type="button"
            className="repair-button"
            disabled={loading || resetting}
            aria-busy={loading}
            onClick={onRefresh}
          >
            {loading ? text('重新检测中…', 'Refreshing…') : text('重新检测', 'Re-run check')}
          </button>
          <button
            type="button"
            className={confirmReset ? 'repair-button repair-button--primary' : 'repair-button'}
            disabled={loading || resetting}
            aria-busy={resetting}
            onClick={() => void handleResetHistory()}
          >
            {resetting
              ? text('清空中…', 'Clearing…')
              : confirmReset
                ? text('确认清空监测记录？', 'Confirm clear history?')
                : text('清空监测记录', 'Clear history')}
          </button>
          <span className="health-report__copy-status" role={resetError ? 'alert' : 'status'} aria-live="polite">
            {resetError
              ? text(`清空失败：${resetError}`, `Clear failed: ${resetError}`)
              : copied === 'ok'
                ? text('复盘报告已复制到剪贴板', 'Report copied to clipboard')
                : copied === 'failed'
                  ? text('复制失败，请手动重试', 'Copy failed')
                  : ''}
          </span>
        </div>
        <button type="button" className="repair-button" onClick={onClose}>
          {text('关闭', 'Close')}
        </button>
      </div>
    </dialog>
  );
}
