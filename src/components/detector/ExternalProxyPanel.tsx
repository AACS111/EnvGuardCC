'use client';

import { useEffect, useRef, useState } from 'react';
import { proxyRequest, type ExternalProxyReport } from '@/detection/external-proxy';
import { isAppWindowHidden, subscribeAppVisibility } from '@/detection/page-visibility';
import type { LocaleCode } from '@/i18n/messages';

type Props = { locale: LocaleCode; connected: boolean; busy: boolean; monitoring: boolean; onChanged: () => void; onAddress: (address: string | null) => void };
type ConnectionFailure = { message: string; address: string | null | undefined; at: number };

export function ExternalProxyPanel({ locale, connected, busy, monitoring, onAddress }: Props) {
  const text = (zh: string, en: string) => locale.startsWith('zh') ? zh : en;
  const [report, setReport] = useState<ExternalProxyReport | null>(null);
  const [probing, setProbing] = useState(false);
  const [readError, setReadError] = useState('');
  const [failure, setFailure] = useState<ConnectionFailure | null>(null);
  const version = useRef(0);
  const actionLock = useRef(false);

  useEffect(() => {
    if (!connected) return;
    let alive = true;
    let reading = false;
    const refresh = async () => {
      if (reading || actionLock.current) return;
      reading = true;
      const current = version.current;
      try {
        const value = await proxyRequest();
        if (alive && current === version.current) {
          setReport(value);
          setReadError('');
          onAddress(value.address);
        }
      } catch (failure) {
        if (alive && current === version.current) setReadError(String((failure as Error).message || failure));
      } finally { reading = false; }
    };
    if (!isAppWindowHidden()) void refresh();
    const timer = setInterval(() => { if (!isAppWindowHidden()) void refresh(); }, 5000);
    const unsubVisibility = subscribeAppVisibility(() => {
      if (!isAppWindowHidden()) void refresh();
    });
    return () => { alive = false; clearInterval(timer); unsubVisibility(); };
  }, [connected, onAddress]);

  async function probeExit() {
    if (actionLock.current) return;
    actionLock.current = true;
    version.current++;
    setProbing(true);
    setFailure(null);
    const checkedAddress = report?.address;
    try {
      const checked = await proxyRequest({ action: 'probe' });
      setReport(checked);
      onAddress(checked.address);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      setFailure({ message, address: checkedAddress, at: Date.now() });
    } finally {
      actionLock.current = false;
      setProbing(false);
    }
  }

  const disabled = !connected || busy || probing;
  const sample = report?.exit;
  const exit = sample?.primary;
  const failedCheck = failure && failure.address === report?.address && (!sample || Date.parse(sample.checkedAt) <= failure.at) ? failure : null;
  const statusAlert = !connected
    ? { tone: 'error', label: text('本机服务未连接', 'Local service disconnected') }
    : readError || report?.state === 'unavailable'
      ? { tone: 'error', label: text('无法读取当前出口状态', 'Exit status unavailable'), detail: readError || report?.detail }
      : null;

  return (
    <section className="workspace-settings-group">
      <div className="workspace-settings-group__heading">
        <h3>{text('出口监测', 'Exit monitoring')}</h3>
        <button type="button" className="repair-button" disabled={disabled} onClick={() => void probeExit()}>
          {probing ? text('检测中…', 'Checking…') : text('检测出口', 'Check exit')}
        </button>
      </div>
      {statusAlert && (
        <p className="workspace-proxy-status" data-tone={statusAlert.tone} role="status">
          <span className="workspace-proxy-status__dot" aria-hidden="true" />
          <span>{statusAlert.label}{statusAlert.detail && <span className="workspace-proxy-status__detail">{statusAlert.detail}</span>}</span>
        </p>
      )}
      {exit ? <dl className="workspace-fields">
        <div><dt>{text('出口 IP', 'Exit IP')}</dt><dd>{exit.ip}</dd></div>
        <div><dt>{text('地区', 'Region')}</dt><dd>{[exit.countryCode, exit.city].filter(Boolean).join(' · ')}</dd></div>
        <div><dt>ASN</dt><dd>{[exit.asn, exit.org].filter(Boolean).join(' · ') || '—'}</dd></div>
        <div><dt>{text('探测用时', 'Probe time')}</dt><dd>{exit.elapsedMs == null ? '—' : `${exit.elapsedMs} ms`}</dd></div>
        <div><dt>{text('最近采样', 'Last sample')}</dt><dd><time dateTime={sample.checkedAt}>{new Date(sample.checkedAt).toLocaleString(locale)}</time></dd></div>
      </dl> : <p className="workspace-meta">{text('检测后显示 IP、地区、ASN 和探测用时。', 'Check the exit to see its IP, region, ASN, and response time.')}</p>}
      {failedCheck && <p className="workspace-alert" data-tone="error" role="alert">{failedCheck.message}{exit && ` ${text('当前显示上次成功的采样。', 'Showing the last successful sample.')}`}</p>}
      {report?.exit?.consistentCountry === false && <p role="status" className="workspace-alert" data-tone="warning">{text('出口情报源报告的国家不一致。', 'The exit providers reported different countries.')}</p>}
      {!!report?.history.samples && <p className="workspace-meta">{text(`近 ${report.history.windowHours} 小时出口 IP 变化 ${report.history.changes} 次`, `${report.history.changes} exit IP changes in the last ${report.history.windowHours} hours`)}</p>}
      <p className="workspace-meta">{monitoring ? text('环境防护正在定期检测出口。', 'Environment protection is checking the exit periodically.') : text('开启环境防护和实时检测后，会定期检查出口变化。', 'Enable environment protection and monitoring to check for exit changes periodically.')}</p>
    </section>
  );
}
