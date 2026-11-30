'use client';

import { useEffect, useRef, useState } from 'react';
import { proxyRequest, type ExternalProxyReport, type ProxyCandidate, type ProxySettings } from '@/detection/external-proxy';
import type { LocaleCode } from '@/i18n/messages';

type Props = { locale: LocaleCode; connected: boolean; busy: boolean; monitoring: boolean; onChanged: () => void; onAddress: (address: string | null) => void };
type Action = 'save' | 'scan' | 'probe';
type StatusAction = Action | 'verify';
type ConnectionFailure = { action: Exclude<StatusAction, 'scan'>; message: string; address: string | null | undefined; at: number };

export function ExternalProxyPanel({ locale, connected, busy, monitoring, onChanged, onAddress }: Props) {
  const text = (zh: string, en: string) => locale.startsWith('zh') ? zh : en;
  const [report, setReport] = useState<ExternalProxyReport | null>(null);
  const [draft, setDraft] = useState<string | null>(null);
  const [candidates, setCandidates] = useState<ProxyCandidate[] | null>(null);
  const [pending, setPending] = useState<StatusAction | null>(null);
  const [readError, setReadError] = useState('');
  const [failure, setFailure] = useState<ConnectionFailure | null>(null);
  const [scanError, setScanError] = useState('');
  const [notice, setNotice] = useState('');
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
    void refresh();
    const timer = setInterval(() => void refresh(), 5000);
    return () => { alive = false; clearInterval(timer); };
  }, [connected, onAddress]);

  async function act(action: Action, settings?: ProxySettings) {
    if (actionLock.current) return;
    actionLock.current = true;
    version.current++;
    setPending(action);
    if (action === 'scan') setScanError('');
    else setFailure(null);
    setNotice(action === 'scan' ? text('正在扫描本机端口。', 'Scanning local ports.') : '');
    let stage: StatusAction = action;
    let checkedAddress = report?.address;
    try {
      if (action === 'scan') {
        const result = await proxyRequest<{ candidates: ProxyCandidate[] }>({ action });
        setCandidates(result.candidates);
        setNotice(result.candidates.length ? text(`识别到 ${result.candidates.length} 个可用出口端口。`, `Found ${result.candidates.length} local exit ports.`) : text('常见端口上未识别到可用出口，可手动输入地址。', 'No local exit found on common ports. You can enter an address manually.'));
      } else if (action === 'save' && settings) {
        const saved = await proxyRequest({ action, settings });
        setReport(saved);
        setDraft(null);
        onAddress(saved.address);
        onChanged();
        if (saved.state === 'configured' && !saved.exit) {
          stage = 'verify';
          checkedAddress = saved.address;
          setPending(stage);
          const verified = await proxyRequest({ action: 'probe' });
          setReport(verified);
          onAddress(verified.address);
        }
      } else {
        const checked = await proxyRequest({ action: 'probe' });
        setReport(checked);
        onAddress(checked.address);
      }
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      if (stage === 'scan') { setNotice(''); setScanError(message); }
      else setFailure({ action: stage, message, address: checkedAddress, at: Date.now() });
    }
    finally { actionLock.current = false; setPending(null); }
  }

  const disabled = !connected || busy || pending !== null;
  const address = draft ?? (report?.settings.mode === 'custom' ? report.settings.address : '');
  const sample = report?.exit;
  const exit = sample?.primary;
  const failedCheck = failure && failure.address === report?.address && (!sample || Date.parse(sample.checkedAt) <= failure.at) ? failure : null;
  const proxyStatus = !connected ? { tone: 'error', label: text('本机服务未连接', 'Local service disconnected') }
    : pending === 'save' ? { tone: 'pending', label: text('正在保存出口配置…', 'Saving exit settings…') }
    : pending === 'verify' ? { tone: 'pending', label: text('已保存，正在验证出口…', 'Saved. Verifying the exit…') }
    : pending === 'probe' ? { tone: 'pending', label: text('正在检测出口…', 'Checking the exit…') }
    : failure?.action === 'save' ? { tone: 'error', label: text('保存失败', 'Save failed'), detail: failure.message }
    : failedCheck?.action === 'verify' ? { tone: 'error', label: text('已保存，出口验证失败', 'Saved. Exit verification failed'), detail: failedCheck.message }
    : readError || report?.state === 'unavailable' ? { tone: 'error', label: text('无法读取当前出口状态', 'Exit status unavailable'), detail: readError || report?.detail }
    : report?.state === 'configured' && failedCheck?.action === 'probe' ? { tone: 'error', label: text('出口验证失败', 'Exit verification failed') }
    : report?.state === 'configured' && exit ? { tone: 'ok', label: text('本地出口已启用，最近一次出口验证通过', 'Local exit enabled. Last exit check passed'), detail: new Date(sample.checkedAt).toLocaleString(locale) }
    : report?.state === 'configured' ? { tone: 'pending', label: text('当前出口已启用，待验证出口', 'Local exit enabled. Exit not yet verified') }
    : report?.state === 'system-route' ? { tone: 'neutral', label: text('当前使用系统路由', 'Using system routing') }
    : { tone: 'neutral', label: text('正在读取出口状态…', 'Reading exit status…') };
  return <>
    <section className="workspace-settings-group">
      <h3>{text('网络出口', 'Network exit')}</h3>
      <dl className="workspace-fields">
        <div><dt>{text('当前模式', 'Current mode')}</dt><dd>{report ? report.settings.mode === 'auto' ? text('自动跟随系统网络', 'Follow system network') : text('自定义本机出口', 'Custom local exit') : '—'}</dd></div>
        <div><dt>{text('当前出口', 'Current exit')}</dt><dd>{report?.address ?? (report?.state === 'system-route' ? text('系统路由', 'System routing') : '—')}</dd></div>
      </dl>
      <div className="workspace-proxy-actions">
        <button type="button" className="repair-button repair-button--quiet" disabled={disabled || report?.settings.mode === 'auto'} onClick={() => void act('save', { mode: 'auto' })}>{text('自动跟随系统网络', 'Follow system network')}</button>
        <button type="button" className="repair-button repair-button--quiet" disabled={disabled} onClick={() => void act('scan')}>{pending === 'scan' ? text('扫描中…', 'Scanning…') : text('扫描本机端口', 'Scan local ports')}</button>
      </div>
      {candidates && (candidates.length ? <ul className="workspace-proxy-candidates">{candidates.map(candidate => <li key={candidate.address}><code>{candidate.address}</code><button type="button" className="repair-button repair-button--quiet" disabled={disabled || !candidate.usable} onClick={() => void act('save', { mode: 'custom', address: candidate.address })} aria-label={candidate.usable ? `${text('选用', 'Use')} ${candidate.address}` : undefined}>{candidate.usable ? text('选用', 'Use') : text('需要认证', 'Requires authentication')}</button></li>)}</ul> : <p className="workspace-meta">{text('常见端口上未识别到可用出口，可手动输入地址。', 'No local exit found on common ports. You can enter an address manually.')}</p>)}
      {scanError && <p className="workspace-alert" data-tone="error" role="alert">{scanError}</p>}
      <form onSubmit={event => { event.preventDefault(); void act('save', { mode: 'custom', address }); }}>
        <label className="workspace-meta" htmlFor="external-proxy-address">{text('手动出口地址', 'Manual exit address')}</label>
        <div className="workspace-proxy-actions">
          <input type="text" id="external-proxy-address" className="workspace-proxy-address" value={address} placeholder="http://127.0.0.1:7890" autoComplete="off" spellCheck={false} disabled={disabled} onChange={event => setDraft(event.target.value)} />
          <button type="submit" className="repair-button" disabled={disabled || !address.trim()}>{pending === 'save' ? text('保存中…', 'Saving…') : text('保存并使用', 'Save and use')}</button>
        </div>
      </form>
      <p className="workspace-proxy-status" data-tone={proxyStatus.tone} role="status">
        <span className="workspace-proxy-status__dot" aria-hidden="true" />
        <span>{proxyStatus.label}{proxyStatus.detail && <span className="workspace-proxy-status__detail">{proxyStatus.detail}</span>}</span>
      </p>
    </section>
    <section className="workspace-settings-group">
      <div className="workspace-settings-group__heading"><h3>{text('出口监测', 'Exit monitoring')}</h3><button type="button" className="repair-button" disabled={disabled} onClick={() => void act('probe')}>{pending === 'probe' ? text('检测中…', 'Checking…') : text('检测出口', 'Check exit')}</button></div>
      {exit ? <dl className="workspace-fields">
        <div><dt>{text('出口 IP', 'Exit IP')}</dt><dd>{exit.ip}</dd></div>
        <div><dt>{text('地区', 'Region')}</dt><dd>{[exit.countryCode, exit.city].filter(Boolean).join(' · ')}</dd></div>
        <div><dt>ASN</dt><dd>{[exit.asn, exit.org].filter(Boolean).join(' · ') || '—'}</dd></div>
        <div><dt>{text('探测用时', 'Probe time')}</dt><dd>{exit.elapsedMs == null ? '—' : `${exit.elapsedMs} ms`}</dd></div>
        <div><dt>{text('最近采样', 'Last sample')}</dt><dd><time dateTime={sample.checkedAt}>{new Date(sample.checkedAt).toLocaleString(locale)}</time></dd></div>
      </dl> : <p className="workspace-meta">{text('检测后显示 IP、地区、ASN 和探测用时。', 'Check the exit to see its IP, region, ASN, and response time.')}</p>}
      {failedCheck?.action === 'probe' && <p className="workspace-alert" data-tone="error" role="alert">{failedCheck.message}{exit && ` ${text('当前显示上次成功的采样。', 'Showing the last successful sample.')}`}</p>}
      {report?.exit?.consistentCountry === false && <p role="status" className="workspace-alert" data-tone="warning">{text('出口情报源报告的国家不一致。', 'The exit providers reported different countries.')}</p>}
      {!!report?.history.samples && <p className="workspace-meta">{text(`近 ${report.history.windowHours} 小时出口 IP 变化 ${report.history.changes} 次`, `${report.history.changes} exit IP changes in the last ${report.history.windowHours} hours`)}</p>}
      <p className="workspace-meta">{monitoring ? text('环境防护正在定期检测出口。', 'Environment protection is checking the exit periodically.') : text('开启环境防护和实时检测后，会定期检查出口变化。', 'Enable environment protection and monitoring to check for exit changes periodically.')}</p>
    </section>
    <p role="status" className="sr-only">{notice}</p>
  </>;
}
