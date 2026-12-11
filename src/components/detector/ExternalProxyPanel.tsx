'use client';

import { useEffect, useRef, useState } from 'react';
import { proxyRequest, type ExitSample, type ExternalProxyReport } from '@/detection/external-proxy';
import { isAppWindowHidden, subscribeAppVisibility } from '@/detection/page-visibility';
import type { LocaleCode } from '@/i18n/messages';

type Props = { locale: LocaleCode; connected: boolean; busy: boolean; monitoring: boolean; onChanged: () => void; onAddress: (address: string | null) => void };
type ConnectionFailure = { message: string; address: string | null | undefined; at: number };

function ExitFields({ sample, locale, text }: { sample: ExitSample; locale: LocaleCode; text: (zh: string, en: string) => string }) {
  const exit = sample.primary;
  return (
    <dl className="workspace-fields">
      <div><dt>{text('出口 IP', 'Exit IP')}</dt><dd>{exit.ip}</dd></div>
      <div><dt>{text('地区', 'Region')}</dt><dd>{[exit.countryCode, exit.city].filter(Boolean).join(' · ') || '—'}</dd></div>
      <div><dt>ASN</dt><dd>{[exit.asn, exit.org].filter(Boolean).join(' · ') || '—'}</dd></div>
      <div><dt>{text('探测用时', 'Probe time')}</dt><dd>{exit.elapsedMs == null ? '—' : `${exit.elapsedMs} ms`}</dd></div>
      <div><dt>{text('最近采样', 'Last sample')}</dt><dd><time dateTime={sample.checkedAt}>{new Date(sample.checkedAt).toLocaleString(locale)}</time></dd></div>
    </dl>
  );
}

export function ExternalProxyPanel({ locale, connected, busy, monitoring, onChanged, onAddress }: Props) {
  const text = (zh: string, en: string) => locale.startsWith('zh') ? zh : en;
  const [report, setReport] = useState<ExternalProxyReport | null>(null);
  const [probing, setProbing] = useState(false);
  const [saving, setSaving] = useState(false);
  const [readError, setReadError] = useState('');
  const [saveError, setSaveError] = useState('');
  const [saveNotice, setSaveNotice] = useState('');
  const [modeDraft, setModeDraft] = useState<'auto' | 'custom'>('auto');
  const [addressDraft, setAddressDraft] = useState('');
  const draftDirtyRef = useRef(false);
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
          if (!draftDirtyRef.current) {
            setModeDraft(value.settings.mode);
            // 带认证代理不把脱敏串 *** 回填进输入框，避免用户直接点保存覆盖真实密码。
            setAddressDraft(value.settings.mode === 'custom' && !value.settings.hasAuth ? value.settings.address : '');
          }
        }
      } catch (err) {
        if (alive && current === version.current) setReadError(String((err as Error).message || err));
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

  async function saveProxy() {
    if (actionLock.current) return;
    setSaveError('');
    setSaveNotice('');
    const settings = modeDraft === 'auto'
      ? { mode: 'auto' as const }
      : { mode: 'custom' as const, address: addressDraft.trim() };
    if (settings.mode === 'custom' && !settings.address) {
      setSaveError(text('请输入代理地址，例如 http://127.0.0.1:7890 或 socks5://user:pass@host:1080。', 'Enter a proxy URL, e.g. http://127.0.0.1:7890 or socks5://user:pass@host:1080.'));
      return;
    }
    actionLock.current = true;
    version.current++;
    setSaving(true);
    setFailure(null);
    try {
      const saved = await proxyRequest({ action: 'save', settings });
      setReport(saved);
      setModeDraft(saved.settings.mode);
      setAddressDraft(saved.settings.mode === 'custom' && !saved.settings.hasAuth ? saved.settings.address : '');
      draftDirtyRef.current = false;
      onAddress(saved.address);
      onChanged();
      setSaveNotice(text('代理设置已保存，正在检测出口…', 'Proxy saved, probing exits…'));
      const checked = await proxyRequest({ action: 'probe' });
      setReport(checked);
      onAddress(checked.address);
      if (checked.exitError || checked.state === 'unavailable') {
        setSaveNotice('');
      } else {
        setSaveNotice(text('代理设置已生效。', 'Proxy settings applied.'));
      }
    } catch (error) {
      setSaveNotice('');
      setSaveError(error instanceof Error ? error.message : String(error));
    } finally {
      actionLock.current = false;
      setSaving(false);
    }
  }

  const disabled = !connected || busy || probing || saving;
  const hasProxy = Boolean(report?.address);
  const sample = report?.exit ?? null;
  const exit = sample?.primary ?? null;
  const directSample = report?.directExit ?? null;
  const proxyError = report?.exitError || (failure && failure.address === report?.address && (!sample || Date.parse(sample.checkedAt) <= failure.at) ? failure.message : null);
  const statusAlert = !connected
    ? { tone: 'error', label: text('本机服务未连接', 'Local service disconnected') }
    : readError || report?.state === 'unavailable'
      ? { tone: 'error', label: text('无法读取当前出口状态', 'Exit status unavailable'), detail: readError || report?.detail }
      : null;

  return (
    <section className="workspace-settings-group">
      <div className="workspace-settings-group__heading">
        <h3>{text('代理与出口对照', 'Proxy & Exit Comparison')}</h3>
        <button type="button" className="repair-button" disabled={disabled} onClick={() => void probeExit()}>
          {probing ? text('检测中…', 'Checking…') : text('检测出口', 'Check exits')}
        </button>
      </div>

      <div style={{ display: 'flex', flexDirection: 'column', gap: 8, marginBottom: 12 }}>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
          <button
            type="button"
            className={`repair-button ${modeDraft === 'auto' ? 'repair-button--primary' : 'repair-button--quiet'}`}
            disabled={disabled}
            aria-pressed={modeDraft === 'auto'}
            onClick={() => { setModeDraft('auto'); draftDirtyRef.current = true; setSaveError(''); setSaveNotice(''); }}
          >
            {text('自动跟随系统网络', 'Follow system network')}
          </button>
          <button
            type="button"
            className={`repair-button ${modeDraft === 'custom' ? 'repair-button--primary' : 'repair-button--quiet'}`}
            disabled={disabled}
            aria-pressed={modeDraft === 'custom'}
            onClick={() => { setModeDraft('custom'); draftDirtyRef.current = true; setSaveError(''); setSaveNotice(''); }}
          >
            {text('自定义代理地址', 'Custom proxy')}
          </button>
        </div>

        {modeDraft === 'custom' && (
          <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
            <input
              type="text"
              aria-label={text('自定义代理地址', 'Custom proxy address')}
              placeholder={report?.settings.mode === 'custom' && report.settings.hasAuth
                ? text(`当前：${report.settings.address}（修改时请输入含密码的完整地址）`, `Current: ${report.settings.address} (enter full URL with password to update)`)
                : text('http://127.0.0.1:7890 或 socks5://user:pass@host:1080', 'http://127.0.0.1:7890 or socks5://user:pass@host:1080')}
              value={addressDraft}
              disabled={disabled}
              onChange={(event) => { setAddressDraft(event.target.value); draftDirtyRef.current = true; setSaveError(''); setSaveNotice(''); }}
              style={{ flex: '1 1 260px', minWidth: 220, padding: '6px 10px', borderRadius: 6, border: '1px solid var(--border-subtle, #d5d0c8)', background: 'var(--surface-base, #fff)', color: 'inherit', fontSize: 13 }}
            />
            <button type="button" className="repair-button repair-button--primary" disabled={disabled} onClick={() => void saveProxy()}>
              {saving ? text('保存中…', 'Saving…') : text('保存并检测', 'Save & test')}
            </button>
          </div>
        )}

        {modeDraft === 'auto' && report?.settings.mode === 'custom' && (
          <div>
            <button type="button" className="repair-button repair-button--primary" disabled={disabled} onClick={() => void saveProxy()}>
              {saving ? text('保存中…', 'Saving…') : text('切换为自动跟随', 'Switch to auto')}
            </button>
          </div>
        )}

        <p className="workspace-meta">
          {text(
            '支持本机或远程 HTTP / HTTPS / SOCKS5 代理（含可选用户名密码），无需修改整个系统代理。',
            'Supports local or remote HTTP / HTTPS / SOCKS5 proxies (optional credentials) without changing system-wide proxy.'
          )}
        </p>
        {report?.settings.mode === 'custom' && report.settings.hasAuth && (
          <p className="workspace-meta">
            {text(`已保存带认证代理：${report.settings.address}（密码已脱敏；如需更换请输入含密码的完整地址）。`, `Saved authenticated proxy: ${report.settings.address} (password masked; enter full URL to update).`)}
          </p>
        )}
        {report?.settings.mode === 'custom' && report.source === 'tun' && (
          <p className="workspace-alert" data-tone="warning" role="status">
            {text('当前系统虚拟网卡（TUN）已就绪，流量优先走 TUN 路由，自定义代理将在关闭 TUN 后生效。', 'System TUN is active and takes precedence; the custom proxy will apply when TUN is disabled.')}
          </p>
        )}
        {saveError && <p className="workspace-alert" data-tone="error" role="alert">{saveError}</p>}
        {saveNotice && <p className="workspace-meta" role="status">{saveNotice}</p>}
      </div>

      {statusAlert && (
        <p className="workspace-proxy-status" data-tone={statusAlert.tone} role="status">
          <span className="workspace-proxy-status__dot" aria-hidden="true" />
          <span>{statusAlert.label}{statusAlert.detail && <span className="workspace-proxy-status__detail">{statusAlert.detail}</span>}</span>
        </p>
      )}

      {hasProxy ? (
        <div style={{ display: 'grid', gap: 12 }}>
          <div>
            <p className="workspace-meta" style={{ fontWeight: 600, marginBottom: 6 }}>
              {text('代理出口', 'Proxy exit')} · {report?.address}
            </p>
            {proxyError ? (
              <p className="workspace-alert" data-tone="error" role="alert">
                {text('代理连接失败：', 'Proxy failed: ')}{proxyError}
                {' '}
                {text('不会回退到本地直连出口。', 'Did not fall back to direct local exit.')}
              </p>
            ) : sample ? (
              <ExitFields sample={sample} locale={locale} text={text} />
            ) : (
              <p className="workspace-meta">{text('点击“检测出口”验证通过代理实际测得的公网 IP。', 'Click "Check exits" to verify the public IP through the proxy.')}</p>
            )}
          </div>

          <div>
            <p className="workspace-meta" style={{ fontWeight: 600, marginBottom: 6 }}>
              {text('本地出口（直连参考）', 'Local exit (direct reference)')}
            </p>
            {directSample ? (
              <>
                <ExitFields sample={directSample} locale={locale} text={text} />
                {exit && directSample.primary.ip === exit.ip && (
                  <p className="workspace-alert" data-tone="warning" role="status">
                    {text('代理出口与本地直连测得相同公网 IP，请确认节点是否已分流或系统是否开启全局虚拟网卡。', 'Proxy and direct probes returned the same IP; verify routing or system TUN.')}
                  </p>
                )}
              </>
            ) : report?.directExitError ? (
              <p className="workspace-meta">{text('本地直连参考探测失败：', 'Direct probe failed: ')}{report.directExitError}</p>
            ) : (
              <p className="workspace-meta">{text('点击“检测出口”同时采样本地直连出口，便于对照代理是否生效。', 'Click "Check exits" to compare the direct local IP against the proxy IP.')}</p>
            )}
          </div>
        </div>
      ) : (
        <>
          <p className="workspace-meta" style={{ fontWeight: 600, marginBottom: 6 }}>
            {report?.source === 'tun'
              ? text('当前出口（虚拟网卡 TUN 接管）', 'Current exit (TUN route)')
              : text('本地出口（系统路由）', 'Local exit (system route)')}
          </p>
          {sample ? (
            <ExitFields sample={sample} locale={locale} text={text} />
          ) : (
            <p className="workspace-meta">{text('检测后显示 IP、地区、ASN 和探测用时。', 'Check the exit to see its IP, region, ASN, and response time.')}</p>
          )}
          {proxyError && <p className="workspace-alert" data-tone="error" role="alert">{proxyError}</p>}
        </>
      )}

      {report?.exit?.consistentCountry === false && <p role="status" className="workspace-alert" data-tone="warning">{text('出口情报源报告的国家不一致。', 'The exit providers reported different countries.')}</p>}
      {!!report?.history.samples && <p className="workspace-meta">{text(`近 ${report.history.windowHours} 小时出口 IP 变化 ${report.history.changes} 次`, `${report.history.changes} exit IP changes in the last ${report.history.windowHours} hours`)}</p>}
      <p className="workspace-meta">{monitoring ? text('环境防护正在定期检测出口。', 'Environment protection is checking the exit periodically.') : text('开启环境防护和实时检测后，会定期检查出口变化。', 'Enable environment protection and monitoring to check for exit changes periodically.')}</p>
    </section>
  );
}
