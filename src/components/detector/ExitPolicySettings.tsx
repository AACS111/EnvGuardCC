'use client';

import { useEffect, useRef, useState } from 'react';
import {
  confirmExitAnchorRequest,
  exitPolicyRequest,
  updateExitPolicyRequest,
  type ExitPolicyConfig,
} from '@/detection/anti-ban';
import type { LocaleCode } from '@/i18n/messages';

type Props = {
  locale: LocaleCode;
  connected: boolean;
  busy: boolean;
  onChanged?: () => void;
};

export function ExitPolicySettings({ locale, connected, busy, onChanged }: Props) {
  const zh = locale.startsWith('zh');
  const text = (cn: string, en: string) => (zh ? cn : en);
  const requestVersionRef = useRef(0);
  const [policy, setPolicy] = useState<ExitPolicyConfig | null>(null);
  const [loadingPolicy, setLoadingPolicy] = useState(false);
  const [pending, setPending] = useState(false);
  const [savedNotice, setSavedNotice] = useState('');
  const [error, setError] = useState('');

  useEffect(() => {
    if (!connected) {
      requestVersionRef.current += 1;
      return;
    }
    let alive = true;
    const version = ++requestVersionRef.current;
    void Promise.resolve()
      .then(() => {
        if (!alive || version !== requestVersionRef.current) return null;
        setLoadingPolicy(true);
        return exitPolicyRequest();
      })
      .then((value) => {
        if (!value || !alive || version !== requestVersionRef.current) return;
        setPolicy(value);
        setError('');
      })
      .catch((failure) => {
        if (!alive || version !== requestVersionRef.current) return;
        setError(failure instanceof Error ? failure.message : String(failure));
      })
      .finally(() => {
        if (alive && version === requestVersionRef.current) setLoadingPolicy(false);
      });
    return () => {
      alive = false;
    };
  }, [connected]);

  async function save(patch: Parameters<typeof updateExitPolicyRequest>[0]) {
    if (pending || loadingPolicy) return;
    requestVersionRef.current += 1;
    setPending(true);
    setError('');
    setSavedNotice('');
    try {
      const next = await updateExitPolicyRequest(patch);
      setPolicy(next);
      setSavedNotice(text('出口锚定策略已保存。', 'Exit anchoring policy saved.'));
      onChanged?.();
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : String(failure));
    } finally {
      setPending(false);
    }
  }

  async function confirmAnchor() {
    if (pending || loadingPolicy) return;
    requestVersionRef.current += 1;
    setPending(true);
    setError('');
    setSavedNotice('');
    try {
      const next = await confirmExitAnchorRequest();
      setPolicy(next);
      setSavedNotice(text('已绑定/切换至当前出口锚点。', 'Bound/switched to current exit anchor.'));
      onChanged?.();
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : String(failure));
    } finally {
      setPending(false);
    }
  }

  const disabled = !connected || busy || pending || loadingPolicy || !policy;
  const modes: Array<{ value: ExitPolicyConfig['mode']; label: string }> = [
    { value: 'any', label: text('仅限支持地区（离线拦截大陆 IP）', 'Supported regions only (CN CIDR veto)') },
    { value: 'country', label: text('锁定国家（跨国漂移熔断）', 'Lock country (break on drift)') },
    { value: 'region', label: text('锁定州/省（跨区漂移熔断）', 'Lock region (break on drift)') },
    { value: 'city', label: text('锁定城市（跨城漂移熔断）', 'Lock city (break on drift)') },
    { value: 'static', label: text('锁定静态 IPv4（IP 变更即熔断）', 'Lock static IPv4 (break on change)') },
  ];

  return (
    <section className="workspace-settings-group">
      <div>
        <h3>{text('出口锚定与漂移硬熔断', 'Exit anchoring & drift circuit breaker')}</h3>
        <p>
          {text(
            '内置中国大陆 IPv4 网段离线兜底拦截；开启锚定后首次验证自动绑定锚点且不静默覆盖，出口漂移时自动合闸防误连。',
            'Built-in offline Mainland China IPv4 CIDR veto. When anchored, the first verified exit is bound without silent overwrite; drift triggers a hard circuit break.'
          )}
        </p>
      </div>

      {policy?.circuitBreak?.active && (
        <div className="workspace-alert" data-tone="error" role="alert">
          <strong>{text('出口硬熔断已触发', 'Exit circuit breaker tripped')}</strong>
          <p>{policy.circuitBreak.reason}</p>
          <div className="workspace-proxy-actions">
            <button type="button" className="repair-button repair-button--primary" disabled={disabled} onClick={() => void confirmAnchor()}>
              {text('确认切换新锚点并解除熔断', 'Confirm new anchor & reset breaker')}
            </button>
          </div>
        </div>
      )}

      {policy ? (
        <dl className="workspace-fields">
          <div>
            <dt>{text('出口锚定模式', 'Exit anchor mode')}</dt>
            <dd>
              <select
                className="workspace-interval"
                aria-label={text('出口锚定模式', 'Exit anchor mode')}
                value={policy.mode}
                disabled={disabled}
                onChange={(event) => void save({ mode: event.target.value as ExitPolicyConfig['mode'] })}
              >
                {modes.map((item) => (
                  <option key={item.value} value={item.value}>{item.label}</option>
                ))}
              </select>
            </dd>
          </div>
          <div>
            <dt>{text('当前绑定锚点', 'Bound anchor')}</dt>
            <dd>
              {policy.anchor ? (
                <span>
                  <code>{policy.anchor.ip || '—'}</code>
                  {' · '}
                  {[policy.anchor.countryCode, policy.anchor.region, policy.anchor.city].filter(Boolean).join(' / ') || '—'}
                </span>
              ) : (
                <span className="workspace-meta">{text('未绑定（开启保护验证出口后自动绑定）', 'Not bound yet (auto-binds on next verified start)')}</span>
              )}
            </dd>
          </div>
          <div>
            <dt>{text('漂移时自动硬熔断', 'Auto circuit break on drift')}</dt>
            <dd>
              <label className="workspace-monitor">
                <input
                  type="checkbox"
                  role="switch"
                  aria-label={text('漂移时自动硬熔断', 'Auto circuit break on drift')}
                  checked={policy.autoCircuitBreak !== false}
                  disabled={disabled}
                  onChange={(event) => void save({ autoCircuitBreak: event.target.checked })}
                />
                <span className="sr-only">{text('漂移时自动硬熔断', 'Auto circuit break on drift')}</span>
              </label>
            </dd>
          </div>
          <div>
            <dt>{text('熔断时同时关闭受管浏览器', 'Close managed browser on circuit break')}</dt>
            <dd>
              <label className="workspace-monitor">
                <input
                  type="checkbox"
                  role="switch"
                  aria-label={text('熔断时同时关闭受管浏览器', 'Close managed browser on circuit break')}
                  checked={policy.closeBrowserOnBreak === true}
                  disabled={disabled}
                  onChange={(event) => void save({ closeBrowserOnBreak: event.target.checked })}
                />
                <span className="sr-only">{text('熔断时同时关闭受管浏览器', 'Close managed browser on circuit break')}</span>
              </label>
            </dd>
          </div>
          <div>
            <dt>{text('锚点操作', 'Anchor actions')}</dt>
            <dd className="workspace-proxy-actions">
              <button type="button" className="repair-button" disabled={disabled} onClick={() => void confirmAnchor()}>
                {text('绑定/切换为当前出口', 'Bind/switch to current exit')}
              </button>
              <button type="button" className="repair-button repair-button--quiet" disabled={disabled || !policy.anchor} onClick={() => void save({ clearAnchor: true })}>
                {text('清除锚点', 'Clear anchor')}
              </button>
            </dd>
          </div>
        </dl>
      ) : (
        <p className="workspace-meta">{connected ? text('正在读取出口锚定策略…', 'Loading exit policy…') : text('本机服务未连接', 'Local service disconnected')}</p>
      )}

      {pending && (
        <p className="workspace-alert" data-tone="neutral" role="status">
          {text('正在保存设置…', 'Saving settings…')}
        </p>
      )}
      {savedNotice && !pending && (
        <p className="workspace-alert" data-tone="success" role="status">
          {savedNotice}
        </p>
      )}
      {error && (
        <p className="workspace-alert" data-tone="error" role="alert">
          {error}
        </p>
      )}
    </section>
  );
}
