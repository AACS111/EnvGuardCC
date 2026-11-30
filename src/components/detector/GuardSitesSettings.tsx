'use client';

import { useEffect, useState } from 'react';
import { guardSitesRequest, type GuardSitesState } from '@/detection/guard-sites';
import type { LocaleCode } from '@/i18n/messages';

type Props = {
  locale: LocaleCode;
  connected: boolean;
  busy: boolean;
};

export function GuardSitesSettings({ locale, connected, busy }: Props) {
  const zh = locale.startsWith('zh');
  const text = (cn: string, en: string) => (zh ? cn : en);
  const [state, setState] = useState<GuardSitesState | null>(null);
  const [draft, setDraft] = useState('');
  const [pending, setPending] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    if (!connected) return;
    let alive = true;
    void guardSitesRequest()
      .then((value) => {
        if (!alive) return;
        setState(value);
        setError('');
      })
      .catch((failure) => {
        if (!alive) return;
        setError(failure instanceof Error ? failure.message : String(failure));
      });
    return () => {
      alive = false;
    };
  }, [connected]);

  async function save(presets: string[], customDomains: string[]) {
    if (pending) return;
    setPending(true);
    setError('');
    try {
      const next = await guardSitesRequest({ presets, customDomains });
      setState(next);
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : String(failure));
    } finally {
      setPending(false);
    }
  }

  function togglePreset(id: string) {
    if (!state || id === 'claude') return;
    const exists = state.presets.includes(id);
    const nextPresets = exists ? state.presets.filter((item) => item !== id) : [...state.presets, id];
    void save(nextPresets, state.customDomains);
  }

  function addCustom() {
    if (!state) return;
    const raw = draft.trim();
    if (!raw) return;
    const additions = raw.split(/[\s,，;；]+/).map((s) => s.trim()).filter(Boolean);
    if (!additions.length) return;
    void save(state.presets, [...state.customDomains, ...additions]).then(() => setDraft(''));
  }

  function removeCustom(domain: string) {
    if (!state) return;
    void save(state.presets, state.customDomains.filter((item) => item !== domain));
  }

  const disabled = !connected || busy || pending || !state;

  return (
    <section className="workspace-settings-group">
      <h3>{text('受保护站点范围', 'Protected sites')}</h3>
      <p>
        {text(
          '未开启环境防护时，本地门卫与防误连规则会自动拦截以下站点；开启保护后自动放行并同步在受管浏览器中应用环境适配。',
          'While protection is off, the local guard blocks these sites automatically; when protection is active, they are allowed and adapted in the managed browser.'
        )}
      </p>
      {state ? (
        <>
          <dl className="workspace-fields">
            {state.availablePresets.map((preset) => {
              const checked = state.presets.includes(preset.id);
              const label = zh ? preset.name.zh : preset.name.en;
              const desc = zh ? preset.description.zh : preset.description.en;
              return (
                <div key={preset.id}>
                  <dt>
                    {label}
                    <div className="workspace-meta">{desc}</div>
                  </dt>
                  <dd>
                    <label className="workspace-monitor">
                      <input
                        type="checkbox"
                        role="switch"
                        aria-label={label}
                        checked={checked}
                        disabled={disabled || preset.locked}
                        onChange={() => togglePreset(preset.id)}
                      />
                      <span className="sr-only">{label}</span>
                    </label>
                  </dd>
                </div>
              );
            })}
          </dl>
          <div className="workspace-proxy-actions">
            <input
              type="text"
              className="workspace-input"
              aria-label={text('添加自定义保护域名', 'Add custom protected domain')}
              placeholder={text('输入自定义域名，如 perplexity.ai', 'Add custom domain, e.g. perplexity.ai')}
              value={draft}
              disabled={disabled}
              onChange={(event) => setDraft(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === 'Enter') {
                  event.preventDefault();
                  addCustom();
                }
              }}
            />
            <button type="button" className="repair-button repair-button--quiet" disabled={disabled || !draft.trim()} onClick={addCustom}>
              {text('添加', 'Add')}
            </button>
          </div>
          {state.customDomains.length > 0 && (
            <ul className="workspace-proxy-candidates">
              {state.customDomains.map((domain) => (
                <li key={domain}>
                  <code>{domain}</code>
                  <button
                    type="button"
                    className="repair-button repair-button--quiet"
                    disabled={disabled}
                    onClick={() => removeCustom(domain)}
                  >
                    {text('移除', 'Remove')}
                  </button>
                </li>
              ))}
            </ul>
          )}
        </>
      ) : (
        <p className="workspace-meta">{connected ? text('正在读取受保护站点…', 'Loading protected sites…') : text('本机服务未连接', 'Local service disconnected')}</p>
      )}
      {error && (
        <p className="workspace-alert" data-tone="error" role="alert">
          {error}
        </p>
      )}
    </section>
  );
}
