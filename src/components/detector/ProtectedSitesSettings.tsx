"use client";

import { useEffect, useState } from 'react';
import type { LocaleCode } from '@/i18n/messages';
import {
  readProtectedSites,
  saveProtectedSites,
  type NetCoreReport,
  type ProtectedSitePreset,
  type ProtectedSitesState,
} from '@/detection/gateway-check';

const FALLBACK_PRESETS: ProtectedSitePreset[] = [
  {
    id: 'claude',
    locked: true,
    name: { zh: 'Claude（Anthropic）', en: 'Claude (Anthropic)' },
    description: { zh: '内置核心目标，固定出口与防直连始终生效。', en: 'Built-in core target; dedicated exit and fail-closed always stay active.' },
    domains: ['anthropic.com', 'claude.ai', 'claude.com', 'claudeusercontent.com', 'challenges.cloudflare.com'],
  },
  {
    id: 'openai',
    locked: false,
    name: { zh: 'ChatGPT（OpenAI）', en: 'ChatGPT (OpenAI)' },
    description: { zh: '覆盖 ChatGPT、OpenAI API、Platform 与 Sora 等域名。', en: 'Covers ChatGPT, OpenAI API, Platform, and Sora domains.' },
    domains: ['openai.com', 'chatgpt.com', 'oaistatic.com', 'oaiusercontent.com', 'sora.com'],
  },
  {
    id: 'google',
    locked: false,
    name: { zh: 'Gemini（谷歌全家桶）', en: 'Gemini (Google Suite)' },
    description: { zh: '覆盖 Gemini、AI Studio、Google 搜索、Gmail、YouTube、Drive 等谷歌服务。', en: 'Covers Gemini, AI Studio, Google Search, Gmail, YouTube, Drive, and Google services.' },
    domains: ['google.com', 'googleapis.com', 'gstatic.com', 'googleusercontent.com', 'googlevideo.com', 'youtube.com', 'youtu.be', 'ytimg.com', 'ggpht.com', 'gmail.com', 'g.co', 'goo.gl', 'google.dev', 'deepmind.com', 'deepmind.google', 'labs.google', 'withgoogle.com', 'android.com', 'chromium.org', 'firebaseapp.com', 'web.dev'],
  },
];

type Props = {
  locale: LocaleCode;
  initial?: ProtectedSitesState | null;
  busy?: boolean;
  onUpdated?: (netCore: NetCoreReport | null) => void;
};

export function ProtectedSitesSettings({ locale, initial = null, busy = false, onUpdated }: Props) {
  const zh = locale.startsWith('zh');
  const text = (cn: string, en: string) => (zh ? cn : en);
  const [state, setState] = useState<ProtectedSitesState | null>(null);
  const [loaded, setLoaded] = useState(false);
  const [saving, setSaving] = useState(false);
  const [draft, setDraft] = useState('');
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  useEffect(() => {
    let cancelled = false;
    void readProtectedSites()
      .then((value) => {
        if (cancelled) return;
        if (value.protectedSites) setState(value.protectedSites);
        else if (!value.ok && value.reason) setError(value.reason);
      })
      .catch((cause) => {
        if (!cancelled && !initial) setError(cause instanceof Error ? cause.message : String(cause));
      })
      .finally(() => {
        if (!cancelled) setLoaded(true);
      });
    return () => { cancelled = true; };
  }, [initial]);

  const current = state ?? initial;
  const loading = !current && !loaded;
  const presets = current?.presets ?? ['claude'];
  const customDomains = current?.customDomains ?? [];
  const availablePresets = current?.availablePresets?.length ? current.availablePresets : FALLBACK_PRESETS;
  const activeDomains = current?.domains ?? [];
  const disabled = busy || saving || loading;

  const commit = async (nextPresets: string[], nextCustom: string[], clearDraft = false) => {
    setSaving(true);
    setError('');
    setNotice('');
    try {
      const result = await saveProtectedSites({ presets: nextPresets, customDomains: nextCustom });
      if (!result.ok) {
        setError(result.reason ?? text('保存受保护网站失败。', 'Failed to save protected websites.'));
        return;
      }
      if (result.protectedSites) setState(result.protectedSites);
      if (clearDraft) setDraft('');
      setNotice(
        result.reloaded
          ? text('已保存并热加载到网络内核。', 'Saved and hot-reloaded into the kernel.')
          : text('已保存，启动内核后生效。', 'Saved; takes effect when the kernel starts.'),
      );
      if (result.netCore) onUpdated?.(result.netCore);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause));
    } finally {
      setSaving(false);
    }
  };

  const togglePreset = (id: string, checked: boolean) => {
    if (id === 'claude') return;
    const next = checked
      ? [...new Set([...presets, id])]
      : presets.filter((item) => item !== id);
    void commit(next, customDomains);
  };

  const addCustomDomain = () => {
    const raw = draft.trim();
    if (!raw) return;
    const entries = raw.split(/[\s,，;；]+/).map((item) => item.trim()).filter(Boolean);
    if (!entries.length) return;
    void commit(presets, [...customDomains, ...entries], true);
  };

  const removeCustomDomain = (domain: string) => {
    void commit(presets, customDomains.filter((item) => item !== domain));
  };

  return (
    <section className="workspace-settings-group protected-sites" aria-label={text('受保护网站与服务', 'Protected websites and services')}>
      <div className="workspace-settings-group__heading">
        <div>
          <h3>{text('受保护网站与服务', 'Protected websites & services')}</h3>
          <p>{text('启用后将固定走当前选中的出口节点、阻断 QUIC 直连并纳入防泄漏保护。', 'Enabled targets always route through the pinned exit node, block QUIC bypass, and follow fail-closed protection.')}</p>
        </div>
        <span className="netcore-pill" data-tone="ok">
          {text(`已保护 ${activeDomains.length || 5} 个域名后缀`, `${activeDomains.length || 5} domain suffixes`)}
        </span>
      </div>

      <ul className="protected-sites__presets" aria-label={text('服务预设', 'Service presets')}>
        {availablePresets.map((preset) => {
          const enabled = preset.locked || presets.includes(preset.id);
          const label = zh ? preset.name.zh : preset.name.en;
          const desc = zh ? preset.description.zh : preset.description.en;
          return (
            <li key={preset.id} className="protected-sites__preset">
              <div className="protected-sites__preset-info">
                <strong>
                  {label}
                  {preset.locked && <span className="protected-sites__badge">{text('内置', 'Built-in')}</span>}
                </strong>
                <span>{desc}</span>
              </div>
              <label className="workspace-monitor">
                <input
                  type="checkbox"
                  role="switch"
                  aria-label={label}
                  checked={enabled}
                  disabled={disabled || preset.locked}
                  onChange={(event) => togglePreset(preset.id, event.target.checked)}
                />
                <span className="sr-only">{label}</span>
              </label>
            </li>
          );
        })}
      </ul>

      <div className="protected-sites__custom">
        <h4>{text('手动添加网站', 'Custom websites')}</h4>
        <p className="netcore-detail">{text('输入域名或直接粘贴网址（支持空格或逗号分隔批量添加），所有子域名会自动生效。', 'Enter a domain or paste a URL (separate multiple entries with spaces or commas); all subdomains are included.')}</p>
        <div className="exempt-add">
          <input
            className="workspace-interval addconfig-input"
            aria-label={text('添加受保护网站域名', 'Add protected website domain')}
            value={draft}
            placeholder={text('例如 perplexity.ai、grok.com 或 https://x.com', 'e.g. perplexity.ai, grok.com, or https://x.com')}
            disabled={disabled}
            onChange={(event) => setDraft(event.target.value)}
            onKeyDown={(event) => {
              if (event.key === 'Enter') {
                event.preventDefault();
                addCustomDomain();
              }
            }}
          />
          <button
            type="button"
            className="repair-button repair-button--quiet"
            onClick={addCustomDomain}
            disabled={disabled || !draft.trim()}
          >
            {saving ? text('保存中…', 'Saving…') : text('添加', 'Add')}
          </button>
        </div>

        {customDomains.length > 0 && (
          <ul className="exempt-list protected-sites__custom-list">
            {customDomains.map((domain) => (
              <li key={domain} className="exempt-item">
                <span className="exempt-item__value">{domain}</span>
                <span className="exempt-item__note">{text('固定出口 · 含子域名', 'Pinned exit · incl. subdomains')}</span>
                <button
                  type="button"
                  className="exempt-item__remove"
                  aria-label={text(`移除 ${domain}`, `Remove ${domain}`)}
                  disabled={disabled}
                  onClick={() => removeCustomDomain(domain)}
                >
                  ×
                </button>
              </li>
            ))}
          </ul>
        )}
      </div>

      {activeDomains.length > 0 && (
        <details className="exempt-rule protected-sites__domains">
          <summary>{text(`查看全部生效域名（${activeDomains.length}）`, `Show all active domains (${activeDomains.length})`)}</summary>
          <ul>
            {activeDomains.map((domain) => (
              <li key={domain}><code>{domain}</code></li>
            ))}
          </ul>
        </details>
      )}

      {error && <p className="netcore-alert" role="alert">{error}</p>}
      {notice && <p className="exempt-notice" role="status">{notice}</p>}
    </section>
  );
}
