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
  const [confirmLock, setConfirmLock] = useState(false);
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

  async function save(patch: {
    presets?: string[];
    customDomains?: string[];
    lockOnExit?: boolean;
    blockIpv6?: boolean;
    blockStunDnsUdp?: boolean;
    allowDesktopDebug?: boolean;
  }): Promise<boolean> {
    if (pending) return false;
    setPending(true);
    setError('');
    try {
      const next = await guardSitesRequest(patch);
      setState(next);
      return true;
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : String(failure));
      return false;
    } finally {
      setPending(false);
    }
  }

  function togglePreset(id: string) {
    if (!state || id === 'claude') return;
    const exists = state.presets.includes(id);
    const nextPresets = exists ? state.presets.filter((item) => item !== id) : [...state.presets, id];
    void save({ presets: nextPresets, customDomains: state.customDomains });
  }

  function toggleLockOnExit(checked: boolean) {
    if (!state) return;
    if (checked && !state.lockOnExit) {
      setConfirmLock(true);
      return;
    }
    setConfirmLock(false);
    void save({ lockOnExit: checked });
  }

  function confirmEnableLockOnExit() {
    setConfirmLock(false);
    void save({ lockOnExit: true });
  }

  function addCustom() {
    if (!state) return;
    const raw = draft.trim();
    if (!raw) return;
    const additions = raw.split(/[\s,，;；]+/).map((s) => s.trim()).filter(Boolean);
    if (!additions.length) return;
    void save({ presets: state.presets, customDomains: [...state.customDomains, ...additions] }).then((ok) => {
      if (ok) setDraft('');
    });
  }

  function removeCustom(domain: string) {
    if (!state) return;
    void save({ presets: state.presets, customDomains: state.customDomains.filter((item) => item !== domain) });
  }

  const disabled = !connected || busy || pending || !state;

  return (
    <>
      <section className="workspace-settings-group protected-sites">
        <div>
          <h3>{text('防误连与底层网络加固', 'Guard Lock & Network Hardening')}</h3>
          <p>
            {text(
              '控制退出锁定行为、Windows 防火墙 IPv6 / UDP 漏流阻断与桌面端安全启动策略。',
              'Configure exit lock behavior, Windows Firewall IPv6/UDP leak blocking, and desktop safe-launch rules.'
            )}
          </p>
        </div>
        {state ? (
          <>
            <div className="protected-sites__lock-card" data-active={state.lockOnExit ? 'true' : undefined}>
              <div className="protected-sites__lock-row">
                <div className="protected-sites__preset-info">
                  <strong>
                    {text('退出后保持防误连锁定', 'Keep sites locked after exit')}
                    {state.lockOnExit && (
                      <span className="protected-sites__badge protected-sites__badge--warn">
                        {text('已开启', 'Active')}
                      </span>
                    )}
                  </strong>
                  <span>
                    {text(
                      '默认开启。即使完全关闭 EnvGuardCC，受保护站点仍会保持断网拦截；只有重新打开本软件、开启保护且虚拟网卡节点就绪时才放行。',
                      'Enabled by default. Protected sites stay blocked even after EnvGuardCC exits, unlocking only when protection is active over a verified TUN node.'
                    )}
                  </span>
                </div>
                <label className="workspace-monitor">
                  <input
                    type="checkbox"
                    role="switch"
                    aria-label={text('退出后保持防误连锁定', 'Keep sites locked after exit')}
                    checked={Boolean(state.lockOnExit) || confirmLock}
                    disabled={disabled}
                    onChange={(event) => toggleLockOnExit(event.target.checked)}
                  />
                  <span className="sr-only">{text('退出后保持防误连锁定', 'Keep sites locked after exit')}</span>
                </label>
              </div>
              {confirmLock && !state.lockOnExit && (
                <div className="protected-sites__lock-confirm" role="alert">
                  <span>
                    {text(
                      '确认开启？开启后关闭 EnvGuardCC 将禁止本机访问下方受保护站点，如需恢复联网请重新打开 EnvGuardCC。',
                      'Confirm? Protected sites will remain unreachable after exiting EnvGuardCC until you reopen it and enable protection.'
                    )}
                  </span>
                  <div className="workspace-proxy-actions">
                    <button type="button" className="repair-button repair-button--primary" disabled={disabled} onClick={confirmEnableLockOnExit}>
                      {text('确认开启锁定', 'Confirm lock on exit')}
                    </button>
                    <button type="button" className="repair-button" disabled={disabled} onClick={() => setConfirmLock(false)}>
                      {text('取消', 'Cancel')}
                    </button>
                  </div>
                </div>
              )}
            </div>

            <div className="protected-sites__lock-card">
              <div className="protected-sites__lock-row">
                <div className="protected-sites__preset-info">
                  <strong>{text('阻断受管进程公网 IPv6 出站（Windows 防火墙）', 'Block public IPv6 outbound (Windows Firewall)')}</strong>
                  <span>
                    {text(
                      '默认开启。防止代理仅接管 IPv4 时，受管浏览器或 Claude 客户端经 ISP IPv6 漏流；关闭保护或退出时自动清理规则。',
                      'Enabled by default. Prevents managed browsers or Claude Desktop from leaking via ISP IPv6 when the proxy only handles IPv4.'
                    )}
                  </span>
                </div>
                <label className="workspace-monitor">
                  <input
                    type="checkbox"
                    role="switch"
                    aria-label={text('阻断受管进程公网 IPv6 出站', 'Block public IPv6 outbound')}
                    checked={state.blockIpv6 !== false}
                    disabled={disabled}
                    onChange={(event) => void save({ blockIpv6: event.target.checked })}
                  />
                  <span className="sr-only">{text('阻断受管进程公网 IPv6 出站', 'Block public IPv6 outbound')}</span>
                </label>
              </div>
              <div className="protected-sites__lock-row">
                <div className="protected-sites__preset-info">
                  <strong>{text('阻断 STUN / DNS 非 443 UDP 漏流（UDP 53/3478/3479/5349/19302）', 'Block STUN / DNS UDP leaks (53/3478/3479/5349/19302)')}</strong>
                  <span>
                    {text(
                      '默认随保护开启。补齐非 QUIC UDP 端口阻断，降低 WebRTC STUN 与直连 DNS 绕过代理的风险。',
                      'Enabled by default. Blocks non-QUIC UDP ports used by STUN and direct DNS to reduce proxy bypass leaks.'
                    )}
                  </span>
                </div>
                <label className="workspace-monitor">
                  <input
                    type="checkbox"
                    role="switch"
                    aria-label={text('阻断 STUN / DNS 非 443 UDP 漏流', 'Block STUN / DNS UDP leaks')}
                    checked={state.blockStunDnsUdp !== false}
                    disabled={disabled}
                    onChange={(event) => void save({ blockStunDnsUdp: event.target.checked })}
                  />
                  <span className="sr-only">{text('阻断 STUN / DNS 非 443 UDP 漏流', 'Block STUN / DNS UDP leaks')}</span>
                </label>
              </div>
              <div className="protected-sites__lock-row">
                <div className="protected-sites__preset-info">
                  <strong>{text('允许 Claude Desktop 调试端口（高级）', 'Allow Claude Desktop debug port (Advanced)')}</strong>
                  <span>
                    {text(
                      '默认关闭（安全模式：独立资料目录 + 代理 + 清洗环境变量，不附加 --remote-debugging-port），避免调试端口本身成为风控特征。',
                      'Off by default (Safe Mode: isolated profile + proxy + sanitized env without --remote-debugging-port).'
                    )}
                  </span>
                </div>
                <label className="workspace-monitor">
                  <input
                    type="checkbox"
                    role="switch"
                    aria-label={text('允许 Claude Desktop 调试端口', 'Allow Claude Desktop debug port')}
                    checked={state.allowDesktopDebug === true}
                    disabled={disabled}
                    onChange={(event) => void save({ allowDesktopDebug: event.target.checked })}
                  />
                  <span className="sr-only">{text('允许 Claude Desktop 调试端口', 'Allow Claude Desktop debug port')}</span>
                </label>
              </div>
            </div>
          </>
        ) : (
          <p className="workspace-meta">{connected ? text('正在读取加固配置…', 'Loading hardening settings…') : text('本机服务未连接', 'Local service disconnected')}</p>
        )}
      </section>

      <section className="workspace-settings-group protected-sites">
        <div>
          <h3>{text('受保护站点范围', 'Protected sites')}</h3>
          <p>
            {text(
              '未开启环境防护时，本地门卫与防误连规则会自动拦截以下站点；开启保护后自动放行并同步在受管浏览器中应用环境适配。',
              'While protection is off, the local guard blocks these sites automatically; when protection is active, they are allowed and adapted in the managed browser.'
            )}
          </p>
        </div>
        {state ? (
          <>
            <ul className="protected-sites__presets">
              {state.availablePresets.map((preset) => {
                const checked = state.presets.includes(preset.id);
                const label = zh ? preset.name.zh : preset.name.en;
                const desc = zh ? preset.description.zh : preset.description.en;
                return (
                  <li key={preset.id} className="protected-sites__preset">
                    <div className="protected-sites__preset-info">
                      <strong>
                        {label}
                        {preset.locked && (
                          <span className="protected-sites__badge">
                            {text('核心必选', 'Core')}
                          </span>
                        )}
                      </strong>
                      <span>{desc}</span>
                    </div>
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
                  </li>
                );
              })}
            </ul>

            <div className="protected-sites__custom">
              <h4>{text('自定义保护域名', 'Custom protected domains')}</h4>
              <div className="workspace-proxy-actions">
                <input
                  type="text"
                  className="workspace-proxy-address"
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
                <button type="button" className="repair-button" disabled={disabled || !draft.trim()} onClick={addCustom}>
                  {text('添加', 'Add')}
                </button>
              </div>
              {state.customDomains.length > 0 && (
                <ul className="workspace-proxy-candidates protected-sites__custom-list">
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
            </div>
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
    </>
  );
}
