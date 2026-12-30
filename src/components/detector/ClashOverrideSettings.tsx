'use client';

import { useEffect, useRef, useState } from 'react';
import {
  buildClashOverrideRules,
  CLASH_OVERRIDE_DOMAINS,
  DEFAULT_CLASH_TARGET_GROUP,
  validateClashTargetGroup,
} from '@/detection/clash-override.mjs';
import { copyText } from '@/detection/local-helper';
import type { LocaleCode } from '@/i18n/messages';

type CopyFormat = 'yaml' | 'script';

export function ClashOverrideSettings({ locale }: { locale: LocaleCode }) {
  const text = (zh: string, en: string) => (locale.startsWith('zh') ? zh : en);
  const [targetGroup, setTargetGroup] = useState(DEFAULT_CLASH_TARGET_GROUP);
  const [hardenDns, setHardenDns] = useState(true);
  const [copiedFormat, setCopiedFormat] = useState<CopyFormat | null>(null);
  const [copyError, setCopyError] = useState('');
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => () => {
    if (timerRef.current) clearTimeout(timerRef.current);
  }, []);

  const validation = validateClashTargetGroup(targetGroup, { locale });
  const generated = validation.valid
    ? buildClashOverrideRules({ targetGroup: validation.targetGroup, hardenDns })
    : null;

  async function handleCopy(format: CopyFormat) {
    if (!generated) return;
    setCopyError('');
    const content = format === 'yaml' ? generated.yaml : generated.script;
    const ok = await copyText(content);
    if (!ok) {
      setCopiedFormat(null);
      setCopyError(text('复制失败，请展开下方预览后手动复制。', 'Copy failed. Expand the preview below to copy manually.'));
      return;
    }
    setCopiedFormat(format);
    if (timerRef.current) clearTimeout(timerRef.current);
    timerRef.current = setTimeout(() => {
      setCopiedFormat(null);
      timerRef.current = null;
    }, 2400);
  }

  return (
    <section className="workspace-settings-group clash-override" aria-labelledby="clash-override-heading">
      <details className="workspace-details">
        <summary id="clash-override-heading">
          {text('高级：FlClash / Clash 防分裂覆写规则', 'Advanced: FlClash / Clash split-prevention override')}
        </summary>
        <p style={{ marginTop: 10 }}>
          {text(
            '先阻断全部 Claude 与关联风控/遥测域名的 UDP 443（QUIC），再将这些域名统一锁定到你填写的节点或策略组名，防止出口分裂。',
            'Block UDP 443 (QUIC) before pinning Claude and related verification/telemetry domains to your target node or proxy group.',
          )}
        </p>

        <label className="clash-override__field">
          <span>{text('固定节点或策略组名称（可自定义，默认通用占位）', 'Target node or proxy group (customizable placeholder)')}</span>
          <input
            type="text"
            className="workspace-proxy-address"
            value={targetGroup}
            placeholder={DEFAULT_CLASH_TARGET_GROUP}
            aria-invalid={!validation.valid}
            aria-describedby={!validation.valid || copyError ? 'clash-override-error' : undefined}
            onChange={(event) => {
              setTargetGroup(event.target.value);
              setCopiedFormat(null);
              setCopyError('');
            }}
          />
        </label>

        <label className="workspace-checkbox" style={{ display: 'flex', alignItems: 'center', gap: 8, marginTop: 10 }}>
          <input
            type="checkbox"
            checked={hardenDns}
            onChange={(event) => {
              setHardenDns(event.target.checked);
              setCopiedFormat(null);
              setCopyError('');
            }}
          />
          <span>
            {text(
              '附带 TUN 防 DNS 泄露配置（fake-ip + respect-rules + 劫持 UDP/TCP 53，避免国内 DNS 并发查询泄露）',
              'Include TUN DNS leak hardening (fake-ip + respect-rules + UDP/TCP 53 hijack)',
            )}
          </span>
        </label>

        <div className="workspace-proxy-actions">
          <button
            type="button"
            className="repair-button"
            disabled={!generated}
            onClick={() => void handleCopy('yaml')}
          >
            {copiedFormat === 'yaml'
              ? text('已复制 YAML 规则', 'Copied YAML rules')
              : text('一键复制 YAML 规则片段', 'Copy YAML rules')}
          </button>
          <button
            type="button"
            className="repair-button"
            disabled={!generated}
            onClick={() => void handleCopy('script')}
          >
            {copiedFormat === 'script'
              ? text('已复制 FlClash JS 脚本', 'Copied FlClash JS script')
              : text('一键复制 FlClash JS 覆写脚本', 'Copy FlClash JS script')}
          </button>
        </div>

        {!validation.valid || copyError ? (
          <div id="clash-override-error" className="workspace-alert" data-tone="error" role="alert">
            <p>{!validation.valid ? validation.error : copyError}</p>
          </div>
        ) : null}

        {copiedFormat ? (
          <p className="workspace-meta" role="status">
            {copiedFormat === 'yaml'
              ? text(
                  `已将目标组「${generated?.targetGroup}」的 YAML 规则复制到剪贴板。`,
                  `Copied YAML override rules for "${generated?.targetGroup}" to clipboard.`,
                )
              : text(
                  `已将目标组「${generated?.targetGroup}」的 JS 覆写脚本复制到剪贴板。`,
                  `Copied JS override script for "${generated?.targetGroup}" to clipboard.`,
                )}
          </p>
        ) : null}

        <p className="workspace-meta">
          {text(
            `覆盖 ${CLASH_OVERRIDE_DOMAINS.length} 个域名（QUIC 拦截 + 固定分组共 ${CLASH_OVERRIDE_DOMAINS.length * 2} 条），当前目标：${generated ? generated.targetGroup : '—'}`,
            `Covers ${CLASH_OVERRIDE_DOMAINS.length} domains (${CLASH_OVERRIDE_DOMAINS.length * 2} rules total), target: ${generated ? generated.targetGroup : '—'}`,
          )}
        </p>

        {generated ? (
          <details className="workspace-details">
            <summary>{text('预览生成的 YAML 与 JS 覆写内容', 'Preview generated YAML & JS rules')}</summary>
            <div className="clash-override__preview">
              <div>
                <strong>YAML</strong>
                <pre className="clash-override__code"><code>{generated.yaml}</code></pre>
              </div>
              <div>
                <strong>FlClash / Clash Verge JS</strong>
                <pre className="clash-override__code"><code>{generated.script}</code></pre>
              </div>
            </div>
          </details>
        ) : null}
      </details>
    </section>
  );
}
