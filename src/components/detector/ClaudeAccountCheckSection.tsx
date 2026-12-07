"use client";

import { useEffect, useRef, useState } from 'react';
import {
  runClaudeAccountCheck,
  type ClaudeAccountCheckResult,
  type HealthReportResponse,
} from '@/detection/session-monitor';
import type { LocaleCode } from '@/i18n/messages';

type Props = {
  locale: LocaleCode;
  accountCheck: ClaudeAccountCheckResult | null;
  connected?: boolean;
  disabled?: boolean;
  lockedReason?: string;
  hasHighEnvRisk?: boolean;
  headingId?: string;
  variant?: 'health' | 'settings';
  onResult?: (updated: HealthReportResponse) => void;
};

const formatTime = (value: string | null | undefined) =>
  value ? new Date(value).toLocaleString([], { hour12: false }) : '—';

export function ClaudeAccountCheckSection({
  locale,
  accountCheck,
  connected = true,
  disabled = false,
  lockedReason,
  hasHighEnvRisk = false,
  headingId = 'claude-account-check-heading',
  variant = 'health',
  onResult,
}: Props) {
  const zh = locale.startsWith('zh');
  const text = (cn: string, en: string) => (zh ? cn : en);
  const confirmTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const [checking, setChecking] = useState(false);
  const [error, setError] = useState('');
  const [confirmRisky, setConfirmRisky] = useState(false);

  useEffect(() => {
    return () => {
      if (confirmTimer.current) {
        clearTimeout(confirmTimer.current);
        confirmTimer.current = null;
      }
    };
  }, []);

  const kycStatusLabel = (status: string) => {
    switch (status) {
      case 'verified':
      case 'approved':
        return text('身份验证已通过', 'Verified');
      case 'not_required':
        return text('当前未要求验证', 'Not required');
      case 'created':
      case 'pending':
      case 'required':
        return text('待完成 / 审核中', 'Pending / Required');
      case 'denied':
      case 'failed':
      case 'expired':
        return text(`认证异常 (${status})`, `Failed (${status})`);
      default:
        return text('未获取到', 'Unavailable');
    }
  };

  const kycTone = (status: string): 'ok' | 'warn' | 'danger' | 'muted' => {
    if (status === 'verified' || status === 'approved') return 'ok';
    if (status === 'denied' || status === 'failed' || status === 'expired') return 'danger';
    if (status === 'created' || status === 'pending' || status === 'required') return 'warn';
    return 'muted';
  };

  const channelLabel = (channel: string | null) => {
    if (!channel) return '—';
    if (channel === 'google_play') return 'Google Play';
    if (channel === 'apple') return 'Apple App Store';
    if (channel === 'stripe') return 'Stripe';
    return channel;
  };

  const isLocked = Boolean(lockedReason);

  const handleCheck = async () => {
    if (checking || disabled || !connected || isLocked) return;
    if (hasHighEnvRisk && !confirmRisky) {
      setConfirmRisky(true);
      if (confirmTimer.current) clearTimeout(confirmTimer.current);
      confirmTimer.current = setTimeout(() => {
        setConfirmRisky(false);
        confirmTimer.current = null;
      }, 6000);
      return;
    }
    if (confirmTimer.current) {
      clearTimeout(confirmTimer.current);
      confirmTimer.current = null;
    }
    setConfirmRisky(false);
    setChecking(true);
    setError('');
    try {
      const updated = await runClaudeAccountCheck();
      onResult?.(updated);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setChecking(false);
    }
  };

  const sectionClass =
    variant === 'settings'
      ? 'workspace-settings-group health-report__section'
      : 'health-report__section health-report__account';

  return (
    <section className={sectionClass} aria-labelledby={headingId}>
      <div className="health-report__section-head">
        <div>
          <h3 id={headingId}>
            {text('Claude 账号自检', 'Claude Account Self-Check')}
          </h3>
          <p className="health-report__account-sub">
            {text(
              '点击后经当前代理节点只读查询账号存活、套餐、KYC 与风控挂起状态（禁止直连）。',
              'Read-only check via the active proxy node (never direct) for status, plan, KYC, and hold notices.',
            )}
          </p>
        </div>
        <button
          type="button"
          className={confirmRisky ? 'repair-button repair-button--primary' : 'repair-button'}
          disabled={!connected || checking || disabled || isLocked}
          aria-busy={checking}
          title={lockedReason || undefined}
          onClick={() => void handleCheck()}
        >
          {checking
            ? text('自检中…', 'Checking…')
            : confirmRisky
              ? text('当前环境高风险，仍要自检？', 'High-risk env — check anyway?')
              : accountCheck
                ? text('重新自检账号', 'Re-check account')
                : text('账号自检', 'Account self-check')}
        </button>
      </div>
      {error && (
        <p className="workspace-identity-alert" role="alert">
          {error}
        </p>
      )}
      {!isLocked && accountCheck ? (
        <dl className="health-report__account-grid" aria-label={text('Claude 账号自检结果', 'Claude account self-check result')}>
          <div>
            <dt>{text('账号状态', 'Status')}</dt>
            <dd>
              <span className="health-report__badge" data-tone={accountCheck.alive ? 'ok' : 'danger'}>
                {accountCheck.alive ? text('存活', 'Active') : text('异常 / 受限', 'Restricted')}
              </span>
              <span className="health-report__account-meta">HTTP {accountCheck.httpStatus}</span>
            </dd>
          </div>
          <div>
            <dt>{text('邮箱', 'Email')}</dt>
            <dd>{accountCheck.email || '—'}</dd>
          </div>
          <div>
            <dt>{text('套餐 / 计费', 'Plan / Billing')}</dt>
            <dd>
              <strong>{accountCheck.plan}</strong>
              <span className="health-report__account-meta">
                {' · '}
                {accountCheck.billingType || 'none'}
                {accountCheck.subscriptionChannel ? ` · ${channelLabel(accountCheck.subscriptionChannel)}` : ''}
              </span>
            </dd>
          </div>
          <div>
            <dt>{text('注册时间 / 年龄', 'Created / Age')}</dt>
            <dd data-alert={accountCheck.accountAgeDays !== null && accountCheck.accountAgeDays < 30 ? 'true' : undefined}>
              {formatTime(accountCheck.createdAt)}
              {accountCheck.accountAgeDays !== null
                ? text(` · 约 ${accountCheck.accountAgeDays} 天`, ` · ~${accountCheck.accountAgeDays}d`)
                : ''}
            </dd>
          </div>
          <div>
            <dt>{text('KYC 状态', 'KYC status')}</dt>
            <dd>
              <span className="health-report__badge" data-tone={kycTone(accountCheck.kycStatus)}>
                {kycStatusLabel(accountCheck.kycStatus)}
              </span>
              {accountCheck.kycVerificationUrl && (
                <a
                  href={accountCheck.kycVerificationUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="health-report__account-link"
                >
                  {text('官方 KYC 入口 ↗', 'Official KYC ↗')}
                </a>
              )}
            </dd>
          </div>
          <div>
            <dt>{text('风控挂起 (hold_notice)', 'Hold notice')}</dt>
            <dd data-alert={accountCheck.holdNotice ? 'true' : undefined}>
              {accountCheck.holdNotice
                ? accountCheck.holdNotice
                : accountCheck.holdNoticeChecked
                  ? text('未见限制 (null)', 'None (null)')
                  : text('未获取到', 'Unavailable')}
            </dd>
          </div>
          <div>
            <dt>{text('组织 UUID', 'Organization UUID')}</dt>
            <dd><code>{accountCheck.organizationUuid || '—'}</code></dd>
          </div>
          <div>
            <dt>{text('请求代理 / 时间', 'Proxy / Checked')}</dt>
            <dd>
              <code>{accountCheck.proxyAddress || '—'}</code>
              <span className="health-report__account-meta"> · {formatTime(accountCheck.checkedAt)}</span>
            </dd>
          </div>
        </dl>
      ) : isLocked ? (
        <p className="workspace-meta" style={{ margin: '6px 0 0' }}>
          {lockedReason}
        </p>
      ) : variant === 'settings' ? (
        <p className="workspace-meta" style={{ margin: '6px 0 0' }}>
          {connected
            ? text('尚未执行账号自检，点击「账号自检」查看存活状态、套餐、KYC 与风控挂起信息。', 'Not checked yet. Click "Account self-check" to inspect status, plan, KYC, and hold notices.')
            : text('本机服务未连接', 'Local service disconnected')}
        </p>
      ) : null}
    </section>
  );
}
