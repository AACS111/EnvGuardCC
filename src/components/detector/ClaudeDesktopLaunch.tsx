"use client";
import { useCallback, useEffect, useRef, useState } from 'react';
import { getRuntimeToken, helperRequest, helperUrl } from '@/detection/local-helper';
import { isAppWindowHidden, subscribeAppVisibility } from '@/detection/page-visibility';
import type { LocaleCode } from '@/i18n/messages';

type DesktopStatus = {
  version: 1; mode?: 'standard' | 'managed'; detail?: string; state: 'opened' | 'idle' | 'starting' | 'running' | 'exited' | 'failed'; error: string | null; desktopRunning?: boolean;
  gateway: { requests: number; tunnels: number; failed: number; mode: 'direct' | 'proxy'; lastConnection: { host: string; state: string; error: string | null } | null } | null;
};
async function desktopRequest(command?: { token: string; action: 'open' | 'launch' | 'stop'; forceRestart?: boolean }): Promise<DesktopStatus> {
  const response = await fetch(`${helperUrl}/claude-desktop`, {
    method: command ? 'POST' : 'GET', cache: 'no-store', signal: AbortSignal.timeout(command ? 45000 : 6500),
    headers: { 'X-CheckCC-Client': 'repair-ui', ...(command ? { 'Content-Type': 'application/json', 'X-CheckCC-Token': command.token } : {}) },
    body: command ? JSON.stringify({ action: command.action, ...(command.forceRestart ? { forceRestart: true } : {}) }) : undefined,
  });
  const value = await response.json();
  if (!response.ok) {
    const err = new Error(value.error ?? `HTTP ${response.status}`) as Error & { code?: string; status?: number };
    err.status = response.status;
    if (value.code) err.code = value.code;
    throw err;
  }
  if (value.version !== 1 || !['opened', 'idle', 'starting', 'running', 'exited', 'failed'].includes(value.state)) throw new Error('本机助手版本不支持启动 Claude，请重启 EnvGuardCC。 / Restart EnvGuardCC to update the local service.');
  return value;
}

export function ClaudeDesktopLaunch({ locale, connected, protectionEnabled }: { locale: LocaleCode; connected: boolean; protectionEnabled: boolean }) {
  const text = (cn: string, en: string) => locale.startsWith('zh') ? cn : en;
  const [standard, setStandard] = useState(false);
  const [status, setStatus] = useState<DesktopStatus | null>(null);
  const [action, setAction] = useState<'start' | 'stop' | null>(null);
  const [confirmTakeover, setConfirmTakeover] = useState(false);
  const [error, setError] = useState('');
  const [readError, setReadError] = useState('');
  const pending = useRef(false);
  const reading = useRef(false);
  const epoch = useRef(0);
  const alive = useRef(false);
  const latestGuard = useRef({ connected, protectionEnabled });
  useEffect(() => {
    latestGuard.current = { connected, protectionEnabled };
  }, [connected, protectionEnabled]);
  const invalidate = useCallback(() => { epoch.current++; }, []);
  const refresh = useCallback(async () => {
    if (pending.current || reading.current) return;
    reading.current = true;
    const version = epoch.current;
    try {
      const next = await desktopRequest();
      if (alive.current && version === epoch.current) { setStandard(next.mode === 'standard'); setStatus(next); setReadError(''); if (next.state === 'running') setConfirmTakeover(false); }
    } catch (failure) { if (alive.current && version === epoch.current) setReadError(failure instanceof Error ? failure.message : String(failure)); }
    finally { reading.current = false; }
  }, []);
  useEffect(() => {
    alive.current = true;
    if (!connected) return () => { alive.current = false; invalidate(); };
    const first = setTimeout(() => { if (!isAppWindowHidden()) void refresh(); }, 0);
    const timer = setInterval(() => { if (!isAppWindowHidden()) void refresh(); }, 2500);
    const unsubVisibility = subscribeAppVisibility(() => {
      if (!isAppWindowHidden()) void refresh();
    });
    return () => { alive.current = false; invalidate(); clearTimeout(first); clearInterval(timer); unsubVisibility(); };
  }, [connected, refresh, invalidate]);
  const canExecuteAction = (nextAction: 'start' | 'stop') => (
    latestGuard.current.connected
    && (nextAction !== 'start' || latestGuard.current.protectionEnabled)
  );
  const runAction = async (nextAction: 'start' | 'stop', forceRestart = false) => {
    if (pending.current || !canExecuteAction(nextAction)) return;
    const version = ++epoch.current;
    pending.current = true; setAction(nextAction); setError(''); setConfirmTakeover(false);
    try {
      const runtimeToken = getRuntimeToken();
      let token = runtimeToken ?? (await helperRequest('/session?tokenOnly=1')).token;
      let useStandard = standard;
      if (nextAction === 'start' && !status) {
        const current = await desktopRequest();
        useStandard = current.mode === 'standard';
        if (alive.current && version === epoch.current) {
          setStandard(useStandard);
          setStatus(current);
          setReadError('');
        }
      }
      if (!alive.current || version !== epoch.current || !canExecuteAction(nextAction)) return;
      const command = nextAction === 'stop' ? 'stop' : useStandard ? 'open' : 'launch';
      let next: DesktopStatus;
      try {
        next = await desktopRequest({ token, action: command, forceRestart });
      } catch (inner) {
        const innerErr = inner as Error & { status?: number };
        if (innerErr?.status === 403 && runtimeToken) {
          token = (await helperRequest('/session?tokenOnly=1')).token;
          if (!alive.current || version !== epoch.current || !canExecuteAction(nextAction)) return;
          next = await desktopRequest({ token, action: command, forceRestart });
        } else {
          throw inner;
        }
      }
      if (alive.current && version === epoch.current) { setStandard(next.mode === 'standard'); setStatus(next); setReadError(''); }
    } catch (failure) {
      if (alive.current && version === epoch.current) {
        const err = failure as Error & { code?: string };
        if (nextAction === 'start' && err?.code === 'UNMANAGED_CLAUDE_RUNNING' && !forceRestart) {
          setConfirmTakeover(true);
        } else {
          setError(err instanceof Error ? err.message : String(failure));
        }
      }
    }
    finally { pending.current = false; if (alive.current) setAction(null); }
  };
  const managedRunning = connected && status?.state === 'running';
  const running = managedRunning || (connected && status?.desktopRunning === true);
  const starting = action === 'start' || (connected && status?.state === 'starting');
  const stopping = action === 'stop';
  const busy = starting || stopping;
  const count = (status?.gateway?.requests ?? 0) + (status?.gateway?.tunnels ?? 0);
  const last = status?.gateway?.lastConnection;
  const detail = !connected ? text('请先连接本机服务。', 'Connect the local service first.')
    : stopping ? text('正在关闭 Claude 桌面客户端…', 'Closing Claude Desktop…')
    : starting ? text('正在启动 Claude 桌面客户端…', 'Starting Claude desktop…')
    : managedRunning ? count ? text(`客户端运行中，EnvGuardCC 已转发 ${count} 条连接。`, `Client running. EnvGuardCC forwarded ${count} connections.`) : text('客户端进程已启动，尚未收到网关连接。', 'Client process started. No gateway connection received yet.')
    : running ? text('Claude 桌面客户端正在运行。', 'Claude Desktop is running.')
    : !protectionEnabled ? text('请先开启虚拟网卡和环境防护。', 'Enable TUN and environment protection first.')
    : status?.state === 'opened' ? text('已请求普通打开。断线防直连依赖系统出站策略。', 'Open requested. Direct-connection blocking on tunnel loss depends on the system egress policy.')
    : status?.state === 'exited' ? text('启动进程已退出，可重新启动。', 'The launch process exited. You can start again.')
    : text('点击打开 Claude 桌面客户端。', 'Open the Claude desktop client.');
  const failure = error || readError || status?.error || (running && last?.state === 'failed' ? text('最近一次连接失败：', 'Last connection failed: ') + last.error : '');
  const hint = running ? text('关闭所有 Claude 桌面客户端实例。', 'Close all Claude Desktop instances.')
    : standard ? text('普通打开使用系统网络。需要防止隧道断线后直连时，请在系统防火墙或 TUN 客户端启用断线阻断。', 'Normal launch uses system networking. To block direct connections after tunnel loss, enable fail-closed egress in the firewall or TUN client.')
    : text('通过 EnvGuardCC 代理启动，对齐出口语言与环境。注意：桌面端可读取系统硬件与本地端口，若本机曾封号或需多号严格隔离，建议优先使用受管 Web 浏览器。', 'Starts through the EnvGuardCC managed launcher aligned with exit locale. Note: Desktop apps can read OS hardware/local ports; prefer the managed Web browser for post-ban or strict multi-account isolation.');
  const title = [detail, failure, hint].filter(Boolean).join('\n');
  const label = stopping ? text('关闭中…', 'Closing…') : starting ? text('启动中…', 'Starting…')
    : running ? text('关闭 Claude', 'Close Claude') : standard ? text('普通打开 Claude', 'Open Claude normally') : text('Claude 启动', 'Launch Claude');
  return <>
    <button type="button" className="repair-button" disabled={!connected || busy || (!running && !protectionEnabled)} aria-busy={busy} aria-describedby="claude-launch-status" title={title} onClick={() => void runAction(running ? 'stop' : 'start')}>{label}</button>
    <span id="claude-launch-status" className="sr-only" role="status">{detail}</span>
    {confirmTakeover && connected && (
      <div className="workspace-takeover-prompt" role="alert">
        <span>{text('检测到已有非受管 Claude 桌面端正在运行，是否先关闭当前桌面端并改由 EnvGuardCC 受管重启？', 'An unmanaged Claude Desktop is already running. Close it and relaunch under EnvGuardCC?')}</span>
        <div className="workspace-takeover-actions">
          <button type="button" className="repair-button repair-button--primary" disabled={busy} onClick={() => void runAction('start', true)}>
            {text('一键关闭并受管重启', 'Close & relaunch managed')}
          </button>
          <button type="button" className="repair-button" disabled={busy} onClick={() => setConfirmTakeover(false)}>
            {text('取消', 'Cancel')}
          </button>
        </div>
      </div>
    )}
    {failure && connected && <span className="workspace-state min-w-0 wrap-anywhere" role="alert">{failure}</span>}
  </>;
}
