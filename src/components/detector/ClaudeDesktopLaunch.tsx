"use client";
import { useCallback, useEffect, useRef, useState } from 'react';
import { helperRequest, helperUrl } from '@/detection/local-helper';
import { isAppWindowHidden, subscribeAppVisibility } from '@/detection/page-visibility';
import type { LocaleCode } from '@/i18n/messages';

type DesktopStatus = {
  version: 1; mode?: 'standard' | 'managed'; detail?: string; state: 'opened' | 'idle' | 'starting' | 'running' | 'exited' | 'failed'; error: string | null;
  gateway: { requests: number; tunnels: number; failed: number; mode: 'direct' | 'proxy'; lastConnection: { host: string; state: string; error: string | null } | null } | null;
};
async function desktopRequest(token?: string, standard = false, forceRestart = false): Promise<DesktopStatus> {
  const response = await fetch(`${helperUrl}/claude-desktop`, {
    method: token ? 'POST' : 'GET', cache: 'no-store', signal: AbortSignal.timeout(token ? 20000 : 3500),
    headers: { 'X-CheckCC-Client': 'repair-ui', ...(token ? { 'Content-Type': 'application/json', 'X-CheckCC-Token': token } : {}) },
    body: token ? JSON.stringify({ action: standard ? 'open' : 'launch', ...(forceRestart ? { forceRestart: true } : {}) }) : undefined,
  });
  const value = await response.json();
  if (!response.ok) {
    const err = new Error(value.error ?? `HTTP ${response.status}`) as Error & { code?: string };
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
  const [launching, setLaunching] = useState(false);
  const [confirmTakeover, setConfirmTakeover] = useState(false);
  const [error, setError] = useState('');
  const [readError, setReadError] = useState('');
  const pending = useRef(false);
  const reading = useRef(false);
  const epoch = useRef(0);
  const alive = useRef(false);
  const invalidate = useCallback(() => { epoch.current++; }, []);
  const refresh = useCallback(async () => {
    if (pending.current || reading.current) return;
    reading.current = true;
    const version = epoch.current;
    try {
      const next = await desktopRequest();
      if (alive.current && version === epoch.current) { setStandard(next.mode === 'standard'); setStatus(next); setReadError(''); if (next.state === 'running') { setError(''); setConfirmTakeover(false); } }
    } catch (failure) { if (alive.current && version === epoch.current) { setStatus(null); setReadError(failure instanceof Error ? failure.message : String(failure)); } }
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
  const launch = async (forceRestart = false) => {
    if (pending.current || !connected || !protectionEnabled) return;
    const version = ++epoch.current;
    pending.current = true; setLaunching(true); setError(''); setConfirmTakeover(false);
    try {
      const session = await helperRequest('/session');
      const next = await desktopRequest(session.token, standard, forceRestart);
      if (alive.current && version === epoch.current) setStatus(next);
    } catch (failure) {
      if (alive.current && version === epoch.current) {
        const err = failure as Error & { code?: string };
        if (err?.code === 'UNMANAGED_CLAUDE_RUNNING' && !forceRestart) {
          setConfirmTakeover(true);
        } else {
          setError(err instanceof Error ? err.message : String(failure));
        }
      }
    }
    finally { pending.current = false; if (alive.current) setLaunching(false); }
  };
  const running = connected && status?.state === 'running';
  const starting = launching || (connected && status?.state === 'starting');
  const count = (status?.gateway?.requests ?? 0) + (status?.gateway?.tunnels ?? 0);
  const last = status?.gateway?.lastConnection;
  const detail = !connected ? text('请先连接本机服务。', 'Connect the local service first.')
    : !protectionEnabled ? text('请先开启虚拟网卡和环境防护。', 'Enable TUN and environment protection first.')
    : starting ? text('正在启动 Claude 桌面客户端…', 'Starting Claude desktop…')
    : running ? count ? text(`客户端运行中，EnvGuardCC 已转发 ${count} 条连接。`, `Client running. EnvGuardCC forwarded ${count} connections.`) : text('客户端进程已启动，尚未收到网关连接。', 'Client process started. No gateway connection received yet.')
    : status?.state === 'opened' ? text('已请求普通打开；客户端保护及网络路径尚未验证。', 'Open requested; client protection and routing are unverified.')
    : status?.state === 'exited' ? text('启动进程已退出，可重新启动。', 'The launch process exited. You can start again.')
    : text('点击打开 Claude 桌面客户端。', 'Open the Claude desktop client.');
  const failure = error || readError || status?.error || (running && last?.state === 'failed' ? text('最近一次连接失败：', 'Last connection failed: ') + last.error : '');
  const title = [detail, failure, standard ? text('普通打开已安装的 Claude，不注入代理或修改个人资料。', 'Open installed Claude normally without changing its profile or proxy.') : text('通过 EnvGuardCC 代理启动，对齐出口语言与环境。', 'Starts through the EnvGuardCC managed launcher aligned with exit locale.')].filter(Boolean).join('\n');
  return <>
    <button type="button" className="repair-button" disabled={!connected || !protectionEnabled || starting || running} aria-busy={starting} aria-describedby="claude-launch-status" title={title} onClick={() => void launch(false)}>{starting ? text('启动中…', 'Starting…') : running ? text('Claude 已启动', 'Claude started') : standard ? text('普通打开 Claude', 'Open Claude normally') : text('Claude 启动', 'Launch Claude')}</button>
    <span id="claude-launch-status" className="sr-only" role="status">{detail}</span>
    {confirmTakeover && connected && (
      <div className="workspace-takeover-prompt" role="alert">
        <span>{text('检测到已有非受管 Claude 桌面端正在运行，是否先关闭当前桌面端并改由 EnvGuardCC 受管重启？', 'An unmanaged Claude Desktop is already running. Close it and relaunch under EnvGuardCC?')}</span>
        <div className="workspace-takeover-actions">
          <button type="button" className="repair-button repair-button--primary" disabled={starting} onClick={() => void launch(true)}>
            {text('一键关闭并受管重启', 'Close & relaunch managed')}
          </button>
          <button type="button" className="repair-button" disabled={starting} onClick={() => setConfirmTakeover(false)}>
            {text('取消', 'Cancel')}
          </button>
        </div>
      </div>
    )}
    {failure && connected && <span className="workspace-state min-w-0 wrap-anywhere" role="alert">{failure}</span>}
  </>;
}
