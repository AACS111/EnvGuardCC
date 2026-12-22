"use client";
import { useCallback, useEffect, useRef, useState } from 'react';
import { protectionRequest, type ProtectionReport } from '@/detection/protection';
import { watchProtectionConnection } from '@/detection/protection-connection.mjs';
import { isAppWindowHidden, subscribeAppVisibility } from '@/detection/page-visibility';

export function useProtection() {
  const [report, setReport] = useState<ProtectionReport | null>(null);
  const [connected, setConnected] = useState(false);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const alive = useRef(false);
  const pending = useRef(false);
  const mutating = useRef(false);
  const version = useRef(0);
  const actionController = useRef<AbortController | null>(null);
  const wasConnected = useRef(false);
  const wakePending = useRef(false);
  const wakeVersion = useRef(0);
  const stickyActionError = useRef<string | null>(null);
  const recovery = useRef({ needed: false, retryAt: 0, delay: 3000 });
  const refresh = useCallback(async () => {
    if (pending.current || mutating.current) return;
    pending.current = true;
    const current = version.current;
    let statusRead = false;
    try {
      let next = await protectionRequest();
      statusRead = true;
      if (!alive.current || mutating.current || current !== version.current) return;
      if (!wasConnected.current) stickyActionError.current = null;
      const reachedTargetState = stickyActionError.current === 'stop'
        ? (!next.enabled && next.phase === 'idle')
        : (stickyActionError.current === 'start' && next.enabled && next.phase === 'active');
      if (reachedTargetState) stickyActionError.current = null;
      if (!wasConnected.current && !next.enabled) recovery.current.needed = true;
      wasConnected.current = true; setConnected(true); setReport(next);
      const wanted = next.desiredEnabled ?? next.enabled;
      if (!wanted || (next.enabled && !wakePending.current)) { wakePending.current = false; recovery.current = { needed: false, retryAt: 0, delay: 3000 }; if (!stickyActionError.current) setError(''); return; }
      if (!next.enabled && next.tun && next.tun.state !== 'ready') {
        // 代理客户端（如 FlClash）尚未开启虚拟网卡时，等待 TUN 就绪再自动恢复，
        // 避免反复触发 resume 报错和指数退避，TUN 就绪后下一次轮询立即拉起保护。
        recovery.current = { needed: true, retryAt: 0, delay: 3000 };
        if (!stickyActionError.current) setError('');
        return;
      }
      const guardServiceBlocked = Boolean(
        next.tun?.guardError
        && (next.tun.guardError.includes('Windows 防误连系统服务') || Boolean(next.tun.guardErrorCode)),
      );
      if (!next.enabled && guardServiceBlocked) {
        // Windows 防误连系统服务尚未就绪或版本已过期时，暂停后台自动 resume，
        // 避免每 2.5 秒与用户手动「更新/修复防误连服务」抢占后端配置锁；
        // 服务更新完成后 guardError 清空，下一次刷新将自动接续恢复防护。
        recovery.current = { needed: true, retryAt: 0, delay: 3000 };
        if (!stickyActionError.current) setError('');
        return;
      }
      if (next.phase === 'idle') recovery.current.needed = true;
      if (!recovery.current.needed || Date.now() < recovery.current.retryAt || (next.testing && !wakePending.current) || ['starting', 'stopping', 'restore_failed'].includes(next.phase)) return;
      mutating.current = true; setBusy(true);
      try {
        const resumingWake = wakeVersion.current;
        next = await protectionRequest('resume', { background: true });
        if (!alive.current || current !== version.current) return;
        setReport(next);
        if (next.testState !== 'passed' && !next.testing && (next.desiredEnabled ?? next.enabled)) throw new Error(next.testError || '自动重连检测尚未完成');
        wakePending.current = wakeVersion.current !== resumingWake;
        recovery.current = { needed: wakePending.current, retryAt: 0, delay: 3000 };
        stickyActionError.current = null;
        setError('');
      } finally { if (current === version.current) { mutating.current = false; if (alive.current) setBusy(false); } }
    } catch (failure) {
      if (current !== version.current) return;
      recovery.current.needed = true;
      recovery.current.retryAt = Date.now() + recovery.current.delay;
      recovery.current.delay = Math.min(recovery.current.delay * 2, 30000);
      if (alive.current) {
        if (!statusRead || failure instanceof TypeError || (failure instanceof DOMException && failure.name !== 'TimeoutError')) { wasConnected.current = false; setConnected(false); }
        stickyActionError.current = null;
        setError(failure instanceof Error ? failure.message : String(failure));
      }
    }
    finally { pending.current = false; }
  }, []);
  useEffect(() => {
    alive.current = true;
    let hiddenTick = 0;
    const first = setTimeout(() => void refresh(), 0);
    // 窗口隐藏到托盘时降频到 ~15s（仍保留断线自动恢复能力），回到前台立即刷新。
    const timer = setInterval(() => {
      if (isAppWindowHidden()) {
        hiddenTick = (hiddenTick + 1) % 6;
        if (hiddenTick !== 0) return;
      } else {
        hiddenTick = 0;
      }
      void refresh();
    }, 2500);
    const unsubVisibility = subscribeAppVisibility(() => {
      if (!isAppWindowHidden()) {
        hiddenTick = 0;
        void refresh();
      }
    });
    const unwatch = watchProtectionConnection((event: { resume?: boolean } = {}) => {
      if (event.resume) { wakePending.current = true; wakeVersion.current++; }
      recovery.current.needed = true; recovery.current.retryAt = 0;
      void refresh();
    });
    return () => { alive.current = false; actionController.current?.abort(); clearTimeout(first); clearInterval(timer); unsubVisibility(); unwatch(); };
  }, [refresh]);
  const act = async (action: string, data: object = {}) => {
    if (mutating.current && action !== 'restart' && action !== 'stop') throw new Error('已有配置操作正在执行，请稍后重试。');
    const current = ++version.current;
    actionController.current?.abort();
    const controller = new AbortController();
    actionController.current = controller;
    mutating.current = true; setBusy(true); stickyActionError.current = null; setError('');
    if (action === 'stop') { wakePending.current = false; recovery.current = { needed: false, retryAt: 0, delay: 3000 }; }
    try {
      const next = await protectionRequest(action, data, controller.signal);
      if (alive.current && current === version.current) { setReport(next); setConnected(true); wasConnected.current = true; }
      return next;
    } catch (failure) { if (action !== 'enable-tun' && current === version.current && alive.current) { stickyActionError.current = action; setError(failure instanceof Error ? failure.message : String(failure)); } throw failure; }
    finally { if (current === version.current) { actionController.current = null; mutating.current = false; if (alive.current) setBusy(false); void refresh(); } }
  };
  return { report, connected, error, busy, refresh, act };
}
