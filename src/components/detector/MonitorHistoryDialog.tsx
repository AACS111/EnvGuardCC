"use client";

import { useEffect, useRef, useState } from 'react';
import { fetchSessionMonitorHistory, type SessionMonitorEvent } from '@/detection/session-monitor';
import type { LocaleCode } from '@/i18n/messages';

const LEVELS = ['risk', 'warning', 'info'] as const;

export function MonitorHistoryDialog({ locale, onClose }: { locale: LocaleCode; onClose: () => void }) {
  const zh = locale.startsWith('zh');
  const text = (cn: string, en: string) => (zh ? cn : en);
  const dialog = useRef<HTMLDialogElement>(null);
  const searchInput = useRef<HTMLInputElement>(null);
  const [result, setResult] = useState<{ events: SessionMonitorEvent[] } | { error: string } | null>(null);
  const [attempt, setAttempt] = useState(0);
  const [search, setSearch] = useState('');
  const [level, setLevel] = useState('');
  const [kind, setKind] = useState('');

  useEffect(() => {
    const element = dialog.current;
    if (!element) return;
    element.showModal();
    searchInput.current?.focus();
    return () => element.close();
  }, []);

  useEffect(() => {
    let active = true;
    fetchSessionMonitorHistory().then(
      (data) => { if (active) setResult(data); },
      (error: unknown) => {
        if (active) setResult({ error: error instanceof Error ? error.message : String(error) });
      },
    );
    return () => { active = false; };
  }, [attempt]);

  const events = result && 'events' in result ? result.events : [];
  const error = result && 'error' in result ? result.error : '';
  const levelLabel = (value: SessionMonitorEvent['level']) =>
    value === 'risk' ? text('风险', 'Risk') : value === 'warning' ? text('提醒', 'Warning') : text('信息', 'Info');
  const types = new Map<string, string>();
  for (const event of events) {
    if (!types.has(event.kind)) types.set(event.kind, event.title || event.kind);
  }
  const typeOptions = [...types].sort((a, b) => a[1].localeCompare(b[1], zh ? 'zh-CN' : 'en'));
  const dateFormat = new Intl.DateTimeFormat(zh ? 'zh-CN' : 'en', {
    year: 'numeric', month: '2-digit', day: '2-digit',
    hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false,
  });
  const terms = search.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const matches = events
    .filter((event) => (!level || event.level === level) && (!kind || event.kind === kind))
    .map((event) => {
      const date = new Date(event.at);
      return { event, timestamp: Number.isNaN(date.getTime()) ? event.at : dateFormat.format(date) };
    })
    .filter(({ event, timestamp }) => {
      const fields = [event.title, event.detail, event.kind, levelLabel(event.level), event.at, timestamp].join(' ').toLowerCase();
      return terms.every((term) => fields.includes(term));
    });

  return (
    <dialog
      ref={dialog}
      className="repair-dialog monitor-history-dialog"
      aria-labelledby="monitor-history-title"
      onCancel={(event) => { event.preventDefault(); onClose(); }}
    >
      <header className="repair-dialog__header">
        <h2 id="monitor-history-title">{text('监测历史记录', 'Monitoring history')}</h2>
        <button type="button" className="repair-button" onClick={onClose}>{text('关闭', 'Close')}</button>
      </header>
      <div className="monitor-history-filters">
        <label>
          {text('搜索记录', 'Search records')}
          <input
            ref={searchInput}
            type="search"
            value={search}
            onChange={(event) => setSearch(event.target.value)}
            placeholder={text('搜索标题、详情或 IP', 'Search titles, details, or IPs')}
          />
        </label>
        <label>
          {text('级别', 'Severity')}
          <select value={level} onChange={(event) => setLevel(event.target.value)}>
            <option value="">{text('全部级别', 'All severities')}</option>
            {LEVELS.map((value) => <option key={value} value={value}>{levelLabel(value)}</option>)}
          </select>
        </label>
        <label>
          {text('事件类型', 'Event type')}
          <select value={kind} onChange={(event) => setKind(event.target.value)}>
            <option value="">{text('全部类型', 'All types')}</option>
            {typeOptions.map(([value, label]) => <option key={value} value={value}>{label}</option>)}
          </select>
        </label>
      </div>
      <div className="monitor-history-results">
        {!result && <p role="status">{text('正在读取监测记录…', 'Loading monitoring records…')}</p>}
        {error && (
          <div role="alert">
            <p>{text('无法读取监测记录', 'Could not read monitoring records')} · {error}</p>
            <button type="button" className="repair-button" onClick={() => { setResult(null); setAttempt(attempt + 1); }}>
              {text('重试', 'Retry')}
            </button>
          </div>
        )}
        {result && 'events' in result && (
          <>
            <p className="monitor-history-count" role="status">
              {text(`显示 ${matches.length} 条，共保留 ${events.length} 条`, `Showing ${matches.length} of ${events.length} retained records`)}
            </p>
            {matches.length === 0 ? (
              <p>{events.length ? text('没有符合条件的记录。', 'No records match the filters.') : text('暂无监测记录。', 'No monitoring records yet.')}</p>
            ) : (
              <ol className="workspace-monitor-events monitor-history-events">
                {matches.map(({ event, timestamp }) => (
                  <li key={event.id}>
                    <time dateTime={event.at}>{timestamp}</time>
                    <span className="workspace-monitor-level" data-level={event.level}>{levelLabel(event.level)}</span>
                    <div className="workspace-monitor-event-text">
                      <strong>{event.title}</strong>
                      {event.detail && <span>{event.detail}</span>}
                    </div>
                  </li>
                ))}
              </ol>
            )}
          </>
        )}
      </div>
    </dialog>
  );
}
