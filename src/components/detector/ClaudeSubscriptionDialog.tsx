"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { LocaleCode } from "@/i18n/messages";
import {
  formatPlanLabel,
  formatSelectionClipboard,
  formatSubscriptionPrice,
  readClaudeSubscriptions,
  summarizeSubscriptionSelection,
  type ClaudeSubscriptionsSnapshot,
} from "@/detection/claude-subscriptions";
import { isDialogBackdropEvent } from "./RepairDialog";

type Props = { locale: LocaleCode; onClose: () => void };

function formatTimestamp(iso: string | null, zh: boolean): string | null {
  if (!iso) return null;
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return null;
  return new Intl.DateTimeFormat(zh ? "zh-CN" : "en-US", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  }).format(date);
}

export function ClaudeSubscriptionDialog({ locale, onClose }: Props) {
  const zh = locale.startsWith("zh");
  const text = (cn: string, en: string) => (zh ? cn : en);
  const dialog = useRef<HTMLDialogElement>(null);
  const backdropPointerDown = useRef(false);
  const mounted = useRef(true);
  const requestIdRef = useRef(0);
  const copyTimer = useRef<ReturnType<typeof setTimeout> | null>(null);

  const [snapshot, setSnapshot] = useState<ClaudeSubscriptionsSnapshot | null>(null);
  const [loading, setLoading] = useState(true);
  const [requestError, setRequestError] = useState("");
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [copied, setCopied] = useState(false);

  const load = useCallback(async (force = true, markLoading = true) => {
    const reqId = ++requestIdRef.current;
    if (markLoading) setLoading(true);
    setRequestError("");
    try {
      const next = await readClaudeSubscriptions(force, zh);
      if (!mounted.current || reqId !== requestIdRef.current) return;
      setSnapshot(next);
      setSelectedIds((prev) => {
        const pricedIds = new Set(next.items.filter((item) => item.priceNumber !== null).map((item) => item.id));
        return prev.filter((id) => pricedIds.has(id));
      });
    } catch (error) {
      if (!mounted.current || reqId !== requestIdRef.current) return;
      setRequestError(
        error instanceof Error
          ? error.message
          : (zh ? "无法读取本机订阅服务。" : "Unable to reach local subscription service."),
      );
    } finally {
      if (mounted.current && reqId === requestIdRef.current) setLoading(false);
    }
  }, [zh]);

  useEffect(() => {
    mounted.current = true;
    const initial = setTimeout(() => { void load(true, false); }, 0);
    return () => {
      clearTimeout(initial);
      mounted.current = false;
      if (copyTimer.current) clearTimeout(copyTimer.current);
    };
  }, [load]);

  useEffect(() => {
    const element = dialog.current;
    const previousFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const previousOverflow = document.body.style.overflow;
    if (element && !element.open) element.showModal();
    document.body.style.overflow = "hidden";
    return () => {
      element?.close();
      document.body.style.overflow = previousOverflow;
      if (previousFocus?.isConnected) previousFocus.focus();
    };
  }, []);

  const selectedSet = useMemo(() => new Set(selectedIds), [selectedIds]);
  const summary = useMemo(
    () => summarizeSubscriptionSelection(snapshot?.items ?? [], selectedSet),
    [snapshot, selectedSet],
  );

  const toggleItem = (id: string) => {
    setCopied(false);
    setSelectedIds((prev) => (prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]));
  };

  const clearSelection = () => {
    setCopied(false);
    setSelectedIds([]);
  };

  const copySelection = async () => {
    const content = formatSelectionClipboard(summary, zh);
    if (!content) return;
    try {
      await navigator.clipboard.writeText(content);
      setCopied(true);
      if (copyTimer.current) clearTimeout(copyTimer.current);
      copyTimer.current = setTimeout(() => {
        if (mounted.current) setCopied(false);
      }, 2200);
    } catch {
      setRequestError(text("复制到剪贴板失败，请手动记录已选组合。", "Failed to copy to clipboard."));
    }
  };

  const editedText = formatTimestamp(snapshot?.lastEditedAt ?? null, zh);
  const caption = loading && !snapshot
    ? text("正在获取最新套餐价格…", "Loading latest subscription plans…")
    : snapshot?.status === "ok"
      ? editedText
        ? text(`最近更新 ${editedText} · 支持多选组合`, `Updated ${editedText} · Multi-select supported`)
        : text("支持多选组合计算总价", "Select one or more plans to combine pricing")
      : text("选择套餐并自动组合计算总价。", "Select plans and combine the total price.");

  const inlineAlert = requestError || (snapshot?.stale ? snapshot.errorMessage : "") || (snapshot?.status === "error" ? snapshot.errorMessage : "");

  return (
    <dialog
      ref={dialog}
      className="repair-dialog subscription-dialog"
      aria-labelledby="subscription-title"
      aria-describedby="subscription-description"
      onCancel={(event) => { event.preventDefault(); onClose(); }}
      onPointerDown={(event) => { backdropPointerDown.current = isDialogBackdropEvent(event); }}
      onClick={(event) => {
        if (backdropPointerDown.current && isDialogBackdropEvent(event)) onClose();
        backdropPointerDown.current = false;
      }}
    >
      <header className="repair-dialog__header">
        <div className="subscription-dialog__head">
          <h2 id="subscription-title">{text("Claude 订阅", "Claude Subscriptions")}</h2>
          <p id="subscription-description" className="repair-caption">{caption}</p>
        </div>
        <div className="subscription-dialog__actions">
          <button
            type="button"
            className="repair-button"
            disabled={loading}
            aria-busy={loading}
            onClick={() => void load(true)}
          >
            {loading ? text("刷新中…", "Refreshing…") : text("刷新价格", "Refresh")}
          </button>
          <button
            type="button"
            className="repair-button repair-button--quiet"
            onClick={onClose}
            aria-label={text("关闭 Claude 订阅", "Close Claude subscriptions")}
          >
            ×
          </button>
        </div>
      </header>

      <div className="repair-dialog__body subscription-body">
        {inlineAlert && (
          <div className="subscription-alert" role="alert">
            <span>{inlineAlert}</span>
            {snapshot?.status !== "ok" && (
              <button type="button" className="repair-button" disabled={loading} onClick={() => void load(true)}>
                {text("重试", "Retry")}
              </button>
            )}
          </div>
        )}

        {loading && !snapshot && (
          <p className="subscription-state" role="status">
            {text("正在读取最新套餐列表…", "Loading latest plans…")}
          </p>
        )}

        {snapshot?.status === "disabled" && (
          <p className="subscription-state">
            {text("当前实例已停用订阅价格源。", "Subscription pricing source is disabled in this instance.")}
          </p>
        )}

        {snapshot?.status === "ok" && snapshot.groups.length === 0 && (
          <p className="subscription-state">
            {text("当前暂无可展示的套餐条目。", "No subscription plans available.")}
          </p>
        )}

        {snapshot?.status === "ok" && snapshot.groups.length > 0 && (
          <div className="subscription-groups">
            {snapshot.groups.map((group, groupIndex) => (
              <section
                key={group.name}
                className="subscription-group"
                aria-labelledby={`subscription-group-${groupIndex}`}
              >
                <header className="subscription-group__head">
                  <h3 id={`subscription-group-${groupIndex}`} className="subscription-group__title">
                    {group.name}
                  </h3>
                  <span className="subscription-group__count">
                    {text(`${group.items.length} 项`, `${group.items.length} plans`)}
                  </span>
                </header>
                <div className="subscription-group__grid">
                  {group.items.map((item) => {
                    const priced = item.priceNumber !== null;
                    const selected = priced && selectedSet.has(item.id);
                    const label = formatPlanLabel(item);
                    const priceText = formatSubscriptionPrice(item, zh);
                    return (
                      <label
                        key={item.id}
                        className="subscription-item"
                        data-selected={selected ? "true" : undefined}
                        data-priced={priced ? "true" : "false"}
                      >
                        <input
                          type="checkbox"
                          checked={selected}
                          disabled={!priced}
                          onChange={() => toggleItem(item.id)}
                        />
                        <span className="subscription-item__content">
                          <span className="subscription-item__row">
                            <span className="subscription-item__name">{label}</span>
                            <strong className="subscription-item__price">{priceText}</strong>
                          </span>
                          {item.note && <span className="subscription-item__note">{item.note}</span>}
                        </span>
                      </label>
                    );
                  })}
                </div>
              </section>
            ))}
          </div>
        )}
      </div>

      <footer className="repair-dialog__footer subscription-footer">
        <div className="subscription-footer__summary" aria-live="polite">
          {summary.selectedItems.length > 0 ? (
            <>
              <span className="subscription-footer__items">
                {text(`已选 ${summary.selectedItems.length} 项：`, `${summary.selectedItems.length} selected: `)}
                {summary.selectedItems.map((item) => formatPlanLabel(item)).join(" + ")}
              </span>
              <span className="subscription-footer__total-row">
                <span>{text("组合总价", "Combined total")}</span>
                <strong className="subscription-footer__total">{summary.totalText}</strong>
              </span>
            </>
          ) : (
            <span className="subscription-footer__empty">
              {text("勾选上方套餐即可自动组合总价，支持同时选择多项。", "Select one or more plans above to combine the total price.")}
            </span>
          )}
        </div>
        <div className="subscription-footer__actions">
          <button
            type="button"
            className="repair-button repair-button--quiet"
            disabled={summary.selectedItems.length === 0}
            onClick={clearSelection}
          >
            {text("清空", "Clear")}
          </button>
          <button
            type="button"
            className="repair-button repair-button--primary"
            disabled={summary.selectedItems.length === 0}
            onClick={() => void copySelection()}
          >
            {copied ? text("已复制组合", "Copied") : text("复制已选方案", "Copy selection")}
          </button>
        </div>
      </footer>
    </dialog>
  );
}
