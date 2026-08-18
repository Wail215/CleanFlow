import { useEffect, useMemo, useState } from "react";
import { RefreshCw, Loader2 } from "lucide-react";
/* eslint-disable react-hooks/set-state-in-effect */

import {
  executeClean,
  fmtBytes,
  scanCleanupAsync,
  type CleanProgressEvent,
  type ScanItem,
  type ScanProgressEvent,
} from "@/api";
import type { Lang } from "@/i18n";

type Phase = "idle" | "scanning" | "review" | "cleaning" | "done";

type GroupLabel = { key: string; zh: string; en: string; ja: string };
type CleanupText = {
  scanFailed: string;
  startScan: string;
  scanning: string;
  cleaning: string;
  reviewSummary: (items: number, selected: number) => string;
  nothingFound: string;
  rescan: string;
  clear: string;
  all: string;
  lockedFiles: (count: number) => string;
  ready: string;
  startCleanup: string;
  item: string;
  freed: string;
  needAdmin: string;
  restartToComplete: string;
  done: string;
};

const GROUPS: GroupLabel[] = [
  { key: "system_temp", zh: "系统临时文件", en: "System Temp", ja: "システム一時ファイル" },
  { key: "browser", zh: "浏览器缓存", en: "Browser Cache", ja: "ブラウザキャッシュ" },
  { key: "app_cache", zh: "应用缓存", en: "App Cache", ja: "アプリキャッシュ" },
  { key: "recycle_bin", zh: "回收站", en: "Recycle Bin", ja: "ごみ箱" },
  { key: "update_residue", zh: "更新残留", en: "Update Residue", ja: "更新残留" },
  { key: "logs", zh: "日志", en: "Logs", ja: "ログ" },
  { key: "thumbnail", zh: "缩略图缓存", en: "Thumbnails", ja: "サムネイルキャッシュ" },
  { key: "other", zh: "其他", en: "Other", ja: "その他" },
];

const TEXT: Record<Lang, CleanupText> = {
  zh: {
    scanFailed: "扫描失败，请稍后再试。",
    startScan: "开始扫描",
    scanning: "正在扫描可清理文件",
    cleaning: "正在清理",
    reviewSummary: (items, selected) => `${items} 项，已选 ${selected} 项`,
    nothingFound: "没有可清理内容",
    rescan: "重新扫描",
    clear: "取消",
    all: "全选",
    lockedFiles: (count) => `${count} 个文件被占用，实际可清更少`,
    ready: "待清理",
    startCleanup: "开始清理",
    item: "项目",
    freed: "释放",
    needAdmin: "部分文件需要管理员权限",
    restartToComplete: "重启后完全生效",
    done: "完成",
  },
  en: {
    scanFailed: "Scan failed. Please try again.",
    startScan: "Start Scan",
    scanning: "Scanning cleanable files",
    cleaning: "Cleaning",
    reviewSummary: (items, selected) => `${items} items, ${selected} selected`,
    nothingFound: "Nothing cleanable found.",
    rescan: "Rescan",
    clear: "Clear",
    all: "All",
    lockedFiles: (count) => `${count} files in use, less may be cleaned`,
    ready: "Ready",
    startCleanup: "Start Cleanup",
    item: "Item",
    freed: "Freed",
    needAdmin: "Some files need admin rights",
    restartToComplete: "Restart to complete",
    done: "Done",
  },
  ja: {
    scanFailed: "スキャンに失敗しました。しばらくしてから再試行してください。",
    startScan: "スキャン開始",
    scanning: "クリーンアップ可能なファイルをスキャン中",
    cleaning: "クリーンアップ中",
    reviewSummary: (items, selected) => `${items} 件中 ${selected} 件を選択`,
    nothingFound: "クリーンアップできる項目はありません。",
    rescan: "再スキャン",
    clear: "解除",
    all: "すべて",
    lockedFiles: (count) => `${count} 個のファイルが使用中のため、実際の削除量は少なくなる可能性があります`,
    ready: "待機中",
    startCleanup: "クリーンアップ開始",
    item: "項目",
    freed: "解放",
    needAdmin: "一部のファイルには管理者権限が必要です",
    restartToComplete: "再起動後に完全反映されます",
    done: "完了",
  },
};

export function CleanupPage({ lang }: { lang: Lang }) {
  const text = TEXT[lang] ?? TEXT.en;
  const [phase, setPhase] = useState<Phase>("idle");
  const [items, setItems] = useState<ScanItem[]>([]);
  const [checked, setChecked] = useState<Record<string, boolean>>({});
  const [progress, setProgress] = useState(0);
  const [freed, setFreed] = useState(0);
  const [needsElevation, setNeedsElevation] = useState(false);
  const [rebootPending, setRebootPending] = useState(false);
  const [targetStats, setTargetStats] = useState<Record<string, { freed: number }>>({});
  const [error, setError] = useState("");

  useEffect(() => {
    if (phase !== "scanning") return;
    let cancelled = false;

    setError("");
    setProgress(0);

    scanCleanupAsync((event: ScanProgressEvent) => {
      if (cancelled || event.phase !== "target_done") return;
      setProgress(Math.round((event.index / event.total) * 100));
    })
      .then((data) => {
        if (cancelled) return;
        const visibleItems = data.filter((item) => item.size > 0);
        setItems(visibleItems);
        setChecked(Object.fromEntries(visibleItems.map((item) => [item.id, item.risk !== "high"])));
        setProgress(100);
        window.setTimeout(() => {
          if (!cancelled) setPhase("review");
        }, 120);
      })
      .catch(() => {
        if (cancelled) return;
        setItems([]);
        setChecked({});
        setError(text.scanFailed);
        setPhase("review");
      });

    return () => {
      cancelled = true;
      delete window._onScanProgress;
    };
  }, [phase, text.scanFailed]);

  useEffect(() => {
    if (phase !== "cleaning") return;

    const selectedIds = items.filter((item) => checked[item.id]).map((item) => item.id);
    if (selectedIds.length === 0) {
      setPhase("review");
      return;
    }

    let mounted = true;
    setError("");
    setProgress(0);
    setFreed(0);
    setNeedsElevation(false);
    setRebootPending(false);
    setTargetStats({});

    const total = selectedIds.length;
    window._onCleanProgress = (event: CleanProgressEvent) => {
      if (!mounted) return;

      if (event.phase === "cleaning") {
        setProgress(Math.round(((event.index ?? 0) / total) * 100));
      }

      if (event.phase === "progress") {
        setFreed(event.freed ?? 0);
        setProgress(Math.round(((event.index ?? 0) / total) * 100));
        if (event.target_id) {
          setTargetStats((current) => ({
            ...current,
            [event.target_id as string]: { freed: event.target_freed ?? 0 },
          }));
        }
      }

      if (event.phase === "done") {
        setFreed(event.freed ?? 0);
        setNeedsElevation(event.needs_elevation ?? false);
        setRebootPending(event.reboot_pending ?? false);
        setProgress(100);
        window.setTimeout(() => {
          if (mounted) setPhase("done");
        }, 160);
      }
    };

    executeClean(selectedIds, window._onCleanProgress);

    return () => {
      mounted = false;
    };
  }, [checked, items, phase]);

  const selectedItems = useMemo(() => items.filter((item) => checked[item.id]), [checked, items]);
  const selectedBytes = useMemo(() => selectedItems.reduce((sum, item) => sum + item.size, 0), [selectedItems]);

  const groupedItems = useMemo(
    () =>
      GROUPS.map((group) => ({
        ...group,
        items: items.filter((item) => item.category === group.key),
      })).filter((group) => group.items.length > 0),
    [items],
  );

  return (
    <div className="flex h-full flex-col gap-4">
      <section className="flex min-h-0 flex-1 flex-col overflow-hidden rounded-[22px] border bg-white shadow-[0_12px_30px_rgba(31,79,138,0.06)]" style={{ borderColor: "var(--app-line)" }}>
        {phase === "idle" ? <CenterState buttonText={text.startScan} onClick={() => setPhase("scanning")} /> : null}
        {phase === "scanning" ? <ProgressState label={text.scanning} progress={progress} /> : null}
        {phase === "cleaning" ? <ProgressState label={text.cleaning} progress={progress} /> : null}

        {phase === "review" ? (
          <>
            <div className="flex items-center justify-between border-b px-5 py-4" style={{ borderColor: "var(--app-line)" }}>
              <div className="text-sm text-[var(--app-muted)]">
                {items.length > 0 ? text.reviewSummary(items.length, selectedItems.length) : text.nothingFound}
              </div>
              <button
                onClick={() => setPhase("scanning")}
                className="inline-flex items-center gap-2 rounded-full bg-[var(--app-panel-soft)] px-3 py-1.5 text-xs font-medium text-[var(--app-accent-strong)]"
              >
                <RefreshCw className="h-3.5 w-3.5" />
                {text.rescan}
              </button>
            </div>

            <div className="min-h-0 flex-1 overflow-y-auto">
              {groupedItems.map((group) => {
                const allChecked = group.items.every((item) => checked[item.id]);
                const groupTitle = lang === "zh" ? group.zh : lang === "ja" ? group.ja : group.en;
                return (
                  <div key={group.key} className="border-b last:border-b-0" style={{ borderColor: "var(--app-line)" }}>
                    <div className="flex items-center justify-between px-5 py-3" style={{ background: "var(--app-panel-soft)" }}>
                      <div className="text-sm font-medium text-[var(--app-ink)]">{groupTitle}</div>
                      <button
                        onClick={() =>
                          setChecked((current) => ({
                            ...current,
                            ...Object.fromEntries(group.items.map((item) => [item.id, !allChecked])),
                          }))
                        }
                        className="rounded-full bg-white px-3 py-1 text-xs font-medium text-[var(--app-accent-strong)]"
                      >
                        {allChecked ? text.clear : text.all}
                      </button>
                    </div>

                    <div className="divide-y" style={{ borderColor: "var(--app-line)" }}>
                      {group.items.map((item) => {
                        const checkedNow = !!checked[item.id];
                        return (
                          <button
                            key={item.id}
                            onClick={() => setChecked((current) => ({ ...current, [item.id]: !current[item.id] }))}
                            className="grid w-full grid-cols-[32px_minmax(0,1fr)_110px] items-center px-5 py-3 text-left transition hover:bg-[var(--app-panel-soft)]"
                          >
                            <span
                              className="flex h-5 w-5 items-center justify-center rounded-full border"
                              style={{
                                borderColor: checkedNow ? "var(--app-accent)" : "rgba(20,32,51,0.18)",
                                background: checkedNow ? "var(--app-accent)" : "white",
                              }}
                            >
                              {checkedNow ? (
                                <svg width="10" height="8" viewBox="0 0 10 8" fill="none">
                                  <path d="M1 4L3.5 6.5L9 1" stroke="white" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
                                </svg>
                              ) : null}
                            </span>
                            <div className="min-w-0 pr-4">
                              <div className="truncate text-sm font-medium text-[var(--app-ink)]">{getItemName(item, lang)}</div>
                              {(item.locked_file_count ?? 0) > 0 ? (
                                <div className="mt-0.5 text-xs text-[var(--app-muted)]">{text.lockedFiles(item.locked_file_count ?? 0)}</div>
                              ) : null}
                            </div>
                            <div className="text-right text-sm font-semibold text-[var(--app-ink)]">{fmtBytes(item.size)}</div>
                          </button>
                        );
                      })}
                    </div>
                  </div>
                );
              })}
            </div>

            <BottomBar label={text.ready} value={selectedItems.length > 0 ? fmtBytes(selectedBytes) : "--"}>
              <PrimaryButton onClick={() => setPhase("cleaning")} disabled={selectedItems.length === 0}>
                {text.startCleanup}
              </PrimaryButton>
            </BottomBar>
          </>
        ) : null}

        {phase === "done" ? (
          <>
            <div className="border-b px-5 py-5" style={{ borderColor: "var(--app-line)" }}>
              <div className="text-[38px] font-semibold tracking-tight text-[var(--app-ink)]">{fmtBytes(freed)}</div>
            </div>

            <div className="min-h-0 flex-1 overflow-y-auto p-4">
              <div className="overflow-hidden rounded-[18px] border" style={{ borderColor: "var(--app-line)" }}>
                <div className="grid grid-cols-[minmax(0,1fr)_120px] px-4 py-3 text-xs font-medium text-[var(--app-muted)]" style={{ background: "var(--app-panel-soft)" }}>
                  <div>{text.item}</div>
                  <div className="text-right">{text.freed}</div>
                </div>
                <div className="divide-y" style={{ borderColor: "var(--app-line)" }}>
                  {items.filter((item) => targetStats[item.id]).map((item) => (
                    <div key={item.id} className="grid grid-cols-[minmax(0,1fr)_120px] px-4 py-3">
                      <div className="truncate text-sm text-[var(--app-ink)]">{getItemName(item, lang)}</div>
                      <div className="text-right text-sm font-semibold text-[var(--app-ink)]">{fmtBytes(targetStats[item.id].freed)}</div>
                    </div>
                  ))}
                </div>
              </div>
            </div>

            <BottomBar label={text.freed} value={fmtBytes(freed)}>
              <div className="flex items-center gap-3">
                {needsElevation ? <span className="text-xs text-[#d14343]">{text.needAdmin}</span> : null}
                {rebootPending ? <span className="text-xs text-[#e07a00]">{text.restartToComplete}</span> : null}
                <PrimaryButton secondary onClick={() => { setPhase("idle"); setItems([]); setChecked({}); setTargetStats({}); }}>
                  {text.done}
                </PrimaryButton>
              </div>
            </BottomBar>
          </>
        ) : null}

        {error ? <div className="border-t px-5 py-3 text-sm text-[#d14343]" style={{ borderColor: "var(--app-line)" }}>{error}</div> : null}
      </section>
    </div>
  );
}

function CenterState({ buttonText, onClick }: { buttonText: string; onClick: () => void }) {
  return (
    <div className="flex h-full items-center justify-center">
      <PrimaryButton onClick={onClick}>{buttonText}</PrimaryButton>
    </div>
  );
}

function ProgressState({ label, progress }: { label: string; progress: number }) {
  return (
    <div className="flex h-full flex-col items-center justify-center gap-5">
      <Loader2 className="h-8 w-8 animate-spin text-[var(--app-accent)]" />
      <div className="text-sm text-[var(--app-muted)]">{label}</div>
      <div className="w-56">
        <div className="h-2 overflow-hidden rounded-full bg-[#e8eef7]">
          <div className="h-full rounded-full transition-all duration-300" style={{ width: `${progress}%`, background: "linear-gradient(90deg, #2496ed 0%, #1d63ed 100%)" }} />
        </div>
      </div>
    </div>
  );
}

function BottomBar({ label, value, children }: { label: string; value: string; children: React.ReactNode }) {
  return (
    <div className="flex shrink-0 items-center justify-between border-t px-5 py-4" style={{ borderColor: "var(--app-line)" }}>
      <div>
        <div className="text-[11px] text-[var(--app-muted)]">{label}</div>
        <div className="mt-1 text-[24px] font-semibold tracking-tight text-[var(--app-ink)]">{value}</div>
      </div>
      {children}
    </div>
  );
}

function PrimaryButton({ children, onClick, disabled, secondary = false }: { children: React.ReactNode; onClick: () => void; disabled?: boolean; secondary?: boolean }) {
  return (
    <button
      onClick={onClick}
      disabled={disabled}
      className="rounded-full px-5 py-2.5 text-sm font-medium transition disabled:cursor-not-allowed disabled:opacity-40"
      style={{ background: secondary ? "var(--app-panel-soft)" : "linear-gradient(135deg, #2496ed 0%, #1d63ed 100%)", color: secondary ? "var(--app-ink)" : "white" }}
    >
      {children}
    </button>
  );
}

function getItemName(item: ScanItem, lang: Lang) {
  if (lang === "zh") return item.name_zh || item.name_en || item.id;
  if (lang === "ja") return item.name_ja || item.name_en || item.id;
  return item.name_en || item.id;
}

