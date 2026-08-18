import { useEffect, useMemo, useState } from "react";
import { AlertTriangle, Check, Loader2, RefreshCw, ShieldAlert } from "lucide-react";
/* eslint-disable react-hooks/set-state-in-effect */

import { fmtBytes } from "@/api";
import type { Lang } from "@/i18n";

type Phase = "idle" | "scanning" | "review" | "cleaning" | "done";
type Num = number | string | null | undefined;

type ScanItem = {
  key: string;
  id?: string;
  name?: string;
  name_zh?: string;
  name_en?: string;
  detail_zh?: string;
  detail_en?: string;
  path?: string;
  size?: Num;
  locked?: boolean;
  is_info_only?: boolean;
  source_category?: string;
  category?: string;
  keep_path?: string;
  files?: Array<{ path: string; size?: Num; keep?: boolean }>;
};

type ScanCategory = {
  id: string;
  name?: string;
  name_en?: string;
  risk?: string;
  items: ScanItem[];
  value_zh?: string;
  value_en?: string;
  warning_zh?: string;
  warning_en?: string;
  default_selected?: boolean;
  size?: Num;
};

type ScanResult = {
  categories: ScanCategory[];
  summary: {
    total_items?: Num;
    total_size?: Num;
    value_zh?: string;
    value_en?: string;
  };
};

type CategoryCleanResult = {
  cleaned?: Num;
  failed?: Num;
  freed?: Num;
};

type CleanResult = {
  freed?: Num;
  by_category: Record<string, CategoryCleanResult>;
  reboot_pending?: boolean;
  error?: string;
};

type RiskConfirmItem = {
  key: string;
  name: string;
  detail: string;
};

declare global {
  interface Window {
    pywebview?: { api: Record<string, (...args: unknown[]) => Promise<unknown> | unknown> };
    _onDeepScanAllProgress?: (event: Record<string, unknown>) => void;
    _onDeepCleanAllProgress?: (event: Record<string, unknown>) => void;
    [key: string]: unknown;
  }
}

const CATEGORY_ORDER = ["usage_traces", "browser_residue", "app_residue", "stubborn_cache", "duplicates"] as const;
const EXECUTABLE_CATEGORIES = new Set(["browser_residue", "duplicates"]);
const CATEGORY_LABELS: Record<string, { zh: string; en: string; ja: string }> = {
  usage_traces: { zh: "\u4f7f\u7528\u75d5\u8ff9", en: "Usage Traces", ja: "使用履歴" },
  browser_residue: { zh: "\u6d4f\u89c8\u5668\u6df1\u5c42\u6570\u636e", en: "Browser Deep Data", ja: "ブラウザ詳細データ" },
  app_residue: { zh: "\u8f6f\u4ef6\u6b8b\u7559", en: "App Residue", ja: "アプリの残留データ" },
  stubborn_cache: { zh: "\u987d\u56fa\u7f13\u5b58", en: "Stubborn Cache", ja: "削除しにくいキャッシュ" },
  duplicates: { zh: "\u91cd\u590d\u6587\u4ef6", en: "Duplicate Files", ja: "重複ファイル" },
};

const ZH = {
  startScan: "\u5f00\u59cb\u626b\u63cf",
  scanning: "\u6b63\u5728\u626b\u63cf\u53ef\u6e05\u7406\u6587\u4ef6",
  cleaning: "\u6b63\u5728\u6e05\u7406",
  rescan: "\u91cd\u65b0\u626b\u63cf",
  selected: "\u672c\u6b21\u9009\u62e9",
  startCleanup: "\u5f00\u59cb\u6e05\u7406",
  done: "\u5b8c\u6210",
  category: "\u7c7b\u522b",
  cleaned: "\u5df2\u5904\u7406",
  failed: "\u5931\u8d25",
  freed: "\u91ca\u653e",
  selectedCount: (items: number, selected: number) => `${items} \u9879\uff0c\u5df2\u9009 ${selected} \u9879`,
  closeApps: "\u9700\u5148\u5173\u95ed\u76f8\u5173\u7a0b\u5e8f\uff0c\u5426\u5219\u65e0\u6cd5\u5904\u7406",
  actualOnly: "\u8fd9\u91cc\u53ea\u7edf\u8ba1\u672c\u6b21\u5b9e\u9645\u5904\u7406\u6389\u7684\u5185\u5bb9\u3002",
  resultTitle: "\u672c\u6b21\u6df1\u5ea6\u6e05\u7406\u7ed3\u679c",
  resultValue: "\u672c\u6b21\u5df2\u5904\u7406\u4f7f\u7528\u75d5\u8ff9\u3001\u8f6f\u4ef6\u6b8b\u7559\u3001\u987d\u56fa\u7f13\u5b58\u548c\u91cd\u590d\u6587\u4ef6\u3002",
  traceSummary: "\u9690\u79c1\u4e0e\u75d5\u8ff9",
  traceDesc: "\u6e05\u7406\u4f7f\u7528\u75d5\u8ff9\u3001\u8f6f\u4ef6\u6b8b\u7559\u3001\u987d\u56fa\u7f13\u5b58\u548c\u6d4f\u89c8\u5668\u6df1\u5c42\u6570\u636e\u3002",
  affectedItems: "\u6d89\u53ca\u9879\u76ee",
  outcomeTitle: "\u6267\u884c\u7ed3\u679c",
  rebootPending: "\u90e8\u5206\u7cfb\u7edf\u7ea7\u9879\u76ee\u5df2\u5b89\u6392\u5728\u4e0b\u6b21\u5173\u673a\u6216\u91cd\u542f\u65f6\u5b8c\u6210\u5904\u7406\u3002\u5728\u6b64\u4e4b\u524d\uff0c\u76f8\u5173\u6539\u52a8\u53ef\u80fd\u8fd8\u6ca1\u6709\u5b8c\u5168\u751f\u6548\u3002",
  riskTitle: "\u9ad8\u98ce\u9669\u786e\u8ba4",
  riskDesc: "\u4f60\u9009\u4e2d\u4e86\u7cfb\u7edf\u7ea7\u9ad8\u98ce\u9669\u9879\u76ee\uff0c\u8fd9\u4e9b\u64cd\u4f5c\u4e0d\u662f\u666e\u901a\u5783\u573e\u6e05\u7406\uff0c\u4f1a\u76f4\u63a5\u6539\u53d8 Windows \u7684\u529f\u80fd\u6216\u78c1\u76d8\u72b6\u6001\u3002",
  riskImpact: "\u6267\u884c\u540e\u53ef\u80fd\u5173\u95ed\u4f11\u7720\uff0c\u6e05\u7a7a\u6216\u91cd\u5efa USN \u65e5\u5fd7\uff0c\u5b89\u6392\u9875\u9762\u6587\u4ef6\u5728\u4e0b\u6b21\u5173\u673a\u65f6\u6e05\u7406\uff0c\u6216\u5bf9\u76d8\u7b26\u7a7a\u95f2\u7a7a\u95f4\u6267\u884c\u8986\u5199\u3002\u8fd9\u4e9b\u64cd\u4f5c\u53ef\u80fd\u5f71\u54cd\u4f11\u7720\u3001\u7cfb\u7edf\u6062\u590d\u6216\u6587\u4ef6\u6062\u590d\u80fd\u529b\uff0c\u4e14\u90e8\u5206\u7ed3\u679c\u4e0d\u53ef\u64a4\u9500\u3002",
  riskNeedReboot: "\u8bf7\u5728\u786e\u8ba4\u524d\u5148\u4fdd\u5b58\u597d\u672a\u5b8c\u6210\u5de5\u4f5c\uff0c\u5e76\u786e\u4fdd\u4f60\u660e\u786e\u77e5\u9053\u8981\u4fdd\u7559\u4ec0\u4e48\u7cfb\u7edf\u529f\u80fd\u3002\u90e8\u5206\u9879\u76ee\u9700\u8981\u7ba1\u7406\u5458\u6743\u9650\uff0c\u4e14\u5fc5\u987b\u5728\u91cd\u542f\u6216\u5173\u673a\u540e\u624d\u4f1a\u5b8c\u5168\u751f\u6548\u3002",
  reviewRisk: "\u67e5\u770b\u9ad8\u98ce\u9669\u9879",
  continueClean: "\u786e\u8ba4\u7ee7\u7eed",
  cancelRisk: "\u53d6\u6d88",
  all: "\u5168\u9009",
  clear: "\u53d6\u6d88",
  selectedSummary: (selected: number, total: number) => `${selected}/${total} \u5df2\u9009`,
};

let cbId = 0;

const n = (value: Num, fallback = 0): number => {
  if (typeof value === "number") return Number.isFinite(value) ? value : fallback;
  if (typeof value === "string") {
    const parsed = Number(value.replace(/,/g, "").trim());
    return Number.isFinite(parsed) ? parsed : fallback;
  }
  return fallback;
};

function callAsync<T>(method: string, ...args: unknown[]): Promise<T> {
  return new Promise((resolve, reject) => {
    const api = window.pywebview?.api;
    if (!api || typeof api[method] !== "function") {
      reject(new Error(`pywebview method not found: ${method}`));
      return;
    }

    const cb = `_deep_clean_cb_${++cbId}`;
    let settled = false;
    const finish = (handler: () => void) => {
      if (settled) return;
      settled = true;
      try {
        delete (window as Record<string, unknown>)[cb];
      } catch { /* callback may be non-configurable */ }
      handler();
    };

    const LONG_RUNNING = new Set(["deep_scan_all_async", "deep_clean_all_async"]);
    const timeoutMs = LONG_RUNNING.has(method) ? 180000 : 30000;
    const timer = window.setTimeout(() => finish(() => reject(new Error(`${method} timeout`))), timeoutMs);
    (window as Record<string, unknown>)[cb] = (result: T) => {
      window.clearTimeout(timer);
      finish(() => resolve(result));
    };

    try {
      const returned = api[method](...args, cb);
      if (returned && typeof (returned as Promise<unknown>).then === "function") {
        (returned as Promise<unknown>).catch((err) => {
          window.clearTimeout(timer);
          finish(() => reject(err instanceof Error ? err : new Error(String(err))));
        });
      }
    } catch (err) {
      window.clearTimeout(timer);
      finish(() => reject(err instanceof Error ? err : new Error(String(err))));
    }
  });
}

function getItemName(item: ScanItem, lang: Lang) {
  if (lang === "zh") return item.name_zh || item.name || item.path || item.key;
  return item.name_en || item.name || item.path || item.key;
}

function getItemDetail(item: ScanItem, lang: Lang) {
  if (lang === "zh") return item.detail_zh || item.path || "";
  return item.detail_en || item.path || "";
}



function getCategoryLabel(category: ScanCategory, lang: Lang) {
  if (lang === "zh") return CATEGORY_LABELS[category.id]?.zh || category.name || category.id;
  return CATEGORY_LABELS[category.id]?.en || category.name_en || category.id;
}

function getCategoryWarning(category: ScanCategory, lang: Lang) {
  return lang === "zh" ? category.warning_zh || "" : category.warning_en || "";
}


export function DeepCleanPage({ lang }: { lang: Lang }) {

  const ui = {
    startScan: lang === "zh" ? ZH.startScan : lang === "ja" ? "スキャン開始" : "Start Scan",
    scanning: lang === "zh" ? ZH.scanning : lang === "ja" ? "クリーンアップ可能なファイルをスキャン中" : "Scanning cleanable files",
    cleaning: lang === "zh" ? ZH.cleaning : lang === "ja" ? "クリーンアップ中" : "Cleaning",
    selectedCount: (items: number, selected: number) => lang === "zh" ? ZH.selectedCount(items, selected) : lang === "ja" ? `${items} 件中 ${selected} 件を選択` : `${items} items, ${selected} selected`,
    rescan: lang === "zh" ? ZH.rescan : lang === "ja" ? "再スキャン" : "Rescan",
    selectedSummary: (selected: number, total: number) => lang === "zh" ? ZH.selectedSummary(selected, total) : lang === "ja" ? `${selected}/${total} 件を選択` : `${selected}/${total} selected`,
    clear: lang === "zh" ? ZH.clear : lang === "ja" ? "解除" : "Clear",
    all: lang === "zh" ? ZH.all : lang === "ja" ? "すべて" : "All",
    infoOnly: lang === "zh" ? "当前仅展示" : lang === "ja" ? "現在は表示のみ" : "View only for now",
    closeApps: lang === "zh" ? "先关闭相关程序" : lang === "ja" ? "先に関連アプリを閉じてください" : "Close related apps first",
    selected: lang === "zh" ? "已选" : lang === "ja" ? "選択済み" : "Selected",
    startCleanup: lang === "zh" ? ZH.startCleanup : lang === "ja" ? "クリーンアップ開始" : "Start Cleanup",
    resultTitle: lang === "zh" ? ZH.resultTitle : lang === "ja" ? "詳細クリーンアップ結果" : "Advanced Cleanup Results",
    resultValue: lang === "zh" ? "已处理所选深度清理项目。" : lang === "ja" ? "選択した詳細クリーンアップ項目を処理しました。" : "Processed the selected deep-clean items.",
    actualOnly: lang === "zh" ? "仅统计本次实际处理内容。" : lang === "ja" ? "今回実際に処理できた内容のみを集計しています。" : "Only items actually processed are counted here.",
    rebootPending: lang === "zh" ? "部分系统级操作要在重启后才会完成。" : lang === "ja" ? "一部のシステム操作は再起動後に完了します。" : "Some system-level actions finish after reboot.",
    affectedItems: lang === "zh" ? "高风险项目" : lang === "ja" ? "高リスク項目" : "Risky Items",
    outcomeTitle: lang === "zh" ? ZH.outcomeTitle : lang === "ja" ? "実行結果" : "Execution Outcomes",
    category: lang === "zh" ? ZH.category : lang === "ja" ? "カテゴリ" : "Category",
    cleaned: lang === "zh" ? ZH.cleaned : lang === "ja" ? "処理済み" : "Cleaned",
    failed: lang === "zh" ? ZH.failed : lang === "ja" ? "失敗" : "Failed",
    freed: lang === "zh" ? ZH.freed : lang === "ja" ? "解放" : "Freed",
    done: lang === "zh" ? ZH.done : lang === "ja" ? "完了" : "Done",
    riskTitle: lang === "zh" ? ZH.riskTitle : lang === "ja" ? "高リスク確認" : "High-Risk Confirmation",
    riskDesc: lang === "zh" ? "你选择了高风险系统操作。" : lang === "ja" ? "高リスクのシステム操作が選択されています。" : "You selected high-risk system actions.",
    riskImpact: lang === "zh" ? "后果可能包括: 关闭休眠、重建 USN 日志、下次关机清理页面文件、覆盖空闲空间。部分结果不可恢复。" : lang === "ja" ? "休止状態の無効化、USN ジャーナルの再作成、次回シャットダウン時のページファイル削除、空き領域の上書きが行われる場合があります。一部は元に戻せません。" : "Possible effects: disable hibernation, rebuild the USN journal, clean the pagefile on next shutdown, or overwrite free space. Some results cannot be undone.",
    riskNeedReboot: lang === "zh" ? "请先保存工作。部分操作需要管理员权限，并在重启后生效。" : lang === "ja" ? "作業を保存してください。一部の操作は管理者権限が必要で、再起動後に反映されます。" : "Save your work first. Some actions need admin rights and take effect after reboot.",
    reviewRisk: lang === "zh" ? "风险项目" : lang === "ja" ? "高リスク項目" : "Risky Items",
    cancelRisk: lang === "zh" ? ZH.cancelRisk : lang === "ja" ? "キャンセル" : "Cancel",
    continueClean: lang === "zh" ? "继续执行" : lang === "ja" ? "続行" : "Continue",
    traceSummary: lang === "zh" ? ZH.traceSummary : lang === "ja" ? "痕跡クリーンアップ" : "Trace Cleanup",
    traceDesc: lang === "zh" ? "清理痕迹和浏览器深层数据。" : lang === "ja" ? "痕跡とブラウザ詳細データを整理しました。" : "Handled traces and deep browser data.",
  };
  const [phase, setPhase] = useState<Phase>("idle");
  const [scanResult, setScanResult] = useState<ScanResult | null>(null);
  const [selectedKeys, setSelectedKeys] = useState<Record<string, boolean>>({});
  const [scanProgress, setScanProgress] = useState(0);
  const [cleanProgress, setCleanProgress] = useState(0);
  const [freed, setFreed] = useState(0);
  const [cleanResult, setCleanResult] = useState<CleanResult | null>(null);
  const [error, setError] = useState("");
  const [riskConfirmOpen, setRiskConfirmOpen] = useState(false);
  const [duplicateKeepPaths, setDuplicateKeepPaths] = useState<Record<string, string>>({});

  const orderedCategories = useMemo(() => {
    const cats = scanResult?.categories ?? [];
    return cats
      .map((category) => ({
        ...category,
        items: (category.items ?? []).filter((item) => n(item.size) > 0 || item.is_info_only).map((item) =>
          EXECUTABLE_CATEGORIES.has(category.id) ? item : { ...item, is_info_only: true }),
      }))
      .filter((category) => category.items.length > 0)
      .sort((a, b) => {
        const ai = CATEGORY_ORDER.indexOf(a.id as never);
        const bi = CATEGORY_ORDER.indexOf(b.id as never);
        return (ai === -1 ? 999 : ai) - (bi === -1 ? 999 : bi);
      });
  }, [scanResult]);

  const selectedPayload = useMemo(() => {
    const payload: Record<string, ScanItem[]> = {};
    for (const category of orderedCategories) {
      const picked = category.items
        .filter((item) => selectedKeys[item.key])
        .map((item) => category.id === "duplicates" ? { ...item, keep_path: duplicateKeepPaths[item.key] || item.keep_path } : item);
      if (picked.length > 0) payload[category.id] = picked;
    }
    return payload;
  }, [duplicateKeepPaths, orderedCategories, selectedKeys]);

  const selectedCount = useMemo(() => Object.values(selectedPayload).reduce((sum, items) => sum + items.length, 0), [selectedPayload]);
  const selectedSize = useMemo(() => Object.values(selectedPayload).reduce((sum, items) => sum + items.reduce((inner, item) => inner + n(item.size), 0), 0), [selectedPayload]);

  const riskySelection = useMemo(() => {
    const riskyTypes = new Set<string>();
    const items: RiskConfirmItem[] = [];
    for (const category of orderedCategories) {
      for (const item of category.items) {
        if (!selectedKeys[item.key]) continue;
        if (!riskyTypes.has(String(item.id || item.key))) continue;
        items.push({
          key: item.key,
          name: getItemName(item, lang),
          detail: getItemDetail(item, lang),
        });
      }
    }
    return items;
  }, [lang, orderedCategories, selectedKeys]);

  function requestCleanupStart() {
    if (selectedCount === 0) return;
    if (riskySelection.length > 0) {
      setRiskConfirmOpen(true);
      return;
    }
    setPhase("cleaning");
  }

  function resetAll(nextError = "") {
    setPhase("idle");
    setScanResult(null);
    setSelectedKeys({});
    setScanProgress(0);
    setCleanProgress(0);
    setFreed(0);
    setCleanResult(null);
    setRiskConfirmOpen(false);
    setDuplicateKeepPaths({});
    setError(nextError);
  }

  function startScan() {
    setScanResult(null);
    setSelectedKeys({});
    setCleanResult(null);
    setFreed(0);
    setScanProgress(0);
    setCleanProgress(0);
    setError("");
    setPhase("scanning");
  }

  useEffect(() => {
    if (phase !== "scanning") return;
    let cancelled = false;

    setError("");
    setScanProgress(8);

    window._onDeepScanAllProgress = (event) => {
      if (cancelled) return;
      if (event.phase === "scanning") {
        setScanProgress(Math.max(10, Math.round((n(event.index as Num) / Math.max(n(event.total as Num, 1), 1)) * 100)));
      }
      if (event.phase === "scan_done") setScanProgress(100);
    };

    (async () => {
      try {
        const result = await callAsync<ScanResult & { error?: string }>("deep_scan_all_async");
        if (cancelled) return;
        delete window._onDeepScanAllProgress;

        if (result?.error) {
          resetAll(String(result.error));
          return;
        }

        const cleanedCategories = (result?.categories ?? [])
          .map((category) => ({
            ...category,
            items: (category.items ?? []).filter((item) => n(item.size) > 0 || item.is_info_only).map((item) =>
              EXECUTABLE_CATEGORIES.has(category.id) ? item : { ...item, is_info_only: true }),
          }))
          .filter((category) => category.items.length > 0);

        const nextSelected: Record<string, boolean> = {};
        for (const category of cleanedCategories) {
          for (const item of category.items) {
            if (category.default_selected && !item.locked && !item.is_info_only) nextSelected[item.key] = true;
          }
        }

        const nextKeepPaths: Record<string, string> = {};
        for (const category of cleanedCategories) {
          if (category.id !== "duplicates") continue;
          for (const item of category.items) {
            const files = Array.isArray(item.files) ? item.files : [];
            const preferred = files.find((entry) => entry.keep)?.path || files[0]?.path || "";
            if (preferred) nextKeepPaths[item.key] = preferred;
          }
        }

        setScanResult({
          categories: cleanedCategories,
          summary: result.summary ?? {},
        });
        setDuplicateKeepPaths(nextKeepPaths);
        setSelectedKeys(nextSelected);
        setScanProgress(100);
        setPhase("review");
      } catch (err) {
        if (cancelled) return;
        delete window._onDeepScanAllProgress;
        resetAll(err instanceof Error ? err.message : String(err));
      }
    })();

    return () => {
      cancelled = true;
      delete window._onDeepScanAllProgress;
    };
  }, [phase]);

  useEffect(() => {
    if (phase !== "cleaning") return;
    if (selectedCount === 0) {
      setPhase("review");
      return;
    }

    let cancelled = false;
    setCleanProgress(0);
    setFreed(0);
    setCleanResult(null);
    setError("");

    window._onDeepCleanAllProgress = (event) => {
      if (cancelled) return;
      if (event.phase === "cleaning" || event.phase === "progress") {
        setCleanProgress(Math.max(5, Math.round((n(event.index as Num) / Math.max(n(event.total as Num, 1), 1)) * 100)));
      }
      if (event.phase === "progress" || event.phase === "done") setFreed(n(event.freed as Num));
      if (event.phase === "done") setCleanProgress(100);
    };

    (async () => {
      try {
        const result = await callAsync<CleanResult>("deep_clean_all_async", selectedPayload);
        if (cancelled) return;
        delete window._onDeepCleanAllProgress;

        if (result?.error) {
          setError(String(result.error));
          setPhase("review");
          return;
        }

        setFreed(n(result?.freed));
        setCleanResult(result);
        setCleanProgress(100);
        setPhase("done");
      } catch (err) {
        if (cancelled) return;
        delete window._onDeepCleanAllProgress;
        setError(err instanceof Error ? err.message : String(err));
        setPhase("review");
      }
    })();

    return () => {
      cancelled = true;
      delete window._onDeepCleanAllProgress;
    };
  }, [phase, selectedCount, selectedPayload]);


  const resultHighlights = (() => {
    const selectedItems = Object.values(selectedPayload).flat();
    const traceCount = selectedItems.filter((item) => ["usage_traces", "browser_residue", "app_residue", "stubborn_cache"].includes(String(item.category || ""))).length;
    const sections = [
      { key: "trace", title: ui.traceSummary, desc: ui.traceDesc, count: traceCount, tone: "#1d63ed" },
    ];
    return sections.filter((section) => section.count > 0);
  })();

  const resultNotes = useMemo(() => {
    const selectedItems = Object.values(selectedPayload).flat();
    const riskyIds = new Set<string>();
    return selectedItems
      .filter((item) => riskyIds.has(String(item.id || item.key)))
      .map((item) => ({ key: item.key, name: getItemName(item, lang), detail: getItemDetail(item, lang) }))
      .slice(0, 6);
  }, [lang, selectedPayload]);


  return (
    <div className="flex h-full flex-col gap-4">
      <section className="flex min-h-0 flex-1 flex-col overflow-hidden rounded-[22px] border bg-white shadow-[0_12px_30px_rgba(31,79,138,0.06)]" style={{ borderColor: "var(--app-line)" }}>
        {phase === "idle" ? (
          <div className="flex h-full items-center justify-center px-8">
            <PrimaryButton onClick={startScan}>{ui.startScan}</PrimaryButton>
          </div>
        ) : null}
        {phase === "scanning" ? <ProgressState label={ui.scanning} progress={scanProgress} /> : null}
        {phase === "cleaning" ? <ProgressState label={ui.cleaning} progress={cleanProgress} /> : null}
        {phase === "review" && scanResult ? (
          <>
            <div className="border-b px-5 py-4" style={{ borderColor: "var(--app-line)" }}>
              <div className="flex items-start justify-between gap-4">
                <div>
                  <div className="text-[24px] font-semibold tracking-tight text-[var(--app-ink)]">{fmtBytes(n(scanResult.summary.total_size))}</div>
                  <div className="mt-2 text-xs text-[var(--app-muted)]">{ui.selectedCount(n(scanResult.summary.total_items), selectedCount)}</div>
                </div>
                <button onClick={startScan} className="inline-flex items-center gap-2 rounded-full bg-[var(--app-panel-soft)] px-3 py-1.5 text-xs font-medium text-[var(--app-accent-strong)]">
                  <RefreshCw className="h-3.5 w-3.5" />
                  {ui.rescan}
                </button>
              </div>
            </div>
            <div className="min-h-0 flex-1 overflow-y-auto p-4">
              <div className="space-y-4">
                {orderedCategories.map((category) => {
                  const allChecked = category.items.every((item) => !!selectedKeys[item.key] || item.locked || item.is_info_only);
                  const selectableCount = category.items.filter((item) => !item.locked && !item.is_info_only).length;
                  const selectedInCategory = category.items.filter((item) => !!selectedKeys[item.key]).length;
                  return (
                    <div key={category.id} className="overflow-hidden rounded-[20px] border" style={{ borderColor: "var(--app-line)" }}>
                      <div className="border-b px-5 py-4" style={{ borderColor: "var(--app-line)", background: "var(--app-panel-soft)" }}>
                        <div className="flex items-start justify-between gap-4">
                          <div>
                            <div className="text-sm font-semibold text-[var(--app-ink)]">{getCategoryLabel(category, lang)}</div>
                            <div className="mt-2 inline-flex items-center gap-1.5 text-[11px] text-[#b26d00]">
                              <ShieldAlert className="h-3.5 w-3.5" />
                              {getCategoryWarning(category, lang)}
                            </div>
                          </div>
                          <div className="text-right">
                            <div className="text-sm font-semibold text-[var(--app-ink)]">{fmtBytes(n(category.size))}</div>
                            <div className="mt-1 text-xs text-[var(--app-muted)]">{ui.selectedSummary(selectedInCategory, category.items.length)}</div>
                            <button
                              disabled={selectableCount === 0}
                              onClick={() =>
                                setSelectedKeys((current) => {
                                  const next = { ...current };
                                  const nextValue = !allChecked;
                                  for (const item of category.items) if (!item.locked && !item.is_info_only) next[item.key] = nextValue;
                                  return next;
                                })
                              }
                              className="mt-2 rounded-full bg-white px-3 py-1 text-xs font-medium text-[var(--app-accent-strong)] disabled:cursor-not-allowed disabled:opacity-40"
                            >
                              {allChecked ? ui.clear : ui.all}
                            </button>
                          </div>
                        </div>
                      </div>
                      <div className="divide-y" style={{ borderColor: "var(--app-line)" }}>
                        {category.items.map((item) => {
                          const checkedNow = !!selectedKeys[item.key];
                          const itemDetail = getItemDetail(item, lang);
                          return (
                            <button
                              key={item.key}
                              onClick={() => {
                                if (item.locked || item.is_info_only) return;
                                setSelectedKeys((current) => ({ ...current, [item.key]: !current[item.key] }));
                              }}
                              className="grid w-full grid-cols-[32px_minmax(0,1fr)_110px] items-center px-5 py-3 text-left transition hover:bg-[var(--app-panel-soft)] disabled:cursor-not-allowed"
                              disabled={item.locked || item.is_info_only}
                            >
                              <span className="flex h-5 w-5 items-center justify-center rounded-full border" style={{ borderColor: checkedNow ? "var(--app-accent)" : "rgba(20,32,51,0.18)", background: checkedNow ? "var(--app-accent)" : "white" }}>
                                {checkedNow ? <Check className="h-3.5 w-3.5 text-white" /> : null}
                              </span>
                              <div className="min-w-0 pr-4">
                                <div className="truncate text-sm font-medium text-[var(--app-ink)]">{getItemName(item, lang)}</div>
                                {itemDetail ? <div className="mt-1 truncate text-[11px] text-[var(--app-muted)]">{itemDetail}</div> : null}
                                {category.id === "duplicates" && Array.isArray(item.files) && item.files.length > 1 ? (
                                  <div className="mt-2 space-y-2" onClick={(e) => e.stopPropagation()}>
                                    <div className="text-[11px] text-[var(--app-muted)]">{lang === "zh" ? "保留文件" : lang === "ja" ? "保持するファイル" : "Keep File"}</div>
                                    <select
                                      value={duplicateKeepPaths[item.key] || item.files.find((entry) => entry.keep)?.path || item.files[0]?.path || ""}
                                      onChange={(e) => setDuplicateKeepPaths((current) => ({ ...current, [item.key]: e.target.value }))}
                                      className="max-w-full rounded-[12px] border bg-white px-2.5 py-2 text-[11px] text-[var(--app-ink)] outline-none"
                                      style={{ borderColor: "var(--app-line)" }}
                                    >
                                      {item.files.map((entry) => (
                                        <option key={entry.path} value={entry.path}>
                                          {entry.path}
                                        </option>
                                      ))}
                                    </select>
                                    <div className="space-y-1 rounded-[12px] border bg-white/80 p-2" style={{ borderColor: "var(--app-line)" }}>
                                      {item.files.map((entry) => {
                                        const selectedKeepPath = duplicateKeepPaths[item.key] || item.files?.find((file) => file.keep)?.path || item.files?.[0]?.path || "";
                                        const isKept = entry.path === selectedKeepPath;
                                        return (
                                          <div key={entry.path} className="rounded-[10px] px-2 py-1.5" style={{ background: isKept ? "rgba(29,99,237,0.08)" : "transparent" }}>
                                            <div className="flex items-center justify-between gap-3">
                                              <div className="min-w-0 truncate text-[11px] font-medium text-[var(--app-ink)]">{entry.path.split(/[\\/]/).pop() || entry.path}</div>
                                              <div className="shrink-0 text-[10px] font-semibold" style={{ color: isKept ? "var(--app-accent-strong)" : "var(--app-muted)" }}>
                                                {isKept ? (lang === "zh" ? "保留" : lang === "ja" ? "保持" : "Keep") : fmtBytes(n(entry.size))}
                                              </div>
                                            </div>
                                            <div className="mt-0.5 break-all text-[10px] text-[var(--app-muted)]">{entry.path}</div>
                                            {!isKept ? <div className="mt-0.5 text-[10px] text-[var(--app-muted)]">{fmtBytes(n(entry.size))}</div> : null}
                                          </div>
                                        );
                                      })}
                                    </div>
                                  </div>
                                ) : null}
                                {item.is_info_only ? <div className="mt-1 text-[11px] text-[#8a5a00]">{ui.infoOnly}</div> : null}
                                {item.locked ? <div className="mt-1 text-[11px] text-[#b26d00]">{ui.closeApps}</div> : null}
                              </div>
                              <div className="text-right text-sm font-semibold text-[var(--app-ink)]">{fmtBytes(n(item.size))}</div>
                            </button>
                          );
                        })}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
            <BottomBar label={ui.selected} value={selectedCount > 0 ? fmtBytes(selectedSize) : "--"}>
              <PrimaryButton onClick={requestCleanupStart} disabled={selectedCount === 0}>
                {ui.startCleanup}
              </PrimaryButton>
            </BottomBar>
          </>
        ) : null}
        {phase === "done" ? (
          <>
            <div className="border-b px-5 py-5" style={{ borderColor: "var(--app-line)" }}>
              <div className="text-[38px] font-semibold tracking-tight text-[var(--app-ink)]">{fmtBytes(freed)}</div>
              <div className="mt-2 text-sm text-[var(--app-ink)]">{ui.resultTitle}</div>
              <div className="mt-1 text-sm text-[var(--app-muted)]">{ui.resultValue}</div>
              <div className="mt-2 text-sm text-[var(--app-muted)]">{ui.actualOnly}</div>
              {cleanResult?.reboot_pending ? (
                <div className="mt-3 inline-flex items-center gap-2 rounded-full bg-[#fff4d6] px-3 py-1.5 text-xs text-[#8a5a00]">
                  <ShieldAlert className="h-3.5 w-3.5" />
                  {ui.rebootPending}
                </div>
              ) : null}
            </div>
            <div className="min-h-0 flex-1 overflow-y-auto p-4">
              <div className="space-y-4">
                {resultHighlights.length > 0 ? (
                  <div className="grid gap-3 md:grid-cols-2">
                    {resultHighlights.map((item) => (
                      <div key={item.key} className="rounded-[18px] border px-4 py-4" style={{ borderColor: "var(--app-line)" }}>
                        <div className="flex items-center justify-between gap-3">
                          <div className="text-sm font-semibold text-[var(--app-ink)]">{item.title}</div>
                          <div className="rounded-full px-2.5 py-1 text-xs font-semibold" style={{ background: `${item.tone}14`, color: item.tone }}>{item.count}</div>
                        </div>
                        <div className="mt-2 text-xs leading-5 text-[var(--app-muted)]">{item.desc}</div>
                      </div>
                    ))}
                  </div>
                ) : null}
                {resultNotes.length > 0 ? (
                  <div className="overflow-hidden rounded-[18px] border" style={{ borderColor: "var(--app-line)" }}>
                    <div className="border-b px-4 py-3 text-sm font-semibold text-[var(--app-ink)]" style={{ borderColor: "var(--app-line)", background: "var(--app-panel-soft)" }}>
                      {ui.affectedItems}
                    </div>
                    <div className="divide-y" style={{ borderColor: "var(--app-line)" }}>
                      {resultNotes.map((item) => (
                        <div key={item.key} className="px-4 py-3">
                          <div className="text-sm font-medium text-[var(--app-ink)]">{item.name}</div>
                          {item.detail ? <div className="mt-1 text-xs text-[var(--app-muted)]">{item.detail}</div> : null}
                        </div>
                      ))}
                    </div>
                  </div>
                ) : null}
                <div className="overflow-hidden rounded-[18px] border" style={{ borderColor: "var(--app-line)" }}>
                  <div className="border-b px-4 py-3 text-sm font-semibold text-[var(--app-ink)]" style={{ borderColor: "var(--app-line)", background: "var(--app-panel-soft)" }}>
                    {ui.outcomeTitle}
                  </div>
                  <div className="grid grid-cols-[minmax(0,1fr)_120px_120px_120px] px-4 py-3 text-xs font-medium text-[var(--app-muted)]" style={{ background: "var(--app-panel-soft)" }}>
                    <div>{ui.category}</div>
                    <div className="text-right">{ui.cleaned}</div>
                    <div className="text-right">{ui.failed}</div>
                    <div className="text-right">{ui.freed}</div>
                  </div>
                  <div className="divide-y" style={{ borderColor: "var(--app-line)" }}>
                    {Object.entries(cleanResult?.by_category ?? {}).map(([categoryId, result]) => {
                      const category = orderedCategories.find((entry) => entry.id === categoryId);
                      return (
                        <div key={categoryId} className="grid grid-cols-[minmax(0,1fr)_120px_120px_120px] px-4 py-3">
                          <div className="truncate text-sm text-[var(--app-ink)]">{category ? getCategoryLabel(category, lang) : categoryId}</div>
                          <div className="text-right text-sm text-[var(--app-ink)]">{n(result.cleaned)}</div>
                          <div className="text-right text-sm text-[var(--app-ink)]">{n(result.failed)}</div>
                          <div className="text-right text-sm font-semibold text-[var(--app-ink)]">{fmtBytes(n(result.freed))}</div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              </div>
            </div>
            <BottomBar label={ui.freed} value={fmtBytes(freed)}>
              <PrimaryButton secondary onClick={() => resetAll("")}>{ui.done}</PrimaryButton>
            </BottomBar>
          </>
        ) : null}
        {error ? <div className="border-t px-5 py-3 text-sm text-[#d14343]" style={{ borderColor: "var(--app-line)" }}>{error}</div> : null}
      </section>
      {riskConfirmOpen ? (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-[rgba(15,23,42,0.22)] px-4 backdrop-blur-sm">
          <div className="w-full max-w-[560px] overflow-hidden rounded-[24px] border bg-white shadow-[0_20px_48px_rgba(15,23,42,0.18)]" style={{ borderColor: "var(--app-line)" }}>
            <div className="border-b px-6 py-5" style={{ borderColor: "var(--app-line)" }}>
              <div className="flex items-start gap-3">
                <div className="mt-0.5 flex h-10 w-10 items-center justify-center rounded-full bg-[#fff4d6] text-[#9a6700]">
                  <AlertTriangle className="h-5 w-5" />
                </div>
                <div>
                  <div className="text-lg font-semibold text-[var(--app-ink)]">{ui.riskTitle}</div>
                  <div className="mt-1 text-sm text-[var(--app-muted)]">{ui.riskDesc}</div>
                </div>
              </div>
            </div>
            <div className="space-y-4 px-6 py-5">
              <div className="rounded-[18px] bg-[var(--app-panel-soft)] px-4 py-3 text-sm text-[var(--app-muted)]">
                <div>{ui.riskImpact}</div>
                <div className="mt-2 text-[#8a5a00]">{ui.riskNeedReboot}</div>
              </div>
              <div>
                <div className="mb-2 text-xs font-medium uppercase tracking-[0.16em] text-[var(--app-muted)]">{ui.reviewRisk}</div>
                <div className="space-y-2">
                  {riskySelection.map((item) => (
                    <div key={item.key} className="rounded-[16px] border px-4 py-3" style={{ borderColor: "var(--app-line)" }}>
                      <div className="text-sm font-medium text-[var(--app-ink)]">{item.name}</div>
                      {item.detail ? <div className="mt-1 text-xs text-[var(--app-muted)]">{item.detail}</div> : null}
                    </div>
                  ))}
                </div>
              </div>
            </div>
            <div className="flex items-center justify-end gap-3 border-t px-6 py-4" style={{ borderColor: "var(--app-line)" }}>
              <button
                onClick={() => setRiskConfirmOpen(false)}
                className="rounded-full bg-[var(--app-panel-soft)] px-4 py-2 text-sm font-medium text-[var(--app-ink)]"
              >
                {ui.cancelRisk}
              </button>
              <button
                onClick={() => {
                  setRiskConfirmOpen(false);
                  setPhase("cleaning");
                }}
                className="rounded-full bg-[linear-gradient(135deg,#dc2626_0%,#f97316_100%)] px-4 py-2 text-sm font-medium text-white"
              >
                {ui.continueClean}
              </button>
            </div>
          </div>
        </div>
      ) : null}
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
  return <button onClick={onClick} disabled={disabled} className="rounded-full px-5 py-2.5 text-sm font-medium transition disabled:cursor-not-allowed disabled:opacity-40" style={{ background: secondary ? "var(--app-panel-soft)" : "linear-gradient(135deg, #2496ed 0%, #1d63ed 100%)", color: secondary ? "var(--app-ink)" : "white" }}>{children}</button>;
}







