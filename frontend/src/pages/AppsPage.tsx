import { useEffect, useRef, useState } from "react";
import { AlertTriangle, Loader2, Search, ShieldAlert, Trash2 } from "lucide-react";

import {
  batchMeasureSizes,
  fmtBytes,
  forceRemoveApp,
  getAppListPage,
  getForceRemovePreview,
  type AppEntry,
  type AppResiduePreview,
  type UninstallProgressEvent,
  uninstallApp,
} from "@/api";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import type { Lang } from "@/i18n";
import { cn } from "@/lib/utils";

type RowPhase = "idle" | "running" | "done" | "cancelled" | "error";

type PageText = {
  searchPlaceholder: string;
  installedCount: (total: number) => string;
  shownCount: (count: number) => string;
  loadingApps: string;
  noMatchingApps: string;
  unknownPublisher: string;
  uninstalling: string;
  forceRemoving: string;
  cleaningLeftovers: string;
  cancelled: string;
  failed: string;
  done: string;
  uninstall: string;
  forceRemove: string;
  confirm: string;
  reviewingLeftovers: string;
  install: string;
  folders: string;
  registry: string;
  startupServicesTasks: string;
  none: string;
  officialUninstallerFirst: string;
  unsafeForcePath: string;
  loadingMore: string;
  riskHigh: string;
  riskSecurity: string;
  riskCaution: string;
  riskLow: string;
};

const PAGE_SIZE = 40;

const TEXT: Record<Lang, PageText> = {
  zh: {
    searchPlaceholder: "搜索应用",
    installedCount: (total) => `已安装 ${total}`,
    shownCount: (count) => `当前 ${count}`,
    loadingApps: "正在加载应用",
    noMatchingApps: "没有匹配的应用",
    unknownPublisher: "未知发布者",
    uninstalling: "正在卸载",
    forceRemoving: "正在强力移除",
    cleaningLeftovers: "正在清理残留",
    cancelled: "已取消",
    failed: "操作失败",
    done: "已完成",
    uninstall: "卸载",
    forceRemove: "强力移除",
    confirm: "确认",
    reviewingLeftovers: "正在分析残留",
    install: "安装目录",
    folders: "残留目录",
    registry: "注册表",
    startupServicesTasks: "启动项 / 服务 / 任务",
    none: "无",
    officialUninstallerFirst: "建议先使用官方卸载程序",
    unsafeForcePath: "安装路径归属不明确，仅可使用官方卸载",
    loadingMore: "正在加载更多",
    riskHigh: "高风险",
    riskSecurity: "安全软件",
    riskCaution: "注意",
    riskLow: "低风险",
  },
  en: {
    searchPlaceholder: "Search apps",
    installedCount: (total) => `${total} installed`,
    shownCount: (count) => `${count} shown`,
    loadingApps: "Loading apps",
    noMatchingApps: "No matching apps",
    unknownPublisher: "Unknown publisher",
    uninstalling: "Uninstalling",
    forceRemoving: "Force removing",
    cleaningLeftovers: "Cleaning leftovers",
    cancelled: "Cancelled",
    failed: "Failed",
    done: "Done",
    uninstall: "Uninstall",
    forceRemove: "Force remove",
    confirm: "Confirm",
    reviewingLeftovers: "Reviewing leftovers",
    install: "Install",
    folders: "Folders",
    registry: "Registry",
    startupServicesTasks: "Startup / Services / Tasks",
    none: "None",
    officialUninstallerFirst: "Use the official uninstaller first",
    unsafeForcePath: "Install path is ambiguous; use the official uninstaller",
    loadingMore: "Loading more",
    riskHigh: "High",
    riskSecurity: "Security",
    riskCaution: "Caution",
    riskLow: "Low",
  },
  ja: {
    searchPlaceholder: "アプリを検索",
    installedCount: (total) => `インストール済み ${total}`,
    shownCount: (count) => `表示中 ${count}`,
    loadingApps: "アプリを読み込み中",
    noMatchingApps: "一致するアプリがありません",
    unknownPublisher: "不明な発行元",
    uninstalling: "アンインストール中",
    forceRemoving: "強制削除中",
    cleaningLeftovers: "残留データを整理中",
    cancelled: "キャンセル済み",
    failed: "失敗しました",
    done: "完了",
    uninstall: "アンインストール",
    forceRemove: "強制削除",
    confirm: "確認",
    reviewingLeftovers: "残留データを確認中",
    install: "インストール先",
    folders: "残留フォルダー",
    registry: "レジストリ",
    startupServicesTasks: "スタートアップ / サービス / タスク",
    none: "なし",
    officialUninstallerFirst: "先に公式アンインストーラーを使用してください",
    unsafeForcePath: "インストール先が不明確なため、公式アンインストーラーのみ使用できます",
    loadingMore: "さらに読み込み中",
    riskHigh: "高リスク",
    riskSecurity: "セキュリティ",
    riskCaution: "注意",
    riskLow: "低リスク",
  },
};

export function AppsPage({ lang }: { lang: Lang }) {
  const text = TEXT[lang] ?? TEXT.en;
  const [apps, setApps] = useState<AppEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [total, setTotal] = useState(0);
  const [query, setQuery] = useState("");
  const [rowPhase, setRowPhase] = useState<Record<string, RowPhase>>({});
  const [rowStatus, setRowStatus] = useState<Record<string, string>>({});
  const [confirmForce, setConfirmForce] = useState<Record<string, boolean>>({});
  const [previewApp, setPreviewApp] = useState<AppEntry | null>(null);
  const [preview, setPreview] = useState<AppResiduePreview | null>(null);
  const [previewLoading, setPreviewLoading] = useState(false);
  const loadMoreRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    getAppListPage("", 0, PAGE_SIZE)
      .then((response) => {
        if (cancelled) return;
        setApps(response.items);
        setTotal(response.total);
        queueMeasure(response.items, cancelled, setApps);
      })
      .catch(() => {
        if (!cancelled) {
          setApps([]);
          setTotal(0);
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setLoading(true);
      getAppListPage(query, 0, PAGE_SIZE)
        .then((response) => {
          setApps(response.items);
          setTotal(response.total);
          queueMeasure(response.items, false, setApps);
        })
        .catch(() => {
          setApps([]);
          setTotal(0);
        })
        .finally(() => setLoading(false));
    }, 180);
    return () => window.clearTimeout(timer);
  }, [query]);

  useEffect(() => {
    if (loading || loadingMore || apps.length >= total) return;
    const node = loadMoreRef.current;
    if (!node) return;
    const observer = new IntersectionObserver((entries) => {
      if (entries[0]?.isIntersecting) loadMore().catch(() => {});
    }, { rootMargin: "220px 0px" });
    observer.observe(node);
    return () => observer.disconnect();
  // loadMore reads the pagination state listed here and is intentionally recreated.
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [apps.length, loading, loadingMore, total, query]);

  useEffect(() => {
    if (!previewApp) {
      setPreview(null);
      return;
    }
    let cancelled = false;
    setPreviewLoading(true);
    getForceRemovePreview(previewApp.name, previewApp.install_path)
      .then((result) => {
        if (!cancelled) setPreview(result);
      })
      .catch(() => {
        if (!cancelled) setPreview(null);
      })
      .finally(() => {
        if (!cancelled) setPreviewLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [previewApp]);

  async function loadMore() {
    if (loadingMore || apps.length >= total) return;
    setLoadingMore(true);
    try {
      const response = await getAppListPage(query, apps.length, PAGE_SIZE);
      setApps((current) => [...current, ...response.items]);
      setTotal(response.total);
      queueMeasure(response.items, false, setApps);
    } finally {
      setLoadingMore(false);
    }
  }

  function startUninstall(app: AppEntry, force: boolean) {
    setRowPhase((current) => ({ ...current, [app.name]: "running" }));
    setRowStatus((current) => ({
      ...current,
      [app.name]: force ? text.forceRemoving : text.uninstalling,
    }));
    setConfirmForce((current) => ({ ...current, [app.name]: false }));

    const onProgress = (event: UninstallProgressEvent) => {
      if (event.phase === "uninstalling") {
        setRowStatus((current) => ({ ...current, [app.name]: text.uninstalling }));
      } else if ([
        "scanning_residue",
        "stopping_services",
        "removing_tasks",
        "removing_registry",
        "removing_install_dir",
        "residue_dir",
        "residue_registry",
        "residue_shortcuts",
        "residue_startup",
        "residue_services",
        "residue_tasks",
      ].includes(event.phase)) {
        setRowStatus((current) => ({ ...current, [app.name]: text.cleaningLeftovers }));
      } else if (event.phase === "cancelled") {
        setRowPhase((current) => ({ ...current, [app.name]: "cancelled" }));
        setRowStatus((current) => ({ ...current, [app.name]: text.cancelled }));
      } else if (event.phase === "error" || event.phase === "blocked") {
        setRowPhase((current) => ({ ...current, [app.name]: "error" }));
        setRowStatus((current) => ({ ...current, [app.name]: event.message || text.failed }));
      } else if (event.phase === "done") {
        setRowPhase((current) => ({ ...current, [app.name]: "done" }));
        setRowStatus((current) => ({ ...current, [app.name]: text.done }));
        setApps((current) => current.filter((item) => item.name !== app.name));
        setTotal((current) => Math.max(current - 1, 0));
        if (previewApp?.name === app.name) setPreviewApp(null);
      }
    };

    if (force) {
      forceRemoveApp({ name: app.name, install_path: app.install_path }, onProgress);
    } else {
      uninstallApp(
        { name: app.name, uninstall_cmd: app.uninstall_cmd, install_path: app.install_path, force: false },
        onProgress,
      );
    }
  }

  return (
    <div className="flex h-full flex-col gap-4 overflow-y-auto">
      <section className="rounded-[22px] border bg-white shadow-[0_12px_30px_rgba(31,79,138,0.06)]" style={{ borderColor: "var(--app-line)" }}>
        <div className="flex flex-col gap-3 border-b px-4 py-4 md:flex-row md:items-center md:justify-between" style={{ borderColor: "var(--app-line)" }}>
          <div className="relative max-w-md flex-1">
            <Search className="pointer-events-none absolute left-4 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--app-muted)]" />
            <Input value={query} onChange={(event) => setQuery(event.target.value)} placeholder={text.searchPlaceholder} className="h-11 rounded-2xl border-[var(--app-line)] bg-[var(--app-panel-soft)] pl-11 text-sm" />
          </div>
          <div className="flex items-center gap-3">
            <div className="rounded-full bg-[var(--app-panel-soft)] px-3 py-1.5 text-xs text-[var(--app-muted)]">{text.installedCount(total)}</div>
            <div className="rounded-full bg-[var(--app-accent-soft)] px-3 py-1.5 text-xs font-medium text-[var(--app-accent-strong)]">{text.shownCount(apps.length)}</div>
          </div>
        </div>

        {loading ? (
          <LoadingBlock text={text.loadingApps} />
        ) : apps.length === 0 ? (
          <EmptyBlock text={text.noMatchingApps} />
        ) : (
          <div className="divide-y" style={{ borderColor: "var(--app-line)" }}>
            {apps.map((app) => {
              const busy = rowPhase[app.name] === "running";
              const open = previewApp?.name === app.name;
              return (
                <div key={app.name} className="px-4 py-4">
                  <div className="flex flex-col gap-3 lg:flex-row lg:items-center">
                    <button onClick={() => setPreviewApp((current) => (current?.name === app.name ? null : app))} className="min-w-0 flex-1 text-left">
                      <div className="flex items-center gap-3">
                        <div className="rounded-2xl bg-[var(--app-accent-soft)] p-2.5 text-[var(--app-accent)]">
                          <Trash2 className="h-4 w-4" />
                        </div>
                        <div className="min-w-0">
                          <div className="truncate text-sm font-semibold text-[var(--app-ink)]">{app.name}</div>
                          <div className="mt-1 flex items-center gap-2 text-xs text-[var(--app-muted)]">
                            <span className="truncate">{rowStatus[app.name] || app.publisher || text.unknownPublisher}</span>
                            <RiskBadge risk={app.residue_risk} text={text} />
                          </div>
                        </div>
                      </div>
                    </button>

                    <div className="w-full text-left text-sm font-semibold text-[var(--app-ink)] lg:w-24 lg:text-right">
                      {app.size > 0 ? fmtBytes(app.size) : "--"}
                    </div>

                    <div className="flex items-center gap-2">
                      <Button type="button" onClick={() => startUninstall(app, false)} disabled={busy} className="h-10 rounded-xl bg-[var(--app-accent)] px-4 hover:bg-[var(--app-accent-strong)]">
                        {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : text.uninstall}
                      </Button>
                      <Button
                        type="button"
                        variant="outline"
                        disabled={busy || app.force_remove_allowed === false}
                        title={app.force_remove_allowed === false ? text.unsafeForcePath : undefined}
                        onClick={() => {
                          if (confirmForce[app.name]) startUninstall(app, true);
                          else setConfirmForce((current) => ({ ...current, [app.name]: true }));
                        }}
                        className={cn("h-10 rounded-xl px-4", confirmForce[app.name] ? "border-[#ffd7d7] bg-[#fff5f5] text-[#d14343]" : "border-[var(--app-line)] bg-white text-[var(--app-muted)]")}
                      >
                        {app.force_remove_allowed === false ? text.officialUninstallerFirst : confirmForce[app.name] ? text.confirm : text.forceRemove}
                      </Button>
                    </div>
                  </div>

                  {open ? (
                    <div className="mt-4 rounded-[18px] border bg-[var(--app-panel-soft)] p-4" style={{ borderColor: "var(--app-line)" }}>
                      {previewLoading ? (
                        <div className="flex items-center gap-3 text-sm text-[var(--app-muted)]">
                          <Loader2 className="h-4 w-4 animate-spin text-[var(--app-accent)]" />
                          {text.reviewingLeftovers}
                        </div>
                      ) : (
                        <div className="grid gap-4 xl:grid-cols-2">
                          <PreviewSection title={text.install} items={preview?.install_path ? [preview.install_path] : []} emptyText={text.none} />
                          <PreviewSection title={text.folders} items={(preview?.dirs ?? []).map((item) => `${item.path} (${fmtBytes(item.size)})`)} emptyText={text.none} />
                          <PreviewSection title={text.registry} items={(preview?.registry_keys ?? []).map((item) => item.path)} emptyText={text.none} />
                          <PreviewSection title={text.startupServicesTasks} items={[...(preview?.startup_entries ?? []).map((item) => `${item.name}: ${item.value}`), ...(preview?.services ?? []), ...(preview?.tasks ?? [])]} emptyText={text.none} />
                        </div>
                      )}

                      {(app.residue_risk === "high" || app.residue_risk === "antivirus") && !previewLoading ? (
                        <div className="mt-4 flex items-center gap-2 text-xs text-[#9d6513]">
                          {app.residue_risk === "antivirus" ? <ShieldAlert className="h-4 w-4 shrink-0" /> : <AlertTriangle className="h-4 w-4 shrink-0" />}
                          <span>{text.officialUninstallerFirst}</span>
                        </div>
                      ) : null}
                    </div>
                  ) : null}
                </div>
              );
            })}
            {loadingMore ? <div className="px-4 py-4 text-center text-xs text-[var(--app-muted)]">{text.loadingMore}</div> : null}
            {apps.length < total ? <div ref={loadMoreRef} className="h-1" /> : null}
          </div>
        )}
      </section>
    </div>
  );
}

function queueMeasure(items: AppEntry[], cancelled: boolean, setApps: React.Dispatch<React.SetStateAction<AppEntry[]>>) {
  const needMeasure = items.filter((item) => item.size_source !== "measured" && item.install_path).map((item) => ({ name: item.name, install_path: item.install_path }));
  if (needMeasure.length === 0) return;
  batchMeasureSizes(needMeasure, (event) => {
    if (cancelled || event.done || event.size <= 0) return;
    setApps((current) => {
      const updated = current.map((item) => item.name === event.name ? { ...item, size: event.size, size_source: event.size_source as AppEntry["size_source"] } : item);
      return [...updated].sort((a, b) => (b.size ?? 0) - (a.size ?? 0));
    });
  });
}

function RiskBadge({ risk, text }: { risk: string; text: PageText }) {
  const tone = risk === "high"
    ? { text: text.riskHigh, bg: "#fff1f1", color: "#cc3b3b" }
    : risk === "antivirus"
      ? { text: text.riskSecurity, bg: "#fff4e8", color: "#b66b10" }
      : risk === "medium"
        ? { text: text.riskCaution, bg: "#fff7ea", color: "#a46807" }
        : { text: text.riskLow, bg: "#edf9f1", color: "#177a43" };

  return <span className="rounded-full px-2 py-0.5 text-[10px] font-medium" style={{ background: tone.bg, color: tone.color }}>{tone.text}</span>;
}

function PreviewSection({ title, items, emptyText }: { title: string; items: string[]; emptyText: string }) {
  return <div className="rounded-[16px] border bg-white" style={{ borderColor: "var(--app-line)" }}><div className="border-b px-4 py-3 text-sm font-medium text-[var(--app-ink)]" style={{ borderColor: "var(--app-line)", background: "var(--app-panel-soft)" }}>{title}</div>{items.length === 0 ? <div className="px-4 py-4 text-sm text-[var(--app-muted)]">{emptyText}</div> : <div className="max-h-[220px] divide-y overflow-y-auto" style={{ borderColor: "var(--app-line)" }}>{items.map((item) => <div key={item} className="break-all px-4 py-3 text-sm text-[var(--app-ink)]">{item}</div>)}</div>}</div>;
}

function LoadingBlock({ text }: { text: string }) {
  return <div className="flex min-h-[220px] items-center justify-center text-sm text-[var(--app-muted)]"><div className="flex items-center gap-3"><Loader2 className="h-5 w-5 animate-spin text-[var(--app-accent)]" />{text}</div></div>;
}

function EmptyBlock({ text }: { text: string }) {
  return <div className="flex min-h-[220px] items-center justify-center px-4 text-center text-sm text-[var(--app-muted)]">{text}</div>;
}
