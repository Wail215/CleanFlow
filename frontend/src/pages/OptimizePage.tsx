import { useEffect, useMemo, useState } from "react";
import { Loader2, RefreshCw, ToggleLeft, ToggleRight } from "lucide-react";

import { getRuntimeInfo } from "@/api";
import type { RuntimeInfo } from "@/api";
import type { Lang } from "@/i18n";
import { cn } from "@/lib/utils";

type Phase = "idle" | "running" | "done";

type StartupItem = {
  name: string;
  command: string;
  type: "registry" | "shortcut";
  scope: string;
  location: string;
  enabled: boolean;
  hive?: "HKCU" | "HKLM";
};

type Task = {
  id: string;
  label: { zh: string; en: string; ja: string };
  risk: "low" | "medium";
  requires?: Array<keyof RuntimeInfo>;
  run: () => Promise<string>;
};

declare global {
  interface Window {
    pywebview?: { api: Record<string, (...args: unknown[]) => Promise<unknown> | unknown> };
    [key: string]: unknown;
  }
}

function callPy(method: string, ...args: unknown[]) {
  return window.pywebview?.api[method]?.(...args) as Promise<{ ok?: boolean }> | undefined;
}

const TASKS: Task[] = [
  { id: "flush_dns", risk: "low", label: { zh: "刷新 DNS", en: "Refresh DNS", ja: "DNS を更新" }, run: async () => { const result = await callPy("run_command", "ipconfig /flushdns"); return result?.ok ? "Done" : "Failed"; } },
  { id: "rebuild_icon", risk: "low", label: { zh: "刷新图标缓存", en: "Refresh icon cache", ja: "アイコンキャッシュを更新" }, run: async () => { await callPy("run_command", "ie4uinit.exe -show"); return "Done"; } },
  { id: "clear_clipboard", risk: "low", label: { zh: "清空剪贴板", en: "Clear clipboard", ja: "クリップボードを消去" }, run: async () => { await callPy("run_command", "cmd /c echo off | clip"); return "Done"; } },
  { id: "trim_ssd", risk: "low", label: { zh: "执行 TRIM", en: "Run TRIM", ja: "TRIM を実行" }, run: async () => { const result = await callPy("run_command", "defrag C: /U /V /retrim"); return result?.ok ? "Done" : "Need admin"; } },
  { id: "balanced_power", risk: "low", label: { zh: "平衡电源", en: "Balanced power", ja: "バランス電源" }, run: async () => { const result = await callPy("run_command", "powercfg /setactive 381b4222-f694-41f0-9685-ff5bb260df2e"); return result?.ok ? "Done" : "Need admin"; } },
];

export function OptimizePage({ lang }: { lang: Lang }) {
  const text = lang === "zh"
    ? {
        admin: "管理员权限",
        limited: "受限权限",
        selected: (n: number) => `已选 ${n}`,
        unavailable: "当前系统不支持这个命令",
        caution: "注意",
        safe: "建议",
        adminWarn: "部分优化动作需要管理员权限。",
        startup: "启动项",
        rescan: "重新扫描",
        scanning: "扫描中",
        scan: "扫描",
        noData: "暂无数据",
        runSelected: "执行所选",
        running: "处理中",
        done: "完成",
      }
    : lang === "ja"
      ? {
          admin: "管理者権限",
          limited: "制限あり",
          selected: (n: number) => `${n} 件選択中`,
          unavailable: "現在のシステムではこのコマンドを使えません",
          caution: "注意",
          safe: "推奨",
          adminWarn: "一部の最適化処理には管理者権限が必要です。",
          startup: "スタートアップ",
          rescan: "再スキャン",
          scanning: "スキャン中",
          scan: "スキャン",
          noData: "データがありません",
          runSelected: "選択した項目を実行",
          running: "処理中",
          done: "完了",
        }
      : {
          admin: "Admin",
          limited: "Limited",
          selected: (n: number) => `${n} selected`,
          unavailable: "This command is not available on the current system",
          caution: "Caution",
          safe: "Safe",
          adminWarn: "Some optimize actions require administrator rights.",
          startup: "Startup",
          rescan: "Rescan",
          scanning: "Scanning",
          scan: "Scan",
          noData: "No data",
          runSelected: "Run Selected",
          running: "Running",
          done: "Done",
        };

  const [phase, setPhase] = useState<Phase>("idle");
  const [runtime, setRuntime] = useState<RuntimeInfo | null>(null);
  const [isAdmin, setIsAdmin] = useState(false);
  const [results, setResults] = useState<Record<string, { ok: boolean; msg: string }>>({});
  const [current, setCurrent] = useState("");
  const [checked, setChecked] = useState<Record<string, boolean>>(Object.fromEntries(TASKS.map((task) => [task.id, task.risk === "low"])));
  const [startupItems, setStartupItems] = useState<StartupItem[]>([]);
  const [startupPhase, setStartupPhase] = useState<"idle" | "scanning" | "ready">("idle");
  const [startupBusy, setStartupBusy] = useState<string | null>(null);

  useEffect(() => {
    getRuntimeInfo().then((info) => {
      setRuntime(info);
      setIsAdmin(info.is_admin);
    }).catch(() => {});
  }, []);

  function scanStartup() {
    setStartupPhase("scanning");
    Promise.resolve(callPy("scan_startup_items"))
      .then((result) => {
        if (!result) {
          setStartupPhase("idle");
          return;
        }
        const items = result as StartupItem[];
        setStartupItems(Array.isArray(items) ? items : []);
        setStartupPhase("ready");
      })
      .catch(() => setStartupPhase("idle"));
  }

  async function toggleStartup(item: StartupItem) {
    setStartupBusy(item.name);
    try {
      await Promise.resolve(callPy(item.enabled ? "disable_startup_item" : "enable_startup_item", item));
      setStartupItems((currentItems) =>
        currentItems.map((entry) => entry.name === item.name ? { ...entry, enabled: !entry.enabled } : entry),
      );
    } catch { /* keep the current startup state when the OS rejects the change */ }
    setStartupBusy(null);
  }

  const isTaskAvailable = (task: Task) => (task.requires ?? []).every((key) => Boolean(runtime?.[key]));
  const selectedTasks = useMemo(
    () => TASKS.filter((task) => checked[task.id] && (task.requires ?? []).every((key) => Boolean(runtime?.[key]))),
    [checked, runtime],
  );

  async function runAll() {
    setPhase("running");
    setResults({});
    for (const task of selectedTasks) {
      setCurrent(task.id);
      try {
        const msg = await task.run();
        setResults((currentResults) => ({ ...currentResults, [task.id]: { ok: true, msg } }));
      } catch (error) {
        setResults((currentResults) => ({ ...currentResults, [task.id]: { ok: false, msg: String(error) } }));
      }
    }
    setCurrent("");
    setPhase("done");
  }

  return (
    <div className="flex min-h-full flex-col gap-4 overflow-y-auto pr-1">
      <section className="overflow-hidden rounded-[22px] border bg-white shadow-[0_12px_30px_rgba(31,79,138,0.06)]" style={{ borderColor: "var(--app-line)" }}>
        <div className="flex items-center justify-between border-b px-4 py-4" style={{ borderColor: "var(--app-line)" }}>
          <div className="rounded-full bg-[var(--app-panel-soft)] px-3 py-1.5 text-xs text-[var(--app-muted)]">
            {isAdmin ? text.admin : text.limited}
          </div>
          <div className="rounded-full bg-[var(--app-accent-soft)] px-3 py-1.5 text-xs font-medium text-[var(--app-accent-strong)]">
            {text.selected(selectedTasks.length)}
          </div>
        </div>

        <div className="divide-y" style={{ borderColor: "var(--app-line)" }}>
          {TASKS.map((task) => {
            const result = results[task.id];
            const isChecked = !!checked[task.id];
            const isRunning = phase === "running" && current === task.id;
            const label = task.label[lang] ?? task.label.en;
            return (
              <button
                key={task.id}
                onClick={() => phase === "idle" && isTaskAvailable(task) && setChecked((currentChecked) => ({ ...currentChecked, [task.id]: !currentChecked[task.id] }))}
                disabled={!isTaskAvailable(task)}
                className="grid w-full grid-cols-[32px_minmax(0,1fr)_82px] items-center px-4 py-4 text-left transition hover:bg-[var(--app-panel-soft)] disabled:cursor-not-allowed disabled:opacity-50"
              >
                <div className="flex h-5 w-5 items-center justify-center rounded-full border" style={{ borderColor: isChecked ? "var(--app-accent)" : "rgba(20,32,51,0.18)", background: isChecked ? "var(--app-accent)" : "white" }}>
                  {isRunning ? <Loader2 className="h-3 w-3 animate-spin text-white" /> : isChecked ? <CheckMark /> : null}
                </div>
                <div className="min-w-0 pr-4">
                  <div className="text-sm font-medium text-[var(--app-ink)]">{label}</div>
                  {!isTaskAvailable(task) ? <div className="mt-1 text-xs text-[var(--app-muted)]">{text.unavailable}</div> : null}
                </div>
                <div className="text-right">
                  {phase === "done" && result ? (
                    <div className={cn("text-xs font-medium", result.ok ? "text-[var(--app-accent-strong)]" : "text-[#d14343]")}>{result.msg}</div>
                  ) : (
                    <span className={cn("rounded-full px-2 py-0.5 text-[10px] font-medium", task.risk === "medium" ? "bg-[#fff1e6] text-[#c66b0f]" : "bg-[#edf9f1] text-[#177a43]")}>
                      {task.risk === "medium" ? text.caution : text.safe}
                    </span>
                  )}
                </div>
              </button>
            );
          })}
        </div>

        {!isAdmin ? <div className="border-t px-4 py-3 text-xs text-[var(--app-muted)]" style={{ borderColor: "var(--app-line)", background: "var(--app-panel-soft)" }}>{text.adminWarn}</div> : null}

        <div className="border-t px-4 py-4" style={{ borderColor: "var(--app-line)", background: "var(--app-panel-soft)" }}>
          <div className="mb-3 flex items-center justify-between">
            <div className="text-sm font-medium text-[var(--app-ink)]">{text.startup}</div>
            <button onClick={scanStartup} className="inline-flex items-center gap-2 rounded-full bg-white px-3 py-1.5 text-xs font-medium text-[var(--app-accent-strong)] shadow-[inset_0_0_0_1px_rgba(20,32,51,0.08)]">
              <RefreshCw className={cn("h-3.5 w-3.5", startupPhase === "scanning" && "animate-spin")} />
              {startupPhase === "ready" ? text.rescan : startupPhase === "scanning" ? text.scanning : text.scan}
            </button>
          </div>

          {startupPhase === "ready" && startupItems.length > 0 ? (
            <div className="space-y-2">
              {startupItems.map((item) => (
                <div key={`${item.name}-${item.location}`} className="rounded-[16px] border bg-white px-4 py-3" style={{ borderColor: "rgba(20,32,51,0.08)" }}>
                  <div className="flex items-center gap-3">
                    <div className="min-w-0 flex-1">
                      <div className="truncate text-sm font-medium text-[var(--app-ink)]">{item.name}</div>
                      <div className="mt-1 truncate text-xs text-[var(--app-muted)]">{item.location}</div>
                    </div>
                    <button onClick={() => toggleStartup(item)} disabled={startupBusy === item.name}>
                      {startupBusy === item.name ? <Loader2 className="h-5 w-5 animate-spin text-[var(--app-accent)]" /> : item.enabled ? <ToggleRight className="h-6 w-6 text-[var(--app-accent)]" /> : <ToggleLeft className="h-6 w-6 text-[#b8c5d8]" />}
                    </button>
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <div className="rounded-[16px] border bg-white px-4 py-4 text-sm text-[var(--app-muted)]" style={{ borderColor: "rgba(20,32,51,0.08)" }}>
              {startupPhase === "scanning" ? `${text.scanning}...` : text.noData}
            </div>
          )}
        </div>

        <div className="flex items-center justify-end border-t px-4 py-4" style={{ borderColor: "var(--app-line)" }}>
          {phase === "idle" ? (
            <PrimaryButton onClick={runAll} disabled={selectedTasks.length === 0}>{text.runSelected}</PrimaryButton>
          ) : phase === "running" ? (
            <div className="flex items-center gap-2 text-sm text-[var(--app-muted)]"><Loader2 className="h-4 w-4 animate-spin" />{text.running}</div>
          ) : (
            <PrimaryButton secondary onClick={() => { setPhase("idle"); setResults({}); setCurrent(""); }}>{text.done}</PrimaryButton>
          )}
        </div>
      </section>
    </div>
  );
}

function PrimaryButton({ children, onClick, disabled, secondary = false }: { children: React.ReactNode; onClick: () => void; disabled?: boolean; secondary?: boolean }) {
  return <button onClick={onClick} disabled={disabled} className="rounded-full px-6 py-2.5 text-sm font-medium transition-opacity hover:opacity-90 disabled:opacity-40" style={{ background: secondary ? "#eef5ff" : "linear-gradient(90deg, #2496ed 0%, #1d63ed 100%)", color: secondary ? "var(--app-ink)" : "white" }}>{children}</button>;
}

function CheckMark() {
  return <svg width="10" height="8" viewBox="0 0 10 8" fill="none"><path d="M1 4L3.5 6.5L9 1" stroke="white" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" /></svg>;
}
