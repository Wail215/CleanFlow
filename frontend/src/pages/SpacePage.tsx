import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ArrowLeft, ChevronRight, Copy, FolderOpen, HardDrive, Home, Loader2 } from "lucide-react";

import {
  fmtBytes,
  getAllDrives,
  getSubfolders,
  openFolder,
  subscribeSubfolderSizeUpdates,
  type DiskInfo,
  type FolderEntry,
  type SubfolderSizeUpdateEvent,
} from "@/api";
import type { Lang } from "@/i18n";
import { cn } from "@/lib/utils";

type Crumb = { label: string; path: string };
type ContextMenuState = { x: number; y: number; folder: FolderEntry } | null;
type CachedFolderState = {
  folders: FolderEntry[];
  refinedPaths: Record<string, boolean>;
  refining: boolean;
};

const subfoldersCache: Record<string, CachedFolderState> = {};
const scrollCache: Record<string, number> = {};
const pendingPrefetch = new Set<string>();

export function SpacePage({ lang }: { lang: Lang }) {
  const [crumbs, setCrumbs] = useState<Crumb[]>([]);
  const [folders, setFolders] = useState<FolderEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [refinedPaths, setRefinedPaths] = useState<Record<string, boolean>>({});
  const [drives, setDrives] = useState<DiskInfo[]>([]);
  const [activeDrive, setActiveDrive] = useState("C:\\");
  const [selectedPath, setSelectedPath] = useState("");
  const [contextMenu, setContextMenu] = useState<ContextMenuState>(null);
  const listRef = useRef<HTMLDivElement | null>(null);

  const currentPath = crumbs.length ? crumbs[crumbs.length - 1].path : activeDrive;
  const totalFolderBytes = useMemo(() => folders.reduce((sum, folder) => sum + folder.size, 0), [folders]);
  const selectedIndex = useMemo(() => folders.findIndex((folder) => folder.path === selectedPath), [folders, selectedPath]);

  const text = lang === "zh"
    ? {
        scanHint: "计算中",
        empty: "没有子目录",
        root: "系统盘",
        open: "打开位置",
        enter: "进入",
        copyPath: "复制路径",
        direct: "直接",
        recursive: "递归",
        restricted: "受限",
        folder: "目录",
        ratio: "占比",
        size: "大小",
      }
    : lang === "ja"
      ? {
          scanHint: "計算中",
          empty: "サブフォルダがありません",
          root: "システムドライブ",
          open: "場所を開く",
          enter: "入る",
          copyPath: "パスをコピー",
          direct: "直接",
          recursive: "再帰",
          restricted: "制限あり",
          folder: "フォルダ",
          ratio: "比率",
          size: "サイズ",
        }
      : {
          scanHint: "Refining",
          empty: "No subfolders",
          root: "System drive",
          open: "Open location",
          enter: "Enter",
          copyPath: "Copy path",
          direct: "Direct",
          recursive: "Recursive",
          restricted: "Restricted",
          folder: "Folder",
          ratio: "Ratio",
          size: "Size",
        };

  const saveScroll = useCallback((path: string) => {
    if (!listRef.current) return;
    scrollCache[path] = listRef.current.scrollTop;
  }, []);

  const restoreScroll = useCallback((path: string) => {
    const top = scrollCache[path] ?? 0;
    window.requestAnimationFrame(() => {
      if (listRef.current) listRef.current.scrollTop = top;
    });
  }, []);

  const writeCache = useCallback((path: string, nextFolders: FolderEntry[], nextRefinedPaths: Record<string, boolean>, nextRefining: boolean) => {
    subfoldersCache[path] = {
      folders: nextFolders,
      refinedPaths: nextRefinedPaths,
      refining: nextRefining,
    };
  }, []);

  const prefetchPath = useCallback(async (path: string) => {
    if (subfoldersCache[path] || pendingPrefetch.has(path)) return;
    pendingPrefetch.add(path);
    try {
      const data = await getSubfolders(path);
      writeCache(path, data, {}, data.length > 0);
    } catch {
      // ignore prefetch errors
    } finally {
      pendingPrefetch.delete(path);
    }
  }, [writeCache]);

  useEffect(() => {
    getAllDrives().then(setDrives).catch(() => {});
  }, []);

  const loadPath = useCallback(async (path: string, nextCrumbs: Crumb[], invalidate = false) => {
    setRefinedPaths({});

    const cached = !invalidate ? subfoldersCache[path] : undefined;
    if (cached) {
      setFolders(cached.folders);
      setRefinedPaths(cached.refinedPaths);
      setCrumbs(nextCrumbs);
      setSelectedPath("");
      setLoading(false);
      restoreScroll(path);
      return;
    }

    setLoading(true);
    try {
      const data = await getSubfolders(path);
      writeCache(path, data, {}, data.length > 0);
      setFolders(data);
      setRefinedPaths({});
      setCrumbs(nextCrumbs);
      setSelectedPath("");
      restoreScroll(path);
    } catch {
      writeCache(path, [], {}, false);
      setFolders([]);
      setRefinedPaths({});
      setSelectedPath("");
    } finally {
      setLoading(false);
    }
  }, [restoreScroll, writeCache]);

  useEffect(() => {
    loadPath(activeDrive, []);
  }, [activeDrive, loadPath]);

  useEffect(() => {
    if (loading || folders.length === 0) return;
    const unsub = subscribeSubfolderSizeUpdates(currentPath, (event: SubfolderSizeUpdateEvent) => {
      if (event.done) {
        const cached = subfoldersCache[currentPath];
        if (cached) writeCache(currentPath, cached.folders, cached.refinedPaths, false);
        return;
      }
      if (!event.path || typeof event.size !== "number") return;
      setFolders((current) => {
        const nextFolders = current
          .map((folder) => folder.path === event.path ? { ...folder, size: event.size!, size_source: event.size_source ?? "recursive" } : folder)
          .sort((a, b) => b.size - a.size);
        const nextRefinedPaths = { ...(subfoldersCache[currentPath]?.refinedPaths ?? {}), [event.path!]: true };
        writeCache(currentPath, nextFolders, nextRefinedPaths, true);
        return nextFolders;
      });
      setRefinedPaths((current) => ({ ...current, [event.path!]: true }));
    });
    return unsub;
  }, [currentPath, folders.length, loading, writeCache]);

  useEffect(() => {
    if (!contextMenu) return;
    const close = () => setContextMenu(null);
    window.addEventListener("mousedown", close);
    return () => window.removeEventListener("mousedown", close);
  }, [contextMenu]);

  useEffect(() => {
    if (loading || folders.length === 0) return;
    folders.slice(0, 6).forEach((folder) => {
      if (!subfoldersCache[folder.path]) void prefetchPath(folder.path);
    });
  }, [folders, loading, prefetchPath]);

  useEffect(() => {
    if (selectedPath && folders.some((folder) => folder.path === selectedPath)) return;
    setSelectedPath(folders[0]?.path ?? "");
  }, [folders, selectedPath]);

  const enterFolder = useCallback((folder: FolderEntry) => {
    saveScroll(currentPath);
    const nextCrumbs = [...crumbs, { label: folder.label, path: folder.path }];
    const cached = subfoldersCache[folder.path];
    if (cached) {
      setFolders(cached.folders);
      setRefinedPaths(cached.refinedPaths);
      setCrumbs(nextCrumbs);
      setSelectedPath("");
      setLoading(false);
      restoreScroll(folder.path);
      return;
    }
    loadPath(folder.path, nextCrumbs);
  }, [crumbs, currentPath, loadPath, restoreScroll, saveScroll]);

  const goRoot = useCallback(() => {
    saveScroll(currentPath);
    loadPath(activeDrive, []);
  }, [activeDrive, currentPath, loadPath, saveScroll]);

  const goBack = useCallback(() => {
    if (!crumbs.length) return;
    saveScroll(currentPath);
    const next = crumbs.slice(0, -1);
    loadPath(next.length ? next[next.length - 1].path : activeDrive, next);
  }, [activeDrive, crumbs, currentPath, loadPath, saveScroll]);

  useEffect(() => {
    function onKeyDown(event: KeyboardEvent) {
      if (!folders.length) return;
      const target = event.target as HTMLElement | null;
      const tag = target?.tagName;
      if (tag === "INPUT" || tag === "TEXTAREA" || target?.isContentEditable) return;

      if (event.key === "ArrowDown") {
        event.preventDefault();
        const nextIndex = selectedIndex < 0 ? 0 : Math.min(selectedIndex + 1, folders.length - 1);
        setSelectedPath(folders[nextIndex]?.path ?? "");
      } else if (event.key === "ArrowUp") {
        event.preventDefault();
        const nextIndex = selectedIndex < 0 ? 0 : Math.max(selectedIndex - 1, 0);
        setSelectedPath(folders[nextIndex]?.path ?? "");
      } else if (event.key === "Enter") {
        if (selectedIndex < 0) return;
        event.preventDefault();
        enterFolder(folders[selectedIndex]);
      }
    }

    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [enterFolder, folders, selectedIndex]);

  function sizeLabel(source?: FolderEntry["size_source"], refined?: boolean) {
    if (source === "restricted") return text.restricted;
    if (refined || source === "recursive") return text.recursive;
    return text.direct;
  }

  async function copyPath(path: string) {
    try {
      await navigator.clipboard.writeText(path);
    } catch {
      // ignore clipboard failures
    }
  }

  return (
    <div className="flex h-full flex-col gap-4">
      <section className="rounded-[22px] border bg-white p-4 shadow-[0_12px_30px_rgba(31,79,138,0.06)]" style={{ borderColor: "var(--app-line)" }}>
        <div className="flex flex-wrap gap-2">
          {drives.map((drive) => {
            const key = drive.drive.endsWith("\\") ? drive.drive : `${drive.drive}\\`;
            const active = activeDrive === key;
            return (
              <button
                key={drive.drive}
                onClick={() => setActiveDrive(key)}
                className={cn("min-w-[180px] rounded-[18px] border px-4 py-4 text-left transition", active ? "bg-[var(--app-accent-soft)]" : "bg-white hover:bg-[var(--app-panel-soft)]")}
                style={{ borderColor: active ? "rgba(36,150,237,0.24)" : "var(--app-line)" }}
              >
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2 text-sm font-semibold text-[var(--app-ink)]">
                    <HardDrive className="h-4 w-4 text-[var(--app-accent)]" />
                    {drive.label ?? drive.drive}
                  </div>
                  <div className="text-sm font-medium text-[var(--app-accent-strong)]">{drive.percent}%</div>
                </div>
                <div className="mt-3 h-1.5 overflow-hidden rounded-full bg-[var(--app-panel-soft)]">
                  <div className="h-full rounded-full bg-[var(--app-accent)]" style={{ width: `${Math.min(drive.percent, 100)}%` }} />
                </div>
                <div className="mt-3 text-xs text-[var(--app-muted)]">{fmtBytes(drive.used)} / {fmtBytes(drive.total)}</div>
              </button>
            );
          })}
        </div>
      </section>

      <section className="flex min-h-0 flex-1 flex-col overflow-hidden rounded-[22px] border bg-white shadow-[0_12px_30px_rgba(31,79,138,0.06)]" style={{ borderColor: "var(--app-line)" }}>
        <div className="border-b px-4 py-3" style={{ borderColor: "var(--app-line)" }}>
          <div className="flex items-center gap-2 overflow-x-auto text-xs text-[var(--app-muted)]">
            <button onClick={goRoot} className="rounded-full px-3 py-1.5" style={{ background: "var(--app-panel-soft)" }}>{text.root}</button>
            {crumbs.length ? <button onClick={goBack} className="rounded-full border p-1.5" style={{ borderColor: "var(--app-line)" }}><ArrowLeft className="h-3.5 w-3.5" /></button> : null}
            {crumbs.map((crumb) => (
              <div key={crumb.path} className="inline-flex items-center gap-2">
                <ChevronRight className="h-3.5 w-3.5" />
                <div className="max-w-[180px] truncate rounded-full px-3 py-1.5" style={{ background: "var(--app-panel-soft)" }}>{crumb.label}</div>
              </div>
            ))}
          </div>
        </div>

        <div ref={listRef} className="min-h-0 flex-1 overflow-y-auto p-3">
          {loading ? (
            <div className="flex h-full min-h-[260px] items-center justify-center rounded-[18px]" style={{ background: "var(--app-panel-soft)" }}>
              <Loader2 className="h-6 w-6 animate-spin text-[var(--app-accent)]" />
            </div>
          ) : folders.length === 0 ? (
            <div className="flex h-full min-h-[260px] items-center justify-center rounded-[18px] px-4 text-sm text-[var(--app-muted)]" style={{ background: "var(--app-panel-soft)" }}>{text.empty}</div>
          ) : (
            <div className="overflow-hidden rounded-[18px] border" style={{ borderColor: "var(--app-line)" }}>
              <div className="grid grid-cols-[minmax(0,1fr)_90px_130px] px-4 py-3 text-xs font-medium text-[var(--app-muted)]" style={{ background: "var(--app-panel-soft)" }}>
                <div>{text.folder}</div>
                <div>{text.ratio}</div>
                <div className="text-right">{text.size}</div>
              </div>
              <div className="divide-y" style={{ borderColor: "var(--app-line)" }}>
                {folders.map((folder) => {
                  const ratio = totalFolderBytes > 0 ? Math.round((folder.size / totalFolderBytes) * 100) : 0;
                  const refined = !!refinedPaths[folder.path];
                  const isPending = !refined && folder.size_source !== "recursive" && folder.size_source !== "restricted";
                  return (
                    <button
                      key={folder.path}
                      onClick={() => setSelectedPath(folder.path)}
                      onDoubleClick={() => enterFolder(folder)}
                      onMouseEnter={() => void prefetchPath(folder.path)}
                      onContextMenu={(event) => {
                        event.preventDefault();
                        const x = event.clientX + 180 > window.innerWidth ? event.clientX - 180 : event.clientX;
                        setSelectedPath(folder.path);
                        setContextMenu({ x, y: event.clientY, folder });
                      }}
                      className={cn(
                        "grid w-full grid-cols-[minmax(0,1fr)_90px_130px] items-center px-4 py-3 text-left transition",
                        selectedPath === folder.path ? "bg-[var(--app-accent-soft)]" : "hover:bg-[var(--app-panel-soft)]",
                      )}
                    >
                      <div className="min-w-0">
                        <div className="flex items-center gap-2">
                          <FolderOpen className="h-4 w-4 shrink-0 text-[var(--app-muted)]" />
                          <div className="truncate text-sm font-medium text-[var(--app-ink)]">{folder.label}</div>
                        </div>
                        <div className="mt-1 flex items-center gap-2 text-xs text-[var(--app-muted)]">
                          <span>{sizeLabel(folder.size_source, refined)}</span>
                          {isPending ? <span className="inline-flex items-center gap-1 rounded-full px-2 py-0.5" style={{ background: "var(--app-accent-soft)", color: "var(--app-accent-strong)" }}><Loader2 className="h-3 w-3 animate-spin" />{text.scanHint}</span> : null}
                        </div>
                      </div>
                      <div className="text-xs text-[var(--app-muted)]">{ratio}%</div>
                      <div className="text-right text-sm font-semibold text-[var(--app-ink)]">{fmtBytes(folder.size)}</div>
                    </button>
                  );
                })}
              </div>
            </div>
          )}
        </div>
      </section>

      {contextMenu ? (
        <div className="fixed z-50 min-w-[170px] rounded-[16px] border bg-white py-1 shadow-[0_10px_30px_rgba(31,79,138,0.12)]" style={{ left: contextMenu.x, top: contextMenu.y, borderColor: "var(--app-line)" }} onMouseDown={(event) => event.stopPropagation()}>
          <button onClick={() => { openFolder(contextMenu.folder.path); setContextMenu(null); }} className="flex w-full items-center gap-2 px-4 py-2 text-sm text-[var(--app-ink)] hover:bg-[var(--app-panel-soft)]"><Home className="h-4 w-4" />{text.open}</button>
          <button onClick={() => { enterFolder(contextMenu.folder); setContextMenu(null); }} className="flex w-full items-center gap-2 px-4 py-2 text-sm text-[var(--app-ink)] hover:bg-[var(--app-panel-soft)]"><ChevronRight className="h-4 w-4" />{text.enter}</button>
          <button onClick={() => { void copyPath(contextMenu.folder.path); setContextMenu(null); }} className="flex w-full items-center gap-2 px-4 py-2 text-sm text-[var(--app-ink)] hover:bg-[var(--app-panel-soft)]"><Copy className="h-4 w-4" />{text.copyPath}</button>
        </div>
      ) : null}
    </div>
  );
}

