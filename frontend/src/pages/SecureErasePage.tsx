import { useMemo, useState } from "react";
import { Upload } from "lucide-react";

import { fmtBytes, secureDelete } from "@/api";
import type { Lang } from "@/i18n";

declare global {
  interface Window {
    pywebview?: { api: Record<string, (...args: unknown[]) => Promise<unknown> | unknown> };
  }
}

async function browseSecureTarget(mode: "file" | "folder"): Promise<string> {
  const api = window.pywebview?.api;
  if (!api || typeof api.browse_secure_target !== "function") return "";
  const result = await Promise.resolve(api.browse_secure_target(mode)) as { path?: string; error?: string } | undefined;
  if (result?.error) throw new Error(result.error);
  return String(result?.path || "");
}

function n(value: number | string | null | undefined): number {
  if (typeof value === "number") return Number.isFinite(value) ? value : 0;
  if (typeof value === "string") {
    const parsed = Number(value.replace(/,/g, "").trim());
    return Number.isFinite(parsed) ? parsed : 0;
  }
  return 0;
}

export function SecureErasePage({ lang }: { lang: Lang }) {
  const text = useMemo(() => ({
    zh: {
      title: "文件粉碎机",
      dropTitle: "拖入文件或文件夹",
      confirm: "确定",
      running: "正在粉碎",
      done: "粉碎完成",
      processed: "已处理",
      invalidPath: "请先选择或拖入有效路径。",
      openFailed: "无法打开选择器。",
    },
    en: {
      title: "File Shredder",
      dropTitle: "Drop File or Folder Here",
      pathLabel: "Selected Path",
      emptyPath: "Not Selected",
      confirm: "Confirm",
      running: "Shredding",
      done: "Shred Complete",
      processed: "Processed",
      invalidPath: "Choose or drop a valid target path first.",
      openFailed: "Unable to open the picker.",
    },
    ja: {
      title: "ファイル粉砕機",
      dropTitle: "ファイルまたはフォルダをドロップ",
      confirm: "確定",
      running: "粉砕中",
      done: "粉砕完了",
      processed: "処理済み",
      invalidPath: "有効な対象パスを選択またはドロップしてください。",
      openFailed: "選択画面を開けません。",
    },
  })[lang], [lang]);

  const [targetPath, setTargetPath] = useState("");
  const [phase, setPhase] = useState<"idle" | "running" | "done" | "error">("idle");
  const [message, setMessage] = useState("");
  const [bytes, setBytes] = useState(0);
  const [dragOver, setDragOver] = useState(false);

  async function openPicker() {
    try {
      const picked = await browseSecureTarget("file");
      if (picked) {
        setTargetPath(picked);
        setPhase("idle");
        setMessage("");
      }
    } catch {
      setPhase("error");
      setMessage(text.openFailed);
    }
  }

  function onDrop(event: React.DragEvent<HTMLButtonElement>) {
    event.preventDefault();
    setDragOver(false);
    const files = Array.from(event.dataTransfer.files || []) as Array<File & { path?: string }>;

    let droppedPath = files[0]?.path || "";
    if (!droppedPath) {
      const uri = event.dataTransfer.getData("text/uri-list") || event.dataTransfer.getData("text/plain") || "";
      const first = uri.split(/\r?\n/).find(Boolean) || "";
      if (first.startsWith("file://")) {
        try {
          const normalized = decodeURIComponent(first.replace(/^file:\/\//, "")).replace(/^\//, "");
          droppedPath = normalized.split("/").join("\\");
        } catch {
          droppedPath = "";
        }
      } else if (/^[A-Za-z]:[\\/]/.test(first)) {
        droppedPath = first.split("/").join("\\");
      }
    }

    if (!droppedPath) {
      setPhase("error");
      setMessage(text.invalidPath);
      return;
    }

    setTargetPath(droppedPath);
    setPhase("idle");
    setMessage("");
  }

  async function run() {
    const path = targetPath.trim();
    setMessage("");
    setBytes(0);
    if (!path) {
      setPhase("error");
      setMessage(text.invalidPath);
      return;
    }
    setPhase("running");
    setMessage(text.running);
    try {
      const result = await secureDelete(path, 1);
      if (!result?.success) throw new Error(result?.error || "secure_delete_failed");
      setBytes(n(result.freed));
      setPhase("done");
      setMessage(text.done);
    } catch (err) {
      setPhase("error");
      setMessage(err instanceof Error ? err.message : String(err));
    }
  }

  return (
    <div className="flex h-full flex-col gap-3">
      <section className="rounded-[20px] border bg-white px-5 py-4 shadow-[0_12px_30px_rgba(31,79,138,0.06)]" style={{ borderColor: "var(--app-line)" }}>
        <div className="text-[22px] font-semibold tracking-tight text-[var(--app-ink)]">{text.title}</div>
      </section>

      <section className="flex min-h-0 flex-1 rounded-[22px] border bg-white px-5 py-5 shadow-[0_12px_30px_rgba(31,79,138,0.06)]" style={{ borderColor: "var(--app-line)" }}>
        <div className="mx-auto flex w-full max-w-[760px] flex-1 flex-col justify-center gap-4">
          <button
            type="button"
            onClick={openPicker}
            onDragOver={(e) => { e.preventDefault(); setDragOver(true); }}
            onDragLeave={() => setDragOver(false)}
            onDrop={onDrop}
            className="flex min-h-[300px] w-full flex-col items-center justify-center rounded-[26px] border-2 border-dashed px-8 text-center transition"
            style={{ borderColor: dragOver ? "var(--app-accent)" : "var(--app-line)", background: dragOver ? "rgba(29,99,237,0.06)" : "var(--app-panel-soft)" }}
          >
            <div className="flex h-16 w-16 items-center justify-center rounded-full bg-white text-[var(--app-accent)] shadow-sm">
              <Upload className="h-7 w-7" />
            </div>
            <div className="mt-5 text-[18px] font-semibold text-[var(--app-ink)]">{text.dropTitle}</div>
            {targetPath ? <div className="mt-4 max-w-[620px] break-all text-xs leading-5 text-[var(--app-muted)]">{targetPath}</div> : null}
          </button>

          <div className="flex justify-center">
            <button onClick={run} disabled={phase === "running"} className="min-w-[180px] rounded-[14px] px-6 py-3 text-sm font-medium text-white disabled:cursor-not-allowed disabled:opacity-50" style={{ background: "linear-gradient(135deg, #2496ed 0%, #1d63ed 100%)" }}>
              {phase === "running" ? text.running : text.confirm}
            </button>
          </div>

          {message ? (
            <div className="rounded-[16px] border px-4 py-3 text-sm" style={{ borderColor: phase === "error" ? "rgba(180,35,24,0.25)" : "var(--app-line)", color: phase === "error" ? "#b42318" : "var(--app-ink)", background: phase === "error" ? "rgba(180,35,24,0.05)" : "var(--app-panel-soft)" }}>
              <div>{message}</div>
              {phase === "done" ? <div className="mt-1 text-[var(--app-muted)]">{text.processed}: {fmtBytes(bytes)}</div> : null}
            </div>
          ) : null}
        </div>
      </section>
    </div>
  );
}
