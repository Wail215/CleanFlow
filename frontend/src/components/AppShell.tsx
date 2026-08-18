import React from "react";
import { HardDrive, PackageMinus, ScanSearch, ShieldX, SlidersHorizontal, Trash2, Zap } from "lucide-react";
import { dict, type Lang, type PageKey } from "@/i18n";
import { cn } from "@/lib/utils";

const NAV: { key: PageKey; icon: React.ElementType; labelKey: string }[] = [
  { key: "cleanup", icon: Trash2, labelKey: "cleanup" },
  { key: "deepclean", icon: ScanSearch, labelKey: "deepclean" },
  { key: "space", icon: HardDrive, labelKey: "space" },
  { key: "apps", icon: PackageMinus, labelKey: "apps" },
  { key: "erase", icon: ShieldX, labelKey: "erase" },
  { key: "optimize", icon: Zap, labelKey: "optimize" },
  { key: "settings", icon: SlidersHorizontal, labelKey: "settings" },
];

export function AppShell({
  children,
  page,
  setPage,
  lang,
}: {
  children: React.ReactNode;
  page: PageKey;
  setPage: (v: PageKey) => void;
  lang: Lang;
}) {
  const t = dict[lang];

  return (
    <div className="flex h-screen overflow-hidden">
      <div
        className="flex h-full w-full overflow-hidden border bg-white"
        style={{ borderColor: "var(--app-line)" }}
      >
        <aside
          className="flex w-[188px] shrink-0 flex-col px-3 py-5"
          style={{
            background: "#f7f8fa",
            borderRight: "1px solid var(--app-line)",
          }}
        >
          <div className="flex items-center gap-3 px-2">
            <img src="/icon.svg" alt="" aria-hidden="true" className="h-9 w-9 shrink-0 rounded-lg" />
            <div className="min-w-0">
              <div className="text-[15px] font-semibold tracking-tight" style={{ color: "var(--app-ink)" }}>CleanFlow</div>
            </div>
          </div>

          <nav className="mt-10 flex flex-col gap-0.5">
            {NAV.map(({ key, icon: Icon, labelKey }) => {
              const label = t.nav[labelKey as keyof typeof t.nav] ?? labelKey;
              const active = page === key;
              return (
                <button
                  key={key}
                  onClick={() => setPage(key)}
                  className={cn("flex w-full items-center gap-3 rounded-md px-3 py-2 text-left text-[13px] font-medium transition-colors duration-150")}
                  style={{
                    background: active ? "#e6eefb" : "transparent",
                    color: active ? "var(--app-accent-strong)" : "var(--app-muted)",
                    boxShadow: "none",
                  }}
                >
                  <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md" style={{ background: active ? "#d5e3f8" : "transparent" }}>
                    <Icon className="h-4 w-4" style={{ color: active ? "var(--app-accent)" : "var(--app-muted)" }} />
                  </div>
                  <span>{label}</span>
                </button>
              );
            })}
          </nav>

        </aside>

        <main className="min-w-0 flex-1 overflow-y-auto bg-[#f4f6f8] p-6">{children}</main>
      </div>
    </div>
  );
}

