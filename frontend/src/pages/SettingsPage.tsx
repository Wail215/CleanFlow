import type { ReactNode } from "react";
import type { LucideIcon } from "lucide-react";
import { Info, Languages } from "lucide-react";
import { getUI } from "@/i18n";

import { Card, CardContent } from "@/components/ui/card";
import { dict, LANGS, type Lang } from "@/i18n";

function SettingsSection({ icon: Icon, title, children }: { icon: LucideIcon; title: string; children: ReactNode }) {
  return (
    <Card className="rounded-[26px] border bg-white shadow-[0_12px_36px_rgba(37,72,122,0.08)]" style={{ borderColor: "var(--app-line)" }}>
      <CardContent className="p-5">
        <div className="mb-4 flex items-center gap-3">
          <div className="rounded-2xl p-2.5" style={{ background: "var(--app-accent-soft)", color: "var(--app-accent)" }}>
            <Icon className="h-4 w-4" />
          </div>
          <div className="text-sm font-semibold" style={{ color: "var(--app-ink)" }}>{title}</div>
        </div>
        {children}
      </CardContent>
    </Card>
  );
}

export function SettingsPage({ lang, setLang }: { lang: Lang; setLang: (v: Lang) => void }) {
  const t = dict[lang];
  const u = getUI(lang);

  return (
    <div className="mx-auto flex max-w-5xl flex-col gap-4">
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <SettingsSection icon={Languages} title={u.settings_language}>
          <div className="rounded-2xl p-3" style={{ background: "var(--app-panel-soft)" }}>
            <select value={lang} onChange={(event) => setLang(event.target.value as Lang)} className="h-11 w-full rounded-2xl border bg-white px-4 text-sm outline-none transition focus:ring-2" style={{ borderColor: "var(--app-line)", color: "var(--app-ink)" }}>
              {LANGS.map((code) => (
                <option key={code} value={code}>{t.settings.langNames[code]}</option>
              ))}
            </select>
          </div>
        </SettingsSection>

        <SettingsSection icon={Info} title={u.settings_about}>
          <div className="rounded-2xl border px-5 py-4" style={{ borderColor: "var(--app-line)", background: "var(--app-panel-soft)" }}>
            <div className="flex items-center justify-between text-xs">
              <span style={{ color: "var(--app-muted)" }}>{u.settings_version}</span>
              <span className="font-medium" style={{ color: "var(--app-ink)" }}>1.0.0</span>
            </div>
          </div>
        </SettingsSection>
      </div>
    </div>
  );
}
