import { useState } from "react"
import { AnimatePresence, motion } from "framer-motion"
import { type Lang, type PageKey } from "@/i18n"
import { AppShell } from "@/components/AppShell"
import { ErrorBoundary } from "@/components/ErrorBoundary"
import { OptimizePage } from "@/pages/OptimizePage"
import { CleanupPage } from "@/pages/CleanupPage"
import { DeepCleanPage } from "@/pages/DeepCleanPage"
import { AppsPage } from "@/pages/AppsPage"
import { SecureErasePage } from "@/pages/SecureErasePage"
import { SpacePage } from "@/pages/SpacePage"
import { SettingsPage } from "@/pages/SettingsPage"

export default function App() {
  const [page, setPage] = useState<PageKey>("cleanup")
  const [lang, setLang] = useState<Lang>("zh")

  return (
    <AppShell page={page} setPage={setPage} lang={lang}>
      <ErrorBoundary>
        <AnimatePresence mode="wait">
          <motion.div
            key={`${page}-${lang}`}
            initial={{ opacity: 0, y: 8 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -6 }}
            transition={{ duration: 0.16 }}
            className="h-full"
          >
            {page === "optimize" && <OptimizePage lang={lang} />}
            {page === "cleanup" && <CleanupPage lang={lang} />}
            {page === "deepclean" && <DeepCleanPage lang={lang} />}
            {page === "space" && <SpacePage lang={lang} />}
            {page === "apps" && <AppsPage lang={lang} />}
            {page === "erase" && <SecureErasePage lang={lang} />}
            {page === "settings" && <SettingsPage lang={lang} setLang={setLang} />}
          </motion.div>
        </AnimatePresence>
      </ErrorBoundary>
    </AppShell>
  )
}
