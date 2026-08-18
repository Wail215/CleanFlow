declare global {
  interface Window {
    pywebview?: { api: Record<string, (...args: unknown[]) => Promise<unknown> | unknown> }
    _onCleanProgress?: (ev: CleanProgressEvent) => void
    _onUninstallProgress?: (ev: UninstallProgressEvent) => void
    _onSubfolderSizeUpdate?: (ev: SubfolderSizeUpdateEvent) => void
    _onScanProgress?: (ev: ScanProgressEvent) => void
    _onBrowserCleanProgress?: (ev: BrowserCleanProgressEvent) => void
    _onLicenseStatus?: (state: unknown) => void
    [key: string]: unknown
  }
}

let cbId = 0
const isPywebview = () => !!window.pywebview?.api
const DEV_API_BASE = "/api"

async function call<T>(method: string, ...args: unknown[]): Promise<T> {
  if (isPywebview()) {
    const api = window.pywebview?.api
    const fn = api?.[method]
    if (typeof fn !== "function") {
      throw new Error(`pywebview method not found: ${method}`)
    }
    return fn(...args) as Promise<T>
  }
  return devFallback<T>(method, args)
}

function callAsync<T>(method: string, ...args: unknown[]): Promise<T> {
  if (!isPywebview()) return devFallback<T>(method.replace("_async", ""), args)

  return new Promise((resolve, reject) => {
    const api = window.pywebview?.api
    const fn = api?.[method]

    if (!api) {
      reject(new Error("pywebview api not ready"))
      return
    }
    if (typeof fn !== "function") {
      reject(new Error(`pywebview method not found: ${method}`))
      return
    }

    const cb = `_cb_${++cbId}`
    let settled = false

    const finish = (handler: () => void) => {
      if (settled) return
      settled = true
      try { delete window[cb] } catch { /* callback may be non-configurable */ }
      handler()
    }

    const LONG_RUNNING = new Set(["scan_cleanup_async", "scan_cleanup_selected_async", "clean_browser_deep_async", "execute_clean_async"])
    const timeoutMs = LONG_RUNNING.has(method) ? 180000 : 30000
    const timer = window.setTimeout(() => {
      finish(() => reject(new Error(`${method} timeout`)))
    }, timeoutMs)

    window[cb] = (result: T) => {
      window.clearTimeout(timer)
      finish(() => resolve(result))
    }

    try {
      const returned = fn(...args, cb)
      if (returned && typeof (returned as Promise<unknown>).then === "function") {
        ;(returned as Promise<unknown>).catch((err) => {
          window.clearTimeout(timer)
          finish(() => reject(err instanceof Error ? err : new Error(String(err))))
        })
      }
    } catch (err) {
      window.clearTimeout(timer)
      finish(() => reject(err instanceof Error ? err : new Error(String(err))))
    }
  })
}

async function devFallback<T>(method: string, args: unknown[]): Promise<T> {
  const base = DEV_API_BASE
  switch (method) {
    case "get_disk_info":
      return fetch(`${base}/disk/info?drive=${encodeURIComponent((args[0] as string) ?? "C:\\")}`).then((r) => r.json())
    case "get_all_drives":
      return fetch(`${base}/disk/all-drives`).then((r) => r.json())
    case "get_subfolders":
      return fetch(`${base}/disk/subfolders?path=${encodeURIComponent(args[0] as string)}`).then((r) => r.json())
    case "get_folder_contents":
      return fetch(`${base}/disk/contents?path=${encodeURIComponent(args[0] as string)}`).then((r) => r.json())
    case "scan_cleanup":
      return fetch(`${base}/cleanup/scan`).then((r) => r.json())
    case "get_cleanup_preview":
      return fetch(`${base}/cleanup/preview`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ id: args[0] }),
      }).then((r) => r.json())
    case "get_app_list_page": {
      const params = new URLSearchParams({
        query: String(args[0] ?? ""),
        offset: String(args[1] ?? 0),
        limit: String(args[2] ?? 50),
      })
      return fetch(`${base}/apps/list-page?${params.toString()}`).then((r) => r.json())
    }
    case "measure_app_size": {
      const params = new URLSearchParams({
        name: String(args[0] ?? ""),
        install_path: String(args[1] ?? ""),
      })
      return fetch(`${base}/apps/measure?${params.toString()}`).then((r) => r.json())
    }
    case "get_force_remove_preview":
      return fetch(`${base}/apps/preview-force-remove`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: args[0], install_path: args[1] }),
      }).then((r) => r.json())
    case "open_folder":
      return fetch(`${base}/system/open-folder`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ path: args[0] }),
      }).then((r) => r.json())
    case "delete_path":
      return fetch(`${base}/disk/delete`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ path: args[0] }),
      }).then((r) => r.json())
    case "get_runtime_info":
      return fetch(`${base}/system/runtime-info`).then((r) => r.json())
    case "get_environment_health":
      return fetch(`${base}/system/environment-health`).then((r) => r.json())
    default:
      throw new Error(`No dev fallback: ${method}`)
  }
}

export const getDiskInfo = (drive = "C:\\") =>
  call<DiskInfo>("get_disk_info", drive)

export const getAllDrives = () =>
  call<DiskInfo[]>("get_all_drives")

export const getSubfolders = (path: string) =>
  callAsync<FolderEntry[]>("get_subfolders_async", path)

export const getFolderContents = (path: string) =>
  callAsync<FolderContents>("get_folder_contents_async", path)

export const scanCleanup = () =>
  call<ScanItem[]>("scan_cleanup")

export function scanCleanupAsync(onProgress: (ev: ScanProgressEvent) => void): Promise<ScanItem[]> {
  window._onScanProgress = onProgress
  return callAsync<ScanItem[]>("scan_cleanup_async")
}

export const scanCleanupSelected = (ids: string[]) =>
  callAsync<ScanItem[]>("scan_cleanup_selected_async", ids)

export const scanBrowserDeep = () =>
  callAsync<BrowserDeepItem[]>("scan_browser_deep_async")

export function cleanBrowserDeep(
  itemIds: string[],
  onProgress: (ev: BrowserCleanProgressEvent) => void,
): Promise<BrowserCleanResult> {
  window._onBrowserCleanProgress = onProgress
  return callAsync<BrowserCleanResult>("clean_browser_deep_async", itemIds)
}

export const secureDelete = (path: string, passes = 1) =>
  callAsync<{ success: boolean; freed: number; error?: string }>("secure_delete_async", path, passes)

export const wipeFreeSpace = (drive: string, passes = 1) =>
  callAsync<{ success: boolean; wiped: number; error?: string }>("wipe_free_space_async", drive, passes)

export const getCleanupPreview = (id: string) =>
  callAsync<CleanupPreview>("get_cleanup_preview_async", id)

export const getAppListPage = (query = "", offset = 0, limit = 50) =>
  callAsync<AppListPage>("get_app_list_page_async", query, offset, limit)

export const measureAppSize = (name: string, installPath: string) =>
  callAsync<{ size: number; size_source: string }>("measure_app_size_async", name, installPath)

export function batchMeasureSizes(
  items: Array<{ name: string; install_path: string }>,
  onResult: (ev: { name: string; install_path: string; size: number; size_source: string; done: boolean }) => void,
) {
  const cb = `_onBatchMeasure_${Date.now()}`
  window[cb] = onResult
  if (isPywebview()) {
    const api = window.pywebview?.api
    if (!api) return
    api.batch_measure_sizes_async(items, cb)
  } else {
    let i = 0
    const next = () => {
      if (i >= items.length) {
        onResult({ name: "", install_path: "", size: 0, size_source: "", done: true })
        return
      }
      const item = items[i++]
      fetch(`${DEV_API_BASE}/apps/measure?name=${encodeURIComponent(item.name)}&install_path=${encodeURIComponent(item.install_path)}`)
        .then(r => r.json())
        .then(res => {
          onResult({ ...item, size: res.size, size_source: res.size_source, done: false })
          next()
        })
        .catch(() => next())
    }
    next()
  }
}

export const getForceRemovePreview = (name: string, installPath: string) =>
  callAsync<AppResiduePreview>("get_force_remove_preview_async", name, installPath)

export function forceRemoveApp(
  req: { name: string; install_path: string },
  onProgress: (ev: UninstallProgressEvent) => void,
) {
  window._onUninstallProgress = onProgress
  if (isPywebview()) {
    call("force_remove_app", req.name, req.install_path).catch(() => {})
    return
  }

  fetch("/api/apps/force-remove", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(req),
  }).then(async (res) => {
    const reader = res.body!.getReader()
    const decoder = new TextDecoder()
    let buffer = ""
    for (;;) {
      const { done, value } = await reader.read()
      if (done) break
      buffer += decoder.decode(value, { stream: true })
      const lines = buffer.split("\n\n")
      buffer = lines.pop() ?? ""
      for (const line of lines) {
        if (!line.startsWith("data: ")) continue
        try { onProgress(JSON.parse(line.slice(6))) } catch { /* ignore malformed progress events */ }
      }
    }
  }).catch(() => {})
}

export const openFolder = (path: string) =>
  call<{ ok: boolean; message?: string }>("open_folder", path)

export const deletePath = (path: string) =>
  call<{ ok: boolean; freed: number; message?: string }>("delete_path", path)

export const getRuntimeInfo = () =>
  call<RuntimeInfo>("get_runtime_info")

export const getEnvironmentHealth = () =>
  call<EnvironmentHealth>("get_environment_health")

export function subscribeSubfolderSizeUpdates(path: string, onUpdate: (ev: SubfolderSizeUpdateEvent) => void) {
  window._onSubfolderSizeUpdate = onUpdate

  if (isPywebview()) {
    call("stream_subfolder_sizes", path).catch(() => onUpdate({ done: true }))
    return () => {
      delete window._onSubfolderSizeUpdate
    }
  }

  const controller = new AbortController()
  fetch(`/api/disk/subfolders/stream?path=${encodeURIComponent(path)}`, { signal: controller.signal })
    .then(async (res) => {
      const reader = res.body?.getReader()
      if (!reader) {
        onUpdate({ done: true })
        return
      }
      const decoder = new TextDecoder()
      let buffer = ""
      for (;;) {
        const { done, value } = await reader.read()
        if (done) break
        buffer += decoder.decode(value, { stream: true })
        const lines = buffer.split("\n\n")
        buffer = lines.pop() ?? ""
        for (const line of lines) {
          if (!line.startsWith("data: ")) continue
          try { onUpdate(JSON.parse(line.slice(6))) } catch { /* ignore malformed progress events */ }
        }
      }
    })
    .catch(() => onUpdate({ done: true }))

  return () => {
    controller.abort()
    delete window._onSubfolderSizeUpdate
  }
}

export function executeClean(ids: string[], onProgress: (ev: CleanProgressEvent) => void) {
  window._onCleanProgress = onProgress
  if (isPywebview()) {
    call("execute_clean", ids).catch(() => {})
    return
  }

  fetch("/api/cleanup/execute", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ids }),
  }).then(async (res) => {
    const reader = res.body!.getReader()
    const decoder = new TextDecoder()
    let buffer = ""
    for (;;) {
      const { done, value } = await reader.read()
      if (done) break
      buffer += decoder.decode(value, { stream: true })
      const lines = buffer.split("\n\n")
      buffer = lines.pop() ?? ""
      for (const line of lines) {
        if (!line.startsWith("data: ")) continue
        try { onProgress(JSON.parse(line.slice(6))) } catch { /* ignore malformed progress events */ }
      }
    }
  }).catch(() => {})
}

export function closeCleanupApps(apps: string[]) {
  return call<{ ok: boolean; requested: string[]; closed: string[] }>("close_cleanup_apps", apps)
}

export function uninstallApp(
  req: { name: string; uninstall_cmd: string; install_path: string; force: boolean },
  onProgress: (ev: UninstallProgressEvent) => void,
) {
  window._onUninstallProgress = onProgress
  if (isPywebview()) {
    call("uninstall_app", req.name, req.uninstall_cmd, req.install_path, req.force).catch(() => {})
    return
  }

  fetch("/api/apps/uninstall", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(req),
  }).then(async (res) => {
    const reader = res.body!.getReader()
    const decoder = new TextDecoder()
    let buffer = ""
    for (;;) {
      const { done, value } = await reader.read()
      if (done) break
      buffer += decoder.decode(value, { stream: true })
      const lines = buffer.split("\n\n")
      buffer = lines.pop() ?? ""
      for (const line of lines) {
        if (!line.startsWith("data: ")) continue
        try { onProgress(JSON.parse(line.slice(6))) } catch { /* ignore malformed progress events */ }
      }
    }
  }).catch(() => {})
}

export function fmtBytes(bytes: number) {
  const KB = 1024
  const MB = KB * 1024
  const GB = MB * 1024
  if (bytes >= GB) return `${(bytes / GB).toFixed(1)} GB`
  if (bytes >= MB) return `${(bytes / MB).toFixed(0)} MB`
  if (bytes >= KB) return `${(bytes / KB).toFixed(0)} KB`
  return `${bytes} B`
}

export type DiskInfo = { total: number; used: number; free: number; percent: number; drive: string; label?: string }
export type FolderEntry = {
  label: string
  path: string
  size: number
  size_source?: "direct" | "recursive" | "exact" | "restricted"
  restricted_count?: number
}
export type SubfolderSizeUpdateEvent = {
  path?: string
  size?: number
  size_source?: "direct" | "recursive" | "exact" | "restricted"
  restricted_count?: number
  done?: boolean
}
export type FolderContents = {
  dirs: Array<FolderEntry & { type: "dir" }>
  files: Array<FolderEntry & { type: "file" }>
  path: string
  summary?: {
    dir_count: number
    file_count: number
    visible_size: number
    restricted_entries: number
  }
}
export type AppEntry = {
  name: string
  size: number
  estimated_size: number
  size_source: "measured" | "estimated" | "unknown"
  install_path: string
  uninstall_cmd: string
  publisher: string
  residue_risk: string
  is_orphan?: boolean
  force_remove_allowed?: boolean
  force_remove_reason?: string
}
export type AppResiduePreview = {
  force_remove_allowed?: boolean
  force_remove_reason?: string
  install_path: string
  install_size: number
  dirs: Array<{ path: string; size: number }>
  registry_keys: Array<{ path: string }>
  shortcuts: string[]
  startup_entries: Array<{ name: string; value: string }>
  services: string[]
  tasks: string[]
}
export type AppListPage = {
  items: AppEntry[]
  total: number
  offset: number
  limit: number
}
export type ScanItem = {
  id: string
  name_zh: string
  name_en: string
  name_ja: string
  category: string
  risk: string
  size: number
  file_count: number
  locked_file_count?: number
  running_apps?: string[]
  source_paths_total: number
  source_paths_existing: number
  source_paths_missing: number
  access_denied_paths: number
  warn_zh: string
  warn_en: string
}
export type CleanupPreview = {
  id: string
  paths: Array<{ path: string; size: number; file_count: number; state?: "matched" | "available" | "missing" | "access_limited"; access_denied_count?: number }>
  samples: Array<{ path: string; size: number; kind: string }>
}
export type CleanProgressEvent = {
  phase: "cleaning" | "progress" | "done"
  target_id?: string
  current_zh?: string
  current_en?: string
  index?: number
  total?: number
  freed?: number
  estimated_freed?: number
  target_freed?: number
  target_estimated_freed?: number
  target_skipped?: number
  skipped?: number
  needs_elevation?: boolean
  pending_reboot?: boolean
  reboot_pending?: boolean
  elapsed?: number
  categories?: number
}
export type UninstallProgressEvent = {
  phase: "starting" | "uninstalling" | "uninstalled" | "scanning_residue" | "stopping_services" | "removing_tasks" | "removing_registry" | "removing_install_dir" | "residue_dir" | "residue_registry" | "residue_shortcuts" | "residue_startup" | "residue_services" | "residue_tasks" | "done" | "warning" | "blocked" | "cancelled" | "error"
  name?: string
  verified?: boolean
  freed?: number
  path?: string
  count?: number
  value?: string
  kind?: string
  code?: number | string
  keys_removed?: number
  dirs_removed?: number
  registry_keys_removed?: number
  shortcuts_removed?: number
  startup_removed?: number
  services_removed?: number
  tasks_removed?: number
  reboot_required?: boolean
  message?: string
}

export type RuntimeInfo = {
  platform: string
  release: string
  version: string
  build: number
  is_windows_10: boolean
  is_windows_11: boolean
  is_supported: boolean
  is_admin: boolean
  machine: string
  python_bits: number
  explorer_available: boolean
  powercfg_available: boolean
  fsutil_available: boolean
  defrag_available: boolean
  wevtutil_available: boolean
  ie4uinit_available: boolean
  sc_available: boolean
  net_available: boolean
}

export type EnvironmentHealth = {
  ok: boolean
  runtime: RuntimeInfo
  desktop_mode: boolean
  frontend_ready: boolean
  missing_modules: string[]
  issues: string[]
}

export type ScanProgressEvent = {
  phase: "target_done"
  index: number
  total: number
  item: ScanItem | null
}

export type BrowserDeepItem = {
  id: string
  browser: string
  browser_name: string
  name_zh: string
  name_en: string
  size: number
  paths: string[]
  risk: string
  needs_close: boolean
  locked: boolean
  type: string
  is_info_only: boolean
}

export type BrowserCleanProgressEvent = {
  phase: "cleaning" | "done"
  current_zh?: string
  current_en?: string
  index?: number
  total?: number
  cleaned?: number
  failed?: number
  freed?: number
  skipped_locked?: number
}

export type BrowserCleanResult = {
  cleaned: number
  failed: number
  freed: number
  skipped_locked: number
}
