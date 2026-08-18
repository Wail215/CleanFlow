import os
import sys
import json
import threading

try:
    import webview  # pyright: ignore[reportMissingImports]
except ImportError:
    webview = None

APP_DIR = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, APP_DIR)

from core import disk, cleanup, apps, system, force_remove
from core.logging_utils import log_event
from core import deep_clean, duplicate, privacy, large_files, startup, browser, secure_delete
from core.process_utils import kill_processes


# backend 路由模型已废弃（历史遗留），统一使用 None 占位，_validate 会直接透传原始数据
AppListPageModel = None
ResiduePreviewModel = None
CleanupPreviewModel = None
FolderContentsModel = None
RuntimeInfoModel = None
OpenFolderResponseModel = None


# ── 进程保护（仅允许结束与缓存清理强相关的常见桌面应用）──────────────────
SAFE_KILL_ALLOWLIST = {
    "chrome", "chrome.exe",
    "msedge", "msedge.exe",
    "firefox", "firefox.exe",
    "brave", "brave.exe",
    "vivaldi", "vivaldi.exe",
    "opera", "opera.exe",
    "wechat", "wechat.exe",
    "qq", "qq.exe",
    "dingtalk", "dingtalk.exe",
    "wps", "wps.exe",
    "lark", "lark.exe",
    "wxwork", "wxwork.exe",
    "wemeet", "wemeet.exe",
    "teams", "teams.exe",
    "discord", "discord.exe",
    "slack", "slack.exe",
    "kwailive", "kwailive.exe",
    "baidunetdisk", "baidunetdisk.exe",
    "thunder", "thunder.exe",
    "heybox", "heybox.exe",
    "claude", "claude.exe",
    "cursor", "cursor.exe",
    "trae", "trae.exe",
    "code", "code.exe",
    "obs64", "obs64.exe",
    "jianyingpro", "jianyingpro.exe",
    "capcut", "capcut.exe",
    "blender", "blender.exe",
    "maya", "maya.exe",
}


class Api:
    def __init__(self):
        self._window = None
        self._last_cleanup_scan: dict[str, dict] = {}

    def set_window(self, window):
        self._window = window

    def close_cleanup_apps(self, apps):
        requested = [str(app or "").strip().lower() for app in list(apps or [])]
        filtered = []
        for app in requested:
            if not app:
                continue
            if app in SAFE_KILL_ALLOWLIST or f"{app}.exe" in SAFE_KILL_ALLOWLIST:
                filtered.append(app)
        filtered = sorted(set(filtered))
        ok = kill_processes(filtered)
        return {"ok": ok, "requested": requested, "closed": filtered}

    def _js(self, js: str):
        if self._window:
            try:
                self._window.evaluate_js(js)
            except Exception:
                pass

    def _resolve(self, cb_name: str, data):
        """Push result back to JS via a named callback."""
        payload = json.dumps(data, ensure_ascii=False)
        self._js(f"window[{json.dumps(cb_name)}] && window[{json.dumps(cb_name)}]({payload})")

    def _validate(self, model, data, fallback):
        if model is None:
            return data
        try:
            validated = model.model_validate(data)
            return validated.model_dump()
        except Exception as exc:
            log_event(
                "desktop_api_validation_failed",
                model=getattr(model, "__name__", str(model)),
                error=str(exc),
            )
            return fallback

    # ── Deep Clean ───────────────────────────────────────────────────────────

    def scan_deep_clean_async(self, cb):
        """扫描注册表残留和孤立文件"""
        def run():
            try:
                registry = deep_clean.scan_registry_residue()
                orphans = deep_clean.scan_orphan_files()
                self._resolve(cb, {"registry": registry, "orphans": orphans})
            except Exception as e:
                self._resolve(cb, {"error": str(e)})
        threading.Thread(target=run, daemon=True).start()

    def clean_deep_async(self, items, cb):
        """执行深度清理"""
        def run():
            try:
                def on_progress(data):
                    self._js(f"window._onDeepCleanProgress && window._onDeepCleanProgress({json.dumps(data, ensure_ascii=False)})")
                result = deep_clean.clean_registry_residue(items, on_progress)
                self._resolve(cb, result)
            except Exception as e:
                self._resolve(cb, {"error": str(e)})
        threading.Thread(target=run, daemon=True).start()

    def deep_scan_all_async(self, cb):
        """统一深度扫描：注册表残留、空文件夹、失效快捷方式、系统垃圾"""
        def run():
            try:
                def on_progress(data):
                    self._js(f"window._onDeepScanAllProgress && window._onDeepScanAllProgress({json.dumps(data, ensure_ascii=False)})")
                result = deep_clean.deep_scan_all(on_progress)
                self._resolve(cb, result)
            except Exception as e:
                log_event("deep_scan_all_failed", error=str(e))
                self._resolve(cb, {"error": str(e)})
        threading.Thread(target=run, daemon=True).start()

    def deep_clean_all_async(self, selected, cb):
        """统一深度清理（带磁盘差值）"""
        def run():
            try:
                def on_progress(data):
                    self._js(f"window._onDeepCleanAllProgress && window._onDeepCleanAllProgress({json.dumps(data, ensure_ascii=False)})")
                result = deep_clean.deep_clean_all(selected, on_progress)
                self._resolve(cb, result)
            except Exception as e:
                log_event("deep_clean_all_failed", error=str(e))
                self._resolve(cb, {"error": str(e)})
        threading.Thread(target=run, daemon=True).start()

    # ── Duplicate Finder ─────────────────────────────────────────────────────

    def scan_duplicates_async(self, roots, min_size, cb):
        """扫描重复文件"""
        def run():
            try:
                def on_progress(data):
                    self._js(f"window._onDuplicateScanProgress && window._onDuplicateScanProgress({json.dumps(data, ensure_ascii=False)})")
                result = duplicate.scan_duplicates(roots, min_size, on_progress)
                self._resolve(cb, result)
            except Exception as e:
                self._resolve(cb, {"error": str(e)})
        threading.Thread(target=run, daemon=True).start()

    def delete_duplicates_async(self, groups, keep_rule, cb):
        """删除重复文件"""
        def run():
            try:
                def on_progress(data):
                    self._js(f"window._onDuplicateDeleteProgress && window._onDuplicateDeleteProgress({json.dumps(data, ensure_ascii=False)})")
                result = duplicate.delete_duplicates(groups, keep_rule, on_progress)
                self._resolve(cb, result)
            except Exception as e:
                self._resolve(cb, {"error": str(e)})
        threading.Thread(target=run, daemon=True).start()

    # ── Privacy Clean ────────────────────────────────────────────────────────

    def scan_privacy(self):
        """扫描隐私项"""
        try:
            return privacy.scan_privacy()
        except Exception as e:
            return {"error": str(e)}

    def clean_privacy_async(self, item_ids, cb):
        """清理隐私项"""
        def run():
            try:
                def on_progress(data):
                    self._js(f"window._onPrivacyCleanProgress && window._onPrivacyCleanProgress({json.dumps(data, ensure_ascii=False)})")
                result = privacy.clean_privacy(item_ids, on_progress)
                self._resolve(cb, result)
            except Exception as e:
                self._resolve(cb, {"error": str(e)})
            except Exception as e:
                self._resolve(cb, {"error": str(e)})
        threading.Thread(target=run, daemon=True).start()

    # ── System commands ──────────────────────────────────────────────────────

    def run_command(self, cmd: str) -> dict:
        """安全执行白名单内的系统命令，返回 {ok, output}。"""
        import subprocess, os
        ALLOWED_PREFIXES = (
            "ipconfig /flushdns",
            "ie4uinit.exe",
            "cmd /c echo off | clip",
            "ipconfig /flushdns",
            "powercfg /setactive 381b4222-f694-41f0-9685-ff5bb260df2e",
            "defrag c: /u /v /retrim",
            # del ??????????????
        )
        # 展开环境变量后再做白名单校验，防止路径已展开时匹配失败
        cmd_expanded = os.path.expandvars(cmd)
        cmd_lower = cmd_expanded.strip().lower()

        # del 命令额外校验：只允许删除用户目录下的特定子路径
        SAFE_DEL_PATHS = (
            os.path.expandvars("%localappdata%\\microsoft\\windows\\explorer\\thumbcache_").lower(),
            os.path.expandvars("%appdata%\\microsoft\\windows\\recent").lower(),
            os.path.expandvars("%localappdata%\\microsoft\\windows\\wer").lower(),
            os.path.expandvars("%programdata%\\microsoft\\windows\\wer").lower(),
        )

        allowed = False
        for prefix in ALLOWED_PREFIXES:
            if cmd_lower.startswith(prefix.lower()):
                if prefix == "del ":
                    # del 命令需要额外路径校验
                    allowed = any(cmd_lower.find(safe) != -1 for safe in SAFE_DEL_PATHS)
                else:
                    allowed = True
                break

        if not allowed:
            log_event("run_command_blocked", cmd=cmd)
            return {"ok": False, "output": "命令不在允许列表内"}
        try:
            result = subprocess.run(
                cmd, shell=True, capture_output=True, timeout=30,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
            # 中文 Windows 输出为 GBK，显式解码避免 UnicodeDecodeError
            def _decode(b: bytes) -> str:
                for enc in ("utf-8", "gbk", "cp936"):
                    try:
                        return b.decode(enc)
                    except Exception:
                        pass
                return b.decode("utf-8", errors="replace")
            output = _decode(result.stdout or result.stderr or b"").strip()
            return {"ok": result.returncode == 0, "output": output}
        except subprocess.TimeoutExpired:
            return {"ok": False, "output": "命令执行超时"}
        except Exception as e:
            return {"ok": False, "output": str(e)}

    # ── Disk ─────────────────────────────────────────────────────────────────

    def get_disk_info(self, drive=None):
        return disk.get_disk_info(drive)

    def get_all_drives(self):
        return disk.get_all_drives()

    def get_subfolders_async(self, path, cb):
        """Non-blocking: calls window[cb](result) when done."""
        def run():
            try:
                result = disk.get_subfolders(path)
            except Exception:
                result = []
            self._resolve(cb, result)
        threading.Thread(target=run, daemon=True).start()

    def get_folder_contents_async(self, path, cb):
        def run():
            try:
                result = disk.get_folder_contents(path)
            except Exception:
                result = {
                    "dirs": [],
                    "files": [],
                    "path": path,
                    "summary": {
                        "dir_count": 0,
                        "file_count": 0,
                        "visible_size": 0,
                        "restricted_entries": 0,
                    },
                }
            result = self._validate(
                FolderContentsModel,
                result,
                {
                    "dirs": [],
                    "files": [],
                    "path": path,
                    "summary": {
                        "dir_count": 0,
                        "file_count": 0,
                        "visible_size": 0,
                        "restricted_entries": 0,
                    },
                },
            )
            self._resolve(cb, result)
        threading.Thread(target=run, daemon=True).start()

    def stream_subfolder_sizes(self, path):
        def run():
            def on_result(data):
                self._js(f"window._onSubfolderSizeUpdate && window._onSubfolderSizeUpdate({json.dumps(data, ensure_ascii=False)})")
            try:
                disk.stream_subfolder_sizes(path, on_result=on_result)
            except Exception:
                on_result({"done": True})
        threading.Thread(target=run, daemon=True).start()

    def open_folder(self, path):
        result = system.open_folder(path)
        return self._validate(OpenFolderResponseModel, result, {"ok": False, "message": "Open folder failed", "code": "open_failed"})

    def open_url(self, url: str):
        """用系统默认浏览器打开外部链接。"""
        import webbrowser
        try:
            webbrowser.open(url)
            return {"ok": True}
        except Exception:
            return {"ok": False}

    def delete_path(self, path):
        return disk.delete_path(path)

    def measure_path_size(self, path):
        expanded = os.path.expandvars(path)
        if not os.path.exists(expanded):
            return {"size": 0}
        try:
            from core.cleanup import _dir_size
            size = _dir_size(expanded) if os.path.isdir(expanded) else os.path.getsize(expanded)
            return {"size": size}
        except Exception:
            return {"size": 0}

    def deep_scan_async(self, targets, cb):
        """
        调用完整的 deep_scan_all 引擎，保证扫描与清理同口径。
        每扫完一项推送 {id, size, index, total}，最后推送 {done: true}
        """
        def run():
            from core.cleanup import _collect_deletable_files
            total = len(targets)
            # 先用完整引擎扫描，建立 id->size 映射
            size_map: dict[str, int] = {}
            for i, t in enumerate(targets):
                size = 0
                for p in t.get("paths", []):
                    expanded = os.path.expandvars(p)
                    if not os.path.exists(expanded):
                        continue
                    try:
                        _manifest, s, _locked = _collect_deletable_files(expanded)
                        size += s
                    except Exception:
                        pass
                size_map[t["id"]] = size
                self._resolve(cb, {"id": t["id"], "size": size, "index": i + 1, "total": total, "done": False})
            self._resolve(cb, {"done": True, "size_map": size_map})
        threading.Thread(target=run, daemon=True).start()

    def deep_clean_async(self, targets, cb):
        """
        按可删文件清单精确删除，保证清理量与扫描量同口径。
        每清完一项推送 {id, freed, index, total}，最后推送 {done: true, total_freed}
        """
        def run():
            from core.cleanup import _collect_deletable_files
            total = len(targets)
            total_freed = 0

            for i, t in enumerate(targets):
                freed = 0
                for p in t.get("paths", []):
                    expanded = os.path.expandvars(p)
                    if not os.path.exists(expanded):
                        continue
                    try:
                        manifest, _size, _locked = _collect_deletable_files(expanded)
                        for entry in manifest:
                            fpath = entry["path"]
                            try:
                                sz = entry["size"]
                                os.remove(fpath)
                                freed += sz
                            except Exception:
                                pass
                        # 清理空目录
                        if os.path.isdir(expanded):
                            for root, dirs, files in os.walk(expanded, topdown=False):
                                for dname in dirs:
                                    try:
                                        os.rmdir(os.path.join(root, dname))
                                    except Exception:
                                        pass
                    except Exception:
                        pass
                total_freed += freed
                self._resolve(cb, {"id": t["id"], "freed": freed, "index": i + 1, "total": total, "done": False})

            self._resolve(cb, {"done": True, "total_freed": total_freed})
        threading.Thread(target=run, daemon=True).start()

    def get_runtime_info(self):
        result = system.get_runtime_info()
        fallback = {
            "platform": "Windows",
            "release": "Unknown",
            "version": "1.0.0",
            "build": 0,
            "is_windows_10": False,
            "is_windows_11": False,
            "is_supported": False,
            "is_admin": False,
            "machine": "",
            "python_bits": 64 if sys.maxsize > 2**32 else 32,
            "explorer_available": False,
        }
        return self._validate(RuntimeInfoModel, result, fallback)

    def get_environment_health(self):
        frontend_index = os.path.join(APP_DIR, "frontend", "dist", "index.html")
        return system.get_environment_health(
            frontend_dist_path=frontend_index,
            desktop_mode=True,
        )

    # ── Cleanup ──────────────────────────────────────────────────────────────

    def scan_cleanup(self):
        result = cleanup.scan()
        self._last_cleanup_scan = {
            str(item.get("id", "")): item
            for item in result
            if isinstance(item, dict) and item.get("id")
        }
        return result

    def scan_cleanup_async(self, cb):
        """异步扫描清理项，实时推送每个 target 的扫描进度。"""
        def run():
            try:
                def on_progress(data):
                    self._js(f"window._onScanProgress && window._onScanProgress({json.dumps(data, ensure_ascii=False)})")
                result = cleanup.scan(on_progress)
                self._last_cleanup_scan = {
                    str(item.get("id", "")): item
                    for item in result
                    if isinstance(item, dict) and item.get("id")
                }
                self._resolve(cb, result)
            except Exception as e:
                log_event("scan_cleanup_async_error", error=str(e))
                self._resolve(cb, [])
        threading.Thread(target=run, daemon=True).start()

    def scan_cleanup_selected_async(self, ids, cb):
        """仅重扫已选择的清理项，用于清理前复核实时大小。"""
        def run():
            try:
                result = cleanup.scan(ids=list(ids or []))
                for item in result:
                    if isinstance(item, dict) and item.get("id"):
                        self._last_cleanup_scan[str(item.get("id"))] = item
                self._resolve(cb, result)
            except Exception as e:
                log_event("scan_cleanup_selected_async_error", error=str(e))
                self._resolve(cb, [])
        threading.Thread(target=run, daemon=True).start()

    # ── Browser Deep Clean ────────────────────────────────────────────────────

    def scan_browser_deep_async(self, cb):
        """扫描浏览器深度清理项（History/Cookies/Session/表单等）。"""
        def run():
            try:
                result = browser.scan_browser_deep()
                self._resolve(cb, result)
            except Exception as e:
                self._resolve(cb, {"error": str(e)})
        threading.Thread(target=run, daemon=True).start()

    def clean_browser_deep_async(self, item_ids, cb):
        """执行浏览器深度清理。"""
        def run():
            try:
                def on_progress(data):
                    self._js(f"window._onBrowserCleanProgress && window._onBrowserCleanProgress({json.dumps(data, ensure_ascii=False)})")
                result = browser.clean_browser_items(item_ids, on_progress=on_progress)
                self._resolve(cb, result)
            except Exception as e:
                self._resolve(cb, {"error": str(e)})
        threading.Thread(target=run, daemon=True).start()

    # ── Secure Delete ─────────────────────────────────────────────────────────

    def browse_secure_target(self, mode="file"):
        if not self._window or webview is None:
            return {"path": ""}
        try:
            dialog_type = webview.FOLDER_DIALOG if str(mode or "file") == "folder" else webview.OPEN_DIALOG
            result = self._window.create_file_dialog(dialog_type, allow_multiple=False)
            if not result:
                return {"path": ""}
            if isinstance(result, (list, tuple)):
                return {"path": str(result[0]) if result else ""}
            return {"path": str(result)}
        except Exception as e:
            log_event("browse_secure_target_failed", mode=str(mode or "file"), error=str(e))
            return {"path": "", "error": str(e)}

    def secure_delete_async(self, path, passes, cb):
        """安全删除文件或目录（覆写后删除）。"""
        def run():
            try:
                def on_progress(data):
                    self._js(f"window._onSecureDeleteProgress && window._onSecureDeleteProgress({json.dumps(data, ensure_ascii=False)})")
                passes_int = int(passes or 1)
                if os.path.isfile(path):
                    result = secure_delete.secure_delete_file(path, passes_int, on_progress)
                elif os.path.isdir(path):
                    result = secure_delete.secure_delete_directory(path, passes_int, on_progress)
                else:
                    result = {"success": False, "error": "path_not_found", "freed": 0}
                self._resolve(cb, result)
            except Exception as e:
                self._resolve(cb, {"success": False, "error": str(e), "freed": 0})
        threading.Thread(target=run, daemon=True).start()

    def wipe_free_space_async(self, drive, passes, cb):
        """覆写磁盘空闲空间（防止已删除文件被恢复）。"""
        def run():
            try:
                def on_progress(data):
                    self._js(f"window._onWipeProgress && window._onWipeProgress({json.dumps(data, ensure_ascii=False)})")
                result = secure_delete.wipe_free_space(drive, int(passes or 1), on_progress)
                self._resolve(cb, result)
            except Exception as e:
                self._resolve(cb, {"success": False, "error": str(e), "wiped": 0})
        threading.Thread(target=run, daemon=True).start()

    def get_cleanup_preview_async(self, target_id, cb):
        def run():
            try:
                result = cleanup.preview_target(target_id)
            except Exception:
                result = {"id": target_id, "paths": [], "samples": []}
            result = self._validate(
                CleanupPreviewModel,
                result,
                {"id": target_id, "paths": [], "samples": []},
            )
            self._resolve(cb, result)
        threading.Thread(target=run, daemon=True).start()

    def execute_clean(self, ids):
        def run():
            def on_progress(data):
                self._js(f"window._onCleanProgress && window._onCleanProgress({json.dumps(data, ensure_ascii=False)})")
            try:
                id_list = list(ids or [])
                cached_items = [
                    self._last_cleanup_scan[target_id]
                    for target_id in id_list
                    if target_id in self._last_cleanup_scan
                ]
                cleanup.execute_clean(id_list, on_progress, scanned_items=cached_items if cached_items else None)
            except Exception as e:
                log_event("execute_clean_error", error=str(e))
                on_progress({"phase": "error", "message": str(e), "freed": 0,
                             "estimated_freed": 0, "skipped": 0, "categories": 0,
                             "needs_elevation": False, "reboot_pending": False, "elapsed": 0})
        threading.Thread(target=run, daemon=True).start()

    # ── Apps ─────────────────────────────────────────────────────────────────

    def get_app_list_page_async(self, query, offset, limit, cb):
        def run():
            try:
                result = apps.list_apps_page(offset=int(offset), limit=int(limit), query=str(query or ""))
            except Exception:
                result = {
                    "items": [],
                    "total": 0,
                    "offset": int(offset or 0),
                    "limit": int(limit or 50),
                }
            result = self._validate(
                AppListPageModel,
                result,
                {
                    "items": [],
                    "total": 0,
                    "offset": int(offset or 0),
                    "limit": int(limit or 50),
                },
            )
            self._resolve(cb, result)
        threading.Thread(target=run, daemon=True).start()

    def uninstall_app(self, name, uninstall_cmd, install_path="", force=False):
        def run():
            def on_progress(data):
                self._js(f"window._onUninstallProgress && window._onUninstallProgress({json.dumps(data, ensure_ascii=False)})")
            apps.uninstall_app(name, uninstall_cmd, install_path, force, on_progress)
        threading.Thread(target=run, daemon=True).start()

    def measure_app_size_async(self, name, install_path, cb):
        """Measure real disk size of a single app on demand."""
        def run():
            try:
                result = apps.measure_app_size(name, install_path)
            except Exception:
                result = {"size": 0, "size_source": "unknown"}
            self._resolve(cb, result)
        threading.Thread(target=run, daemon=True).start()

    def batch_measure_sizes_async(self, items, cb):
        """
        后台批量测量一批应用的真实大小，每测完一个就推送一次结果。
        items: [{name, install_path}, ...]
        每次推送: {name, install_path, size, size_source}
        最后推送: {done: true}
        """
        def run():
            for item in items:
                try:
                    result = apps.measure_app_size(item.get("name", ""), item.get("install_path", ""))
                    self._resolve(cb, {
                        "name": item.get("name"),
                        "install_path": item.get("install_path"),
                        "size": result["size"],
                        "size_source": result["size_source"],
                        "done": False,
                    })
                except Exception:
                    pass
            self._resolve(cb, {"done": True})
        threading.Thread(target=run, daemon=True).start()

    def get_force_remove_preview_async(self, name, install_path, cb):
        """预览强力卸载（绕过软件层）会删除的内容。"""
        def run():
            try:
                result = force_remove.preview_force_remove(name, install_path)
            except Exception:
                result = {
                    "install_path": "",
                    "install_size": 0,
                    "dirs": [],
                    "registry_keys": [],
                    "shortcuts": [],
                    "startup_entries": [],
                    "services": [],
                    "tasks": [],
                }
            result = self._validate(
                ResiduePreviewModel,
                result,
                {
                    "install_path": "",
                    "install_size": 0,
                    "dirs": [],
                    "registry_keys": [],
                    "shortcuts": [],
                    "startup_entries": [],
                    "services": [],
                    "tasks": [],
                },
            )
            self._resolve(cb, result)
        threading.Thread(target=run, daemon=True).start()

    def force_remove_app(self, name, install_path=""):
        """完全绕过软件层的强力卸载，直接操作注册表和文件系统。"""
        def run():
            def on_progress(data):
                self._js(f"window._onUninstallProgress && window._onUninstallProgress({json.dumps(data, ensure_ascii=False)})")
            force_remove.force_remove(name, install_path, on_progress)
        threading.Thread(target=run, daemon=True).start()

    # ── Large Files ─────────────────────────────────────────────────────────

    def scan_large_files_async(self, roots, min_size, cb):
        """扫描大文件（免费可扫描查看，删除需专业版）"""
        def run():
            try:
                def on_progress(data):
                    self._js(f"window._onLargeFilesScanProgress && window._onLargeFilesScanProgress({json.dumps(data, ensure_ascii=False)})")
                result = large_files.scan_large_files(
                    roots or None,
                    min_size or large_files.DEFAULT_MIN_SIZE,
                    on_progress=on_progress,
                )
                self._resolve(cb, result)
            except Exception as e:
                self._resolve(cb, {"error": str(e)})
        threading.Thread(target=run, daemon=True).start()

    def delete_large_file(self, path):
        """删除指定大文件。"""
        try:
            if not os.path.isfile(path):
                return {"ok": False, "error": "文件不存在"}
            size = os.path.getsize(path)
            os.remove(path)
            from core.logging_utils import log_event
            log_event("large_file_deleted", path=path, size=size)
            return {"ok": True, "freed": size}
        except Exception as e:
            return {"ok": False, "error": str(e)}

    def get_disk_usage_tree_async(self, root, depth, cb):
        """获取磁盘用量树。"""
        def run():
            try:
                def on_progress(data):
                    self._js(f"window._onDiskTreeProgress && window._onDiskTreeProgress({json.dumps(data, ensure_ascii=False)})")
                result = large_files.get_disk_usage_tree(root or None, depth or 2, on_progress)
                self._resolve(cb, result)
            except Exception as e:
                self._resolve(cb, {"error": str(e)})
        threading.Thread(target=run, daemon=True).start()

    # ── Startup Manager ─────────────────────────────────────────────────────

    def scan_startup_items(self):
        """扫描启动项（免费可查看，禁用需付费）"""
        return startup.scan_startup_items()

    def disable_startup_item(self, item):
        """禁用启动项"""
        return startup.disable_startup_item(item)

    def enable_startup_item(self, item):
        """启用启动项"""
        return startup.enable_startup_item(item)

    def delete_startup_item(self, item):
        """删除启动项"""
        return startup.delete_startup_item(item)

    # ── Scheduled Tasks ─────────────────────────────────────────────────────

    def scan_scheduled_tasks(self):
        """扫描计划任务。"""
        return startup.scan_scheduled_tasks()

    def disable_scheduled_task(self, task_name):
        """禁用计划任务。"""
        return startup.disable_scheduled_task(task_name)

    def enable_scheduled_task(self, task_name):
        """启用计划任务。"""
        return startup.enable_scheduled_task(task_name)

    def delete_scheduled_task(self, task_name):
        """删除计划任务。"""
        return startup.delete_scheduled_task(task_name)


# ── Entry point ──────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import sys as _sys
    api = Api()

    # --dev 模式：加载 Vite dev server（前端热重载，改代码不用重新build）
    _dev_mode = "--dev" in _sys.argv
    if _dev_mode:
        ui_url = "http://localhost:5173"
        print("[CleanFlow] DEV模式 - 加载 http://localhost:5173")
        print("[CleanFlow] 请先在另一个终端运行: cd frontend && npm run dev")
    else:
        ui_path = os.path.join(APP_DIR, "frontend", "dist", "index.html")
        ui_url = ui_path
        system.ensure_desktop_environment(ui_path)

    if webview is None:
        raise SystemExit(
            "pywebview is not installed in the active interpreter. "
            "Run '.venv\\Scripts\\python.exe -m pip install -r requirements.txt'."
        )

    # 非管理员时静默请求提权
    from core.privilege import is_admin
    import ctypes
    if not is_admin():
        script = os.path.abspath(_sys.argv[0])
        params = " ".join(f'"{arg}"' for arg in _sys.argv[1:])
        ctypes.windll.shell32.ShellExecuteW(
            None, "runas", _sys.executable, f'"{script}" {params}', None, 1
        )
        _sys.exit(0)

    icon_path = os.path.join(APP_DIR, "icon.ico")
    window = webview.create_window(
        "CleanFlow",
        url=ui_url,
        js_api=api,
        width=1280,
        height=820,
        min_size=(960, 640),
        background_color="#f3f6f9",
    )
    api.set_window(window)

    def on_loaded():
        """窗口加载完成后的保留钩子。"""
        return None

    webview.start(on_loaded, debug=(_dev_mode or "--debug" in _sys.argv), icon=icon_path if os.path.exists(icon_path) else None)



