"""Deep clean module."""
from __future__ import annotations

import os
import shutil
import winreg
from pathlib import Path
from typing import Callable

from core import browser, duplicate, privacy
from core.logging_utils import log_event
from core.privilege import is_admin

ProgressCallback = Callable[[dict], None]

_DUPLICATE_MIN_SIZE = 1024 * 1024


def _home() -> str:
    return os.environ.get("USERPROFILE", str(Path.home()))


def _local() -> str:
    return os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local"))


def _windir() -> str:
    return os.environ.get("WINDIR", "C:\\Windows")


def _programdata() -> str:
    return os.environ.get("PROGRAMDATA", "C:\\ProgramData")


def _coerce_int(value, default: int = 0) -> int:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str):
        text = value.strip().replace(",", "")
        if not text:
            return default
        try:
            return int(text)
        except ValueError:
            try:
                return int(float(text))
            except ValueError:
                return default
    return default


def scan_registry_residue() -> list[dict]:
    """扫描注册表残留：孤立卸载项、孤立DLL引用、无效COM、无效启动项、无效文件关联、无效防火墙规则。

    改进（对比旧版）：
    - 卸载项：只把"安装路径不存在 AND 卸载命令exe不存在"同时满足才标记为残留
      （避免把路径为空但正常的软件误标；避免把卸载脚本通过参数寻址的软件误标）
    - 过滤已知系统GUID、无DisplayName的系统组件
    - SharedDLLs：跳过系统目录中的DLL（系统路径可能因提权视角不同而显示不存在）
    - 限制COM/文件关联扫描量，避免卡死
    """
    residues: list[dict] = []

    # ── 1. 孤立卸载项 ──────────────────────────────────────────────────────────
    _SYSTEM_KEY_PREFIXES = (
        "{",          # GUID形式的键（系统/Patch/MSI）—— 不单独排除GUID，但要求有名字
    )
    # 已知无害的特殊键名（系统更新、.NET等）
    _SKIP_KEY_NAMES = {
        "AddressBook", "Connection Manager", "DirectDrawEx",
        "Fontcore", "IE40", "IE4Data", "IE5BAKEX", "IEData",
        "MobileOptionPack", "SchedulingAgent", "WIC",
    }

    uninstall_roots = [
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    ]

    system_drive = os.environ.get("SYSTEMDRIVE", "C:").upper()
    windir = os.environ.get("WINDIR", "C:\\Windows").upper()

    for hive, root in uninstall_roots:
        try:
            key = winreg.OpenKey(hive, root, access=winreg.KEY_READ)
            index = 0
            while True:
                try:
                    sub_name = winreg.EnumKey(key, index)
                    sub = winreg.OpenKey(key, sub_name, access=winreg.KEY_READ)

                    display_name = _reg_val(sub, "DisplayName") or ""
                    install_path = (_reg_val(sub, "InstallLocation") or "").strip().strip('"')
                    uninstall_cmd = (_reg_val(sub, "UninstallString") or "").strip()
                    system_component = _reg_val(sub, "SystemComponent") or 0
                    release_type = (_reg_val(sub, "ReleaseType") or "").lower()
                    parent_key_name = (_reg_val(sub, "ParentKeyName") or "").lower()

                    winreg.CloseKey(sub)
                    index += 1

                    # 跳过：无名称、系统组件、更新/补丁包
                    if not display_name:
                        continue
                    if system_component == 1:
                        continue
                    if release_type in ("security update", "update", "service pack", "hotfix"):
                        continue
                    if parent_key_name:
                        continue
                    if sub_name in _SKIP_KEY_NAMES:
                        continue

                    # 判断是否为残留：安装路径 + 卸载命令 都不存在才算
                    install_gone = False
                    uninstall_gone = False

                    if install_path:
                        expanded = os.path.expandvars(install_path)
                        # 排除指向系统目录的路径（可能因权限不同导致误判）
                        if not expanded.upper().startswith(windir):
                            install_gone = not os.path.isdir(expanded)

                    if uninstall_cmd:
                        exe = _extract_exe_path(uninstall_cmd)
                        if exe:
                            expanded_exe = os.path.expandvars(exe)
                            if not expanded_exe.upper().startswith(windir):
                                uninstall_gone = not os.path.exists(expanded_exe)

                    # 两个条件：只要任一能确认路径存在，就不算残留
                    # 只有同时"有路径且路径不存在"才标记
                    is_residue = False
                    if install_path and install_gone and not uninstall_cmd:
                        is_residue = True
                    elif uninstall_cmd and uninstall_gone and not install_path:
                        is_residue = True
                    elif install_path and install_gone and uninstall_cmd and uninstall_gone:
                        is_residue = True

                    if is_residue:
                        residues.append({
                            "name": display_name,
                            "path": f"{root}\\{sub_name}",
                            "hive": hive,
                            "parent": root,
                            "key_name": sub_name,
                            "type": "uninstall_key",
                        })

                except OSError:
                    break
            winreg.CloseKey(key)
        except OSError:
            pass

    # ── 2. 孤立 SharedDLLs ────────────────────────────────────────────────────
    try:
        key = winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\SharedDLLs",
            access=winreg.KEY_READ,
        )
        index = 0
        while True:
            try:
                dll_path, ref_count, _ = winreg.EnumValue(key, index)
                index += 1
                if not isinstance(dll_path, str) or not dll_path:
                    continue
                expanded = os.path.expandvars(dll_path)
                # 跳过系统目录的DLL（权限视角可能误判）
                if expanded.upper().startswith(windir):
                    continue
                if not os.path.exists(expanded):
                    residues.append({
                        "name": os.path.basename(dll_path),
                        "path": dll_path,
                        "type": "orphan_dll",
                        "ref_count": ref_count,
                    })
            except OSError:
                break
        winreg.CloseKey(key)
    except OSError:
        pass

    # ??????????????COM ?????????????
    # ?????????????????????????????????
    # ???????????????
    # residues.extend(_scan_invalid_com())
    # residues.extend(_scan_invalid_startup())
    # residues.extend(_scan_invalid_file_assoc())
    # residues.extend(_scan_invalid_firewall_rules())

    return residues




def _extract_exe_path(cmd: str) -> str | None:
    """从命令行字符串中提取可执行文件路径。"""
    cmd = cmd.strip()
    if not cmd:
        return None
    if cmd.startswith('"'):
        end = cmd.find('"', 1)
        if end > 0:
            return os.path.expandvars(cmd[1:end])
    parts = cmd.split()
    if parts:
        return os.path.expandvars(parts[0])
    return None


def scan_orphan_files() -> list[dict]:
    """Scan installer leftovers in common user folders and system root."""
    from core.cleanup import _scan_installer_packages

    orphans: list[dict] = []
    for item in _scan_installer_packages():
        path = str(item.get("path", ""))
        if not path:
            continue
        orphans.append(
            {
                "path": path,
                "name": os.path.basename(path) or path,
                "size": _coerce_int(item.get("size", 0)),
                "type": "installer_residue",
            }
        )

    return orphans


def clean_registry_residue(items: list[dict], on_progress: ProgressCallback | None = None) -> dict:
    """Legacy registry clean entry kept for compatibility."""
    if not is_admin():
        return {"removed": 0, "failed": 0, "needs_elevation": True}

    removed = 0
    failed = 0
    total = len(items)

    for index, item in enumerate(items, start=1):
        if on_progress:
            on_progress(
                {
                    "phase": "cleaning",
                    "current": item.get("name", ""),
                    "index": index,
                    "total": total,
                }
            )

        try:
            _clean_registry_item(item)
            removed += 1
        except OSError:
            failed += 1

    log_event("deep_clean_registry", removed=removed, failed=failed)
    return {"removed": removed, "failed": failed, "needs_elevation": False}


def _reg_val(key, name):
    try:
        val, _ = winreg.QueryValueEx(key, name)
        return val
    except OSError:
        return None


def scan_empty_folders() -> list[dict]:
    """Scan empty folders in common user locations."""
    results: list[dict] = []
    scan_roots = [
        os.path.join(_home(), "Downloads"),
        os.path.join(_home(), "Desktop"),
        os.path.join(_home(), "Documents"),
        _local(),
    ]

    for root_dir in scan_roots:
        if not os.path.isdir(root_dir):
            continue
        try:
            for dirpath, _dirnames, _filenames in os.walk(root_dir, topdown=False):
                if dirpath == root_dir:
                    continue
                try:
                    if not os.listdir(dirpath):
                        results.append({"path": dirpath, "type": "empty_folder"})
                except (PermissionError, OSError):
                    pass
        except (PermissionError, OSError):
            pass

    return results


def scan_broken_shortcuts() -> list[dict]:
    """Scan broken desktop and Start Menu shortcuts."""
    results: list[dict] = []
    scan_dirs = [
        os.path.join(_home(), "Desktop"),
        os.path.join(_programdata(), "Microsoft", "Windows", "Start Menu", "Programs"),
        os.path.join(_home(), "AppData", "Roaming", "Microsoft", "Windows", "Start Menu", "Programs"),
    ]

    try:
        import pythoncom  # noqa: F401
        from win32com.client import Dispatch

        shell = Dispatch("WScript.Shell")
    except Exception:
        return results

    for scan_dir in scan_dirs:
        if not os.path.isdir(scan_dir):
            continue
        try:
            for dirpath, _dirs, files in os.walk(scan_dir):
                for file_name in files:
                    if not file_name.lower().endswith(".lnk"):
                        continue
                    shortcut_path = os.path.join(dirpath, file_name)
                    try:
                        shortcut = shell.CreateShortCut(shortcut_path)
                        target = shortcut.Targetpath
                        if target and not os.path.exists(target):
                            results.append(
                                {
                                    "path": shortcut_path,
                                    "target": target,
                                    "name": file_name,
                                    "size": os.path.getsize(shortcut_path) if os.path.exists(shortcut_path) else 0,
                                    "type": "broken_shortcut",
                                }
                            )
                    except Exception:
                        pass
        except (PermissionError, OSError):
            pass

    return results


def scan_system_junk() -> list[dict]:
    """Scan system dumps, reports, caches and logs."""
    from core.cleanup import _collect_deletable_files
    results: list[dict] = []
    junk_paths = [
        (os.path.join(_windir(), "MEMORY.DMP"), "memory_dump"),
        (os.path.join(_windir(), "Minidump"), "minidump"),
        (os.path.join(_local(), "CrashDumps"), "crash_dumps"),
        (os.path.join(_programdata(), "Microsoft", "Windows", "WER", "ReportQueue"), "wer_report"),
        (os.path.join(_programdata(), "Microsoft", "Windows", "WER", "ReportArchive"), "wer_archive"),
        (os.path.join(_local(), "Microsoft", "Windows", "WER"), "wer_local"),
        (os.path.join(_windir(), "SoftwareDistribution", "Download"), "update_cache"),
        (os.path.join(_windir(), "Logs"), "windows_logs"),
        (os.path.join(_windir(), "debug"), "debug_logs"),
        (os.path.join(_windir(), "LiveKernelReports"), "kernel_reports"),
        (os.path.join(_programdata(), "Microsoft", "Windows", "DeliveryOptimization", "Cache"), "delivery_opt"),
    ]

    for path, junk_type in junk_paths:
        if not os.path.exists(path):
            continue
        try:
            # 使用与清理同口径的可删文件统计，避免扫描虚高
            if os.path.isfile(path):
                manifest, size, _ = _collect_deletable_files(path)
            else:
                manifest, size, _ = _collect_deletable_files(path)
            if size <= 0:
                continue
            results.append(
                {
                    "path": path,
                    "name": os.path.basename(path) or path,
                    "size": size,
                    "manifest": manifest,
                    "type": junk_type,
                }
            )
        except (PermissionError, OSError):
            pass

    return results


def _dir_size_quick(path: str) -> int:
    total = 0
    try:
        for root, dirs, files in os.walk(path):
            dirs[:] = [directory for directory in dirs if not os.path.islink(os.path.join(root, directory))]
            for file_name in files:
                try:
                    total += os.path.getsize(os.path.join(root, file_name))
                except OSError:
                    pass
    except (PermissionError, OSError):
        pass
    return total



def scan_stubborn_cache() -> list[dict]:
    """Scan safe app-specific caches that users usually perceive as stubborn leftovers."""
    from core import cleanup as cleanup_core

    cache_ids = [
        "electron_app_cache",
        "creative_app_cache",
        "chinese_app_cache",
        "dev_cache",
        "office_cache",
        "game_cache",
        "media_cache",
        "uwp_cache",
        "dotnet_bundle_cache",
        "vscode_cached_extensions",
        "updater_residue",
        "logs_and_crash",
        "wer_reports",
    ]
    try:
        raw_items = cleanup_core.scan(ids=cache_ids)
    except Exception as exc:
        log_event("deep_scan_error", category="stubborn_cache", error=str(exc))
        return []

    results: list[dict] = []
    for item in raw_items:
        if not isinstance(item, dict):
            continue
        item_id = str(item.get("id") or "")
        if item_id not in cache_ids:
            continue
        results.append(
            {
                "id": item_id,
                "name": str(item.get("name_zh") or item.get("name_en") or item_id),
                "name_zh": str(item.get("name_zh") or item.get("name_en") or item_id),
                "name_en": str(item.get("name_en") or item.get("name_zh") or item_id),
                "detail_zh": str(item.get("warn_zh") or item.get("primary_path") or ""),
                "detail_en": str(item.get("warn_en") or item.get("primary_path") or ""),
                "path": str(item.get("primary_path") or ""),
                "size": int(item.get("size") or 0),
                "risk": str(item.get("risk") or "low"),
                "manifest": list(item.get("manifest", []) or []),
                "locked": bool(item.get("locked")),
                "type": "stubborn_cache",
            }
        )
    return results

def _delete_file(path: str) -> tuple[int, bool]:
    if not os.path.isfile(path):
        return 0, True
    try:
        size = os.path.getsize(path)
        os.remove(path)
        return size, False
    except OSError:
        return 0, True


def _delete_dir_contents(path: str) -> tuple[int, bool]:
    freed = 0
    failed = False

    for root, dirs, files in os.walk(path, topdown=False):
        for file_name in files:
            file_path = os.path.join(root, file_name)
            try:
                file_size = os.path.getsize(file_path)
                os.remove(file_path)
                freed += file_size
            except OSError:
                failed = True
        for dir_name in dirs:
            dir_path = os.path.join(root, dir_name)
            try:
                os.rmdir(dir_path)
            except OSError:
                failed = True

    return freed, failed


def _scan_duplicate_items() -> list[dict]:
    groups = duplicate.scan_duplicates(min_size=_DUPLICATE_MIN_SIZE)
    results: list[dict] = []

    for index, group in enumerate(groups):
        if not isinstance(group, list) or len(group) < 2:
            continue
        if not all(isinstance(file_info, dict) for file_info in group):
            continue
        sample_path = str(group[0].get("path", ""))
        sample_name = os.path.basename(sample_path) or f"Duplicate Group {index + 1}"
        waste_bytes = sum(_coerce_int(file_info.get("size", 0)) for file_info in group if not file_info.get("keep"))
        group_hash = str(group[0].get("hash", index))
        results.append(
            {
                "key": f"duplicates:{group_hash}",
                "id": group_hash,
                "name": sample_name,
                "name_zh": sample_name,
                "name_en": sample_name,
                "detail_zh": f"{len(group)} 个相同文件",
                "detail_en": f"{len(group)} identical files",
                "path": sample_path,
                "size": waste_bytes,
                "duplicate_count": len(group),
                "files": group,
                "type": "duplicate_group",
            }
        )

    return results


_PRIVACY_DETAILS: dict[str, tuple[str, str]] = {
    "shellbags": ("\u8bb0\u5f55\u8bbf\u95ee\u8fc7\u7684\u6587\u4ef6\u5939\u548c\u8d44\u6e90\u7ba1\u7406\u5668\u89c6\u56fe\u75d5\u8ff9", "Records visited folders and Explorer view traces"),
    "userassist": ("\u8bb0\u5f55\u7a0b\u5e8f\u542f\u52a8\u6b21\u6570\u548c\u6700\u8fd1\u6267\u884c\u75d5\u8ff9", "Records application launches and execution traces"),
    "muicache": ("\u4fdd\u7559\u7a0b\u5e8f\u663e\u793a\u540d\u79f0\u548c\u6267\u884c\u6b8b\u7559", "Keeps cached app display names and execution residue"),
    "bam_dam": ("\u8bb0\u5f55\u540e\u53f0\u6d3b\u52a8\u548c\u7a0b\u5e8f\u4f7f\u7528\u65f6\u95f4\u75d5\u8ff9", "Tracks background activity and program usage timing"),
    "appcompat_cache": ("\u4fdd\u7559\u7a0b\u5e8f\u6267\u884c\u517c\u5bb9\u6027\u7f13\u5b58\u75d5\u8ff9", "Keeps application execution compatibility traces"),
    "network_drive_mru": ("\u8bb0\u5f55\u6620\u5c04\u8fc7\u7684\u7f51\u7edc\u9a71\u52a8\u5668\u5386\u53f2", "Records mapped network drive history"),
    "typed_paths": ("\u8bb0\u5f55\u8d44\u6e90\u7ba1\u7406\u5668\u5730\u5740\u680f\u8f93\u5165\u5386\u53f2", "Records Explorer address bar history"),
    "comdlg32": ("\u8bb0\u5f55\u6253\u5f00/\u4fdd\u5b58\u5bf9\u8bdd\u6846\u548c\u6700\u8fd1\u8def\u5f84\u5386\u53f2", "Records open/save dialog and recent path history"),
    "windows_timeline": ("\u8bb0\u5f55\u8de8\u8bbe\u5907\u6d3b\u52a8\u65f6\u95f4\u7ebf\u548c\u6700\u8fd1\u64cd\u4f5c\u75d5\u8ff9", "Records timeline activities and recent actions across devices"),
    "notification_history": ("\u4fdd\u7559\u901a\u77e5\u4e2d\u5fc3\u7684\u5e94\u7528\u6d88\u606f\u5386\u53f2", "Keeps notification center message history"),
    "run_history": ("\u8bb0\u5f55\u8fd0\u884c\u6846\u8f93\u5165\u8fc7\u7684\u547d\u4ee4", "Records commands typed into the Run dialog"),
    "search_history": ("\u8bb0\u5f55\u5f00\u59cb\u83dc\u5355\u548c\u8d44\u6e90\u7ba1\u7406\u5668\u641c\u7d22\u5386\u53f2", "Records Start menu and Explorer search history"),
    "recent_files": ("\u8bb0\u5f55\u6700\u8fd1\u6253\u5f00\u7684\u6587\u4ef6\u548c\u5165\u53e3\u75d5\u8ff9", "Records recently opened files and entry points"),
    "lnk_history": ("\u8bb0\u5f55\u4efb\u52a1\u680f\u548c\u5f00\u59cb\u83dc\u5355\u6700\u8fd1\u9879\u76ee\u75d5\u8ff9", "Records taskbar and Start menu recent item traces"),
}


def _scan_privacy_items() -> list[dict]:
    scanned = privacy.scan_privacy()
    if not isinstance(scanned, list):
        return []

    results: list[dict] = []
    forensic_priority = {"shellbags", "userassist", "muicache", "bam_dam", "appcompat_cache", "network_drive_mru", "typed_paths", "comdlg32", "windows_timeline", "notification_history", "run_history", "search_history", "recent_files", "lnk_history", "usb_history"}
    supported_high_risk: set[str] = set()

    for entry in scanned:
        if not isinstance(entry, dict):
            continue

        privacy_id = str(entry.get("id", ""))
        if entry.get("type") == "info_only":
            continue
        if entry.get("risk") == "high" and privacy_id not in supported_high_risk:
            continue

        name_zh = str(entry.get("name_zh") or privacy_id)
        name_en = str(entry.get("name_en") or privacy_id)
        detail_zh, detail_en = _PRIVACY_DETAILS.get(privacy_id, ("", ""))
        if privacy_id == "usb_history":
            detail_zh = "\u6e05\u7406\u5f53\u524d\u7528\u6237\u7684 MountPoints2 USB \u6302\u8f7d\u75d5\u8ff9\uff0c\u4e0d\u78b0\u7cfb\u7edf\u8bbe\u5907\u679a\u4e3e\u4e3b\u6811"
            detail_en = "Clean current-user MountPoints2 USB mount traces without touching system device-enumeration roots"
        risk = entry.get("risk", "low")
        if privacy_id in {"shellbags", "userassist", "appcompat_cache"}:
            risk = "medium"
        results.append(
            {
                "key": f"privacy:{privacy_id}",
                "id": privacy_id,
                "privacy_id": privacy_id,
                "name": name_zh,
                "name_zh": name_zh,
                "name_en": name_en,
                "detail_zh": detail_zh,
                "detail_en": detail_en,
                "size": _coerce_int(entry.get("estimated_size", 0)),
                "risk": risk,
                "type": "privacy_target",
                "forensic_priority": privacy_id in forensic_priority,
            }
        )

    results.sort(key=lambda item: (0 if item.get("forensic_priority") else 1, -_coerce_int(item.get("size", 0)), str(item.get("name_zh") or item.get("name") or "")))
    return results



def _scan_browser_deep_items() -> list[dict]:
    """包装浏览器深度扫描结果为 deep_clean 格式。"""
    scanned = browser.scan_browser_deep()
    results: list[dict] = []
    for entry in scanned:
        if not isinstance(entry, dict):
            continue
        if entry.get("is_info_only"):
            continue
        bid = str(entry.get("id", ""))
        browser_name = str(entry.get("browser_name", ""))
        locked = bool(entry.get("locked"))
        needs_close = bool(entry.get("needs_close"))
        state_zh = '需关闭浏览器后清理' if locked else ('建议关闭浏览器' if needs_close else '可清理')
        state_en = 'Close browser before cleaning' if locked else ('Recommended to close browser' if needs_close else 'Ready')
        results.append({
            "key": f"browser_deep:{bid}",
            "id": bid,
            "name": str(entry.get("name_zh") or bid),
            "name_zh": str(entry.get("name_zh") or bid),
            "name_en": str(entry.get("name_en") or bid),
            "detail_zh": f"{browser_name} - {state_zh}",
            "detail_en": f"{browser_name} - {state_en}",
            "size": _coerce_int(entry.get("size", 0)),
            "paths": entry.get("paths", []),
            "risk": entry.get("risk", "low"),
            "locked": locked,
            "needs_close": needs_close,
            "strategy": entry.get("strategy", "dir"),
            "type": "browser_deep",
            "browser_id": entry.get("browser", ""),
            "browser_name": browser_name,
        })
    return results



def _normalize_item(category_id: str, item: dict, index: int) -> dict:
    result = dict(item)
    result["category"] = category_id

    if "key" not in result:
        token = result.get("id") or result.get("path") or result.get("name") or index
        result["key"] = f"{category_id}:{token}"

    if "name" not in result:
        result["name"] = result.get("name_zh") or result.get("name_en") or result.get("path") or result["key"]

    result.setdefault("detail_zh", result.get("path", ""))
    result.setdefault("detail_en", result.get("path", ""))
    result["size"] = _coerce_int(result.get("size", 0))
    return result





def _registry_value_group_size(hive, parent: str) -> int:
    total = 0
    try:
        key = winreg.OpenKey(hive, parent, access=winreg.KEY_READ)
    except OSError:
        return 0
    try:
        index = 0
        while True:
            try:
                name, value, _ = winreg.EnumValue(key, index)
                index += 1
                if not name:
                    continue
                if isinstance(value, bytes):
                    total += len(value)
                elif isinstance(value, str):
                    total += len(value.encode('utf-16-le'))
                else:
                    total += 64
            except OSError:
                break
    finally:
        winreg.CloseKey(key)
    return total



def _registry_tree_size(hive, parent: str) -> int:
    total = 0
    try:
        key = winreg.OpenKey(hive, parent, access=winreg.KEY_READ)
    except OSError:
        return 0
    try:
        index = 0
        while True:
            try:
                name, value, _ = winreg.EnumValue(key, index)
                index += 1
                total += len(name.encode('utf-16-le')) + 16
                if isinstance(value, bytes):
                    total += len(value)
                elif isinstance(value, str):
                    total += len(value.encode('utf-16-le'))
                else:
                    total += 64
            except OSError:
                break
        sub_index = 0
        while True:
            try:
                sub_name = winreg.EnumKey(key, sub_index)
                sub_index += 1
                total += len(sub_name.encode('utf-16-le')) + _registry_tree_size(hive, parent + '\\' + sub_name)
            except OSError:
                break
    finally:
        winreg.CloseKey(key)
    return total



def scan_windows_usage_traces() -> list[dict]:
    """扫描最近文件、Jump List、ThumbCache 和常见 Explorer/对话框历史。"""
    results: list[dict] = []
    path_targets = [
        (os.path.join(_home(), 'AppData', 'Roaming', 'Microsoft', 'Windows', 'Recent'), 'recent_docs', '最近打开文档', 'Recent Documents', 'low'),
        (os.path.join(_home(), 'AppData', 'Roaming', 'Microsoft', 'Windows', 'Recent', 'AutomaticDestinations'), 'jump_lists_auto', '任务栏最近记录', 'Jump Lists', 'medium'),
        (os.path.join(_home(), 'AppData', 'Roaming', 'Microsoft', 'Windows', 'Recent', 'CustomDestinations'), 'jump_lists_custom', '自定义 Jump List', 'Custom Jump Lists', 'medium'),
        (os.path.join(_local(), 'Microsoft', 'Windows', 'Explorer'), 'thumbcache', '缩略图数据库', 'Explorer ThumbCache', 'low'),
        (os.path.join(_home(), 'AppData', 'Roaming', 'Microsoft', 'Office', 'Recent'), 'office_recent', 'Office 最近文件', 'Office Recent Files', 'medium'),
        (os.path.join(_home(), 'AppData', 'Roaming', 'Microsoft', 'Windows', 'PowerShell', 'PSReadLine', 'ConsoleHost_history.txt'), 'powershell_history', 'PowerShell 历史', 'PowerShell History', 'medium'),
    ]
    for path, target_id, name_zh, name_en, risk in path_targets:
        if not os.path.exists(path):
            continue
        try:
            size = os.path.getsize(path) if os.path.isfile(path) else _dir_size_quick(path)
        except (OSError, PermissionError):
            continue
        if size <= 0:
            continue
        results.append({
            'key': f'usage_traces:{target_id}',
            'id': target_id,
            'name': name_zh,
            'name_zh': name_zh,
            'name_en': name_en,
            'detail_zh': path,
            'detail_en': path,
            'path': path,
            'size': size,
            'risk': risk,
            'type': 'usage_trace_path',
        })

    reg_groups = [
        (winreg.HKEY_CURRENT_USER, r'Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU', 'run_mru', '运行框历史', 'Run Dialog History', 'medium'),
        (winreg.HKEY_CURRENT_USER, r'Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths', 'typed_paths', '资源管理器地址栏历史', 'Explorer Address Bar History', 'medium'),
        (winreg.HKEY_CURRENT_USER, r'Software\Microsoft\Windows\CurrentVersion\Explorer\WordWheelQuery', 'wordwheel', '资源管理器搜索历史', 'Explorer Search History', 'medium'),
    ]
    for hive, parent, target_id, name_zh, name_en, risk in reg_groups:
        size = _registry_value_group_size(hive, parent)
        if size <= 0:
            continue
        results.append({
            'key': f'usage_traces:{target_id}',
            'id': target_id,
            'name': name_zh,
            'name_zh': name_zh,
            'name_en': name_en,
            'detail_zh': parent,
            'detail_en': parent,
            'path': parent,
            'size': size,
            'risk': risk,
            'type': 'registry_values_group',
            'hive': hive,
            'parent': parent,
        })

    reg_trees = [
        (winreg.HKEY_CURRENT_USER, r'Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU', 'open_save_pidl', '打开/保存对话框历史', 'Open/Save Dialog History', 'medium'),
        (winreg.HKEY_CURRENT_USER, r'Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\LastVisitedPidlMRU', 'last_visited_pidl', '最近访问目录历史', 'Last Visited Dialog History', 'medium'),
        (winreg.HKEY_CURRENT_USER, r'Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache', 'muicache', '应用显示名称缓存', 'Application MuiCache', 'low'),
    ]
    for hive, parent, target_id, name_zh, name_en, risk in reg_trees:
        size = _registry_tree_size(hive, parent)
        if size <= 0:
            continue
        results.append({
            'key': f'usage_traces:{target_id}',
            'id': target_id,
            'name': name_zh,
            'name_zh': name_zh,
            'name_en': name_en,
            'detail_zh': parent,
            'detail_en': parent,
            'path': parent,
            'size': size,
            'risk': risk,
            'type': 'registry_tree',
            'hive': hive,
            'parent': parent,
        })
    return results

def deep_scan_all(on_progress: ProgressCallback | None = None) -> dict:
    """Run advanced cleanup scanners grouped by user value."""
    groups = [
        {
            "id": "usage_traces",
            "name": "\u9690\u79c1\u75d5\u8ff9",
            "name_en": "Privacy Traces",
            "risk": "medium",
            "default_selected": True,
            "value_zh": "\u6e05\u9664\u6700\u8fd1\u8bb0\u5f55\u3001\u641c\u7d22\u5386\u53f2\u548c\u5e94\u7528\u4f7f\u7528\u75d5\u8ff9\u3002",
            "value_en": "Remove recent lists, search history and app usage traces.",
            "warning_zh": "\u4f1a\u4e22\u5931\u6700\u8fd1\u6253\u5f00\u3001\u641c\u7d22\u5efa\u8bae\u7b49\u4fbf\u6377\u8bb0\u5f55\u3002",
            "warning_en": "You will lose recent items, search suggestions and similar convenience history.",
            "scanners": [
                ("usage_traces", scan_windows_usage_traces),
                ("privacy", _scan_privacy_items),
            ],
        },
        {
            "id": "browser_residue",
            "name": "\u6d4f\u89c8\u5668\u6df1\u5c42\u6570\u636e",
            "name_en": "Browser Deep Data",
            "risk": "medium",
            "default_selected": False,
            "value_zh": "\u5904\u7406\u666e\u901a\u6e05\u7406\u4e0d\u4f1a\u78b0\u7684\u5386\u53f2\u3001Cookies\u3001\u4f1a\u8bdd\u548c\u7ad9\u70b9\u6570\u636e\u3002",
            "value_en": "Handle history, cookies, sessions and site data that regular cleanup does not touch.",
            "warning_zh": "\u53ef\u80fd\u9000\u51fa\u7f51\u7ad9\u767b\u5f55\uff0c\u5173\u95ed\u6d4f\u89c8\u5668\u540e\u6548\u679c\u66f4\u5b8c\u6574\u3002",
            "warning_en": "May sign you out of websites. Results are better after closing browsers.",
            "scanners": [
                ("browser_deep", _scan_browser_deep_items),
            ],
        },
        {
            "id": "app_residue",
            "name": "\u6b8b\u7559\u4fee\u590d",
            "name_en": "Residue Cleanup",
            "risk": "medium",
            "default_selected": False,
            "value_zh": "\u53ea\u5904\u7406\u5378\u8f7d\u6b8b\u7559\u952e\u3001\u65ad\u5f00\u7684\u5feb\u6377\u65b9\u5f0f\u548c\u7a7a\u6587\u4ef6\u5939\u3002",
            "value_en": "Only clean uninstall leftovers, broken shortcuts and empty folders.",
            "warning_zh": "\u4e0d\u518d\u81ea\u52a8\u5904\u7406\u6587\u4ef6\u5173\u8054\u3001COM\u3001\u542f\u52a8\u9879\u6216\u9632\u706b\u5899\u89c4\u5219\uff0c\u964d\u4f4e\u8bef\u4f24\u98ce\u9669\u3002",
            "warning_en": "File associations, COM entries, startup items and firewall rules are no longer auto-cleaned to reduce breakage risk.",
            "scanners": [
                ("registry", scan_registry_residue),
                ("broken_shortcuts", scan_broken_shortcuts),
                ("empty_folders", scan_empty_folders),
            ],
        },
        # Duplicate detection is intentionally kept out of the quick deep scan.
        # It hashes large parts of the user profile and can take tens of seconds;
        # the dedicated duplicate-files workflow can opt into it explicitly.
    ]

    # Keep the landing scan responsive. Privacy traces and residue reports are
    # informational-only in the current safe mode and remain available through
    # their dedicated scanners; browser residue is the only actionable group here.
    groups = [group for group in groups if group["id"] == "browser_residue"]

    categories: list[dict] = []
    total_items = 0
    total_size = 0

    for index, group in enumerate(groups, start=1):
        if on_progress:
            on_progress(
                {
                    "phase": "scanning",
                    "category": group["id"],
                    "category_name": group["name"],
                    "index": index,
                    "total": len(groups),
                }
            )

        normalized: list[dict] = []
        for source_category, scanner in group["scanners"]:
            try:
                items = scanner()
            except Exception as exc:
                log_event("deep_scan_error", category=source_category, error=str(exc))
                items = []

            for item_index, item in enumerate(items):
                if not isinstance(item, dict):
                    log_event("deep_scan_bad_item", category=source_category, item_type=type(item).__name__)
                    continue
                try:
                    normalized_item = _normalize_item(group["id"], item, item_index)
                    normalized_item["source_category"] = source_category
                    normalized_item.setdefault("group_value_zh", group["value_zh"])
                    normalized_item.setdefault("group_value_en", group["value_en"])
                    normalized_item.setdefault("group_warning_zh", group["warning_zh"])
                    normalized_item.setdefault("group_warning_en", group["warning_en"])
                    normalized.append(normalized_item)
                except Exception as exc:
                    log_event("deep_scan_bad_item", category=source_category, item_type=type(item).__name__, error=str(exc))

        normalized = [item for item in normalized if not item.get("is_info_only")]
        category_size = sum(_coerce_int(item.get("size", 0)) for item in normalized)
        if not normalized:
            continue
        categories.append(
            {
                "id": group["id"],
                "name": group["name"],
                "name_en": group["name_en"],
                "items": normalized,
                "count": len(normalized),
                "size": category_size,
                "risk": group["risk"],
                "value_zh": group["value_zh"],
                "value_en": group["value_en"],
                "warning_zh": group["warning_zh"],
                "warning_en": group["warning_en"],
                "default_selected": group["default_selected"],
            }
        )
        total_items += len(normalized)
        total_size += category_size

    if on_progress:
        on_progress({"phase": "scan_done", "total_items": total_items, "total_size": total_size})

    return {
        "categories": categories,
        "summary": {
            "total_items": total_items,
            "total_size": total_size,
            "value_zh": "\u8fd9\u91cc\u53ea\u5904\u7406\u666e\u901a\u6e05\u7406\u4e0d\u4f1a\u9ed8\u8ba4\u5904\u7406\u7684\u75d5\u8ff9\u3001\u6b8b\u7559\u548c\u91cd\u590d\u5185\u5bb9\u3002",
            "value_en": "This page only handles traces, leftovers and duplicates that regular cleanup does not target by default.",
        },
    }


def _collect_involved_drives(selected_items: dict) -> set[str]:
    drives: set[str] = set()

    for items in selected_items.values():
        for item in items:
            path = item.get("path")
            if isinstance(path, str) and path:
                drive = os.path.splitdrive(path)[0]
                if drive:
                    drives.add(drive.upper() + "\\")

            files = item.get("files")
            if isinstance(files, list):
                for file_info in files:
                    file_path = file_info.get("path")
                    if not isinstance(file_path, str) or not file_path:
                        continue
                    drive = os.path.splitdrive(file_path)[0]
                    if drive:
                        drives.add(drive.upper() + "\\")

    if not drives:
        system_drive = os.environ.get("SYSTEMDRIVE", "C:")
        drives.add(system_drive.upper() + "\\")

    return drives


def _clean_path_item(category_id: str, item: dict) -> tuple[int, int, int]:
    path = str(item.get("path") or "")
    item_type = str(item.get("type") or "")

    if category_id == "registry":
        _clean_registry_item(item)
        return 1, 0, 0

    if item_type in {"registry_values_group", "registry_tree"}:
        _clean_registry_trace(item)
        return 1, 0, 0

    if not path:
        return 0, 1, 0

    if category_id == "empty_folders":
        os.rmdir(path)
        return 1, 0, 0

    if category_id in {"broken_shortcuts", "orphan_files"}:
        freed, failed = _delete_file(path)
        return (0 if failed else 1), (1 if failed else 0), freed

    if category_id in {"system_junk", "usage_traces"}:
        # 优先使用扫描阶段生成的 manifest，保证同口径
        manifest = item.get("manifest")
        if manifest:
            freed = 0
            failed = False
            for entry in manifest:
                f, fail = _delete_file(entry["path"])
                freed += f
                if fail:
                    failed = True
            return (0 if failed else 1), (1 if failed else 0), freed
        if os.path.isfile(path):
            freed, failed = _delete_file(path)
        else:
            freed, failed = _delete_dir_contents(path)
        return (0 if failed else 1), (1 if failed else 0), freed

    return 0, 1, 0


def deep_clean_all(selected_items: dict, on_progress: ProgressCallback | None = None) -> dict:
    """Clean selected advanced-cleanup items."""
    # Registry traces, uninstall residue and broad cache buckets can remove
    # state that Windows or development tools need. They remain scan-only until
    # they have a dedicated, item-level safety model.
    safe_category_ids = {"browser_residue", "duplicates"}
    selected_items = {
        category_id: [item for item in (items or []) if isinstance(item, dict) and not item.get("is_info_only")]
        for category_id, items in selected_items.items()
        if category_id in safe_category_ids
    }
    categories = [category_id for category_id, items in selected_items.items() if items]
    if not categories:
        result = {"freed": 0, "estimated_freed": 0, "cleaned": 0, "failed": 0, "reboot_pending": False, "by_category": {}}
        if on_progress:
            on_progress({"phase": "done", **result})
        return result

    total_cleaned = 0
    total_failed = 0
    estimated_freed = 0
    file_freed = 0
    by_category: dict[str, dict] = {}

    for index, category_id in enumerate(categories, start=1):
        items = [item for item in (selected_items.get(category_id) or []) if isinstance(item, dict)]
        category_estimated = sum(_coerce_int(item.get("size", 0)) for item in items)
        estimated_freed += category_estimated

        if on_progress:
            on_progress(
                {
                    "phase": "cleaning",
                    "category": category_id,
                    "index": index - 1,
                    "total": len(categories),
                    "estimated_freed": estimated_freed,
                    "freed": file_freed,
                }
            )

        category_cleaned = 0
        category_failed = 0
        category_freed = 0
        grouped: dict[str, list[dict]] = {}
        for item in items:
            grouped.setdefault(str(item.get("source_category") or category_id), []).append(item)

        try:
            for source_category, source_items in grouped.items():
                if source_category == "duplicates":
                    for item in source_items:
                        files = item.get("files") if isinstance(item.get("files"), list) else None
                        if not files:
                            continue
                        result = duplicate.delete_duplicates([files], "largest_path", keep_path=str(item.get("keep_path") or ""))
                        category_cleaned += int(result.get("deleted", 0) or 0)
                        category_failed += int(result.get("failed", 0) or 0)
                        category_freed += int(result.get("freed", 0) or 0)
                    continue

                if source_category == "privacy":
                    item_ids = [str(item.get("privacy_id") or item.get("id") or "") for item in source_items]
                    item_ids = [item_id for item_id in item_ids if item_id]
                    result = privacy.clean_privacy(item_ids)
                    category_cleaned += int(result.get("cleaned", 0) or 0)
                    category_failed += int(result.get("failed", 0) or 0)
                    category_freed += int(result.get("freed", 0) or 0)
                    continue

                if source_category == "browser_deep":
                    for item in source_items:
                        if item.get("locked"):
                            category_failed += 1
                            continue
                        for path in item.get("paths", []):
                            if os.path.isfile(path):
                                freed, failed = _delete_file(path)
                            elif os.path.isdir(path):
                                freed, failed = _delete_dir_contents(path)
                            else:
                                continue
                            category_freed += freed
                            if failed:
                                category_failed += 1
                            else:
                                category_cleaned += 1
                    continue

                if source_category in {"registry", "broken_shortcuts", "empty_folders", "orphan_files", "system_junk", "usage_traces"}:
                    for item in source_items:
                        cleaned, failed, freed = _clean_path_item(source_category, item)
                        category_cleaned += cleaned
                        category_failed += failed
                        category_freed += freed
                    continue
        except Exception as exc:
            log_event("deep_clean_execute_error", category=category_id, error=str(exc))
            category_failed += len(items)

        total_cleaned += category_cleaned
        total_failed += category_failed
        file_freed += category_freed
        by_category[category_id] = {
            "cleaned": category_cleaned,
            "failed": category_failed,
            "freed": category_freed,
        }

        if on_progress:
            on_progress(
                {
                    "phase": "progress",
                    "category": category_id,
                    "index": index,
                    "total": len(categories),
                    "freed": file_freed,
                    "estimated_freed": estimated_freed,
                    "cleaned": total_cleaned,
                    "failed": total_failed,
                }
            )

    result = {
        "freed": file_freed,
        "estimated_freed": estimated_freed,
        "cleaned": total_cleaned,
        "failed": total_failed,
        "reboot_pending": False,
        "by_category": by_category,
    }
    if on_progress:
        on_progress({"phase": "done", **result})
    return result
