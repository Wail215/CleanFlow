"""Privacy cleanup module."""
from __future__ import annotations

import os
import shutil
import subprocess
import winreg
from pathlib import Path
from typing import Callable

from core.logging_utils import log_event

ProgressCallback = Callable[[dict], None]


_SAFE_PRIVACY_IDS = {
    "recent_files",
    "recent_docs",
    "clipboard",
    "thumbnail_cache",
    "typed_urls",
    "lnk_history",
    "windows_timeline",
    "notification_history",
    "cryptnet_cache",
    "tracing_logs",
    "wer_reports",
    "invalid_shortcuts",
    "icon_cache",
}


_PROTECTED_REGISTRY_PREFIXES: dict[int, tuple[str, ...]] = {
    winreg.HKEY_LOCAL_MACHINE: (
        r"SYSTEM\CurrentControlSet\Enum",
        r"SYSTEM\CurrentControlSet\Control\Class",
        r"SYSTEM\CurrentControlSet\Services",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer",
    ),
}


def _is_protected_registry_path(hive: int, path: str) -> bool:
    prefixes = _PROTECTED_REGISTRY_PREFIXES.get(hive, ())
    normalized = str(path or "").strip("\\").lower()
    for prefix in prefixes:
        prefix_norm = prefix.strip("\\").lower()
        if normalized == prefix_norm or normalized.startswith(prefix_norm + "\\"):
            return True
    return False


def _home() -> str:
    return os.environ.get("USERPROFILE", str(Path.home()))


def _local() -> str:
    return os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local"))


def _roaming() -> str:
    return os.environ.get("APPDATA", str(Path.home() / "AppData" / "Roaming"))


def _find_timeline_dbs(local: str) -> list[str]:
    """Find Windows Timeline database directories."""
    base = os.path.join(local, "ConnectedDevicesPlatform")
    paths = []
    if not os.path.isdir(base):
        return paths
    try:
        for entry in os.scandir(base):
            if entry.is_dir():
                paths.append(entry.path)
    except OSError:
        pass
    return paths


def scan_privacy() -> list[dict]:
    """Scan privacy items and return cleanable entries."""
    items = []

    for target in _privacy_targets():
        if target.get("id") not in _SAFE_PRIVACY_IDS:
            continue
        size = _estimate_size(target)
        items.append({
            **target,
            "estimated_size": size,
        })

    return items


def _estimate_size(target: dict) -> int:
    total = 0
    for path in target.get("paths", []):
        if os.path.isfile(path):
            try:
                total += os.path.getsize(path)
            except OSError:
                pass
        elif os.path.isdir(path):
            for root, dirs, files in os.walk(path):
                dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(root, d))]
                for f in files:
                    try:
                        total += os.path.getsize(os.path.join(root, f))
                    except OSError:
                        pass

    if target.get("type") in ("registry", "registry_tree") and not total:
        total = _estimate_registry_size(target.get("registry", []))
    return total


def _estimate_registry_size(entries: list[dict]) -> int:
    """Estimate registry footprint by entry count."""
    count = 0
    for entry in entries:
        try:
            key = winreg.OpenKey(entry["hive"], entry["path"], access=winreg.KEY_READ)
            info = winreg.QueryInfoKey(key)
            count += info[0] + info[1]
            winreg.CloseKey(key)
        except OSError:
            pass
    return count * 256


def _privacy_targets() -> list[dict]:
    home = _home()
    local = _local()
    roaming = _roaming()

    return [
        {
            "id": "recent_files",
            "name_zh": "Recent Files",
            "name_en": "Recent Files",
            "paths": [os.path.join(roaming, r"Microsoft\Windows\Recent")],
            "type": "dir",
            "risk": "low",
        },
        {
            "id": "recent_docs",
            "name_zh": "Office Recent Documents",
            "name_en": "Office Recent Documents",
            "paths": [
                os.path.join(roaming, r"Microsoft\Office\Recent"),
            ],
            "type": "dir",
            "risk": "low",
        },
        {
            "id": "run_history",
            "name_zh": "Run Dialog History",
            "name_en": "Run Dialog History",
            "paths": [],
            "type": "registry",
            "registry": [
                {
                    "hive": winreg.HKEY_CURRENT_USER,
                    "path": r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RunMRU",
                    "action": "clear_values",
                }
            ],
            "risk": "low",
        },
        {
            "id": "search_history",
            "name_zh": "Start Menu Search History",
            "name_en": "Start Menu Search History",
            "paths": [],
            "type": "registry",
            "registry": [
                {
                    "hive": winreg.HKEY_CURRENT_USER,
                    "path": r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\WordWheelQuery",
                    "action": "clear_values",
                }
            ],
            "risk": "low",
        },
        {
            "id": "clipboard",
            "name_zh": "Clipboard History",
            "name_en": "Clipboard History",
            "paths": [
                os.path.join(local, r"Microsoft\Windows\Clipboard"),
            ],
            "type": "dir",
            "risk": "low",
        },
        {
            "id": "thumbnail_cache",
            "name_zh": "Thumbnail Cache",
            "name_en": "Thumbnail Cache",
            "paths": [
                os.path.join(local, r"Microsoft\Windows\Explorer"),
            ],
            "type": "dir_filter",
            "extensions": [".db"],
            "risk": "low",
        },
        {
            "id": "dns_cache",
            "name_zh": "DNS Cache",
            "name_en": "DNS Cache",
            "paths": [],
            "type": "command",
            "command": ["ipconfig", "/flushdns"],
            "risk": "low",
        },
        {
            "id": "prefetch",
            "name_zh": "Prefetch Files",
            "name_en": "Prefetch Files",
            "paths": [os.path.join(os.environ.get("WINDIR", "C:\\Windows"), "Prefetch")],
            "type": "info_only",
            "risk": "high",
        },
        {
            "id": "network_passwords",
            "name_zh": "Saved Network Credentials",
            "name_en": "Saved Network Credentials",
            "paths": [],
            "type": "info_only",
            "risk": "high",
        },
        {
            "id": "typed_urls",
            "name_zh": "Typed URLs",
            "name_en": "Typed URLs",
            "paths": [],
            "type": "registry",
            "registry": [
                {
                    "hive": winreg.HKEY_CURRENT_USER,
                    "path": r"SOFTWARE\Microsoft\Internet Explorer\TypedURLs",
                    "action": "clear_values",
                }
            ],
            "risk": "low",
        },
        {
            "id": "lnk_history",
            "name_zh": "Jump Lists",
            "name_en": "Jump Lists",
            "paths": [
                os.path.join(roaming, r"Microsoft\Windows\Recent\AutomaticDestinations"),
                os.path.join(roaming, r"Microsoft\Windows\Recent\CustomDestinations"),
            ],
            "type": "dir",
            "risk": "low",
        },

        {
            "id": "shellbags",
            "name_zh": "Folder Access History (Shellbags)",
            "name_en": "Folder Access History (Shellbags)",
            "paths": [],
            "type": "info_only",
            "registry": [
                {
                    "hive": winreg.HKEY_CURRENT_USER,
                    "path": r"Software\Microsoft\Windows\Shell\BagMRU",
                    "action": "delete_tree",
                },
                {
                    "hive": winreg.HKEY_CURRENT_USER,
                    "path": r"Software\Microsoft\Windows\Shell\Bags",
                    "action": "delete_tree",
                },
                {
                    "hive": winreg.HKEY_CURRENT_USER,
                    "path": r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\BagMRU",
                    "action": "delete_tree",
                },
                {
                    "hive": winreg.HKEY_CURRENT_USER,
                    "path": r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\Bags",
                    "action": "delete_tree",
                },
            ],
            "risk": "high",
        },
        {
            "id": "userassist",
            "name_zh": "Program Launch History (UserAssist)",
            "name_en": "Program Launch History (UserAssist)",
            "paths": [],
            "type": "registry_tree",
            "registry": [
                {
                    "hive": winreg.HKEY_CURRENT_USER,
                    "path": r"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist",
                    "action": "clear_subkey_values",
                },
            ],
            "risk": "low",
        },
        {
            "id": "muicache",
            "name_zh": "Program Name Cache (MUICache)",
            "name_en": "Program Name Cache (MUICache)",
            "paths": [],
            "type": "registry",
            "registry": [
                {
                    "hive": winreg.HKEY_CURRENT_USER,
                    "path": r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache",
                    "action": "clear_values",
                },
            ],
            "risk": "low",
        },
        {
            "id": "typed_paths",
            "name_zh": "Explorer Address Bar History",
            "name_en": "Explorer Address Bar History",
            "paths": [],
            "type": "registry",
            "registry": [
                {
                    "hive": winreg.HKEY_CURRENT_USER,
                    "path": r"Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths",
                    "action": "clear_values",
                },
            ],
            "risk": "low",
        },
        {
            "id": "comdlg32",
            "name_zh": "Open/Save Dialog History",
            "name_en": "Open/Save Dialog History",
            "paths": [],
            "type": "registry_tree",
            "registry": [
                {
                    "hive": winreg.HKEY_CURRENT_USER,
                    "path": r"Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU",
                    "action": "delete_tree",
                },
                {
                    "hive": winreg.HKEY_CURRENT_USER,
                    "path": r"Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\LastVisitedPidlMRU",
                    "action": "delete_tree",
                },
            ],
            "risk": "low",
        },
        {
            "id": "bam_dam",
            "name_zh": "Background Activity History (BAM/DAM)",
            "name_en": "Background Activity History (BAM/DAM)",
            "paths": [],
            "type": "info_only",
            "registry": [
                {
                    "hive": winreg.HKEY_LOCAL_MACHINE,
                    "path": r"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings",
                    "action": "clear_subkey_values",
                },
                {
                    "hive": winreg.HKEY_LOCAL_MACHINE,
                    "path": r"SYSTEM\CurrentControlSet\Services\dam\State\UserSettings",
                    "action": "clear_subkey_values",
                },
            ],
            "risk": "high",
        },
        {
            "id": "network_drive_mru",
            "name_zh": "Mapped Network Drive History",
            "name_en": "Mapped Network Drive History",
            "paths": [],
            "type": "registry",
            "registry": [
                {
                    "hive": winreg.HKEY_CURRENT_USER,
                    "path": r"Software\Microsoft\Windows\CurrentVersion\Explorer\Map Network Drive MRU",
                    "action": "clear_values",
                },
            ],
            "risk": "low",
        },
        {
            "id": "usb_history",
            "name_zh": "USB Mount Traces",
            "name_en": "USB Mount Traces",
            "paths": [],
            "type": "registry_tree",
            "registry": [
                {
                    "hive": winreg.HKEY_CURRENT_USER,
                    "path": r"Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2",
                    "action": "delete_tree",
                },
            ],
            "risk": "medium",
        },
        {
            "id": "windows_timeline",
            "name_zh": "Windows Timeline Activities",
            "name_en": "Windows Timeline Activities",
            "paths": _find_timeline_dbs(local),
            "type": "dir_filter",
            "extensions": [".db", ".db-wal", ".db-shm"],
            "risk": "low",
        },
        {
            "id": "notification_history",
            "name_zh": "Notification History",
            "name_en": "Notification History",
            "paths": [
                os.path.join(local, r"Microsoft\Windows\Notifications"),
            ],
            "type": "dir_filter",
            "extensions": [".db", ".db-wal", ".db-shm"],
            "risk": "low",
        },
        {
            "id": "appcompat_cache",
            "name_zh": "App Compatibility Cache (Shimcache)",
            "name_en": "App Compatibility Cache (Shimcache)",
            "paths": [],
            "type": "info_only",
            "registry": [
                {
                    "hive": winreg.HKEY_LOCAL_MACHINE,
                    "path": r"SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache",
                    "action": "clear_values",
                },
            ],
            "risk": "high",
        },
        {
            "id": "srum",
            "name_zh": "System Resource Usage Monitor (SRUM)",
            "name_en": "System Resource Usage Monitor (SRUM)",
            "paths": [
                os.path.join(local, r"Microsoft\Windows\SRUM\SRUDB.dat"),
            ],
            "type": "info_only",
            "extensions": [".dat"],
            "risk": "high",
        },

        {
            "id": "amcache",
            "name_zh": "Program Execution History (Amcache)",
            "name_en": "Program Execution History (Amcache)",
            "paths": [
                os.path.join(os.environ.get("WINDIR", "C:\\Windows"),
                             "AppCompat", "Programs", "Amcache.hve"),
            ],
            "type": "info_only",
            "risk": "high",
        },

        {
            "id": "dns_cache",
            "name_zh": "DNS Cache",
            "name_en": "DNS Cache",
            "paths": [],
            "type": "command",
            "command": ["ipconfig", "/flushdns"],
            "risk": "low",
        },

        {
            "id": "cryptnet_cache",
            "name_zh": "Certificate Cache (CryptnetUrlCache)",
            "name_en": "Certificate Cache (CryptnetUrlCache)",
            "paths": [
                os.path.join(local, r"Microsoft\Windows\Caches"),
            ],
            "type": "dir_filter",
            "extensions": [".dat", ".bin"],
            "risk": "low",
        },

        {
            "id": "tracing_logs",
            "name_zh": "Tracing & Diagnostics Logs",
            "name_en": "Tracing & Diagnostics Logs",
            "paths": [
                os.path.join(roaming, "Microsoft", "Windows", "Diagnostics"),
            ],
            "type": "dir",
            "risk": "low",
        },

        {
            "id": "wer_reports",
            "name_zh": "Windows Error Reports",
            "name_en": "Windows Error Reports",
            "paths": [
                os.path.join(local, r"Microsoft\Windows\WER"),
                os.path.join(os.environ.get("PROGRAMDATA", "C:\\ProgramData"),
                             r"Microsoft\Windows\WER\ReportQueue"),
                os.path.join(os.environ.get("PROGRAMDATA", "C:\\ProgramData"),
                             r"Microsoft\Windows\WER\ReportArchive"),
            ],
            "type": "dir",
            "risk": "low",
        },

        {
            "id": "invalid_shortcuts",
            "name_zh": "Broken Desktop Shortcuts",
            "name_en": "Broken Desktop Shortcuts",
            "paths": [],
            "type": "special_broken_shortcuts",
            "risk": "low",
        },

        {
            "id": "icon_cache",
            "name_zh": "Icon Cache",
            "name_en": "Icon Cache",
            "paths": [
                os.path.join(local, r"Microsoft\Windows\Explorer"),
            ],
            "type": "dir_filter",
            "extensions": [".db"],
            "risk": "low",
        },
    ]






def clean_privacy(
    item_ids: list[str] | None = None,
    on_progress: ProgressCallback | None = None,
) -> dict:
    """Clean the selected low-risk privacy entries."""
    targets = [t for t in _privacy_targets() if t.get("id") in _SAFE_PRIVACY_IDS]
    if item_ids is not None:
        allowed = {item_id for item_id in item_ids if item_id in _SAFE_PRIVACY_IDS}
        targets = [t for t in targets if t["id"] in allowed]

    cleaned = 0
    failed = 0
    freed = 0
    total = len(targets)

    for index, target in enumerate(targets, 1):
        if on_progress:
            on_progress({
                "phase": "cleaning",
                "current_zh": target["name_zh"],
                "current_en": target["name_en"],
                "index": index,
                "total": total,
            })

        result = _clean_target(target)
        cleaned += result.get("cleaned", 0)
        failed += result.get("failed", 0)
        freed += result.get("freed", 0)

    log_event("privacy_clean", cleaned=cleaned, failed=failed, freed=freed)

    if on_progress:
        on_progress({"phase": "done", "cleaned": cleaned, "failed": failed, "freed": freed})

    return {"cleaned": cleaned, "failed": failed, "freed": freed}


def _clean_target(target: dict) -> dict:
    t = target["type"]
    if t == "dir":
        return _clean_dir(target["paths"])
    elif t == "dir_filter":
        return _clean_dir_filter(target["paths"], target.get("extensions", []))
    elif t == "registry":
        return _clean_registry(target.get("registry", []))
    elif t == "registry_tree":
        return _clean_registry_tree(target.get("registry", []))
    elif t == "command":
        return _clean_command(target["command"])
    elif t == "special_broken_shortcuts":
        return _clean_broken_shortcuts()
    return {"cleaned": 0, "failed": 0, "freed": 0}


def _clean_broken_shortcuts() -> dict:
    """Delete broken desktop and Start Menu shortcuts."""
    cleaned = 0
    failed = 0
    freed = 0
    home = os.environ.get("USERPROFILE", str(Path.home()))
    programdata = os.environ.get("PROGRAMDATA", "C:\\ProgramData")
    scan_dirs = [
        os.path.join(home, "Desktop"),
        os.path.join(home, "AppData", "Roaming", "Microsoft", "Windows", "Start Menu", "Programs"),
        os.path.join(programdata, "Microsoft", "Windows", "Start Menu", "Programs"),
    ]
    try:
        import pythoncom  # noqa: F401
        from win32com.client import Dispatch
        shell = Dispatch("WScript.Shell")
    except Exception:
        return {"cleaned": 0, "failed": 0, "freed": 0}

    for scan_dir in scan_dirs:
        if not os.path.isdir(scan_dir):
            continue
        try:
            for dirpath, _dirs, files in os.walk(scan_dir):
                for fname in files:
                    if not fname.lower().endswith(".lnk"):
                        continue
                    lnk_path = os.path.join(dirpath, fname)
                    try:
                        sc = shell.CreateShortCut(lnk_path)
                        target_path = sc.Targetpath
                        if target_path and not os.path.exists(target_path):
                            sz = os.path.getsize(lnk_path)
                            os.remove(lnk_path)
                            freed += sz
                            cleaned += 1
                    except OSError:
                        failed += 1
                    except Exception:
                        pass
        except (PermissionError, OSError):
            pass
    return {"cleaned": cleaned, "failed": failed, "freed": freed}


def _clean_dir(paths: list[str]) -> dict:
    cleaned = 0
    failed = 0
    freed = 0
    for path in paths:
        if not os.path.isdir(path):
            continue
        for entry in os.scandir(path):
            try:
                size = entry.stat().st_size if entry.is_file() else _dir_size(entry.path)
                if entry.is_file() or entry.is_symlink():
                    os.remove(entry.path)
                elif entry.is_dir():
                    shutil.rmtree(entry.path, ignore_errors=True)
                freed += size
                cleaned += 1
            except OSError:
                failed += 1
    return {"cleaned": cleaned, "failed": failed, "freed": freed}


def _clean_dir_filter(paths: list[str], extensions: list[str]) -> dict:
    cleaned = 0
    failed = 0
    freed = 0
    exts = {e.lower() for e in extensions}
    for path in paths:
        if not os.path.isdir(path):
            continue
        for entry in os.scandir(path):
            if not entry.is_file():
                continue
            if os.path.splitext(entry.name)[1].lower() not in exts:
                continue
            try:
                size = entry.stat().st_size
                os.remove(entry.path)
                freed += size
                cleaned += 1
            except OSError:
                failed += 1
    return {"cleaned": cleaned, "failed": failed, "freed": freed}


def _clean_registry(entries: list[dict]) -> dict:
    cleaned = 0
    failed = 0
    for entry in entries:
        try:
            if _is_protected_registry_path(entry["hive"], entry["path"]):
                failed += 1
                continue
            key = winreg.OpenKey(entry["hive"], entry["path"], access=winreg.KEY_ALL_ACCESS)
            if entry["action"] == "clear_values":
                while True:
                    try:
                        name, _, _ = winreg.EnumValue(key, 0)
                        if name.lower() == "mrulist" or name.lower() == "(default)":
                            try:
                                winreg.EnumValue(key, 1)

                            except OSError:
                                break
                        winreg.DeleteValue(key, name)
                        cleaned += 1
                    except OSError:
                        break
            winreg.CloseKey(key)
        except OSError:
            failed += 1
    return {"cleaned": cleaned, "failed": failed, "freed": 0}


def _clean_command(cmd: list[str]) -> dict:
    try:
        subprocess.run(cmd, capture_output=True, timeout=10)
        return {"cleaned": 1, "failed": 0, "freed": 0}
    except Exception:
        return {"cleaned": 0, "failed": 1, "freed": 0}


def _clean_registry_tree(entries: list[dict]) -> dict:
    """Delete registry subtrees or clear child values safely."""
    cleaned = 0
    failed = 0
    for entry in entries:
        action = entry.get("action", "delete_tree")
        try:
            if _is_protected_registry_path(entry["hive"], entry["path"]):
                failed += 1
                continue
            if action == "delete_tree":
                _delete_reg_tree(entry["hive"], entry["path"])
                cleaned += 1
            elif action == "clear_subkey_values":
                _clear_subkey_values(entry["hive"], entry["path"])
                cleaned += 1
        except OSError:
            failed += 1
    return {"cleaned": cleaned, "failed": failed, "freed": 0}


def _delete_reg_tree(hive: int, path: str) -> None:
    """Recursively clear all child keys and values under a registry key."""
    try:
        key = winreg.OpenKey(hive, path, access=winreg.KEY_ALL_ACCESS)
    except OSError:
        return

    subkeys = []
    index = 0
    while True:
        try:
            subkeys.append(winreg.EnumKey(key, index))
            index += 1
        except OSError:
            break

    for subkey_name in subkeys:
        _delete_reg_tree(hive, f"{path}\\{subkey_name}")
        try:
            winreg.DeleteKey(key, subkey_name)
        except OSError:
            pass

    while True:
        try:
            name, _, _ = winreg.EnumValue(key, 0)
            winreg.DeleteValue(key, name)
        except OSError:
            break

    winreg.CloseKey(key)


def _clear_subkey_values(hive: int, path: str) -> None:
    """Clear all child values under a registry path."""
    try:
        key = winreg.OpenKey(hive, path, access=winreg.KEY_READ)
    except OSError:
        return

    subkeys = []
    index = 0
    while True:
        try:
            subkeys.append(winreg.EnumKey(key, index))
            index += 1
        except OSError:
            break
    winreg.CloseKey(key)

    for subkey_name in subkeys:
        subkey_path = f"{path}\\{subkey_name}"

        try:
            sub = winreg.OpenKey(hive, subkey_path, access=winreg.KEY_READ)
            inner_subkeys = []
            idx = 0
            while True:
                try:
                    inner_subkeys.append(winreg.EnumKey(sub, idx))
                    idx += 1
                except OSError:
                    break
            winreg.CloseKey(sub)

            for inner_name in inner_subkeys:
                inner_path = f"{subkey_path}\\{inner_name}"
                try:
                    inner_key = winreg.OpenKey(hive, inner_path, access=winreg.KEY_ALL_ACCESS)
                    while True:
                        try:
                            vname, _, _ = winreg.EnumValue(inner_key, 0)
                            winreg.DeleteValue(inner_key, vname)
                        except OSError:
                            break
                    winreg.CloseKey(inner_key)
                except OSError:
                    pass
        except OSError:
            pass


def _dir_size(path: str) -> int:
    total = 0
    try:
        for root, _, files in os.walk(path):
            for f in files:
                try:
                    total += os.path.getsize(os.path.join(root, f))
                except OSError:
                    pass
    except OSError:
        pass
    return total
