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


# 闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾
# 闁归潧浼庨柨娑欑煯閸欏﹦绮诲Δ鈧幃鍥⒕閹邦喗銇勯悷鑸海閻?
# 闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾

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
    # 婵炲鍔岄崬鐣屾偘閵娧嗩潶闁搞劌顑戠槐鐗堝閹殿喚鏆柡澶涚磿濞蹭即寮?* 妤犵偛鍟垮搴㈠緞瑜嶉惃?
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
            count += info[0] + info[1]  # 閻庢稒鍔欓弫顓㈠极?+ 闁稿﹤鍚嬮弳?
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
                    "action": "clear_values",  # 婵炴挸鎳愰埞鏍箥閳ь剟寮垫径濞惧亾闂傚绋诲ǎ鍥ㄧ箘閺嗏偓闂?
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
            "type": "info_only",  # 闁告瑧娼旂紒鈧悮瀵哥闁活潿鍔嶉崺娑㈠箥鐎ｎ亜袟闁瑰灝绉崇紞?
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
        # 闁冲厜鍋撻柍鍏夊亾 濞寸姰鍎扮粭鍛▔閻戞ɑ鐓€濠⒀呭仧濞?Windows 婵炶尪顕ф慨鈺呮儉閺団剝濮?闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾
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
        # 闁冲厜鍋撻柍鍏夊亾 Amcache闁挎稒姘ㄩ埢鍏兼償韫囨柨鈷旈悶娑樼灱濡梹娼婚惂鍝ョ婵?AppCompatCache 闁哄洨顥愮紓浣告４缁辨岸鍩為埀顒勫煘閳ь剟鍩為埀顒勫煘閳ь剟鍩為埀顒勫煘閳ь剟鍩為埀顒勫煘閳ь剟鍩為埀顒勫煘閳ь剟鍩為埀顒勫煘閳?
        {
            "id": "amcache",
            "name_zh": "Program Execution History (Amcache)",
            "name_en": "Program Execution History (Amcache)",
            "paths": [
                os.path.join(os.environ.get("WINDIR", "C:\\Windows"),
                             "AppCompat", "Programs", "Amcache.hve"),
            ],
            "type": "info_only",   # 闁告瑩鏁嶇仦鍓ь伕闂傚嫨鍊濆〒鍓佹啺娴ｇ懓绲归柡?缂侇垵宕电划娲煂瀹ュ懏鍎欓柛姘婢х娀鎳楅懞銉︾闁?
            "risk": "high",
        },
        # 闁冲厜鍋撻柍鍏夊亾 DNS Cache闁挎稒宀搁埀顒佷亢缁诲啴宕ㄩ幋鎺撳Б闁告帡鏀遍弻?闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾
        {
            "id": "dns_cache",
            "name_zh": "DNS Cache",
            "name_en": "DNS Cache",
            "paths": [],
            "type": "command",
            "command": ["ipconfig", "/flushdns"],
            "risk": "low",
        },
        # 闁冲厜鍋撻柍鍏夊亾 CryptnetUrlCache闁挎稒淇洪惁澶嬬▕?缂佹稒鍎抽幃鏇熺┍閳╁啩绱栫紓鍌涙尭閻?闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾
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
        # 闁冲厜鍋撻柍鍏夊亾 Windows 閻犲洤锕ラ弻鍥籍閵夈儳绠堕柨娑樻沟racing + Diagnostics闁挎稑顦弨銏ゅ煘閳ь剟鍩為埀顒勫煘閳ь剟鍩為埀顒勫煘閳ь剟鍩為埀顒勫煘閳ь剟鍩為埀顒勫煘閳ь剟鍩為埀顒勫煘閳ь剟鍩為埀顒勫煘閳ь剟鍩為埀顒勫煘閳ь剟鍩為埀顒勫煘閳ь剟鍩為埀顒勫煘閳?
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
        # 闁冲厜鍋撻柍鍏夊亾 Windows Error Reporting闁挎稑婀笶R闁?闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋?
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
        # 闁冲厜鍋撻柍鍏夊亾 闁哄啰濮甸弲銉ヮ浖瀹€鍕〃/鐎殿喒鍋撳┑顔碱儓瑜板秹宕￠弴鐐村渐闁瑰綊鏀遍弻鐔奉嚕?闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾
        {
            "id": "invalid_shortcuts",
            "name_zh": "Broken Desktop Shortcuts",
            "name_en": "Broken Desktop Shortcuts",
            "paths": [],
            "type": "special_broken_shortcuts",
            "risk": "low",
        },
        # 闁冲厜鍋撻柍鍏夊亾 闁搞儳鍋撻悥锝囩磽閹惧磭鎽?(IconCache.db) 闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾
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


# 闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾
# 婵炴挸鎳愰幃?
# 闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾闁冲厜鍋撻柍鍏夊亾

def clean_privacy(
    item_ids: list[str] | None = None,
    on_progress: ProgressCallback | None = None,
) -> dict:
    """
    婵炴挸鎳愰幃濠囨⒕閹邦喗銇勯獮搴撳亾?
    item_ids: 闁圭娲ら悾鎯с€掗崨顖涘€為柛婵堟槀 id闁挎稑顒ne 閻炴稏鍔庨妵姘跺礂閵娾晛鍔ラ柨娑樼墛鐢捇姊?info_only 闁?high 濡炲閰ｅ▍鎾绘晬?
    """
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
                # 闁哄鐭俊鍥嵁鐠哄搫鐏╅梻鍕╁€栨晶宥夊嫉婢跺ň鍋撶涵椋庣濞ｅ洦绻勯弳鈧梺鎸庢嫳闂婎剛绀?
                while True:
                    try:
                        name, _, _ = winreg.EnumValue(key, 0)
                        if name.lower() == "mrulist" or name.lower() == "(default)":
                            # 閻犲搫鐤囩换?MRU 濡炪倕鎼花顓㈠磹閻撳孩瀚插娑欘焾闁?
                            try:
                                winreg.EnumValue(key, 1)
                                # 閺夆晜蓱濠€渚€寮撮弶鎴﹀磹绾绀夌紓浣堝懐鏁?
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

    # 闁稿繐鐗撻埀顒佸笒缂嶅﹪宕氶悩缁樼彑闁圭鍋撻柡鍫濐槸閻℃瑩鏌?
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

    # 闁告帞濞€濞呭酣骞嶉埀顒勫嫉婢跺ň鍋?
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
        # 婵炴挸鎳愰埞鏍偓娑欏姍閺侇厽绋夌€ｎ剚鐣遍柟纰樺亾闁哄牆顦悺娆撴煥閼垫垿鎯冮崟顐熷亾?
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
