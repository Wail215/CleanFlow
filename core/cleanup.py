from __future__ import annotations

import ctypes
import os
import shutil
import stat
import subprocess
import tempfile
import time
import winreg
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Callable

from core.logging_utils import log_event
from core.privilege import is_admin
from core.process_utils import get_running_processes

ProgressCallback = Callable[[dict], None]

_PROTECTED_DELETE_PATHS = tuple(
    os.path.normcase(os.path.normpath(path))
    for path in (
        os.path.join(os.environ.get("SYSTEMDRIVE", "C:") + "\\", "$Recycle.Bin"),
        os.path.join(os.environ.get("SYSTEMDRIVE", "C:") + "\\", "System Volume Information"),
        os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "System32", "config"),
        os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "WinSxS"),
        os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Boot"),
    )
)


def _is_protected_delete_path(path: str) -> bool:
    if not path:
        return False
    normalized = os.path.normcase(os.path.normpath(os.path.expandvars(path))).lower()
    # Developer toolchains contain indexes, SDK metadata and package state that
    # may look like cache data but are required for builds and IDE startup.
    # Never delete these paths through generic cleanup.
    home = os.path.normcase(os.path.normpath(_home())).lower()
    protected_user_roots = (
        os.path.join(home, ".gradle"),
        os.path.join(home, ".m2"),
        os.path.join(home, ".android"),
        os.path.join(home, "Android"),
        os.path.join(home, "AppData", "Local", "Android"),
        os.path.join(home, "AppData", "Local", "JetBrains"),
        os.path.join(home, "AppData", "Roaming", "JetBrains"),
    )
    for protected in protected_user_roots:
        protected = protected.lower()
        if normalized == protected or normalized.startswith(protected + os.sep):
            return True
    for protected in _PROTECTED_DELETE_PATHS:
        protected = protected.lower()
        if normalized == protected or normalized.startswith(protected + os.sep):
            return True
    return False


# 扫描与清理必须“同口径”：扫描阶段生成可删文件清单，清理阶段严格按清单执行。
# 这样才能做到“扫描多少就清理多少”。

# 为避免重复遍历大目录，文件清单在一次 scan() 返回的 item 中携带，
# execute_clean() 会使用 scan(ids=...) 重新生成同一口径的清单。

# 为了避免“扫描很大、实际只删很少”的虚报，扫描阶段采用更保守的过滤：
# - 最近仍在活跃写入的文件不计入
# - 常见活跃数据库/会话/锁文件不计入
# - 明显被应用占用的文件不计入
_ACTIVE_FILE_AGE_SECONDS = 5 * 60
_ACTIVE_NAME_HINTS = (
    "lock",
    "lockfile",
    "current",
    "cookies",
    "cookie",
    "history",
    "session",
    "sessions",
    "quota",
    "login data",
    "web data",
    "network persistent state",
    "visited links",
    "transportsecurity",
)
_ACTIVE_SUFFIXES = (
    ".sqlite",
    ".sqlite3",
    ".wal",
    ".shm",
    ".ldb",
)


def _env(key: str, fallback: str = "") -> str:
    return os.environ.get(key, fallback)


def _local() -> str:
    return _env("LOCALAPPDATA", str(Path.home() / "AppData" / "Local"))


def _roaming() -> str:
    return _env("APPDATA", str(Path.home() / "AppData" / "Roaming"))


def _locallow() -> str:
    # LocalLow 没有专用环境变量，但路径固定在用户目录下
    return str(Path.home() / "AppData" / "LocalLow")


def _windir() -> str:
    return _env("WINDIR", "C:\\Windows")


def _programdata() -> str:
    return _env("PROGRAMDATA", "C:\\ProgramData")


def _home() -> str:
    # 优先用 USERPROFILE，比 Path.home() 在提权场景下更可靠
    return os.environ.get("USERPROFILE", str(Path.home()))


def _temp() -> str:
    # 优先用用户级 TEMP/TMP，避免提权后返回 C:\Windows\Temp
    return (
        os.environ.get("TEMP")
        or os.environ.get("TMP")
        or tempfile.gettempdir()
    )


def _is_probably_deletable_file(path: str) -> bool:
    """保守判断文件当前是否应计入“可清理”。

    目标不是“理论上可能删”，而是“现在大概率真能删掉且不影响正在运行的应用”。
    宁可少算，也不要虚报。
    """
    try:
        if not os.path.isfile(path):
            return False

        st = os.stat(path)
        if st.st_size <= 0:
            return False

        lower_name = os.path.basename(path).lower()
        if any(token in lower_name for token in _ACTIVE_NAME_HINTS):
            return False
        if lower_name.endswith(_ACTIVE_SUFFIXES):
            return False

        # 最近仍在写入/刚刚生成的活跃文件，不计入可清理
        now = time.time()
        if now - st.st_mtime < _ACTIVE_FILE_AGE_SECONDS:
            return False

        # 只读文件默认不计入，避免“看起来能删，实际失败”
        if not os.access(path, os.W_OK):
            return False
    except OSError:
        return False

    kernel32 = getattr(ctypes.windll, "kernel32", None)
    if not kernel32:
        return True

    delete_access = 0x00010000
    share_mode = 0x00000001 | 0x00000002 | 0x00000004
    open_existing = 3
    invalid_handle = ctypes.c_void_p(-1).value

    handle = kernel32.CreateFileW(
        ctypes.c_wchar_p(path),
        delete_access,
        share_mode,
        None,
        open_existing,
        0,
        None,
    )
    if handle == invalid_handle:
        return False
    kernel32.CloseHandle(handle)
    return True


def _iter_files(path: str):
    """稳定遍历目录文件，跳过符号链接/junction。"""
    try:
        for root, dirs, files in os.walk(path):
            dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(root, d))]
            for file_name in files:
                yield os.path.join(root, file_name)
    except (PermissionError, OSError):
        return



def _collect_deletable_files(path: str) -> tuple[list[dict], int, int]:
    """收集当前真正可删除的文件清单。

    返回: (manifest, total_size, skipped_locked)
    manifest 项结构: {path, size}
    """
    manifest: list[dict] = []
    total_size = 0
    skipped_locked = 0

    if _is_protected_delete_path(path):
        return manifest, total_size, skipped_locked

    if os.path.isfile(path):
        try:
            if _is_probably_deletable_file(path):
                size = os.path.getsize(path)
                manifest.append({"path": path, "size": size})
                total_size += size
            else:
                skipped_locked += 1
        except OSError:
            pass
        return manifest, total_size, skipped_locked

    for fpath in _iter_files(path):
        try:
            if not _is_probably_deletable_file(fpath):
                skipped_locked += 1
                continue
            size = os.path.getsize(fpath)
        except OSError:
            continue
        manifest.append({"path": fpath, "size": size})
        total_size += size

    return manifest, total_size, skipped_locked



def _dir_size(path: str, deletable_only: bool = False) -> int:
    """统计目录大小。

    deletable_only=True 时，只统计当前真正可删的文件，保证扫描值与实际清理值一致。
    """
    if deletable_only:
        _manifest, total, _skipped_locked = _collect_deletable_files(path)
        return total

    total = 0
    for fpath in _iter_files(path):
        try:
            total += os.path.getsize(fpath)
        except OSError:
            continue
    return total


def _get_drive_free(path: str) -> int:
    """获取指定路径所在磁盘的剩余空间（字节）。"""
    try:
        # 确保末尾有反斜杠，GetDiskFreeSpaceEx / psutil 都需要
        drive = os.path.splitdrive(path)[0] or "C:"
        if not drive.endswith("\\"):
            drive += "\\"
        _, _, free = shutil.disk_usage(drive)
        return free
    except OSError:
        return 0


def _try_get_deletable_size(path: str) -> int:
    """单文件版：只统计当前真正可删除的文件大小。"""
    try:
        if not _is_probably_deletable_file(path):
            return 0
        return os.path.getsize(path)
    except OSError:
        return 0


def _file_count(path: str) -> int:
    count = 0
    try:
        for _root, _dirs, files in os.walk(path):
            count += len(files)
    except (PermissionError, OSError):
        pass
    return count


def _sample_files(path: str, limit: int = 12) -> list[dict]:
    samples: list[dict] = []
    try:
        for root, _dirs, files in os.walk(path):
            for file_name in files:
                full = os.path.join(root, file_name)
                try:
                    size = os.path.getsize(full)
                except OSError:
                    continue
                samples.append({"path": full, "size": size, "kind": "file"})
                if len(samples) >= limit:
                    return samples
    except (PermissionError, OSError):
        pass
    return samples


def _safe_existing_paths(paths: list[str]) -> tuple[list[str], int, int, int]:
    existing: list[str] = []
    missing = 0
    denied = 0
    for path in paths:
        expanded = os.path.expandvars(path)
        if not os.path.exists(expanded):
            missing += 1
            continue
        try:
            os.listdir(expanded) if os.path.isdir(expanded) else os.path.getsize(expanded)
            existing.append(expanded)
        except PermissionError:
            denied += 1
        except OSError:
            missing += 1
    return existing, len(paths), missing, denied


def _prune_empty_dirs(path: str) -> None:
    if not os.path.isdir(path):
        return
    try:
        for root, dirs, _files in os.walk(path, topdown=False):
            for dname in dirs:
                dpath = os.path.join(root, dname)
                try:
                    os.rmdir(dpath)
                except OSError:
                    pass
        try:
            os.rmdir(path)
        except OSError:
            pass
    except (PermissionError, OSError):
        pass



def _delete_manifest(manifest: list[dict], root_path: str | None = None) -> tuple[int, int]:
    """按扫描阶段生成的清单删除文件。

    返回: (freed, failed_count)
    """
    freed = 0
    failed = 0
    for item in manifest:
        fpath = item.get("path", "")
        if _is_protected_delete_path(fpath):
            failed += 1
            continue
        expected_size = int(item.get("size", 0) or 0)
        if not fpath:
            continue
        try:
            if not os.path.exists(fpath):
                # 文件在扫描后已不存在（被系统或其他程序清理），视为已清理
                continue

            # 尽量去掉只读属性，提高清理成功率
            try:
                os.chmod(fpath, stat.S_IWRITE | stat.S_IREAD)
            except OSError:
                pass

            actual_size = os.path.getsize(fpath)
            os.remove(fpath)
            freed += actual_size if actual_size >= 0 else expected_size
        except PermissionError:
            failed += 1
        except OSError:
            failed += 1

    if root_path:
        _prune_empty_dirs(root_path)

    return freed, failed



def _delete_path(path: str) -> tuple[int, bool]:
    if not os.path.exists(path):
        return 0, False

    manifest, total_size, skipped_locked = _collect_deletable_files(path)
    freed, failed = _delete_manifest(manifest, root_path=path if os.path.isdir(path) else None)

    # 这里返回 had_denied，用于上层展示需要权限/有占用。
    had_denied = (skipped_locked > 0) or (failed > 0 and freed < total_size)
    return freed, had_denied


def _hibernation_file_path() -> str:
    system_drive = os.environ.get("SYSTEMDRIVE", "C:")
    return os.path.join(system_drive + "\\", "hiberfil.sys")


def _query_hibernation_file_size() -> int:
    path = _hibernation_file_path()
    try:
        return os.path.getsize(path) if os.path.isfile(path) else 0
    except OSError:
        return 0


def _disable_hibernation() -> tuple[int, bool]:
    size_before = _query_hibernation_file_size()
    if size_before <= 0:
        return 0, False
    try:
        result = subprocess.run(
            ["powercfg", "/hibernate", "off"],
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except Exception:
        return 0, True
    if result.returncode != 0:
        return 0, True
    size_after = _query_hibernation_file_size()
    if size_after > 0:
        return 0, True
    return size_before, False


def _pagefile_paths() -> list[str]:
    reg_path = r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management"
    default_path = os.path.join(os.environ.get("SYSTEMDRIVE", "C:") + "\\", "pagefile.sys")
    paths: list[str] = []
    try:
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, reg_path, 0, winreg.KEY_READ)
        try:
            raw_value, _ = winreg.QueryValueEx(key, "PagingFiles")
        finally:
            winreg.CloseKey(key)
        entries = raw_value if isinstance(raw_value, (list, tuple)) else [raw_value]
        for entry in entries:
            if not isinstance(entry, str):
                continue
            parts = entry.strip().split()
            if not parts:
                continue
            candidate = os.path.expandvars(parts[0].strip())
            if candidate and candidate not in paths:
                paths.append(candidate)
    except OSError:
        pass
    if not paths:
        paths.append(default_path)
    return paths


def _query_pagefile_file_size() -> int:
    total = 0
    for path in _pagefile_paths():
        try:
            if os.path.isfile(path):
                total += os.path.getsize(path)
        except OSError:
            continue
    return total


def _is_pagefile_shutdown_clear_enabled() -> bool:
    reg_path = r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management"
    try:
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, reg_path, 0, winreg.KEY_READ)
        try:
            value, _ = winreg.QueryValueEx(key, "ClearPageFileAtShutdown")
        finally:
            winreg.CloseKey(key)
        return int(value or 0) != 0
    except OSError:
        return False


def _schedule_pagefile_cleanup() -> tuple[int, bool, bool]:
    reg_path = r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management"
    try:
        key = winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            reg_path,
            0,
            winreg.KEY_QUERY_VALUE | winreg.KEY_SET_VALUE,
        )
        try:
            winreg.SetValueEx(key, "ClearPageFileAtShutdown", 0, winreg.REG_DWORD, 1)
        finally:
            winreg.CloseKey(key)
    except OSError:
        return 0, True, False
    return 0, False, True


def _query_usn_journal_info(drive: str | None = None) -> dict | None:
    target_drive = (drive or os.environ.get("SYSTEMDRIVE", "C:")).rstrip("\\/")
    if not target_drive:
        return None
    try:
        result = subprocess.run(
            ["fsutil", "usn", "queryjournal", target_drive],
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except Exception:
        return None
    if result.returncode != 0:
        return None

    output = result.stdout or ""
    maximum_size = 0
    journal_id = ""
    for line in output.splitlines():
        text = line.strip()
        if text.lower().startswith("usn journal id") and ":" in text:
            journal_id = text.split(":", 1)[1].strip()
        if text.lower().startswith("maximum size") and ":" in text:
            value = text.split(":", 1)[1].strip().split()[0]
            try:
                maximum_size = int(value, 16)
            except ValueError:
                maximum_size = 0
    return {"drive": target_drive, "journal_id": journal_id, "maximum_size": maximum_size, "raw": output}


def _delete_usn_journal(drive: str | None = None) -> tuple[int, bool]:
    info = _query_usn_journal_info(drive)
    if not info:
        return 0, True
    target_drive = str(info.get("drive") or os.environ.get("SYSTEMDRIVE", "C:"))
    try:
        result = subprocess.run(
            ["fsutil", "usn", "deletejournal", "/d", target_drive],
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except Exception:
        return 0, True
    if result.returncode != 0:
        return 0, True
    return int(info.get("maximum_size") or 0), False


def _query_recycle_bin_size() -> int:
    """用 SHQueryRecycleBinW 获取当前用户回收站总字节数。"""
    shell32 = getattr(ctypes.windll, "shell32", None)
    if not shell32:
        return 0
    class SHQUERYRBINFO(ctypes.Structure):
        _fields_ = [
            ("cbSize", ctypes.c_ulong),
            ("i64Size", ctypes.c_longlong),
            ("i64NumItems", ctypes.c_longlong),
        ]
    info = SHQUERYRBINFO()
    info.cbSize = ctypes.sizeof(SHQUERYRBINFO)
    try:
        hr = shell32.SHQueryRecycleBinW(None, ctypes.byref(info))
        if hr == 0:
            return max(0, info.i64Size)
    except Exception:
        pass
    return 0


def _empty_recycle_bin() -> tuple[int, bool]:
    shell32 = getattr(ctypes.windll, "shell32", None)
    if not shell32:
        return 0, False
    size_before = _query_recycle_bin_size()
    flags = 0x00000001 | 0x00000002 | 0x00000004
    try:
        shell32.SHEmptyRecycleBinW(None, None, flags)
    except Exception:
        return 0, True
    size_after = _query_recycle_bin_size()
    freed = max(0, size_before - size_after)
    had_error = size_after > 0 and freed == 0
    return freed, had_error


def _flush_dns_cache() -> None:
    """刷新 DNS 缓存（等价于 ipconfig /flushdns）。"""
    import subprocess
    try:
        subprocess.run(
            ["ipconfig", "/flushdns"],
            capture_output=True,
            timeout=10,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except Exception:
        pass


def _scan_and_delete_thumbs_db() -> int:
    """扫描并删除用户常用目录里的 Thumbs.db 文件（旧式缩略图）。"""
    home = _home()
    freed = 0
    scan_roots = [
        os.path.join(home, "Pictures"),
        os.path.join(home, "Documents"),
        os.path.join(home, "Downloads"),
        os.path.join(home, "Desktop"),
        os.path.join(home, "Videos"),
    ]
    for root_dir in scan_roots:
        if not os.path.isdir(root_dir):
            continue
        try:
            for dirpath, _dirs, files in os.walk(root_dir):
                for fname in files:
                    if fname.lower() in ("thumbs.db", "ethumbs.db"):
                        fpath = os.path.join(dirpath, fname)
                        try:
                            sz = os.path.getsize(fpath)
                            os.remove(fpath)
                            freed += sz
                        except OSError:
                            pass
        except (PermissionError, OSError):
            pass
    return freed


def _estimate_thumbs_db_size() -> int:
    """快速估算 Thumbs.db 总大小（不删除）。"""
    home = _home()
    total = 0
    scan_roots = [
        os.path.join(home, "Pictures"),
        os.path.join(home, "Documents"),
        os.path.join(home, "Downloads"),
        os.path.join(home, "Desktop"),
        os.path.join(home, "Videos"),
    ]
    for root_dir in scan_roots:
        if not os.path.isdir(root_dir):
            continue
        try:
            for dirpath, _dirs, files in os.walk(root_dir):
                for fname in files:
                    if fname.lower() in ("thumbs.db", "ethumbs.db"):
                        try:
                            total += os.path.getsize(os.path.join(dirpath, fname))
                        except OSError:
                            pass
        except (PermissionError, OSError):
            pass
    return total


def _browser_cache_paths() -> list[str]:
    local = _local()
    roaming = _roaming()
    return [
        os.path.join(local, "Google", "Chrome", "User Data", "Default", "Cache"),
        os.path.join(local, "Google", "Chrome", "User Data", "Default", "Code Cache"),
        os.path.join(local, "Google", "Chrome", "User Data", "Default", "GPUCache"),
        os.path.join(local, "Microsoft", "Edge", "User Data", "Default", "Cache"),
        os.path.join(local, "Microsoft", "Edge", "User Data", "Default", "Code Cache"),
        os.path.join(local, "Microsoft", "Edge", "User Data", "Default", "GPUCache"),
        # Firefox: 动态扫 Profiles/*/cache2，不删整个 Profiles（含书签密码）
        *_firefox_cache_paths(roaming),
        os.path.join(local, "BraveSoftware", "Brave-Browser", "User Data", "Default", "Cache"),
        os.path.join(local, "BraveSoftware", "Brave-Browser", "User Data", "Default", "Code Cache"),
        os.path.join(local, "Vivaldi", "User Data", "Default", "Cache"),
        os.path.join(local, "Opera Software", "Opera Stable", "Cache"),
    ]


def _firefox_cache_paths(roaming: str) -> list[str]:
    """动态扫 Firefox 各 Profile 下的 cache 目录，不碰书签/密码等用户数据。"""
    paths = []
    profiles_root = os.path.join(roaming, "Mozilla", "Firefox", "Profiles")
    if not os.path.isdir(profiles_root):
        return paths
    try:
        for entry in os.scandir(profiles_root):
            if entry.is_dir():
                for sub in ("cache2", "Code Cache", "startupCache", "thumbnails"):
                    p = os.path.join(entry.path, sub)
                    paths.append(p)
    except OSError:
        pass
    return paths


def _dev_cache_paths() -> list[str]:
    home = _home()
    local = _local()
    return [
        os.path.join(local, "npm-cache"),
        os.path.join(home, ".npm", "_npx"),
        os.path.join(local, "pip", "cache"),
        os.path.join(home, ".cache", "pip"),
        os.path.join(local, "pnpm-cache"),
        os.path.join(local, "pnpm-state"),
        os.path.join(home, ".yarn", "cache"),
        os.path.join(home, ".cargo", "registry", "cache"),
        os.path.join(home, ".cache", "go-build"),
        os.path.join(home, ".composer", "cache"),
        os.path.join(home, ".cache", "pypoetry"),
    ]


def _windows_old_paths() -> list[str]:
    system_drive = os.environ.get("SYSTEMDRIVE", "C:")
    windir = _windir()
    return [
        os.path.join(system_drive + "\\", "Windows.old"),
        os.path.join(system_drive + "\\", "$Windows.~BT"),
        os.path.join(system_drive + "\\", "$Windows.~WS"),
        os.path.join(system_drive + "\\", "Windows10Upgrade"),
        os.path.join(windir, "Installer", "$PatchCache$"),
    ]


def _prefetch_paths() -> list[str]:
    return [os.path.join(_windir(), "Prefetch")]


def _delivery_optimization_paths() -> list[str]:
    windir = _windir()
    return [
        os.path.join(windir, "SoftwareDistribution", "DeliveryOptimization"),
        os.path.join(_programdata(), "Microsoft", "Windows", "DeliveryOptimization", "Cache"),
    ]


def _office_cache_paths() -> list[str]:
    local = _local()
    roaming = _roaming()
    return [
        os.path.join(local, "Microsoft", "Office", "16.0", "OfficeFileCache"),
        os.path.join(local, "Microsoft", "Office", "16.0", "Lync", "Tracing"),
        os.path.join(roaming, "Microsoft", "Office", "Recent"),
        os.path.join(local, "Microsoft", "Windows", "Temporary Internet Files", "Content.MSO"),
        os.path.join(local, "Microsoft", "Windows", "Temporary Internet Files", "Content.Word"),
    ]


def _game_cache_paths() -> list[str]:
    local = _local()
    return [
        os.path.join(local, "Steam", "htmlcache"),
        os.path.join(local, "Steam", "logs"),
        os.path.join(local, "Steam", "dumps"),
        os.path.join(local, "EpicGamesLauncher", "Saved", "Logs"),
        os.path.join(local, "EpicGamesLauncher", "Saved", "webcache"),
        os.path.join(local, "Battle.net", "Cache"),
    ]


def _media_cache_paths() -> list[str]:
    local = _local()
    roaming = _roaming()
    return [
        os.path.join(local, "Spotify", "Data"),
        os.path.join(roaming, "Spotify", "Data"),
    ]


def _log_and_crash_paths() -> list[str]:
    windir = _windir()
    local = _local()
    return [
        os.path.join(windir, "Logs"),
        os.path.join(windir, "Minidump"),
        os.path.join(local, "CrashDumps"),
        os.path.join(windir, "LiveKernelReports"),
        os.path.join(_programdata(), "Microsoft", "Windows", "WER", "ReportQueue"),
        os.path.join(_programdata(), "Microsoft", "Windows", "WER", "ReportArchive"),
        os.path.join(local, "Microsoft", "Windows", "WER"),
        os.path.join(windir, "debug"),
    ]


def _windows_update_paths() -> list[str]:
    windir = _windir()
    return [
        os.path.join(windir, "SoftwareDistribution", "Download"),
        os.path.join(windir, "SoftwareDistribution", "DataStore", "Logs"),
    ]


def _thumbnail_cache_paths() -> list[str]:
    # 只返回 Explorer 目录本身，清理时用 _clean_thumbnail_cache_dir 精确过滤
    return [os.path.join(_local(), "Microsoft", "Windows", "Explorer")]


def _clean_thumbnail_cache_dir(path: str) -> tuple[int, int]:
    """只删 thumbcache_*.db 和 iconcache*.db，不碰其他用户配置。"""
    freed = 0
    failed = 0
    if not os.path.isdir(path):
        return freed, failed
    try:
        for entry in os.scandir(path):
            if not entry.is_file():
                continue
            n = entry.name.lower()
            if not ((n.startswith("thumbcache_") and n.endswith(".db")) or
                    (n.startswith("iconcache") and n.endswith(".db"))):
                continue
            try:
                sz = entry.stat().st_size
                os.remove(entry.path)
                freed += sz
            except OSError:
                failed += 1
    except OSError:
        pass
    return freed, failed


def _font_cache_paths() -> list[str]:
    local = _local()
    windir = _windir()
    return [
        os.path.join(local, "Microsoft", "FontCache"),
        os.path.join(windir, "ServiceProfiles", "LocalService", "AppData", "Local", "FontCache"),
    ]


def _recent_docs_paths() -> list[str]:
    roaming = _roaming()
    return [
        os.path.join(roaming, "Microsoft", "Windows", "Recent"),
    ]


def _jump_list_paths() -> list[str]:
    roaming = _roaming()
    return [
        os.path.join(roaming, "Microsoft", "Windows", "Recent", "AutomaticDestinations"),
        os.path.join(roaming, "Microsoft", "Windows", "Recent", "CustomDestinations"),
    ]


def _print_spool_paths() -> list[str]:
    windir = _windir()
    return [
        os.path.join(windir, "System32", "spool", "PRINTERS"),
    ]


def _memory_dump_paths() -> list[str]:
    windir = _windir()
    local = _local()
    return [
        os.path.join(windir, "Minidump"),
        os.path.join(windir, "MEMORY.DMP"),
        os.path.join(local, "CrashDumps"),
        os.path.join(windir, "LiveKernelReports"),
    ]


def _ie_cache_paths() -> list[str]:
    local = _local()
    return [
        os.path.join(local, "Microsoft", "Windows", "INetCache"),
        os.path.join(local, "Microsoft", "Windows", "WebCache"),
    ]


def _windows_error_report_paths() -> list[str]:
    local = _local()
    programdata = _programdata()
    return [
        os.path.join(local, "Microsoft", "Windows", "WER"),
        os.path.join(programdata, "Microsoft", "Windows", "WER", "ReportQueue"),
        os.path.join(programdata, "Microsoft", "Windows", "WER", "ReportArchive"),
    ]


_PROTECTED_UWP_CACHE_PREFIXES = (
    # Core Windows shell and system experience packages should never be swept as generic cache.
    "Microsoft.ScreenSketch_",
    "Microsoft.Windows.StartMenuExperienceHost_",
    "Microsoft.Windows.ShellExperienceHost_",
    "MicrosoftWindows.Client.CBS_",
    "MicrosoftWindows.Client.WebExperience_",
    "Microsoft.Windows.Search_",
    "Microsoft.Windows.Search_cw5n1h2txyewy",
    "Microsoft.SecHealthUI_",
    "windows.immersivecontrolpanel_",
    "Microsoft.WindowsCamera_",
    "Microsoft.AAD.BrokerPlugin_",
    "Microsoft.LockApp_",
)


def _is_protected_uwp_package(pkg_name: str) -> bool:
    if not pkg_name:
        return False
    return any(pkg_name.startswith(prefix) for prefix in _PROTECTED_UWP_CACHE_PREFIXES)


def _uwp_cache_paths() -> list[str]:
    local = _local()
    packages_dir = os.path.join(local, "Packages")
    result = []
    if not os.path.isdir(packages_dir):
        return result
    try:
        for pkg in os.listdir(packages_dir):
            if _is_protected_uwp_package(pkg):
                continue
            pkg_path = os.path.join(packages_dir, pkg)
            if not os.path.isdir(pkg_path):
                continue
            for subdir in ("LocalCache", os.path.join("AC", "INetCache"), os.path.join("AC", "Temp"), "TempState"):
                candidate = os.path.join(pkg_path, subdir)
                if os.path.isdir(candidate):
                    result.append(candidate)
    except OSError:
        pass
    return result


def _appdata_cache_paths() -> list[str]:
    local = _local()
    roaming = _roaming()
    locallow = _locallow()
    return [
        os.path.join(local, "Microsoft", "Windows", "Temporary Internet Files"),
        os.path.join(local, "Microsoft", "Teams", "Cache"),
        os.path.join(local, "Microsoft", "Teams", "GPUCache"),
        os.path.join(roaming, "discord", "Cache"),
        os.path.join(roaming, "discord", "Code Cache"),
        os.path.join(local, "slack", "Cache"),
        os.path.join(local, "Temp"),
        os.path.join(locallow, "Temp"),
        os.path.join(local, "Intel", "ShaderCache"),
    ]


def _dotnet_bundle_cache_paths() -> list[str]:
    local = _local()
    temp = _temp()
    windir = _windir()
    return [
        os.path.join(local, ".net"),
        os.path.join(temp, ".net"),
        os.path.join(windir, "Temp", ".net"),
    ]


_INSTALLER_EXTENSIONS = {
    ".backup",
    ".bak",
    ".bakx",
    ".dmg",
    ".exe",
    ".gho",
    ".old",
    ".msi",
    ".msix",
    ".msixbundle",
    ".msp",
    ".tib",
    ".cab",
    ".iso",
    ".img",
    ".zip",
    ".7z",
    ".rar",
    ".wbk",
}
_INSTALLER_NAME_HINTS = (
    "backup",
    "bak",
    "setup",
    "installer",
    "install",
    "update",
    "driver",
    "patch",
    "portable",
)
_INSTALLER_MIN_SIZE = 5 * 1024 * 1024
_INSTALLER_MIN_AGE_SECONDS = 3 * 24 * 3600
_INSTALLER_MAX_PREVIEW = 60
_INSTALLER_SCAN_DEPTH = 3


def _installer_candidate_roots() -> list[tuple[str, int]]:
    home = _home()
    system_drive = os.environ.get("SYSTEMDRIVE", "C:")
    programdata = _programdata()
    roots: list[tuple[str, int]] = [
        (os.path.join(home, "Downloads"), _INSTALLER_SCAN_DEPTH),
        (os.path.join(home, "Desktop"), _INSTALLER_SCAN_DEPTH),
        (os.path.join(home, "Documents"), _INSTALLER_SCAN_DEPTH),
        (system_drive + "\\", 0),
        (os.path.join(programdata, "Package Cache"), 2),
        (os.path.join(programdata, "Epic"), 2),
    ]

    try:
        for entry in os.scandir(programdata):
            if entry.is_dir() and "package cache" in entry.name.lower():
                roots.append((entry.path, 2))
    except OSError:
        pass

    return roots


def _is_installer_candidate(file_name: str) -> bool:
    lower_name = file_name.lower()
    ext = os.path.splitext(lower_name)[1]
    if ext in _INSTALLER_EXTENSIONS:
        return True
    return any(token in lower_name for token in _INSTALLER_NAME_HINTS)


def _scan_installer_packages(limit: int | None = None) -> list[dict]:
    now = time.time()
    matches: list[dict] = []

    seen_paths: set[str] = set()

    for root, max_depth in _installer_candidate_roots():
        if not os.path.isdir(root):
            continue
        root_depth = root.rstrip("\\").count("\\")
        try:
            for current_root, dirs, files in os.walk(root, topdown=True):
                current_depth = current_root.rstrip("\\").count("\\") - root_depth
                if current_depth >= max_depth:
                    dirs[:] = []
                else:
                    dirs[:] = [directory for directory in dirs if not os.path.islink(os.path.join(current_root, directory))]

                for file_name in files:
                    if not _is_installer_candidate(file_name):
                        continue
                    path = os.path.join(current_root, file_name)
                    normalized_path = os.path.normcase(os.path.normpath(path))
                    if normalized_path in seen_paths:
                        continue
                    try:
                        stat = os.stat(path)
                    except OSError:
                        continue
                    if stat.st_size < _INSTALLER_MIN_SIZE:
                        continue
                    if now - stat.st_mtime < _INSTALLER_MIN_AGE_SECONDS:
                        continue
                    seen_paths.add(normalized_path)
                    matches.append(
                        {
                            "path": path,
                            "size": stat.st_size,
                            "mtime": stat.st_mtime,
                            "kind": "file",
                        }
                    )
                    if limit is not None and len(matches) >= limit:
                        return matches
        except (PermissionError, OSError):
            continue

    matches.sort(key=lambda item: (item["size"], item["mtime"]), reverse=True)
    return matches


def _updater_residue_paths() -> list[str]:
    """各类应用的 updater 安装包残留（installer.exe / pending 目录等）。"""
    local = _local()
    roaming = _roaming()
    # 固定路径
    known = [
        # 网易云音乐
        os.path.join(local, "nmd-updater"),
        # ikun 音乐
        os.path.join(local, "ikun-music-desktop-updater"),
        # QM 启动器
        os.path.join(local, "qmlauncher-updater"),
        # 夸克
        os.path.join(local, "QuarkUpdater"),
        # Unity Hub
        os.path.join(local, "unityhub-updater"),
        # Squirrel 系（Electron 应用通用）
        os.path.join(roaming, "nmd", "installer.exe"),
        os.path.join(roaming, "ikun-music-desktop", "installer.exe"),
    ]
    # 动态扫描：Local 下所有 *-updater / *Updater / *Update 目录
    try:
        for entry in os.scandir(local):
            if not entry.is_dir():
                continue
            n = entry.name.lower()
            if (n.endswith("-updater") or n.endswith("updater") or n.endswith("update")) \
                    and entry.path not in known:
                known.append(entry.path)
    except OSError:
        pass
    return known


def _electron_app_cache_paths() -> list[str]:
    """Electron 套壳应用（国产软件为主）的 Cache / Code Cache / GPUCache / logs。"""
    local = _local()
    roaming = _roaming()
    apps_roaming = [
        # 快手直播伴侣
        ("KwaiLive", ["electron", "Cache"]),
        ("KwaiLive", ["electron", "Code Cache"]),
        ("KwaiLive", ["electron", "GPUCache"]),
        # 网易云音乐
        ("nmd", ["Cache"]),
        ("nmd", ["Code Cache"]),
        ("nmd", ["GPUCache"]),
        ("nmd", ["logs"]),
        # ikun 音乐
        ("ikun-music-desktop", ["Cache"]),
        ("ikun-music-desktop", ["Code Cache"]),
        ("ikun-music-desktop", ["logs"]),
        # 百度网盘
        ("baidunetdisk", ["Cache"]),
        ("baidunetdisk", ["Code Cache"]),
        # 迅雷
        ("thunder", ["Cache"]),
        ("thunder", ["Code Cache"]),
        # 小葫芦 / 快剪辑等
        ("tidalab", ["Cache"]),
        ("tidalab", ["Code Cache"]),
        # 盒子 heybox
        ("@heybox-app", ["launcher", "Cache"]),
        ("@heybox-app", ["launcher", "Code Cache"]),
        ("@heybox-app", ["launcher", "logs"]),
        # WeMod
        ("WeMod", ["Cache"]),
        ("WeMod", ["Code Cache"]),
        # FLiNG Trainer
        ("FLiNGTrainer", ["cef-cache", "Cache"]),
        # 视频压缩工具
        ("video-compression", ["Cache"]),
        # LosslessCut
        ("LosslessCut", ["Cache"]),
        # UI Launcher
        ("UI Launcher", ["ada-ui", "Cache"]),
        # KR Launcher
        ("KRLauncher", ["Cache"]),
        # Claude 桌面
        ("Claude", ["Cache"]),
        ("Claude", ["Code Cache"]),
        ("Claude", ["GPUCache"]),
        ("Claude", ["logs"]),
        # Cursor
        ("Cursor", ["Cache"]),
        ("Cursor", ["Code Cache"]),
        ("Cursor", ["GPUCache"]),
        ("Cursor", ["logs"]),
        # Trae
        ("Trae", ["Cache"]),
        ("Trae", ["Code Cache"]),
        ("Trae", ["logs"]),
        # VSCode
        ("Code", ["Cache"]),
        ("Code", ["Code Cache"]),
        ("Code", ["GPUCache"]),
        ("Code", ["logs"]),
        ("Code", ["CachedData"]),
        ("Code", ["Crashpad"]),
        # Docker Desktop
        ("Docker Desktop", ["Cache"]),
        ("Docker Desktop", ["Code Cache"]),
        # Clash Verge
        ("io.github.clash-verge-rev.clash-verge-rev", ["logs"]),
        # OBS
        ("obs-studio", ["logs"]),
        # obsplus
        ("obsplus", ["logs"]),
        # QQ
        ("QQ", ["Cache"]),
        # kwaiwebview
        ("kwaiwebview", ["cache"]),
        # KwaiLive install 包
        ("KwaiLive", ["install"]),
    ]
    paths = []
    for parts in apps_roaming:
        paths.append(os.path.join(roaming, parts[0], *parts[1]))

    apps_local = [
        # CapCut
        ("CapCut", ["User Data", "Cache"]),
        ("CapCut", ["User Data", "Code Cache"]),
        ("CapCut", ["User Data", "GPUCache"]),
        # 剪映
        ("JianyingPro", ["User Data", "Cache"]),
        ("JianyingPro", ["User Data", "Code Cache"]),
        ("JianyingPro", ["User Data", "GPUCache"]),
        ("Bytedance", ["JianyingPro", "cache"]),
        ("Bytedance", ["CapCut", "cache"]),
        # node-gyp
        ("node-gyp", ["Cache"]),
        # Unity
        ("Unity", ["Caches"]),
        ("Unity", ["cache"]),
        # Steam
        ("Steam", ["htmlcache"]),
        ("Steam", ["logs"]),
        ("Steam", ["dumps"]),
        # Epic
        ("EpicGamesLauncher", ["Saved", "Logs"]),
        ("EpicGamesLauncher", ["Saved", "webcache"]),
        # NVIDIA shader cache
        ("NVIDIA", ["DXCache"]),
        ("NVIDIA", ["GLCache"]),
        ("NVIDIA Corporation", ["Drs"]),
        # AMD
        ("AMD", ["DxCache"]),
        # D3D
        ("D3DSCache",),
        # Microsoft WebCache
        ("Microsoft", ["Windows", "WebCache"]),
        ("Microsoft", ["Windows", "INetCache"]),
    ]
    for parts in apps_local:
        if len(parts) == 1:
            paths.append(os.path.join(local, parts[0]))
        else:
            paths.append(os.path.join(local, parts[0], *parts[1]))

    return paths


def _creative_app_cache_paths() -> list[str]:
    """视频/创意类应用缓存（剪映、CapCut、Blender、Maya 等）。动态扫版本目录。"""
    local = _local()
    roaming = _roaming()
    paths = [
        # kdenlive
        os.path.join(local, "kdenlive", "cache"),
        # Adobe CameraRaw logs
        os.path.join(roaming, "Adobe", "CameraRaw", "Logs"),
        # Unreal Engine
        os.path.join(roaming, "Unreal Engine", "AutomationTool", "Logs"),
    ]

    # Blender：动态扫 Blender Foundation/Blender/<版本>/cache
    blender_root = os.path.join(local, "Blender Foundation", "Blender")
    if os.path.isdir(blender_root):
        try:
            for ver in os.scandir(blender_root):
                if ver.is_dir():
                    paths.append(os.path.join(ver.path, "cache"))
        except OSError:
            paths.append(os.path.join(blender_root, "Cache"))

    # Autodesk Maya：动态扫 Local/Autodesk/Maya-<年份>/cache 和 Roaming/Autodesk/Maya/logs
    autodesk_local = os.path.join(local, "Autodesk")
    if os.path.isdir(autodesk_local):
        try:
            for entry in os.scandir(autodesk_local):
                if entry.is_dir() and entry.name.lower().startswith("maya"):
                    paths.append(os.path.join(entry.path, "cache"))
                    paths.append(os.path.join(entry.path, "logs"))
        except OSError:
            pass
    paths.append(os.path.join(roaming, "Autodesk", "Maya", "logs"))

    # Adobe 各产品 logs：动态扫 Roaming/Adobe/Adobe <产品> <年份>/Logs
    adobe_roaming = os.path.join(roaming, "Adobe")
    if os.path.isdir(adobe_roaming):
        try:
            for entry in os.scandir(adobe_roaming):
                if entry.is_dir():
                    paths.append(os.path.join(entry.path, "Logs"))
        except OSError:
            pass

    return paths


def _vscode_cached_extensions_paths() -> list[str]:
    """VSCode 缓存的扩展 VSIX 安装包，更新后旧版本不会自动删除。"""
    roaming = _roaming()
    return [
        os.path.join(roaming, "Code", "CachedExtensionVSIXs"),
        os.path.join(roaming, "Cursor", "CachedExtensionVSIXs"),
        os.path.join(roaming, "Trae", "CachedExtensionVSIXs"),
    ]


# ── 新增：国产常用软件深度清理 ──────────────────────────────────

def _chinese_app_cache_paths() -> list[str]:
    """微信、QQ、钉钉、WPS、飞书、企业微信等国产软件的缓存/日志。"""
    home = _home()
    local = _local()
    roaming = _roaming()
    paths = []

    # 微信 — Documents\WeChat Files\*\FileStorage\Cache|Image|Video|File
    wechat_root = os.path.join(home, "Documents", "WeChat Files")
    if os.path.isdir(wechat_root):
        try:
            for entry in os.scandir(wechat_root):
                if entry.is_dir() and entry.name != "All Users":
                    for sub in ("FileStorage\\Cache", "FileStorage\\Image\\Cache",
                                "FileStorage\\Video\\Cache", "FileStorage\\File\\Cache",
                                "log", "BackupFiles"):
                        paths.append(os.path.join(entry.path, sub))
        except OSError:
            pass

    # QQ — Documents\Tencent Files\*\FileRecv\*cache*
    qq_root = os.path.join(home, "Documents", "Tencent Files")
    if os.path.isdir(qq_root):
        try:
            for entry in os.scandir(qq_root):
                if entry.is_dir():
                    for sub in ("FileRecv\\Cache", "Image\\Cache", "Video\\Cache"):
                        paths.append(os.path.join(entry.path, sub))
        except OSError:
            pass

    # 钉钉
    dingtalk_root = os.path.join(roaming, "DingTalk")
    if os.path.isdir(dingtalk_root):
        try:
            for entry in os.scandir(dingtalk_root):
                if entry.is_dir():
                    for sub in ("Cache", "log", "logs"):
                        paths.append(os.path.join(entry.path, sub))
        except OSError:
            pass

    # WPS
    paths.extend([
        os.path.join(roaming, "kingsoft", "wps", "addons", "cache"),
        os.path.join(local, "Kingsoft", "WPS Cloud Files", "cache"),
    ])
    wps_local = os.path.join(local, "Kingsoft")
    if os.path.isdir(wps_local):
        try:
            for entry in os.scandir(wps_local):
                if entry.is_dir() and "wps" in entry.name.lower():
                    paths.append(os.path.join(entry.path, "Cache"))
                    paths.append(os.path.join(entry.path, "log"))
        except OSError:
            pass

    # 飞书
    lark_root = os.path.join(roaming, "Lark")
    if os.path.isdir(lark_root):
        try:
            for entry in os.scandir(lark_root):
                if entry.is_dir():
                    paths.append(os.path.join(entry.path, "Cache"))
                    paths.append(os.path.join(entry.path, "logs"))
        except OSError:
            pass

    # 企业微信
    wxwork_root = os.path.join(roaming, "Tencent", "WXWork")
    if os.path.isdir(wxwork_root):
        try:
            for entry in os.scandir(wxwork_root):
                if entry.is_dir():
                    paths.append(os.path.join(entry.path, "Cache"))
                    paths.append(os.path.join(entry.path, "logs"))
        except OSError:
            pass

    # 腾讯会议
    paths.extend([
        os.path.join(roaming, "Tencent", "WeMeet", "Cache"),
        os.path.join(roaming, "Tencent", "WeMeet", "logs"),
    ])

    # 网易邮箱大师
    paths.append(os.path.join(local, "Netease", "MailMaster", "cache"))

    # 有道云笔记
    paths.append(os.path.join(local, "youdao", "cache"))

    return paths


def _windows_search_index_paths() -> list[str]:
    """Windows 搜索索引数据库。"""
    return [
        os.path.join(_programdata(), "Microsoft", "Search", "Data", "Applications", "Windows"),
    ]


def _event_log_paths() -> list[str]:
    """Windows 事件日志文件。"""
    return [
        os.path.join(_windir(), "System32", "winevt", "Logs"),
    ]


def _iis_log_paths() -> list[str]:
    """IIS 日志（如果安装了 IIS）。"""
    system_drive = os.environ.get("SYSTEMDRIVE", "C:")
    return [
        os.path.join(system_drive + "\\", "inetpub", "logs", "LogFiles"),
    ]


def _windows_installer_orphan_paths() -> list[str]:
    """Windows Installer 目录（孤立补丁需要特殊扫描）。"""
    return [os.path.join(_windir(), "Installer")]


def _build_targets() -> list[dict]:
    local = _local()
    return [
        # ── 系统临时文件 ──────────────────────────────────────────────
        {
            "id": "system_temp",
            "name_zh": "Windows 临时文件夹",
            "name_en": "Windows Temp Folder",
            "name_ja": "Windows Temp Folder",
            "category": "system_temp",
            "risk": "low",
            "warn_zh": "",
            "warn_en": "",
            "paths": [os.path.join(_windir(), "Temp")],
        },
        {
            "id": "user_temp",
            "name_zh": "用户临时文件",
            "name_en": "User Temp Files",
            "name_ja": "User Temp Files",
            "category": "system_temp",
            "risk": "low",
            "warn_zh": "",
            "warn_en": "",
            "paths": [_temp(), os.path.join(local, "Temp")],
        },
        # ── 浏览器垃圾 ──────────────────────────────────────────────
        {
            "id": "browser_cache",
            "name_zh": "浏览器缓存",
            "name_en": "Browser Cache",
            "name_ja": "Browser Cache",
            "category": "browser",
            "risk": "low",
            "warn_zh": "",
            "warn_en": "",
            "paths": _browser_cache_paths(),
            "apps": ["chrome", "msedge", "firefox", "brave", "vivaldi", "opera"],
        },
        # ── 软件缓存垃圾 ──────────────────────────────────────────────
        {
            "id": "appdata_cache",
            "name_zh": "应用程序缓存",
            "name_en": "App Data Cache",
            "name_ja": "App Data Cache",
            "category": "app_cache",
            "risk": "low",
            "warn_zh": "",
            "warn_en": "",
            "paths": _appdata_cache_paths(),
            "apps": ["teams", "discord", "slack"],
        },
        {
            "id": "electron_app_cache",
            "name_zh": "应用缓存",
            "name_en": "Electron App Cache",
            "name_ja": "Electron App Cache",
            "category": "app_cache",
            "risk": "low",
            "warn_zh": "清除后应用首次启动会重新加载资源。",
            "warn_en": "Apps will reload resources on next launch.",
            "paths": _electron_app_cache_paths(),
            "apps": ["wechat", "qq", "kwailive", "baidunetdisk", "thunder", "heybox", "claude", "cursor", "trae", "code", "obs64"],
        },
        {
            "id": "creative_app_cache",
            "name_zh": "创意工具缓存",
            "name_en": "Creative App Cache",
            "name_ja": "Creative App Cache",
            "category": "app_cache",
            "risk": "low",
            "warn_zh": "",
            "warn_en": "",
            "paths": _creative_app_cache_paths(),
            "apps": ["jianyingpro", "capcut", "blender", "maya"],
        },
        {
            "id": "updater_residue",
            "name_zh": "安装包残留",
            "name_en": "Installer Residue",
            "name_ja": "Installer Residue",
            "category": "app_cache",
            "risk": "low",
            "warn_zh": "",
            "warn_en": "Old installer packages after app updates.",
            "paths": _updater_residue_paths(),
        },
        {
            "id": "download_installers",
            "name_zh": "旧安装包/备份文件",
            "name_en": "Old Installers & Backups",
            "name_ja": "Old Installers & Backups",
            "category": "app_cache",
            "risk": "medium",
            "warn_zh": "会清理下载、桌面、文档和系统盘根目录里的旧安装包、镜像、压缩包和备份文件。",
            "warn_en": "Removes old installers, disk images, archives and backup files from user folders and the system drive root.",
            "paths": [],
            "special": "installer_packages",
        },
        {
            "id": "dotnet_bundle_cache",
            "name_zh": ".NET 临时解包缓存",
            "name_en": ".NET Bundle Cache",
            "name_ja": ".NET Bundle Cache",
            "category": "app_cache",
            "risk": "low",
            "warn_zh": "删除后程序再次启动时会自动重新解包。",
            "warn_en": "Applications will recreate these extracted runtime files on next launch.",
            "paths": _dotnet_bundle_cache_paths(),
        },
        {
            "id": "vscode_cached_extensions",
            "name_zh": "编辑器扩展缓存",
            "name_en": "Editor Extension Cache",
            "name_ja": "Editor Extension Cache",
            "category": "app_cache",
            "risk": "low",
            "warn_zh": "VSCode/Cursor/Trae 更新扩展后遗留的旧版 VSIX 安装包。",
            "warn_en": "Old VSIX packages left after extension updates.",
            "paths": _vscode_cached_extensions_paths(),
        },
        # ── 回收站 ──────────────────────────────────────────────
        {
            "id": "recycle_bin",
            "name_zh": "回收站",
            "name_en": "Recycle Bin",
            "name_ja": "Recycle Bin",
            "category": "recycle_bin",
            "risk": "medium",
            "warn_zh": "清空后无法恢复。",
            "warn_en": "Files cannot be recovered after emptying.",
            "paths": [],
            "special": "recycle_bin",
        },
        # ── 系统更新残留 ──────────────────────────────────────────────
        {
            "id": "windows_update",
            "name_zh": "Windows 更新缓存",
            "name_en": "Windows Update Cache",
            "name_ja": "Windows Update Cache",
            "category": "update_residue",
            "risk": "medium",
            "warn_zh": "部分文件可能需要管理员权限。",
            "warn_en": "Some files may require administrator access.",
            "paths": _windows_update_paths(),
        },
        {
            "id": "delivery_optimization",
            "name_zh": "传递优化缓存",
            "name_en": "Delivery Optimization Cache",
            "name_ja": "Delivery Optimization Cache",
            "category": "update_residue",
            "risk": "low",
            "warn_zh": "",
            "warn_en": "",
            "paths": _delivery_optimization_paths(),
        },
        # ── 日志与错误报告 ──────────────────────────────────────────────
        {
            "id": "logs_and_crash",
            "name_zh": "崩溃日志与错误报告",
            "name_en": "Crash Logs & Error Reports",
            "name_ja": "Crash Logs & Error Reports",
            "category": "logs",
            "risk": "low",
            "warn_zh": "",
            "warn_en": "",
            "paths": _log_and_crash_paths(),
        },
        {
            "id": "font_cache",
            "name_zh": "字体缓存",
            "name_en": "Font Cache",
            "name_ja": "Font Cache",
            "category": "logs",
            "risk": "medium",
            "warn_zh": "删除后系统会自动重建字体缓存。",
            "warn_en": "Windows will rebuild the font cache automatically.",
            "paths": _font_cache_paths(),
        },
        # ── 缩略图缓存 ──────────────────────────────────────────────
        {
            "id": "thumbnail_cache",
            "name_zh": "缩略图缓存",
            "name_en": "Thumbnail Cache",
            "name_ja": "Thumbnail Cache",
            "category": "thumbnail",
            "risk": "low",
            "warn_zh": "",
            "warn_en": "",
            "paths": _thumbnail_cache_paths(),
        },
        # ── 系统痕迹（360风格）──────────────────────────────────────
        {
            "id": "recent_docs",
            "name_zh": "最近打开的文件记录",
            "name_en": "Recent Documents",
            "name_ja": "Recent Documents",
            "category": "system_temp",
            "risk": "low",
            "warn_zh": "",
            "warn_en": "",
            "paths": _recent_docs_paths(),
        },
        {
            "id": "jump_lists",
            "name_zh": "任务栏跳转列表",
            "name_en": "Jump Lists",
            "name_ja": "Jump Lists",
            "category": "system_temp",
            "risk": "low",
            "warn_zh": "",
            "warn_en": "",
            "paths": _jump_list_paths(),
        },
        {
            "id": "print_spool",
            "name_zh": "打印队列残留",
            "name_en": "Print Spool",
            "name_ja": "Print Spool",
            "category": "system_temp",
            "risk": "low",
            "warn_zh": "",
            "warn_en": "",
            "paths": _print_spool_paths(),
        },
        {
            "id": "memory_dumps",
            "name_zh": "内存转储文件",
            "name_en": "Memory Dumps",
            "name_ja": "Memory Dumps",
            "category": "logs",
            "risk": "low",
            "warn_zh": "",
            "warn_en": "",
            "paths": _memory_dump_paths(),
        },
        {
            "id": "ie_cache",
            "name_zh": "IE / Edge 旧缓存",
            "name_en": "IE / Edge Legacy Cache",
            "name_ja": "IE / Edge Legacy Cache",
            "category": "browser",
            "risk": "low",
            "warn_zh": "",
            "warn_en": "",
            "paths": _ie_cache_paths(),
        },
        {
            "id": "wer_reports",
            "name_zh": "Windows 错误报告",
            "name_en": "Windows Error Reports",
            "name_ja": "Windows Error Reports",
            "category": "logs",
            "risk": "low",
            "warn_zh": "",
            "warn_en": "",
            "paths": _windows_error_report_paths(),
        },
        {
            "id": "uwp_cache",
            "name_zh": "UWP 应用缓存",
            "name_en": "UWP App Cache",
            "name_ja": "UWP App Cache",
            "category": "app_cache",
            "risk": "low",
            "warn_zh": "",
            "warn_en": "",
            "paths": _uwp_cache_paths(),
        },
        # ── 其他（不在主分类显示，但保留供深度扫描使用）──────────────
        {
            "id": "dev_cache",
            "name_zh": "开发工具缓存",
            "name_en": "Developer Cache",
            "name_ja": "Developer Cache",
            "category": "app_cache",
            "risk": "low",
            "warn_zh": "",
            "warn_en": "",
            "paths": _dev_cache_paths(),
        },
        {
            "id": "office_cache",
            "name_zh": "Office 缓存",
            "name_en": "Office Cache",
            "name_ja": "Office Cache",
            "category": "app_cache",
            "risk": "low",
            "warn_zh": "",
            "warn_en": "",
            "paths": _office_cache_paths(),
        },
        {
            "id": "game_cache",
            "name_zh": "游戏平台缓存",
            "name_en": "Game Platform Cache",
            "name_ja": "Game Platform Cache",
            "category": "app_cache",
            "risk": "low",
            "warn_zh": "",
            "warn_en": "",
            "paths": _game_cache_paths(),
        },
        {
            "id": "media_cache",
            "name_zh": "媒体应用缓存",
            "name_en": "Media App Cache",
            "name_ja": "Media App Cache",
            "category": "app_cache",
            "risk": "low",
            "warn_zh": "",
            "warn_en": "",
            "paths": _media_cache_paths(),
        },
        {
            "id": "windows_old",
            "name_zh": "旧版 Windows 文件",
            "name_en": "Old Windows Files",
            "name_ja": "Old Windows Files",
            "category": "deep",
            "risk": "medium",
            "warn_zh": "删除后无法回滚到之前的 Windows 版本。",
            "warn_en": "You cannot roll back to the previous Windows version after deletion.",
            "paths": _windows_old_paths(),
        },
        {
            "id": "prefetch",
            "name_zh": "预读取缓存",
            "name_en": "Prefetch Cache",
            "name_ja": "Prefetch Cache",
            "category": "deep",
            "risk": "low",
            "warn_zh": "",
            "warn_en": "",
            "paths": _prefetch_paths(),
        },
        # ── 常见桌面应用缓存 ────────────────────────────────────────
        {
            "id": "chinese_app_cache",
            "name_zh": "应用缓存",
            "name_en": "Application Cache",
            "name_ja": "Application Cache",
            "category": "app_cache",
            "risk": "low",
            "warn_zh": "清除常见桌面应用生成的可重建缓存和日志。",
            "warn_en": "Clears rebuildable cache and logs created by common desktop applications.",
            "paths": _chinese_app_cache_paths(),
            "apps": ["wechat", "qq", "dingtalk", "wps", "lark", "wxwork", "wemeet"],
        },
        # ── 新增：Windows 搜索索引 ──────────────────────────────────
        {
            "id": "windows_search_index",
            "name_zh": "Windows 搜索索引",
            "name_en": "Windows Search Index",
            "name_ja": "Windows Search Index",
            "category": "system_temp",
            "risk": "medium",
            "warn_zh": "删除后 Windows 搜索会暂时变慢，系统会自动重建索引。",
            "warn_en": "Windows Search will be slow temporarily while the index rebuilds.",
            "paths": _windows_search_index_paths(),
        },
        # ── 新增：事件日志 ──────────────────────────────────────────
        {
            "id": "event_logs",
            "name_zh": "Windows 事件日志",
            "name_en": "Windows Event Logs",
            "name_ja": "Windows Event Logs",
            "category": "logs",
            "risk": "medium",
            "warn_zh": "删除后无法查看历史系统事件。需要管理员权限。",
            "warn_en": "Historical system events will be lost. Requires admin privileges.",
            "paths": _event_log_paths(),
        },
        # ── 新增：IIS 日志 ──────────────────────────────────────────
        {
            "id": "iis_logs",
            "name_zh": "IIS Web 服务器日志",
            "name_en": "IIS Web Server Logs",
            "name_ja": "IIS Web Server Logs",
            "category": "logs",
            "risk": "low",
            "warn_zh": "",
            "warn_en": "",
            "paths": _iis_log_paths(),
        },
        # ── 新增：DNS 缓存（命令清理）────────────────────────────────────────
        {
            "id": "dns_cache",
            "name_zh": "DNS 缓存",
            "name_en": "DNS Cache",
            "name_ja": "DNS Cache",
            "category": "system_temp",
            "risk": "low",
            "warn_zh": "",
            "warn_en": "",
            "paths": [],
            "special": "dns_cache",
        },
        # ── 新增：Thumbs.db（文件夹内的旧式缩略图，非 ThumbCache）──────────
        {
            "id": "thumbs_db",
            "name_zh": "隐藏缩略图文件 (Thumbs.db)",
            "name_en": "Hidden Thumbnail Files (Thumbs.db)",
            "name_ja": "Hidden Thumbnail Files",
            "category": "thumbnail",
            "risk": "low",
            "warn_zh": "",
            "warn_en": "",
            "paths": [],
            "special": "thumbs_db",
        },
        # ── 新增：WER 本地用户报告 ────────────────────────────────────────
    ]


_TARGETS = {target["id"]: target for target in _build_targets()}

_SAFE_CLEAN_IDS = {
    "system_temp",
}

# Only these targets are selected by the normal one-click cleanup. Everything
# else requires an explicit selection and remains opt-in, because a generic
# cache label is not enough evidence that deleting it is safe.
_DEFAULT_SAFE_IDS = {
    "user_temp",
    "browser_cache",
    "appdata_cache",
    "electron_app_cache",
    "dotnet_bundle_cache",
    "logs_and_crash",
}

_DEFAULT_SCAN_EXCLUDE_IDS = {
    "hibernation_file",
    "windows_search_index",
    "event_logs",
    "dns_cache",
    "windows_old",
    "prefetch",
    "recent_docs",
    "jump_lists",
}


def _get_targets() -> dict:
    """每次调用时重新构建 targets，确保路径使用当前用户的环境变量（提权场景下也正确）。"""
    return {target["id"]: target for target in _build_targets()}


def scan(on_progress: ProgressCallback | None = None, ids: list[str] | None = None) -> list[dict]:
    targets = _get_targets()
    running_processes = get_running_processes()
    items: list[dict] = []
    # Explicit scans are preview-only and may inspect an opt-in target. Actual
    # deletion is independently restricted in execute_clean().
    allowed_ids = set(targets) if ids is not None else _DEFAULT_SAFE_IDS
    target_list = [
        t for t in targets.values()
        if t["id"] in allowed_ids and ((ids is None and t["id"] not in _DEFAULT_SCAN_EXCLUDE_IDS) or (ids is not None and t["id"] in ids))
    ]
    total = len(target_list)

    def _scan_one(target: dict) -> dict | None:
        manifest: list[dict] = []
        locked_file_count = 0

        if target.get("special") == "installer_packages":
            matches = _scan_installer_packages()
            filtered_matches = []
            for item in matches:
                size = _try_get_deletable_size(item["path"])
                if size > 0:
                    filtered_matches.append({"path": item["path"], "size": size})
                else:
                    locked_file_count += 1
            manifest = filtered_matches
            size = sum(item["size"] for item in manifest)
            file_count = len(manifest)
            roots = _installer_candidate_roots()
            total_paths = len(roots)
            existing_paths = [root for root, _depth in roots if os.path.exists(root)]
            missing_paths = total_paths - len(existing_paths)
            denied_paths = 0
        elif target.get("special") == "hibernation_file":
            existing_paths, total_paths, missing_paths, denied_paths = [], 1, 0, 0
            size = _query_hibernation_file_size()
            file_count = 1 if size > 0 else 0
        elif target["id"] == "thumbnail_cache":
            # 精确统计：只计算当前可删的缩略图 DB 文件
            existing_paths, total_paths, missing_paths, denied_paths = _safe_existing_paths(target.get("paths", []))
            size = 0
            file_count = 0
            for path in existing_paths:
                if not os.path.isdir(path):
                    continue
                try:
                    for entry in os.scandir(path):
                        if not entry.is_file():
                            continue
                        n = entry.name.lower()
                        if not ((n.startswith("thumbcache_") and n.endswith(".db")) or
                                (n.startswith("iconcache") and n.endswith(".db"))):
                            continue
                        try:
                            if not _is_probably_deletable_file(entry.path):
                                locked_file_count += 1
                                continue
                            entry_size = entry.stat().st_size
                            manifest.append({"path": entry.path, "size": entry_size})
                            size += entry_size
                            file_count += 1
                        except OSError:
                            pass
                except OSError:
                    pass
        elif target.get("special") in ("dns_cache",):
            # DNS缓存无法预扫大小，固定返回0
            existing_paths, total_paths, missing_paths, denied_paths = [], 0, 0, 0
            size = 0
            file_count = 0
        elif target.get("special") == "thumbs_db":
            # 这里沿用原有估算/执行逻辑；该项属于特种清理，不参与“精确可删清单”
            existing_paths, total_paths, missing_paths, denied_paths = [], 1, 0, 0
            size = _estimate_thumbs_db_size()
            file_count = 0
        else:
            existing_paths, total_paths, missing_paths, denied_paths = _safe_existing_paths(target.get("paths", []))
            size = 0
            file_count = 0
            for path in existing_paths:
                if not os.path.exists(path):
                    continue
                if os.path.isdir(path):
                    path_manifest, path_size, path_locked = _collect_deletable_files(path)
                    manifest.extend(path_manifest)
                    size += path_size
                    locked_file_count += path_locked
                    file_count += len(path_manifest)
                else:
                    file_size = _try_get_deletable_size(path)
                    if file_size > 0:
                        manifest.append({"path": path, "size": file_size})
                        size += file_size
                        file_count += 1
                    else:
                        locked_file_count += 1

        if target.get("special") == "recycle_bin":
            size = _query_recycle_bin_size()
            file_count = file_count or 0
        elif target.get("special") == "hibernation_file":
            size = _query_hibernation_file_size()
            file_count = 1 if size > 0 else 0

        apps = [a.lower() for a in (target.get("apps", []) or [])]
        running_apps = [a for a in apps if (a + ".exe") in running_processes or a in running_processes]

        return {
            "id": target["id"],
            "name_zh": target["name_zh"],
            "name_en": target["name_en"],
            "name_ja": target["name_ja"],
            "category": target.get("category", "other"),
            "risk": target["risk"],
            "size": size,
            "file_count": file_count,
            "locked_file_count": locked_file_count,
            "running_apps": running_apps,
            "manifest": manifest,
            "source_paths_total": total_paths,
            "source_paths_existing": len(existing_paths),
            "source_paths_missing": missing_paths,
            "access_denied_paths": denied_paths,
            "warn_zh": target.get("warn_zh", ""),
            "warn_en": target.get("warn_en", ""),
        }

    # 并行扫描所有 targets
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = {pool.submit(_scan_one, t): t for t in target_list}
        for i, future in enumerate(as_completed(futures)):
            item = None
            try:
                item = future.result()
                if item and int(item.get("size", 0) or 0) > 0:
                    items.append(item)
            except Exception:
                pass

            if on_progress:
                on_progress({
                    "phase": "target_done",
                    "index": i + 1,
                    "total": total,
                    "item": item if item else None,
                })

    items.sort(key=lambda item: item["size"], reverse=True)
    return items


def preview_target(target_id: str) -> dict:
    target = _get_targets().get(target_id)
    if not target:
        return {"id": target_id, "paths": [], "samples": []}

    if target.get("special") == "installer_packages":
        matches = _scan_installer_packages(limit=_INSTALLER_MAX_PREVIEW)
        preview_paths = [
            {
                "path": item["path"],
                "size": item["size"],
                "file_count": 1,
                "state": "matched",
                "access_denied_count": 0,
            }
            for item in matches
        ]
        samples = [{"path": item["path"], "size": item["size"], "kind": "file"} for item in matches[:12]]
        return {"id": target_id, "paths": preview_paths, "samples": samples}

    existing_paths, _total_paths, missing_paths, denied_paths = _safe_existing_paths(target.get("paths", []))
    preview_paths: list[dict] = []
    samples: list[dict] = []

    for path in target.get("paths", []):
        expanded = os.path.expandvars(path)
        if not os.path.exists(expanded):
            preview_paths.append({
                "path": expanded,
                "size": 0,
                "file_count": 0,
                "state": "missing",
                "access_denied_count": 0,
            })
            continue

        try:
            if os.path.isdir(expanded):
                manifest, size, locked_count = _collect_deletable_files(expanded)
                file_count = len(manifest)
                access_limited = 1 if locked_count > 0 else 0
            else:
                size = _try_get_deletable_size(expanded)
                file_count = 1 if size > 0 else 0
                access_limited = 1 if size <= 0 else 0
            preview_paths.append({
                "path": expanded,
                "size": size,
                "file_count": file_count,
                "state": "matched" if file_count > 0 else "access_limited",
                "access_denied_count": access_limited,
            })
            if len(samples) < 12 and os.path.isdir(expanded):
                samples.extend(_sample_files(expanded, limit=12 - len(samples)))
        except PermissionError:
            preview_paths.append({
                "path": expanded,
                "size": 0,
                "file_count": 0,
                "state": "access_limited",
                "access_denied_count": 1,
            })
        except OSError:
            preview_paths.append({
                "path": expanded,
                "size": 0,
                "file_count": 0,
                "state": "missing",
                "access_denied_count": 0,
            })

    if target.get("special") == "recycle_bin":
        preview_paths.append({
            "path": "Recycle Bin",
            "size": _query_recycle_bin_size(),
            "file_count": 0,
            "state": "available",
            "access_denied_count": 0,
        })
    elif target.get("special") == "hibernation_file":
        preview_paths.append({
            "path": _hibernation_file_path(),
            "size": _query_hibernation_file_size(),
            "file_count": 1 if _query_hibernation_file_size() > 0 else 0,
            "state": "available",
            "access_denied_count": 0,
        })

    return {"id": target_id, "paths": preview_paths, "samples": samples[:12]}


def execute_clean(
    ids: list[str],
    on_progress: ProgressCallback | None = None,
    scanned_items: list[dict] | None = None,
) -> dict:
    targets = _get_targets()
    allowed_ids = {
        t["id"] for t in targets.values()
        if t.get("risk") == "low" and t.get("category") != "deep" and not t.get("special") in {"dns_cache", "hibernation_file"}
    }
    ids = [target_id for target_id in ids if target_id in allowed_ids]
    log_event("cleanup_start", ids=ids)
    start = time.time()
    total = len(ids)
    freed = 0
    estimated_freed = 0
    skipped = 0
    needs_elevation = False
    reboot_pending = False

    # 清理前记录各盘符剩余空间（路径可能跨盘）
    system_drive = os.environ.get("SYSTEMDRIVE", "C:")
    if not system_drive.endswith("\\"):
        system_drive += "\\"
    targets = _get_targets()
    involved_drives: set[str] = {system_drive}
    for tid in ids:
        tgt = targets.get(tid)
        if not tgt:
            continue
        for p in tgt.get("paths", []):
            ep = os.path.expandvars(p)
            drv = os.path.splitdrive(ep)[0]
            if drv:
                d = drv if drv.endswith("\\") else drv + "\\"
                involved_drives.add(d.upper())
    free_before_map = {d: _get_drive_free(d) for d in involved_drives}

    # 优先复用扫描阶段缓存下来的清单，避免“前面扫得大，执行前又变小”。
    # 只有在没有传入扫描结果时，才退回到清理前重扫。
    if scanned_items is not None:
        scan_map = {
            item["id"]: item
            for item in scanned_items
            if isinstance(item, dict) and item.get("id") in ids
        }
    else:
        scan_map = {item["id"]: item for item in scan(ids=ids) if item["id"] in ids}

    for index, target_id in enumerate(ids, start=1):
        target = targets.get(target_id)
        if not target:
            continue

        target_scan = scan_map.get(target_id, {})
        target_estimate = int(target_scan.get("size", 0) or 0)
        target_manifest = list(target_scan.get("manifest", []) or [])
        target_locked_count = int(target_scan.get("locked_file_count", 0) or 0)
        estimated_freed += target_estimate

        if on_progress:
            on_progress(
                {
                    "phase": "cleaning",
                    "target_id": target_id,
                    "current_zh": target["name_zh"],
                    "current_en": target["name_en"],
                    "index": index - 1,
                    "total": total,
                    "estimated_freed": estimated_freed,
                    "freed": freed,
                }
            )

        target_freed = 0
        target_skipped = target_locked_count

        if target.get("special") == "recycle_bin":
            recycle_freed, recycle_denied = _empty_recycle_bin()
            target_freed += recycle_freed
            if recycle_denied:
                target_skipped += 1
                needs_elevation = needs_elevation or not is_admin()
        elif target.get("special") == "hibernation_file":
            hiber_freed, hiber_failed = _disable_hibernation()
            target_freed += hiber_freed
            if hiber_failed:
                target_skipped += 1
                needs_elevation = True
        elif target.get("special") == "installer_packages":
            target_freed, failed = _delete_manifest(target_manifest)
            target_skipped += failed
            if failed:
                needs_elevation = needs_elevation or not is_admin()
        elif target_id == "thumbnail_cache":
            # 精确删除：只删 thumbcache_*.db / iconcache*.db
            for path in target.get("paths", []):
                ep = os.path.expandvars(path)
                f, fail = _clean_thumbnail_cache_dir(ep)
                target_freed += f
                if fail:
                    target_skipped += fail
        elif target.get("special") == "dns_cache":
            _flush_dns_cache()
        elif target.get("special") == "thumbs_db":
            f = _scan_and_delete_thumbs_db()
            target_freed += f
        else:
            # Delete strictly from the scan manifest to keep scan/clean aligned.
            target_freed, failed = _delete_manifest(target_manifest)
            target_skipped += failed
            if failed:
                needs_elevation = needs_elevation or not is_admin()
            for path in target.get("paths", []):
                _prune_empty_dirs(os.path.expandvars(path))

        freed += target_freed
        skipped += target_skipped

        realtime_freed = freed

        if on_progress:
            on_progress(
                {
                    "phase": "progress",
                    "target_id": target_id,
                    "current_zh": target["name_zh"],
                    "current_en": target["name_en"],
                    "index": index,
                    "total": total,
                    "freed": realtime_freed,
                    "estimated_freed": estimated_freed,
                    "target_freed": target_freed,
                    "target_estimated_freed": target_estimate,
                    "target_skipped": target_skipped,
                    "skipped": skipped,
                }
            )

    elapsed = round(time.time() - start, 3)


    result = {
        "freed": freed,
        "estimated_freed": estimated_freed,
        "skipped": skipped,
        "reboot_pending": reboot_pending,
        "needs_elevation": needs_elevation,
        "elapsed": elapsed,
        "categories": total,
    }

    if on_progress:
        on_progress({"phase": "done", **result})

    log_event("cleanup_done", **result)
    return result
