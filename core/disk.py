from __future__ import annotations

import concurrent.futures
import os
import shutil
import sys
import time
from threading import Lock
from typing import Callable

import psutil

# 子目录大小缓存，TTL 60 秒，同一路径短时间内不重复扫
_SUBFOLDER_CACHE: dict[str, tuple[list[dict], float]] = {}
_SUBFOLDER_CACHE_LOCK = Lock()
_SUBFOLDER_CACHE_TTL = 60.0

_IS_WINDOWS = sys.platform == "win32"

if _IS_WINDOWS:
    import ctypes
    import ctypes.wintypes as wt

    class FILETIME(ctypes.Structure):
        _fields_ = [
            ("dwLowDateTime", wt.DWORD),
            ("dwHighDateTime", wt.DWORD),
        ]

    class WIN32_FIND_DATAW(ctypes.Structure):
        _fields_ = [
            ("dwFileAttributes", wt.DWORD),
            ("ftCreationTime", FILETIME),
            ("ftLastAccessTime", FILETIME),
            ("ftLastWriteTime", FILETIME),
            ("nFileSizeHigh", wt.DWORD),
            ("nFileSizeLow", wt.DWORD),
            ("dwReserved0", wt.DWORD),
            ("dwReserved1", wt.DWORD),
            ("cFileName", ctypes.c_wchar * 260),
            ("cAlternateFileName", ctypes.c_wchar * 14),
            ("dwFileType", wt.DWORD),
            ("dwCreatorType", wt.DWORD),
            ("wFinderFlags", wt.WORD),
        ]

    FILE_ATTRIBUTE_DIRECTORY = 0x10
    FILE_ATTRIBUTE_REPARSE_POINT = 0x400
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    FIND_FIRST_EX_LARGE_FETCH = 2
    FindExInfoBasic = 1
    FindExSearchNameMatch = 0

    _kernel32 = ctypes.windll.kernel32
    _kernel32.FindFirstFileExW.restype = ctypes.c_void_p
    _kernel32.FindFirstFileExW.argtypes = [
        wt.LPCWSTR,
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_void_p,
        wt.DWORD,
    ]
    _kernel32.FindNextFileW.restype = wt.BOOL
    _kernel32.FindNextFileW.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    _kernel32.FindClose.restype = wt.BOOL
    _kernel32.FindClose.argtypes = [ctypes.c_void_p]
else:
    _kernel32 = None


FolderCallback = Callable[[dict], None]


def _normalize_drive(drive: str) -> str:
    if len(drive) >= 2 and drive[1] == ":":
        return drive.rstrip("\\") + "\\"
    return drive


def _normalize_path(path: str) -> str:
    if len(path) >= 2 and path[1] == ":":
        return path.rstrip("\\") + "\\"
    return path


def _get_cluster_size(drive: str) -> int:
    if not _IS_WINDOWS:
        return 4096

    drive = _normalize_drive(drive)
    sectors_per_cluster = wt.DWORD(0)
    bytes_per_sector = wt.DWORD(0)
    ok = _kernel32.GetDiskFreeSpaceW(
        drive,
        ctypes.byref(sectors_per_cluster),
        ctypes.byref(bytes_per_sector),
        None,
        None,
    )
    if not ok:
        return 4096
    cluster = sectors_per_cluster.value * bytes_per_sector.value
    return cluster if cluster > 0 else 4096


def _align_to_cluster(size: int, cluster: int) -> int:
    if cluster <= 0 or size <= 0:
        return size
    return ((size + cluster - 1) // cluster) * cluster


def _dir_size_fallback(path: str) -> int:
    total = 0
    try:
        for root, _dirs, files in os.walk(path):
            for file_name in files:
                try:
                    total += os.path.getsize(os.path.join(root, file_name))
                except OSError:
                    pass
    except (PermissionError, OSError):
        pass
    return total


def _scan_dir_native(path: str, cluster: int, follow_reparse: bool = False) -> tuple[int, int]:
    if not _IS_WINDOWS:
        return _dir_size_fallback(path), 0

    search = path.rstrip("\\") + "\\*"
    find_data = WIN32_FIND_DATAW()
    handle = _kernel32.FindFirstFileExW(
        search,
        FindExInfoBasic,
        ctypes.byref(find_data),
        FindExSearchNameMatch,
        None,
        FIND_FIRST_EX_LARGE_FETCH,
    )
    if handle == INVALID_HANDLE_VALUE:
        return 0, 0

    total_size = 0
    file_count = 0
    subdirs: list[str] = []

    try:
        while True:
            name = find_data.cFileName
            if name not in (".", ".."):
                attrs = find_data.dwFileAttributes
                is_dir = bool(attrs & FILE_ATTRIBUTE_DIRECTORY)
                is_reparse = bool(attrs & FILE_ATTRIBUTE_REPARSE_POINT)

                if is_dir:
                    if not is_reparse or follow_reparse:
                        subdirs.append(os.path.join(path, name))
                elif not is_reparse:
                    size = (find_data.nFileSizeHigh << 32) | find_data.nFileSizeLow
                    total_size += _align_to_cluster(size, cluster)
                    file_count += 1

            if not _kernel32.FindNextFileW(handle, ctypes.byref(find_data)):
                break
    finally:
        _kernel32.FindClose(handle)

    for sub in subdirs:
        try:
            sub_size, sub_count = _scan_dir_native(sub, cluster, follow_reparse)
            total_size += sub_size
            file_count += sub_count
        except (PermissionError, OSError):
            pass

    return total_size, file_count


def _scan_dir_size(path: str, cluster: int) -> int:
    try:
        size, _ = _scan_dir_native(path, cluster)
        return size
    except Exception:
        return _dir_size_fallback(path)


def _dir_size_shallow(path: str, cluster: int) -> int:
    if not _IS_WINDOWS:
        return _dir_size_fallback(path)

    search = path.rstrip("\\") + "\\*"
    find_data = WIN32_FIND_DATAW()
    handle = _kernel32.FindFirstFileExW(
        search,
        FindExInfoBasic,
        ctypes.byref(find_data),
        FindExSearchNameMatch,
        None,
        FIND_FIRST_EX_LARGE_FETCH,
    )
    if handle == INVALID_HANDLE_VALUE:
        return 0

    total = 0
    try:
        while True:
            name = find_data.cFileName
            if name not in (".", ".."):
                attrs = find_data.dwFileAttributes
                is_dir = bool(attrs & FILE_ATTRIBUTE_DIRECTORY)
                is_reparse = bool(attrs & FILE_ATTRIBUTE_REPARSE_POINT)
                if not is_dir and not is_reparse:
                    size = (find_data.nFileSizeHigh << 32) | find_data.nFileSizeLow
                    total += _align_to_cluster(size, cluster)
            if not _kernel32.FindNextFileW(handle, ctypes.byref(find_data)):
                break
    finally:
        _kernel32.FindClose(handle)
    return total


def get_disk_info(drive: str | None = None) -> dict:
    # 默认使用系统盘，不硬编码 C:\
    if drive is None:
        sys_drive = os.environ.get("SYSTEMDRIVE", "C:")
        drive = sys_drive if sys_drive.endswith("\\") else sys_drive + "\\"
    drive_norm = _normalize_drive(drive)
    if _IS_WINDOWS:
        try:
            free_bytes = ctypes.c_ulonglong(0)
            total_bytes = ctypes.c_ulonglong(0)
            total_free_bytes = ctypes.c_ulonglong(0)
            ok = _kernel32.GetDiskFreeSpaceExW(
                drive_norm,
                ctypes.byref(free_bytes),
                ctypes.byref(total_bytes),
                ctypes.byref(total_free_bytes),
            )
            if ok:
                total = total_bytes.value
                free = total_free_bytes.value
                used = total - free
                percent = round(used / total * 100, 1) if total > 0 else 0.0
                return {
                    "total": total,
                    "used": used,
                    "free": free,
                    "percent": percent,
                    "drive": drive_norm,
                }
        except Exception:
            pass

    try:
        usage = psutil.disk_usage(drive_norm)
        return {
            "total": usage.total,
            "used": usage.used,
            "free": usage.free,
            "percent": usage.percent,
            "drive": drive_norm,
        }
    except Exception:
        return {"total": 0, "used": 0, "free": 0, "percent": 0.0, "drive": drive_norm}


def get_all_drives() -> list[dict]:
    drives: list[dict] = []
    for part in psutil.disk_partitions(all=False):
        if not part.mountpoint:
            continue
        # 跳过光驱：fstype 为空或 UDF，或 opts 含 cdrom
        fstype = (part.fstype or "").lower()
        opts = (part.opts or "").lower()
        if fstype in ("", "udf") or "cdrom" in opts:
            continue
        try:
            info = get_disk_info(part.mountpoint)
            if info["total"] == 0:
                continue
            info["label"] = part.mountpoint.rstrip("\\")
            drives.append(info)
        except (PermissionError, OSError):
            pass
    return drives


def get_subfolders(path: str, top: int | None = None) -> list[dict]:
    path = _normalize_path(path)

    # 缓存命中直接返回
    cache_key = f"{path}:{top}"
    with _SUBFOLDER_CACHE_LOCK:
        cached = _SUBFOLDER_CACHE.get(cache_key)
        if cached and (time.time() - cached[1]) < _SUBFOLDER_CACHE_TTL:
            return list(cached[0])

    cluster = _get_cluster_size(path[:3] if len(path) >= 3 else path)

    if not _IS_WINDOWS:
        try:
            entries = [entry for entry in os.scandir(path) if entry.is_dir(follow_symlinks=False)]
        except (PermissionError, OSError):
            return []

        def measure(entry: os.DirEntry[str]) -> dict:
            return {
                "label": entry.name,
                "path": entry.path,
                "size": _dir_size_fallback(entry.path),
                "size_source": "direct",
                "restricted_count": 0,
            }

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(measure, entries))
        results.sort(key=lambda item: item["size"], reverse=True)
        return results if top is None else results[:top]

    search = path + "*"
    find_data = WIN32_FIND_DATAW()
    handle = _kernel32.FindFirstFileExW(
        search,
        FindExInfoBasic,
        ctypes.byref(find_data),
        FindExSearchNameMatch,
        None,
        FIND_FIRST_EX_LARGE_FETCH,
    )
    if handle == INVALID_HANDLE_VALUE:
        return []

    entries: list[dict] = []
    try:
        while True:
            name = find_data.cFileName
            if name not in (".", ".."):
                attrs = find_data.dwFileAttributes
                is_dir = bool(attrs & FILE_ATTRIBUTE_DIRECTORY)
                is_reparse = bool(attrs & FILE_ATTRIBUTE_REPARSE_POINT)
                if is_dir and not is_reparse:
                    full = os.path.join(path, name)
                    entries.append(
                        {
                            "label": name,
                            "path": full,
                            "size": 0,
                            "size_source": "direct",
                            "restricted_count": 0,
                        }
                    )
            if not _kernel32.FindNextFileW(handle, ctypes.byref(find_data)):
                break
    finally:
        _kernel32.FindClose(handle)

    def shallow_size(entry: dict) -> dict:
        try:
            entry["size"] = _dir_size_shallow(entry["path"], cluster)
        except Exception:
            entry["size"] = 0
            entry["size_source"] = "restricted"
            entry["restricted_count"] = 1
        return entry

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(shallow_size, entries))

    results.sort(key=lambda item: item["size"], reverse=True)
    final = results if top is None else results[:top]
    with _SUBFOLDER_CACHE_LOCK:
        _SUBFOLDER_CACHE[cache_key] = (final, time.time())
    return final


def stream_subfolder_sizes(path: str, top: int | None = None, on_result: FolderCallback | None = None):
    path = _normalize_path(path)
    cluster = _get_cluster_size(path)
    entries = get_subfolders(path, top)

    if not entries:
        if on_result:
            on_result({"done": True})
        return

    def measure_and_emit(entry: dict) -> None:
        try:
            size = _scan_dir_size(entry["path"], cluster)
            payload = {
                "path": entry["path"],
                "size": size,
                "size_source": "recursive",
                "restricted_count": 0,
            }
        except Exception:
            payload = {
                "path": entry["path"],
                "size": entry["size"],
                "size_source": "restricted",
                "restricted_count": 1,
            }
        if on_result:
            on_result(payload)

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(measure_and_emit, entries))

    if on_result:
        on_result({"done": True})


def get_folder_contents(path: str, top: int | None = None) -> dict:
    path = _normalize_path(path)
    cluster = _get_cluster_size(path[:3] if len(path) >= 3 else path)
    subdirs: list[dict] = []
    files: list[dict] = []
    restricted_entries = 0

    if not _IS_WINDOWS:
        try:
            with os.scandir(path) as entries:
                for entry in entries:
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            subdirs.append(
                                {
                                    "label": entry.name,
                                    "path": entry.path,
                                    "size": 0,
                                    "type": "dir",
                                    "size_source": "direct",
                                    "restricted_count": 0,
                                }
                            )
                        else:
                            stat = entry.stat(follow_symlinks=False)
                            files.append(
                                {
                                    "label": entry.name,
                                    "path": entry.path,
                                    "size": stat.st_size,
                                    "type": "file",
                                    "size_source": "exact",
                                    "restricted_count": 0,
                                }
                            )
                    except (PermissionError, OSError):
                        restricted_entries += 1
        except (PermissionError, OSError):
            pass
    else:
        search = path + "*"
        find_data = WIN32_FIND_DATAW()
        handle = _kernel32.FindFirstFileExW(
            search,
            FindExInfoBasic,
            ctypes.byref(find_data),
            FindExSearchNameMatch,
            None,
            FIND_FIRST_EX_LARGE_FETCH,
        )
        if handle != INVALID_HANDLE_VALUE:
            try:
                while True:
                    name = find_data.cFileName
                    if name not in (".", ".."):
                        attrs = find_data.dwFileAttributes
                        is_dir = bool(attrs & FILE_ATTRIBUTE_DIRECTORY)
                        is_reparse = bool(attrs & FILE_ATTRIBUTE_REPARSE_POINT)
                        full = os.path.join(path, name)
                        if is_dir:
                            subdirs.append(
                                {
                                    "label": name + (" ->" if is_reparse else ""),
                                    "path": full,
                                    "size": 0,
                                    "type": "dir",
                                    "size_source": "restricted" if is_reparse else "direct",
                                    "restricted_count": 1 if is_reparse else 0,
                                }
                            )
                        elif not is_reparse:
                            size = (find_data.nFileSizeHigh << 32) | find_data.nFileSizeLow
                            files.append(
                                {
                                    "label": name,
                                    "path": full,
                                    "size": _align_to_cluster(size, cluster),
                                    "type": "file",
                                    "size_source": "exact",
                                    "restricted_count": 0,
                                }
                            )
                    if not _kernel32.FindNextFileW(handle, ctypes.byref(find_data)):
                        break
            except (PermissionError, OSError):
                restricted_entries += 1
            finally:
                _kernel32.FindClose(handle)

    def measure_dir(entry: dict) -> dict:
        if entry.get("size_source") == "restricted":
            return entry
        try:
            entry["size"] = _dir_size_shallow(entry["path"], cluster)
        except Exception:
            entry["size"] = 0
            entry["size_source"] = "restricted"
            entry["restricted_count"] = 1
        return entry

    if subdirs:
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            subdirs = list(pool.map(measure_dir, subdirs))

    subdirs.sort(key=lambda item: item["size"], reverse=True)
    files.sort(key=lambda item: item["size"], reverse=True)
    if top is not None:
        subdirs = subdirs[:top]
        files = files[:top]

    return {
        "dirs": subdirs,
        "files": files,
        "path": path,
        "summary": {
            "dir_count": len(subdirs),
            "file_count": len(files),
            "visible_size": sum(item["size"] for item in subdirs) + sum(item["size"] for item in files),
            "restricted_entries": restricted_entries + sum(int(item.get("restricted_count", 0)) for item in subdirs),
        },
    }


def get_top_folders(drive: str = "C:\\", top: int = 8) -> list[dict]:
    cluster = _get_cluster_size(drive)
    try:
        names = [name for name in os.listdir(drive) if os.path.isdir(os.path.join(drive, name))]
    except PermissionError:
        return []

    def measure(name: str) -> dict:
        full = os.path.join(drive, name)
        return {"label": name, "path": full, "size": _scan_dir_size(full, cluster)}

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        entries = list(pool.map(measure, names))
    entries.sort(key=lambda item: item["size"], reverse=True)
    return entries[:top]


def _invalidate_subfolder_cache(parent_path: str) -> None:
    """删除操作后清除父目录的缓存条目。"""
    parent = _normalize_path(parent_path)
    with _SUBFOLDER_CACHE_LOCK:
        keys = [k for k in _SUBFOLDER_CACHE if k.startswith(parent)]
        for k in keys:
            del _SUBFOLDER_CACHE[k]


def delete_path(path: str) -> dict:
    if not os.path.exists(path):
        return {"ok": False, "message": "Path not found", "freed": 0}

    try:
        cluster = _get_cluster_size(path[:3])
        if os.path.isfile(path):
            size = os.path.getsize(path)
            os.remove(path)
            _invalidate_subfolder_cache(os.path.dirname(path))
            return {"ok": True, "freed": _align_to_cluster(size, cluster)}

        size = _scan_dir_size(path, cluster)
        shutil.rmtree(path, ignore_errors=True)
        _invalidate_subfolder_cache(os.path.dirname(path))
        return {"ok": True, "freed": size}
    except Exception as exc:
        return {"ok": False, "message": str(exc), "freed": 0}


def move_path(src: str, dest_drive: str) -> dict:
    if not os.path.exists(src):
        return {"ok": False, "message": "Source not found"}

    src_norm = os.path.normpath(src)
    drive_letter = os.path.splitdrive(src_norm)[0]
    rel = src_norm[len(drive_letter) :]
    dest = os.path.normpath(dest_drive.rstrip("\\") + rel)
    try:
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        shutil.move(src_norm, dest)
        if os.path.isdir(dest):
            import subprocess

            subprocess.run(
                ["cmd", "/c", "mklink", "/J", src_norm, dest],
                capture_output=True,
                creationflags=0x08000000,
            )
        return {"ok": True, "dest": dest}
    except Exception as exc:
        return {"ok": False, "message": str(exc)}
