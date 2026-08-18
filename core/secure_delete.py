"""安全删除模块 — 防止数据恢复。

提供文件安全覆写功能：
- 单次零覆写（快速，防普通恢复工具）
- 三次随机覆写（中等安全，防专业恢复）
- 磁盘空闲空间覆写（PrivaZer 级别）
"""
from __future__ import annotations

import os
import secrets
from typing import Callable

ProgressCallback = Callable[[dict], None]

# 覆写块大小：1MB
_BLOCK_SIZE = 1024 * 1024


def secure_delete_file(
    path: str,
    passes: int = 1,
    on_progress: ProgressCallback | None = None,
) -> dict:
    """安全删除单个文件：先覆写再删除。

    passes=1: 零覆写（快速）
    passes=3: 随机覆写三次（中等安全）
    """
    if not os.path.isfile(path):
        return {"success": False, "error": "file_not_found", "freed": 0}

    try:
        file_size = os.path.getsize(path)

        with open(path, "r+b") as f:
            for pass_num in range(passes):
                f.seek(0)
                remaining = file_size
                while remaining > 0:
                    chunk_size = min(_BLOCK_SIZE, remaining)
                    if passes == 1:
                        # 零覆写
                        f.write(b"\x00" * chunk_size)
                    else:
                        # 随机数据覆写
                        f.write(secrets.token_bytes(chunk_size))
                    remaining -= chunk_size
                f.flush()
                os.fsync(f.fileno())

                if on_progress:
                    on_progress({
                        "phase": "overwriting",
                        "pass": pass_num + 1,
                        "total_passes": passes,
                        "path": path,
                    })

        os.remove(path)
        return {"success": True, "freed": file_size}

    except PermissionError:
        return {"success": False, "error": "permission_denied", "freed": 0}
    except OSError as e:
        return {"success": False, "error": str(e), "freed": 0}


def secure_delete_directory(
    path: str,
    passes: int = 1,
    on_progress: ProgressCallback | None = None,
) -> dict:
    """安全删除目录中所有文件。"""
    if not os.path.isdir(path):
        return {"success": False, "freed": 0, "cleaned": 0, "failed": 0}

    freed = 0
    cleaned = 0
    failed = 0

    # 收集所有文件
    all_files = []
    for root, dirs, files in os.walk(path, topdown=False):
        dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(root, d))]
        for fname in files:
            all_files.append(os.path.join(root, fname))

    total = len(all_files)
    for index, fpath in enumerate(all_files, 1):
        result = secure_delete_file(fpath, passes)
        if result["success"]:
            freed += result["freed"]
            cleaned += 1
        else:
            failed += 1

        if on_progress and index % 50 == 0:
            on_progress({
                "phase": "deleting",
                "index": index,
                "total": total,
                "freed": freed,
            })

    # 删除空目录
    for root, dirs, files in os.walk(path, topdown=False):
        for dname in dirs:
            try:
                os.rmdir(os.path.join(root, dname))
            except OSError:
                pass
    try:
        os.rmdir(path)
    except OSError:
        pass

    return {"success": True, "freed": freed, "cleaned": cleaned, "failed": failed}


def wipe_free_space(
    drive: str,
    passes: int = 1,
    on_progress: ProgressCallback | None = None,
) -> dict:
    """覆写磁盘空闲空间，防止已删除文件被恢复。

    原理：创建临时大文件填满磁盘空闲空间，然后删除。
    """
    import shutil
    import tempfile

    if not drive.endswith("\\"):
        drive += "\\"

    try:
        usage = shutil.disk_usage(drive)
        free_space = usage.free
    except OSError:
        return {"success": False, "error": "cannot_read_drive", "wiped": 0}

    # 保留 100MB 避免系统不稳定
    reserve = 100 * 1024 * 1024
    if free_space <= reserve:
        return {"success": True, "wiped": 0, "message": "not_enough_free_space"}

    target_size = free_space - reserve
    wiped = 0

    try:
        temp_dir = tempfile.mkdtemp(dir=drive, prefix="cleanflow_wipe_")
        temp_file = os.path.join(temp_dir, "wipe.tmp")

        with open(temp_file, "wb") as f:
            remaining = target_size
            while remaining > 0:
                chunk_size = min(_BLOCK_SIZE, remaining)
                if passes == 1:
                    f.write(b"\x00" * chunk_size)
                else:
                    f.write(secrets.token_bytes(chunk_size))
                remaining -= chunk_size
                wiped += chunk_size

                if on_progress and wiped % (50 * _BLOCK_SIZE) == 0:
                    on_progress({
                        "phase": "wiping",
                        "wiped": wiped,
                        "total": target_size,
                        "percent": round(wiped / target_size * 100, 1),
                    })

            f.flush()
            os.fsync(f.fileno())

        os.remove(temp_file)
        os.rmdir(temp_dir)

        if on_progress:
            on_progress({"phase": "done", "wiped": wiped})

        return {"success": True, "wiped": wiped}

    except OSError as e:
        # 清理临时文件
        try:
            if os.path.exists(temp_file):
                os.remove(temp_file)
            if os.path.exists(temp_dir):
                os.rmdir(temp_dir)
        except OSError:
            pass
        return {"success": False, "error": str(e), "wiped": wiped}
