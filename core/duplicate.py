"""重复文件查找模块 - 付费功能"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Callable

from core.logging_utils import log_event

ProgressCallback = Callable[[dict], None]

# 最小文件大小阈值（字节），小于此大小跳过，避免系统小文件误杀
MIN_FILE_SIZE = 64 * 1024  # 64 KB

# 跳过的目录（系统关键路径）
_SKIP_DIRS = {
    "windows", "system32", "syswow64", "winsxs",
    "program files", "program files (x86)",
    "$recycle.bin", "system volume information",
    ".git", "node_modules", "__pycache__", ".venv",
}


def _should_skip_dir(path: str) -> bool:
    name = os.path.basename(path).lower()
    return name in _SKIP_DIRS


def _fast_hash(path: str, sample_size: int = 64 * 1024) -> str | None:
    """快速 hash：只读文件头尾各 sample_size 字节，用于初筛。"""
    try:
        size = os.path.getsize(path)
        h = hashlib.md5()
        with open(path, "rb") as f:
            h.update(f.read(sample_size))
            if size > sample_size * 2:
                f.seek(-sample_size, 2)
                h.update(f.read(sample_size))
        return f"{size}:{h.hexdigest()}"
    except OSError:
        return None


def _full_hash(path: str) -> str | None:
    """完整 SHA-256 hash，用于精确去重。"""
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            while chunk := f.read(1024 * 1024):  # 1 MB chunks
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def scan_duplicates(
    roots: list[str] | None = None,
    min_size: int = MIN_FILE_SIZE,
    on_progress: ProgressCallback | None = None,
) -> list[list[dict]]:
    """
    扫描重复文件。
    返回列表的列表，每个内部列表是一组重复文件。
    按浪费空间从大到小排序。
    """
    if roots is None:
        # 默认扫描用户目录
        home = os.environ.get("USERPROFILE", str(Path.home()))
        roots = [
            os.path.join(home, "Downloads"),
            os.path.join(home, "Desktop"),
            os.path.join(home, "Documents"),
            os.path.join(home, "Pictures"),
            os.path.join(home, "Videos"),
            os.path.join(home, "Music"),
        ]
    roots = [r for r in roots if os.path.isdir(r)]

    # 第一步：收集所有文件，按大小分组
    if on_progress:
        on_progress({"phase": "scanning", "message": "正在收集文件列表..."})

    size_map: dict[int, list[str]] = {}
    total_scanned = 0

    for root in roots:
        for dirpath, dirnames, filenames in os.walk(root):
            # 过滤跳过目录
            dirnames[:] = [
                d for d in dirnames
                if not _should_skip_dir(os.path.join(dirpath, d))
                and not os.path.islink(os.path.join(dirpath, d))
            ]
            for fname in filenames:
                fpath = os.path.join(dirpath, fname)
                try:
                    size = os.path.getsize(fpath)
                    if size < min_size:
                        continue
                    size_map.setdefault(size, []).append(fpath)
                    total_scanned += 1
                except OSError:
                    pass

    if on_progress:
        on_progress({"phase": "scanning", "message": f"已收集 {total_scanned} 个文件，开始比对..."})

    # 第二步：对相同大小的文件做快速 hash
    fast_map: dict[str, list[str]] = {}
    candidates = {size: paths for size, paths in size_map.items() if len(paths) > 1}

    processed = 0
    total_candidates = sum(len(v) for v in candidates.values())

    for size, paths in candidates.items():
        for path in paths:
            fhash = _fast_hash(path)
            if fhash:
                fast_map.setdefault(fhash, []).append(path)
            processed += 1
            if on_progress and processed % 50 == 0:
                on_progress({
                    "phase": "hashing",
                    "processed": processed,
                    "total": total_candidates,
                    "message": f"正在比对 {processed}/{total_candidates}...",
                })

    # 第三步：对快速 hash 相同的组做完整 SHA-256
    full_map: dict[str, list[dict]] = {}
    fast_candidates = {k: v for k, v in fast_map.items() if len(v) > 1}

    for fast_key, paths in fast_candidates.items():
        for path in paths:
            fhash = _full_hash(path)
            if not fhash:
                continue
            try:
                size = os.path.getsize(path)
                full_map.setdefault(fhash, []).append({"path": path, "size": size})
            except OSError:
                pass

    # 第四步：整理结果，每组保留一个（最早修改时间的），其余标记为重复
    result = []
    for fhash, items in full_map.items():
        if len(items) < 2:
            continue
        # 按修改时间排序，最旧的保留
        try:
            items_sorted = sorted(items, key=lambda x: os.path.getmtime(x["path"]))
        except OSError:
            items_sorted = items

        group = []
        for i, item in enumerate(items_sorted):
            group.append({
                "path": item["path"],
                "size": item["size"],
                "hash": fhash,
                "keep": i == 0,  # 第一个（最旧）标记为保留
            })
        result.append(group)

    # 按浪费空间排序（组内文件数 - 1 * 单文件大小）
    result.sort(
        key=lambda g: (len(g) - 1) * g[0]["size"],
        reverse=True
    )

    total_groups = len(result)
    total_waste = sum((len(g) - 1) * g[0]["size"] for g in result)
    log_event("duplicate_scan", groups=total_groups, waste_bytes=total_waste)

    if on_progress:
        on_progress({
            "phase": "done",
            "groups": total_groups,
            "waste_bytes": total_waste,
        })

    return result


def delete_duplicates(
    groups: list[list[dict]],
    keep_rule: str = "oldest",  # oldest | newest | largest_path
    on_progress: ProgressCallback | None = None,
    keep_path: str = "",
) -> dict:
    """
    删除重复文件，每组保留一个。
    keep_rule:
        oldest   - 保留最早修改的文件
        newest   - 保留最新修改的文件
        largest_path - 保留路径最长的文件（通常在更深的有意义的目录）
    """
    deleted = 0
    failed = 0
    freed = 0
    total = sum(len(g) - 1 for g in groups)
    index = 0

    for group in groups:
        # 根据规则决定保留哪个
        candidate_paths = [str(item.get("path") or "") for item in group if str(item.get("path") or "")]
        if keep_path and keep_path in candidate_paths:
            selected_keep_path = keep_path
        else:
            try:
                if keep_rule == "newest":
                    selected_keep_path = max(group, key=lambda x: os.path.getmtime(x["path"]))["path"]
                elif keep_rule == "largest_path":
                    selected_keep_path = max(group, key=lambda x: len(x["path"]))["path"]
                else:  # oldest
                    selected_keep_path = min(group, key=lambda x: os.path.getmtime(x["path"]))["path"]
            except OSError:
                selected_keep_path = group[0]["path"]

        for item in group:
            if item["path"] == selected_keep_path:
                continue

            index += 1
            if on_progress:
                on_progress({
                    "phase": "deleting",
                    "current": os.path.basename(item["path"]),
                    "index": index,
                    "total": total,
                })

            try:
                os.remove(item["path"])
                freed += item["size"]
                deleted += 1
            except OSError:
                failed += 1

    log_event("duplicate_delete", deleted=deleted, failed=failed, freed_bytes=freed)

    if on_progress:
        on_progress({"phase": "done", "deleted": deleted, "failed": failed, "freed": freed})

    return {"deleted": deleted, "failed": failed, "freed": freed}
