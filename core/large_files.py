"""大文件智能分析模块 - 付费功能"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Callable

from core.logging_utils import log_event

ProgressCallback = Callable[[dict], None]

# 默认最小文件大小：100 MB
DEFAULT_MIN_SIZE = 100 * 1024 * 1024

# 扫描根目录（用户常用位置）
_DEFAULT_ROOTS = [
    "Downloads", "Desktop", "Documents",
    "Videos", "Pictures", "Music",
]

# 文件类型分类
_CATEGORIES = {
    "video": {
        "name_zh": "视频文件",
        "name_en": "Video",
        "exts": {".mp4", ".mkv", ".avi", ".mov", ".wmv", ".flv", ".m4v", ".webm", ".ts", ".m2ts"},
        "suggestion_zh": "可考虑压缩或上传云盘后删除本地副本",
        "suggestion_en": "Consider compressing or uploading to cloud storage",
    },
    "archive": {
        "name_zh": "压缩包",
        "name_en": "Archive",
        "exts": {".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".xz", ".iso"},
        "suggestion_zh": "已解压的压缩包可以安全删除",
        "suggestion_en": "Archives that have been extracted can be safely deleted",
    },
    "disk_image": {
        "name_zh": "磁盘镜像",
        "name_en": "Disk Image",
        "exts": {".iso", ".img", ".vhd", ".vhdx", ".vmdk", ".ova"},
        "suggestion_zh": "安装完成后的镜像文件通常可以删除",
        "suggestion_en": "Disk images after installation can usually be deleted",
    },
    "installer": {
        "name_zh": "安装包",
        "name_en": "Installer",
        "exts": {".exe", ".msi", ".msix", ".appx"},
        "suggestion_zh": "已安装软件的安装包可以删除",
        "suggestion_en": "Installer files for already-installed software can be removed",
    },
    "document": {
        "name_zh": "文档",
        "name_en": "Document",
        "exts": {".pdf", ".docx", ".doc", ".pptx", ".ppt", ".xlsx", ".xls"},
        "suggestion_zh": "大型文档建议归档到云盘",
        "suggestion_en": "Large documents should be archived to cloud storage",
    },
    "backup": {
        "name_zh": "备份文件",
        "name_en": "Backup",
        "exts": {".bak", ".backup", ".old", ".orig"},
        "suggestion_zh": "确认不需要后可删除",
        "suggestion_en": "Can be deleted after confirming they are no longer needed",
    },
    "other": {
        "name_zh": "其他大文件",
        "name_en": "Other Large Files",
        "exts": set(),
        "suggestion_zh": "请手动确认是否可删除",
        "suggestion_en": "Please manually confirm before deleting",
    },
}


def _classify(ext: str) -> str:
    ext_lower = ext.lower()
    for cat_id, cat in _CATEGORIES.items():
        if ext_lower in cat["exts"]:
            return cat_id
    return "other"


def scan_large_files(
    roots: list[str] | None = None,
    min_size: int = DEFAULT_MIN_SIZE,
    limit: int = 200,
    on_progress: ProgressCallback | None = None,
) -> dict:
    """
    扫描大文件，按大小排序，附带分类和清理建议。
    返回：
      {
        "files": [ { path, size, category, ... }, ... ],
        "by_category": { category_id: { total_size, count, ... }, ... },
        "total_size": int,
        "total_count": int,
      }
    """
    home = os.environ.get("USERPROFILE", str(Path.home()))

    if roots is None:
        roots = [os.path.join(home, d) for d in _DEFAULT_ROOTS]
        # 额外加所有盘符根目录，但只扫描第一层（避免全盘扫描太慢）
        try:
            import psutil
            for part in psutil.disk_partitions(all=False):
                if part.fstype and "cdrom" not in part.opts.lower():
                    roots.append(part.mountpoint)
        except Exception:
            pass

    roots = [r for r in roots if os.path.isdir(r)]

    if on_progress:
        on_progress({"phase": "scanning", "message": "正在扫描大文件..."})

    files: list[dict] = []
    scanned = 0

    for root in roots:
        # 用户目录深度扫描，盘符根目录只扫一层
        is_drive_root = root.rstrip("/\\") == root.rstrip("/\\")[:3].rstrip("/\\")

        if is_drive_root:
            # 只扫一层
            try:
                for entry in os.scandir(root):
                    if entry.is_file(follow_symlinks=False):
                        _check_file(entry.path, min_size, files)
                        scanned += 1
            except (PermissionError, OSError):
                pass
        else:
            for dirpath, dirnames, filenames in os.walk(root):
                # 跳过系统/隐藏目录
                dirnames[:] = [
                    d for d in dirnames
                    if not d.startswith(".")
                    and d.lower() not in {
                        "windows", "system32", "syswow64", "winsxs",
                        "$recycle.bin", "system volume information",
                        "node_modules", ".git", ".venv",
                    }
                    and not os.path.islink(os.path.join(dirpath, d))
                ]
                for fname in filenames:
                    fpath = os.path.join(dirpath, fname)
                    _check_file(fpath, min_size, files)
                    scanned += 1

                if on_progress and scanned % 500 == 0:
                    on_progress({
                        "phase": "scanning",
                        "scanned": scanned,
                        "found": len(files),
                        "message": f"已扫描 {scanned} 个文件，发现 {len(files)} 个大文件",
                    })

    # 按大小降序排序，截取 limit 条
    files.sort(key=lambda x: x["size"], reverse=True)
    files = files[:limit]

    # 按分类汇总
    by_category: dict[str, dict] = {}
    for f in files:
        cat_id = f["category"]
        cat_info = _CATEGORIES[cat_id]
        if cat_id not in by_category:
            by_category[cat_id] = {
                "name_zh": cat_info["name_zh"],
                "name_en": cat_info["name_en"],
                "suggestion_zh": cat_info["suggestion_zh"],
                "suggestion_en": cat_info["suggestion_en"],
                "total_size": 0,
                "count": 0,
            }
        by_category[cat_id]["total_size"] += f["size"]
        by_category[cat_id]["count"] += 1

    total_size = sum(f["size"] for f in files)
    total_count = len(files)

    log_event("large_files_scan", total_count=total_count, total_size=total_size)

    if on_progress:
        on_progress({
            "phase": "done",
            "total_count": total_count,
            "total_size": total_size,
        })

    return {
        "files": files,
        "by_category": by_category,
        "total_size": total_size,
        "total_count": total_count,
    }


def _check_file(path: str, min_size: int, out: list) -> None:
    try:
        size = os.path.getsize(path)
        if size < min_size:
            return
        ext = os.path.splitext(path)[1]
        cat = _classify(ext)
        cat_info = _CATEGORIES[cat]
        out.append({
            "path": path,
            "name": os.path.basename(path),
            "size": size,
            "ext": ext.lower(),
            "category": cat,
            "category_name_zh": cat_info["name_zh"],
            "category_name_en": cat_info["name_en"],
            "suggestion_zh": cat_info["suggestion_zh"],
            "suggestion_en": cat_info["suggestion_en"],
        })
    except OSError:
        pass


def get_disk_usage_tree(
    root: str | None = None,
    depth: int = 2,
    on_progress: ProgressCallback | None = None,
) -> list[dict]:
    """
    生成磁盘使用树，用于可视化展示（类似 WinDirStat 的矩形树图数据）。
    返回按大小降序排列的目录/文件列表，最多 depth 层。
    """
    if root is None:
        root = os.environ.get("SYSTEMDRIVE", "C:") + "\\"

    if on_progress:
        on_progress({"phase": "scanning", "message": f"正在分析 {root} 磁盘用量..."})

    result = _scan_tree(root, depth, 0)
    result.sort(key=lambda x: x["size"], reverse=True)

    if on_progress:
        on_progress({"phase": "done", "entries": len(result)})

    return result


def _scan_tree(path: str, max_depth: int, current_depth: int) -> list[dict]:
    entries = []
    try:
        for entry in os.scandir(path):
            try:
                if entry.is_symlink():
                    continue
                if entry.is_file(follow_symlinks=False):
                    size = entry.stat().st_size
                    entries.append({
                        "path": entry.path,
                        "name": entry.name,
                        "size": size,
                        "type": "file",
                        "depth": current_depth,
                        "children": [],
                    })
                elif entry.is_dir(follow_symlinks=False):
                    if current_depth < max_depth:
                        children = _scan_tree(entry.path, max_depth, current_depth + 1)
                        dir_size = sum(c["size"] for c in children)
                    else:
                        children = []
                        dir_size = _fast_dir_size(entry.path)
                    entries.append({
                        "path": entry.path,
                        "name": entry.name,
                        "size": dir_size,
                        "type": "dir",
                        "depth": current_depth,
                        "children": children,
                    })
            except (PermissionError, OSError):
                pass
    except (PermissionError, OSError):
        pass
    return entries


def _fast_dir_size(path: str) -> int:
    total = 0
    try:
        for root, dirs, files in os.walk(path):
            dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(root, d))]
            for f in files:
                try:
                    total += os.path.getsize(os.path.join(root, f))
                except OSError:
                    pass
    except OSError:
        pass
    return total
