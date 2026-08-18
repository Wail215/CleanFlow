"""浏览器深度清理模块 — 对标 PrivaZer/360 的浏览器清理能力。

策略：
- 缓存类（Cache/GPUCache/Code Cache）：直接删目录，效率最高
- 历史/Cookie/表单（SQLite数据库）：精确 SQL DELETE + VACUUM，保留书签/密码，
  比删整个文件更安全，释放空间更多（因为VACUUM会压缩碎片）
- 需要关闭浏览器才能安全清理的项：检测进程锁定状态并标记

支持：Chrome / Edge / Firefox / Brave / Vivaldi / Opera
"""
from __future__ import annotations

import os
import shutil
import sqlite3
import time
from pathlib import Path
from typing import Callable

import psutil

ProgressCallback = Callable[[dict], None]

# ── 浏览器进程名映射 ──────────────────────────────────────────
BROWSER_PROCESSES: dict[str, set[str]] = {
    "chrome": {"chrome.exe"},
    "edge": {"msedge.exe"},
    "firefox": {"firefox.exe"},
    "brave": {"brave.exe"},
    "vivaldi": {"vivaldi.exe"},
    "opera": {"opera.exe"},
}


def _local() -> str:
    return os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local"))


def _roaming() -> str:
    return os.environ.get("APPDATA", str(Path.home() / "AppData" / "Roaming"))


def is_browser_running(browser_id: str) -> bool:
    """检测指定浏览器是否正在运行。"""
    names = BROWSER_PROCESSES.get(browser_id, set())
    if not names:
        return False
    try:
        for proc in psutil.process_iter(["name"]):
            pname = (proc.info.get("name") or "").lower()
            if pname in names:
                return True
    except (psutil.Error, OSError):
        pass
    return False


# ── Chromium 系 Profile 发现 ──────────────────────────────────

def _chromium_profiles(user_data_dir: str) -> list[str]:
    """发现 Chromium 系浏览器的所有 Profile 目录。"""
    profiles = []
    if not os.path.isdir(user_data_dir):
        return profiles
    try:
        for entry in os.scandir(user_data_dir):
            if not entry.is_dir():
                continue
            name = entry.name
            if name == "Default" or name.startswith("Profile "):
                profiles.append(entry.path)
    except OSError:
        pass
    return profiles


# ── 清理项定义 ──────────────────────────────────────────────
# (子路径列表, ID后缀, 中文名, 英文名, 风险, 需要关浏览器, 清理策略)
# 策略: "dir" = 删整个目录/文件, "sqlite_history" = 精确删历史记录,
#       "sqlite_cookies" = 精确删Cookie, "sqlite_formdata" = 精确删表单,
#       "sqlite_vacuum" = 只压缩不删内容, "info_only" = 只展示

_CHROMIUM_TARGETS = [
    # ── 缓存类 — 直接删，不需关浏览器 ──────────────────────────
    (["Cache"],                      "cache",           "缓存",              "Cache",              "low",    False, "dir"),
    (["Code Cache"],                 "code_cache",      "代码缓存",           "Code Cache",         "low",    False, "dir"),
    (["GPUCache"],                   "gpu_cache",       "GPU 缓存",           "GPU Cache",          "low",    False, "dir"),
    (["Service Worker", "CacheStorage"], "sw_cache",    "SW 缓存",            "SW Cache",           "low",    False, "dir"),
    # ── SQLite 精确清理 — 需关浏览器 ──────────────────────────
    (["History"],                    "history",         "浏览历史",           "Browsing History",   "low",    True,  "sqlite_history"),
    (["Cookies"],                    "cookies",         "Cookies",            "Cookies",            "medium", True,  "sqlite_cookies"),
    (["Web Data"],                   "web_data",        "表单自动填充",        "Form Autofill",      "medium", True,  "sqlite_formdata"),
    # ── 会话/标签页 — 直接删 ──────────────────────────────────
    (["Sessions"],                   "sessions",        "会话数据",           "Sessions",           "low",    True,  "dir"),
    (["Current Session"],            "current_session", "当前会话",           "Current Session",    "low",    True,  "dir"),
    (["Current Tabs"],               "current_tabs",    "当前标签页",          "Current Tabs",       "low",    True,  "dir"),
    # ── 本地存储 ───────────────────────────────────────────────
    (["Local Storage", "leveldb"],   "localstorage",    "本地存储",           "Local Storage",      "low",    True,  "dir"),
    (["IndexedDB"],                  "indexeddb",       "IndexedDB",          "IndexedDB",          "low",    True,  "dir"),
    (["Service Worker"],             "service_worker",  "Service Worker",     "Service Workers",    "low",    True,  "dir"),
    # ── 信息展示（不删）──────────────────────────────────────
    (["Login Data"],                 "login_data",      "保存的密码（仅展示）","Saved Passwords",    "high",   True,  "info_only"),
]

_FIREFOX_TARGETS = [
    # ── 缓存 ──────────────────────────────────────────────────
    (["cache2"],               "cache",          "缓存",          "Cache",          "low",    False, "dir"),
    (["startupCache"],         "startup_cache",  "启动缓存",       "Startup Cache",  "low",    False, "dir"),
    (["thumbnails"],           "thumbnails",     "缩略图",         "Thumbnails",     "low",    False, "dir"),
    # ── SQLite 精确清理 ────────────────────────────────────────
    (["cookies.sqlite"],       "cookies",        "Cookies",        "Cookies",        "medium", True,  "sqlite_cookies_ff"),
    (["formhistory.sqlite"],   "form_history",   "表单历史",        "Form History",   "medium", True,  "sqlite_formdata_ff"),
    (["webappsstore.sqlite"],  "localstorage",   "本地存储",        "Local Storage",  "low",    True,  "sqlite_vacuum"),
    # ── 会话/存储 ─────────────────────────────────────────────
    (["sessionstore.jsonlz4"], "session",        "会话数据",        "Session Data",   "low",    True,  "dir"),
    (["sessionstore-backups"], "session_backups","会话备份",        "Session Backups","low",    True,  "dir"),
    (["storage"],              "storage",        "站点存储",        "Site Storage",   "low",    True,  "dir"),
    # ── 信息展示 ──────────────────────────────────────────────
    (["logins.json"],          "login_data",     "保存的密码（仅展示）","Saved Passwords","high", True,  "info_only"),
]

# ── Chromium 浏览器配置 ──────────────────────────────────────
# (id, 显示名, *路径片段) — 路径从 LocalAppData 开始拼
_CHROMIUM_BROWSERS = [
    ("chrome",  "Google Chrome",    "Google",        "Chrome",        "User Data"),
    ("edge",    "Microsoft Edge",   "Microsoft",     "Edge",          "User Data"),
    ("brave",   "Brave 浏览器",      "BraveSoftware", "Brave-Browser", "User Data"),
    ("vivaldi", "Vivaldi",          "Vivaldi",       "User Data",     None),
    ("opera",   "Opera",            "Opera Software","Opera Stable",  None),
]


def _chromium_user_data(browser_cfg: tuple) -> str:
    local = _local()
    _bid, _name, *parts = browser_cfg
    parts = [p for p in parts if p is not None]
    return os.path.join(local, *parts)


def _firefox_profiles() -> list[str]:
    profiles_root = os.path.join(_roaming(), "Mozilla", "Firefox", "Profiles")
    profiles = []
    if not os.path.isdir(profiles_root):
        return profiles
    try:
        for entry in os.scandir(profiles_root):
            if entry.is_dir():
                profiles.append(entry.path)
    except OSError:
        pass
    return profiles


def _measure_path(path: str) -> int:
    if not os.path.exists(path):
        return 0
    if os.path.isfile(path):
        try:
            return os.path.getsize(path)
        except OSError:
            return 0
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


# ── SQLite 精确清理核心 ──────────────────────────────────────

def _sqlite_delete_and_vacuum(db_path: str, delete_sqls: list[str]) -> tuple[int, bool]:
    """
    对 SQLite 数据库执行精确 DELETE + VACUUM。
    返回 (释放字节数, 是否失败)
    - 先记录文件大小
    - 执行 DELETE 语句（保留表结构、书签、密码等）
    - VACUUM 压缩数据库回收碎片
    - 返回 VACUUM 前后的大小差值
    """
    if not os.path.isfile(db_path):
        return 0, False

    size_before = os.path.getsize(db_path)

    # 先尝试拷贝一份操作（数据库可能被锁），失败则跳过
    tmp_path = db_path + ".cleanflow_tmp"
    try:
        shutil.copy2(db_path, tmp_path)
    except OSError:
        return 0, True

    try:
        conn = sqlite3.connect(tmp_path, timeout=5)
        conn.execute("PRAGMA journal_mode=DELETE")  # 关闭WAL避免残留
        for sql in delete_sqls:
            try:
                conn.execute(sql)
            except sqlite3.OperationalError:
                pass  # 表不存在则跳过
        conn.commit()
        conn.execute("VACUUM")
        conn.close()

        size_after = os.path.getsize(tmp_path)
        freed = max(size_before - size_after, 0)

        # 用处理后的文件替换原文件
        try:
            os.replace(tmp_path, db_path)
        except OSError:
            try:
                os.remove(tmp_path)
            except OSError:
                pass
            return 0, True

        return freed, False

    except (sqlite3.Error, OSError):
        try:
            os.remove(tmp_path)
        except OSError:
            pass
        return 0, True


def _chromium_history_sqls(cutoff_days: int = 90) -> list[str]:
    """Chrome/Edge 历史记录清理 SQL（保留最近N天）。"""
    # Chrome 时间戳是微秒，从1601-01-01起，转换：cutoff = now - N天（微秒）
    cutoff_microsec = int((time.time() - cutoff_days * 86400) * 1_000_000) + 11644473600 * 1_000_000
    return [
        f"DELETE FROM urls WHERE last_visit_time < {cutoff_microsec}",
        "DELETE FROM visits WHERE url NOT IN (SELECT id FROM urls)",
        "DELETE FROM visit_source WHERE id NOT IN (SELECT id FROM visits)",
        "DELETE FROM downloads WHERE end_time < {} AND state = 1".format(cutoff_microsec),
        "DELETE FROM downloads_url_chains WHERE id NOT IN (SELECT id FROM downloads)",
        "DELETE FROM keyword_search_terms WHERE url_id NOT IN (SELECT id FROM urls)",
    ]


def _chromium_cookies_sqls() -> list[str]:
    return [
        "DELETE FROM cookies",
    ]


def _chromium_formdata_sqls() -> list[str]:
    return [
        "DELETE FROM autofill",
        "DELETE FROM autofill_dates WHERE pair_id NOT IN (SELECT pair_id FROM autofill)",
        "DELETE FROM autofill_profile_emails",
        "DELETE FROM autofill_profile_phones",
        "DELETE FROM autofill_profiles",
        "DELETE FROM credit_cards",
    ]


def _firefox_cookies_sqls() -> list[str]:
    return ["DELETE FROM moz_cookies"]


def _firefox_formdata_sqls() -> list[str]:
    return [
        "DELETE FROM moz_formhistory",
    ]


def _vacuum_only_sqls() -> list[str]:
    """只压缩，不删数据。"""
    return []


# ── 扫描 ──────────────────────────────────────────────────────

def scan_browser_deep() -> list[dict]:
    """扫描所有浏览器的深度清理项，返回可清理项列表。"""
    results: list[dict] = []

    # Chromium 系浏览器
    for browser_cfg in _CHROMIUM_BROWSERS:
        bid = browser_cfg[0]
        bname = browser_cfg[1]
        user_data = _chromium_user_data(browser_cfg)
        profiles = _chromium_profiles(user_data)
        running = is_browser_running(bid)

        for sub_paths, target_suffix, name_zh, name_en, risk, needs_close, strategy in _CHROMIUM_TARGETS:
            total_size = 0
            all_paths: list[str] = []

            for profile_dir in profiles:
                target_path = os.path.join(profile_dir, *sub_paths)
                size = _measure_path(target_path)
                if size > 0 or (os.path.exists(target_path) and strategy != "dir"):
                    total_size += size
                    if os.path.exists(target_path):
                        all_paths.append(target_path)

            if total_size == 0 and not all_paths:
                continue

            locked = running and needs_close
            item_id = f"{bid}_{target_suffix}"

            results.append({
                "id": item_id,
                "browser": bid,
                "browser_name": bname,
                "name_zh": f"{bname} {name_zh}",
                "name_en": f"{bname} {name_en}",
                "size": total_size,
                "paths": all_paths,
                "risk": risk,
                "needs_close": needs_close,
                "locked": locked,
                "strategy": strategy,
                "type": "browser_deep",
                "is_info_only": strategy == "info_only",
            })

    # Firefox
    ff_profiles = _firefox_profiles()
    ff_running = is_browser_running("firefox")

    for sub_paths, target_suffix, name_zh, name_en, risk, needs_close, strategy in _FIREFOX_TARGETS:
        total_size = 0
        all_paths: list[str] = []

        for profile_dir in ff_profiles:
            target_path = os.path.join(profile_dir, *sub_paths)
            size = _measure_path(target_path)
            if size > 0 or os.path.exists(target_path):
                total_size += size
                if os.path.exists(target_path):
                    all_paths.append(target_path)

        if total_size == 0 and not all_paths:
            continue

        locked = ff_running and needs_close
        item_id = f"firefox_{target_suffix}"

        results.append({
            "id": item_id,
            "browser": "firefox",
            "browser_name": "Firefox",
            "name_zh": f"Firefox {name_zh}",
            "name_en": f"Firefox {name_en}",
            "size": total_size,
            "paths": all_paths,
            "risk": risk,
            "needs_close": needs_close,
            "locked": locked,
            "strategy": strategy,
            "type": "browser_deep",
            "is_info_only": strategy == "info_only",
        })

    results.sort(key=lambda x: x["size"], reverse=True)
    return results


# ── 清理核心 ──────────────────────────────────────────────────

def _clean_one_browser_item(item: dict) -> dict:
    """
    根据 strategy 执行对应清理策略。
    返回 {"freed": int, "cleaned": int, "failed": int}
    """
    strategy = item.get("strategy", "dir")
    paths = item.get("paths", [])

    if strategy == "info_only":
        return {"freed": 0, "cleaned": 0, "failed": 0}

    if strategy == "dir":
        return _clean_paths_as_dir(paths)

    if strategy == "sqlite_history":
        return _clean_sqlite_paths(paths, _chromium_history_sqls())

    if strategy == "sqlite_cookies":
        return _clean_sqlite_paths(paths, _chromium_cookies_sqls())

    if strategy == "sqlite_formdata":
        return _clean_sqlite_paths(paths, _chromium_formdata_sqls())

    if strategy == "sqlite_cookies_ff":
        return _clean_sqlite_paths(paths, _firefox_cookies_sqls())

    if strategy == "sqlite_formdata_ff":
        return _clean_sqlite_paths(paths, _firefox_formdata_sqls())

    if strategy == "sqlite_vacuum":
        return _clean_sqlite_paths(paths, _vacuum_only_sqls())

    return _clean_paths_as_dir(paths)


def _clean_paths_as_dir(paths: list[str]) -> dict:
    """直接删除文件/目录（缓存类）。"""
    freed = 0
    cleaned = 0
    failed = 0
    for path in paths:
        if not os.path.exists(path):
            continue
        if os.path.isfile(path):
            try:
                freed += os.path.getsize(path)
                os.remove(path)
                cleaned += 1
            except OSError:
                failed += 1
        else:
            # 目录：逐文件删，跳过锁定文件
            for root, dirs, files in os.walk(path, topdown=False):
                for fname in files:
                    fpath = os.path.join(root, fname)
                    try:
                        freed += os.path.getsize(fpath)
                        os.remove(fpath)
                        cleaned += 1
                    except OSError:
                        failed += 1
                for dname in dirs:
                    dpath = os.path.join(root, dname)
                    try:
                        os.rmdir(dpath)
                    except OSError:
                        pass
    return {"freed": freed, "cleaned": cleaned, "failed": failed}


def _clean_sqlite_paths(paths: list[str], delete_sqls: list[str]) -> dict:
    """对 SQLite 文件执行精确清理 + VACUUM。"""
    freed = 0
    cleaned = 0
    failed = 0
    for path in paths:
        if not os.path.isfile(path):
            continue
        f, err = _sqlite_delete_and_vacuum(path, delete_sqls)
        if err:
            failed += 1
        else:
            freed += f
            cleaned += 1
    return {"freed": freed, "cleaned": cleaned, "failed": failed}


# ── 公开清理入口 ──────────────────────────────────────────────

def clean_browser_items(
    item_ids: list[str],
    scan_results: list[dict] | None = None,
    on_progress: ProgressCallback | None = None,
) -> dict:
    """清理指定的浏览器深度清理项。"""
    if scan_results is None:
        scan_results = scan_browser_deep()

    items_map = {item["id"]: item for item in scan_results}
    targets = [items_map[iid] for iid in item_ids if iid in items_map]

    cleaned = 0
    failed = 0
    freed = 0
    skipped_locked = 0
    total = len(targets)

    for index, item in enumerate(targets, 1):
        if on_progress:
            on_progress({
                "phase": "cleaning",
                "current_zh": item["name_zh"],
                "current_en": item["name_en"],
                "index": index,
                "total": total,
            })

        if item.get("is_info_only"):
            continue

        if item.get("locked"):
            skipped_locked += 1
            continue

        result = _clean_one_browser_item(item)
        freed += result["freed"]
        cleaned += result["cleaned"]
        failed += result["failed"]

    result = {
        "cleaned": cleaned,
        "failed": failed,
        "freed": freed,
        "skipped_locked": skipped_locked,
    }

    if on_progress:
        on_progress({"phase": "done", **result})

    return result


def _delete_browser_path(path: str) -> dict:
    """兼容旧调用（deep_clean.py 里用到）。"""
    return _clean_paths_as_dir([path])
