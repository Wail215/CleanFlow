import os
import shutil
import subprocess
import time
import winreg
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Lock
from core.logging_utils import log_event
from core.privilege import is_admin, run_as_admin


_SIZE_CACHE: dict[str, int] = {}
_SIZE_CACHE_LOCK = Lock()

# 应用列表缓存，TTL 120 秒，避免每次打开页面都重新扫注册表
_APPS_CACHE: list[dict] | None = None
_APPS_CACHE_TS: float = 0.0
_APPS_CACHE_TTL: float = 120.0
_APPS_CACHE_LOCK = Lock()


def list_apps_page(offset: int = 0, limit: int = 50, query: str = "") -> dict:
    apps = _sort_apps(_dedup_apps(_list_apps_raw()))
    keyword = query.strip().lower()
    if keyword:
        apps = [
            app for app in apps
            if keyword in app["name"].lower() or keyword in app["publisher"].lower()
        ]

    safe_offset = max(offset, 0)
    safe_limit = max(limit, 1)
    # First-screen: return estimated sizes only, no disk scan
    page_items = [_hydrate_app_fast(app) for app in apps[safe_offset:safe_offset + safe_limit]]
    return {
        "items": page_items,
        "total": len(apps),
        "offset": safe_offset,
        "limit": safe_limit,
    }


def _list_apps_raw() -> list[dict]:
    """Internal: registry read only, no disk scan. Results cached for TTL seconds."""
    global _APPS_CACHE, _APPS_CACHE_TS
    with _APPS_CACHE_LOCK:
        if _APPS_CACHE is not None and (time.time() - _APPS_CACHE_TS) < _APPS_CACHE_TTL:
            return list(_APPS_CACHE)
    apps = []
    _read_registry_apps(apps, winreg.HKEY_LOCAL_MACHINE,
                        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall")
    _read_registry_apps(apps, winreg.HKEY_LOCAL_MACHINE,
                        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall")
    _read_registry_apps(apps, winreg.HKEY_CURRENT_USER,
                        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall")
    _read_registry_apps(apps, winreg.HKEY_CURRENT_USER,
                        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall")
    _read_uwp_apps(apps)
    # 注意：_read_msi_products 已禁用
    # Windows「程序和功能」只读 Uninstall 注册表键，不读 MSI 产品数据库
    # MSI 数据库里的条目（VS扩展、Office ClickToRun子组件、SDK等）在 Uninstall 键里
    # 如果有 SystemComponent=1/NoRemove=1/ParentKeyName 就已经被正确过滤
    # 单独扫 MSI DB 会引入大量重复和不应显示的内部组件
    # 专项扫描：发现故意不注册卸载键的流氓软件（如360）
    _read_unregistered_bloatware(apps)
    seen = set()
    unique = []
    for a in apps:
        if a["name"] not in seen:
            seen.add(a["name"])
            unique.append(a)
    with _APPS_CACHE_LOCK:
        _APPS_CACHE = unique
        _APPS_CACHE_TS = time.time()
    return list(unique)


def _read_unregistered_bloatware(out: list[dict]) -> None:
    """
    扫描特征库中已知的流氓软件，发现那些故意不在注册表卸载键注册的软件（如360）。
    检测方式：进程在跑 OR 已知目录存在 OR 已知服务存在。
    """
    from core._bloatware_db import KNOWN_BLOATWARE
    import psutil

    existing_names = {a["name"].strip().lower() for a in out}
    # 已登记的安装路径集合（用于路径去重，避免 bloatware 和注册表条目重复）
    existing_paths = {
        os.path.normcase(os.path.normpath(a["install_path"]))
        for a in out
        if a.get("install_path") and os.path.isdir(a["install_path"])
    }

    # 获取当前运行进程名集合（小写）
    running_procs: set[str] = set()
    try:
        for p in psutil.process_iter(["name", "exe"]):
            try:
                name = (p.info.get("name") or "").lower()
                if name:
                    running_procs.add(name)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
    except Exception:
        pass

    # 获取已安装服务名集合（小写）
    installed_services: set[str] = set()
    try:
        key = winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Services",
            access=winreg.KEY_READ,
        )
        i = 0
        while True:
            try:
                installed_services.add(winreg.EnumKey(key, i).lower())
                i += 1
            except OSError:
                break
        winreg.CloseKey(key)
    except OSError:
        pass

    # 所有盘符根目录，用于搜索自定义安装路径
    all_drives: list[str] = []
    try:
        import psutil as _ps
        for part in _ps.disk_partitions(all=False):
            if part.fstype and "cdrom" not in part.opts.lower():
                all_drives.append(part.mountpoint.rstrip("\\"))
    except Exception:
        all_drives = ["C:"]

    for brand, profile in KNOWN_BLOATWARE.items():
        # 已经在列表里了就跳过（按名字 or 安装路径去重）
        if any(brand in name for name in existing_names):
            continue
        # 检查已知目录是否已经被注册表条目覆盖了（路径重叠则跳过）
        _brand_dirs = [os.path.normcase(os.path.normpath(d)) for d in profile.get("dirs", [])]
        if any(
            any(ep == bd or ep.startswith(bd + os.sep) or bd.startswith(ep + os.sep)
                for bd in _brand_dirs)
            for ep in existing_paths
        ):
            continue

        detected = False
        install_path = ""

        # 1. 检查进程是否在跑
        for proc_name in profile.get("processes", []):
            if proc_name.lower() in running_procs:
                detected = True
                break

        # 2. 检查已知目录是否存在且包含实际可执行文件（不只是残留tmp）
        if not detected:
            known_dirs = list(profile.get("dirs", []))
            dir_names: set[str] = set(dn.lower() for dn in profile.get("dir_names", []))
            for d in known_dirs:
                parts = d.replace("/", "\\").split("\\")
                for part in reversed(parts):
                    if part and part not in ("Program Files", "Program Files (x86)", "ProgramData"):
                        dir_names.add(part.lower())
                        break
            # 先检查硬编码路径
            for d in known_dirs:
                if os.path.isdir(d) and _dir_has_executables(d):
                    detected = True
                    install_path = d
                    break
            # 再在所有盘符下搜索目录名
            if not detected and dir_names:
                for drive in all_drives:
                    for search_root in [
                        drive,
                        os.path.join(drive, "Program Files"),
                        os.path.join(drive, "Program Files (x86)"),
                        os.path.join(drive, "Answer"),
                        os.path.join(drive, "Software"),
                        os.path.join(drive, "App"),
                        os.path.join(drive, "Apps"),
                    ]:
                        if not os.path.isdir(search_root):
                            continue
                        try:
                            for entry in os.scandir(search_root):
                                if entry.is_dir() and entry.name.lower() in dir_names:
                                    if _dir_has_executables(entry.path):
                                        detected = True
                                        install_path = entry.path
                                        break
                        except (PermissionError, OSError):
                            pass
                        if detected:
                            break
                    if detected:
                        break

        # 3. 检查已知服务是否存在（且服务对应的 ImagePath 文件还在磁盘上）
        if not detected:
            for svc in profile.get("services", []):
                if svc.lower() not in installed_services:
                    continue
                # 确认服务的可执行文件还在，避免把"服务键残留"误判为软件还在
                try:
                    svc_key = winreg.OpenKey(
                        winreg.HKEY_LOCAL_MACHINE,
                        rf"SYSTEM\CurrentControlSet\Services\{svc}",
                        access=winreg.KEY_READ,
                    )
                    image_path = _reg_val(svc_key, "ImagePath") or ""
                    winreg.CloseKey(svc_key)
                    # ImagePath 可能带引号和参数，提取文件路径部分
                    image_path = image_path.strip('"').split('"')[0].split()[0] if image_path else ""
                    # 解析 \SystemRoot\ / system32\ 等相对路径为绝对路径，然后验证文件是否存在
                    if image_path:
                        real_path = image_path
                        sysroot = os.environ.get("SystemRoot", "C:\\Windows")
                        if real_path.lower().startswith("\\systemroot\\"):
                            real_path = os.path.join(sysroot, real_path[len("\\systemroot\\"):])
                        elif real_path.lower().startswith("\\??\\"):
                            real_path = real_path[4:]
                        elif real_path.lower().startswith("system32\\") or real_path.lower().startswith("system32/"):
                            real_path = os.path.join(sysroot, real_path)
                        real_path = os.path.expandvars(real_path)
                        if not os.path.isfile(real_path):
                            continue  # 文件不在了，服务是残留键，跳过
                except OSError:
                    pass
                detected = True
                break

        if not detected:
            continue

        # 如果没找到安装路径，尝试从运行进程的 exe 路径推断
        if not install_path:
            try:
                for p in psutil.process_iter(["name", "exe"]):
                    try:
                        proc_name = (p.info.get("name") or "").lower()
                        if proc_name in {pn.lower() for pn in profile.get("processes", [])}:
                            exe = p.info.get("exe") or ""
                            if exe:
                                install_path = os.path.dirname(exe)
                                # 往上找一级，避免停在 safemon 子目录
                                parent = os.path.dirname(install_path)
                                if parent and os.path.isdir(parent):
                                    parent_name = os.path.basename(parent).lower()
                                    if any(kw in parent_name for kw in [brand, brand.replace(" ", "")]):
                                        install_path = parent
                                break
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        pass
            except Exception:
                pass

        # 构造卸载命令：优先用目录里的 uninst.exe
        uninst_cmd = ""
        if install_path and os.path.isdir(install_path):
            for uninst_name in ["uninst.exe", "uninstall.exe", "Uninstall.exe", "uninst000.exe"]:
                candidate = os.path.join(install_path, uninst_name)
                if os.path.isfile(candidate):
                    uninst_cmd = f'"{candidate}"'
                    break

        # 中文品牌名映射
        brand_display = {
            "360": "360安全卫士",
            "腾讯电脑管家": "腾讯电脑管家",
            "金山": "金山毒霸",
            "百度": "百度安全卫士",
            "2345": "2345安全卫士",
            "搜狗": "搜狗输入法",
            "火绒": "火绒安全软件",
            "鲁大师": "鲁大师",
            "驱动": "驱动精灵",
        }.get(brand, brand)

        # 最终检查：如果 bloatware 找到的安装路径已经被注册表条目覆盖，跳过（不重复添加）
        if install_path:
            _norm_ip = os.path.normcase(os.path.normpath(install_path))
            _already_covered = any(
                _norm_ip == ep or _norm_ip.startswith(ep + os.sep) or ep.startswith(_norm_ip + os.sep)
                for ep in existing_paths
            )
            if _already_covered:
                continue

        out.append({
            "name": brand_display,
            "size": 0,
            "estimated_size": 0,
            "size_source": "unknown",
            "install_path": install_path,
            "uninstall_cmd": uninst_cmd,
            "publisher": brand_display,
            "residue_risk": "antivirus",
            "is_bloatware": True,
        })


def invalidate_apps_cache() -> None:
    """卸载完成后调用，强制下次重新扫描。"""
    global _APPS_CACHE
    with _APPS_CACHE_LOCK:
        _APPS_CACHE = None


def _read_uwp_apps(out: list[dict]) -> None:
    """读取 Microsoft Store / UWP 应用（通过 PowerShell Get-AppxPackage）。"""
    try:
        result = subprocess.run(
            [
                "powershell", "-NoProfile", "-NonInteractive", "-Command",
                "Get-AppxPackage | Select-Object Name,Publisher,InstallLocation,"
                "PackageFullName,@{N='SizeMB';E={0}} | ConvertTo-Json -Compress",
            ],
            capture_output=True, text=True, timeout=30,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        if result.returncode != 0 or not result.stdout.strip():
            return
        import json as _json
        raw = _json.loads(result.stdout.strip())
        if isinstance(raw, dict):
            raw = [raw]
        for pkg in raw:
            name = pkg.get("Name") or ""
            if not name:
                continue
            # 过滤掉系统框架包和不应出现在卸载列表的微软自带应用
            skip_prefixes = (
                "Microsoft.NET",
                "Microsoft.VCLibs",
                "Microsoft.UI.Xaml",
                "Microsoft.WindowsAppRuntime",
                "Microsoft.DirectX",
                "Microsoft.Services.Store",
                "Windows.CBSPreview",
                "Microsoft.DesktopAppInstaller",
                "Microsoft.StorePurchaseApp",
                "Microsoft.WindowsStore",
                "Microsoft.AAD.",
                "Microsoft.MicrosoftEdgeDevToolsClient",
                "Microsoft.BingWeather",
                # 系统内置，用户通常不应卸载
                "Microsoft.Windows.",
                "Microsoft.XboxGameOverlay",
                "Microsoft.XboxGamingOverlay",
                "Microsoft.XboxIdentityProvider",
                "Microsoft.XboxSpeechToTextOverlay",
                "Microsoft.GamingApp",
                "Microsoft.Getstarted",
                "Microsoft.MicrosoftSolitaireCollection",
                "Microsoft.GetHelp",
                "Microsoft.Messaging",
                "Microsoft.MixedReality.Portal",
                "Microsoft.OneConnect",
                "Microsoft.People",
                "Microsoft.Print3D",
                "Microsoft.ScreenSketch",
                "Microsoft.SkypeApp",
                "Microsoft.Wallet",
                "Microsoft.WebMediaExtensions",
                "Microsoft.WebpImageExtension",
                "Microsoft.YourPhone",
                "Microsoft.ZuneMusic",
                "Microsoft.ZuneVideo",
                "MicrosoftTeams",
                "Microsoft.549981C3F5F10",  # Cortana
                "Microsoft.BingNews",
                "Microsoft.BingSearch",
                "Microsoft.WindowsAlarms",
                "Microsoft.WindowsCalculator",
                "Microsoft.WindowsCamera",
                "microsoft.windowscommunicationsapps",
                "Microsoft.WindowsFeedbackHub",
                "Microsoft.WindowsMaps",
                "Microsoft.WindowsSoundRecorder",
                "Microsoft.Xbox.TCUI",
            )
            if any(name.startswith(p) for p in skip_prefixes):
                continue
            install_path = pkg.get("InstallLocation") or ""
            publisher = pkg.get("Publisher") or ""
            # 构造卸载命令：优先 Remove-AppxPackage，无 PackageFullName 时用 winget
            pkg_full = pkg.get("PackageFullName") or ""
            if pkg_full:
                uninst = f'powershell -Command "Remove-AppxPackage \'{pkg_full}\'"'
            else:
                uninst = f'winget uninstall --name "{name}" --silent'
            out.append({
                "name": name,
                "size": 0,
                "estimated_size": 0,
                "size_source": "unknown",
                "install_path": install_path,
                "uninstall_cmd": uninst,
                "publisher": publisher,
                "residue_risk": "low",
                "is_uwp": True,
            })
    except Exception:
        pass


def _read_msi_products(out: list[dict]) -> None:
    """扫描 MSI 产品数据库，补充注册表 Uninstall 键里没有的应用。"""
    existing_names = {a["name"].strip().lower() for a in out}

    msi_roots = [
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Classes\Installer\Products"),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Classes\Installer\Products"),
    ]

    # 已知流氓软件子组件关键词：这些 MSI 包不应独立显示
    _BLOATWARE_MSI_KW = (
        "360", "qqpcmgr", "腾讯电脑管家", "金山毒霸", "金山卫士",
        "百度安全", "2345", "搜狗", "火绒", "鲁大师", "驱动精灵",
    )

    for hive, root in msi_roots:
        try:
            key = winreg.OpenKey(hive, root, access=winreg.KEY_READ)
        except OSError:
            continue
        i = 0
        while True:
            try:
                product_code = winreg.EnumKey(key, i)
                sub = winreg.OpenKey(key, product_code)
                try:
                    name = _reg_val(sub, "ProductName")
                    if not name or name.strip().lower() in existing_names:
                        i += 1
                        continue
                    _nl_msi = name.strip().lower()
                    if any(kw in _nl_msi for kw in [
                        "microsoft visual c++", "microsoft .net", "windows sdk",
                        "redistributable", "vcredist", "visual c++ runtime",
                        ".net framework", ".net runtime", ".net desktop",
                        "directx", "openal", "physx", "xna framework",
                        "windows kits", "windows driver kit",
                        "intel management engine", "intel rapid storage",
                        "realtek hd audio", "amd chipset",
                    ]):
                        i += 1
                        continue
                    # 过滤已知流氓软件的 MSI 子组件
                    if any(kw in _nl_msi for kw in _BLOATWARE_MSI_KW):
                        i += 1
                        continue
                    guid = _unsquish_guid(product_code)
                    uninst = f'msiexec /x {{{guid}}} /qb' if guid else ""
                    if not uninst:
                        i += 1
                        continue
                    install_path = _reg_val(sub, "InstallLocation") or ""
                    # 过滤已卸载残留
                    if install_path and not os.path.isdir(install_path):
                        i += 1
                        continue
                    out.append({
                        "name": name,
                        "size": 0,
                        "estimated_size": 0,
                        "size_source": "unknown",
                        "install_path": install_path,
                        "uninstall_cmd": uninst,
                        "publisher": "",
                        "residue_risk": _guess_risk(name, install_path),
                    })
                    existing_names.add(name.strip().lower())
                finally:
                    winreg.CloseKey(sub)
                i += 1
            except OSError:
                break
        winreg.CloseKey(key)


def _unsquish_guid(squished: str) -> str:
    """把 MSI squished GUID（32位无连字符）转回标准 GUID 格式。"""
    if len(squished) != 32:
        return ""
    try:
        # MSI squished GUID: 每段字节序反转
        # 标准 GUID: XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX (8-4-4-4-12)
        p1 = squished[0:8][::-1]
        p2 = squished[8:12][::-1]
        p3 = squished[12:16][::-1]
        # 后两段每2字符为一组反转
        p4 = "".join(squished[16 + i * 2:16 + i * 2 + 2][::-1] for i in range(2))   # 4字符
        p5 = "".join(squished[20 + i * 2:20 + i * 2 + 2][::-1] for i in range(6))   # 12字符
        return f"{p1}-{p2}-{p3}-{p4}-{p5}"
    except Exception:
        return ""


def _dir_has_executables(path: str, max_depth: int = 3) -> bool:
    """
    检查目录里是否有实际的可执行文件（.exe/.dll/.sys）。
    用于区分"软件已卸载但有tmp残留"和"软件还在"。
    """
    exe_exts = {".exe", ".dll", ".sys"}
    try:
        for root, dirs, files in os.walk(path):
            depth = root[len(path):].count(os.sep)
            if depth >= max_depth:
                dirs[:] = []
                continue
            for f in files:
                if os.path.splitext(f)[1].lower() in exe_exts:
                    return True
    except (PermissionError, OSError):
        pass
    return False


def _dedup_apps(apps: list[dict]) -> list[dict]:
    """
    去重合并：
    1. 名字完全相同 → 保留一条
    2. install_path 相同 → 保留名字最短的
    """
    # Step 1: 名字去重
    seen_names: dict[str, dict] = {}
    for app in apps:
        key = app["name"].strip().lower()
        if key not in seen_names:
            seen_names[key] = app
    apps = list(seen_names.values())

    # Step 2: install_path 相同的合并（保留名字最短的）
    seen_paths: dict[str, dict] = {}
    no_path: list[dict] = []
    for app in apps:
        path = _normalize_path(app.get("install_path") or "")
        if not path:
            no_path.append(app)
            continue
        if path not in seen_paths:
            seen_paths[path] = app
        else:
            if len(app["name"]) < len(seen_paths[path]["name"]):
                seen_paths[path] = app
    apps = list(seen_paths.values()) + no_path

    # Step 3: 同一 Publisher 下名字有前缀包含关系的删掉子条目
    # 注：此逻辑误伤率过高（如"腾讯视频"和"腾讯会议"会互相误删），已禁用
    # 子组件过滤已在 _read_registry_apps 的 _COMPONENT_KW 黑名单中精确处理
    keep = apps

    # Step 4: 不做子目录合并（会把同一文件夹下的独立软件误合并）
    return keep

def _sort_apps(apps: list[dict]) -> list[dict]:
    apps.sort(key=lambda a: a.get("size") or a.get("estimated_size", 0), reverse=True)
    return apps


def _hydrate_apps(apps: list[dict]) -> list[dict]:
    if not apps:
        return []
    with ThreadPoolExecutor(max_workers=4) as pool:
        return list(pool.map(_hydrate_app, apps))


def _hydrate_app_fast(app: dict) -> dict:
    """Return app with best available size — prefers measured dir size over registry estimate."""
    item = dict(app)
    estimated_size = int(item.get("estimated_size") or 0)
    install_path = item.get("install_path") or ""

    # 1. 优先用缓存的实测大小
    if install_path:
        normalized = _normalize_path(install_path)
        with _SIZE_CACHE_LOCK:
            cached = _SIZE_CACHE.get(normalized)
        if cached is not None:
            item["size"] = cached
            item["size_source"] = "measured"
            return _attach_force_remove_safety(item)

    # 2. 安装目录存在且不是根目录 → 直接测量（快速路径：只统计一层深度估算）
    if install_path and os.path.isdir(install_path):
        try:
            measured = _measure_install_dir_fast(install_path, item.get("name", ""))
            if measured > 0:
                normalized = _normalize_path(install_path)
                with _SIZE_CACHE_LOCK:
                    _SIZE_CACHE[normalized] = measured
                item["size"] = measured
                item["size_source"] = "measured"
                return _attach_force_remove_safety(item)
        except OSError:
            pass

    # 3. 兜底用注册表 EstimatedSize（标注为估算）
    if estimated_size > 0:
        item["size"] = estimated_size
        item["size_source"] = "estimated"
    else:
        item["size"] = 0
        item["size_source"] = "unknown"
    return _attach_force_remove_safety(item)


def _attach_force_remove_safety(item: dict) -> dict:
    from core.force_remove import force_remove_block_reason
    reason = force_remove_block_reason(item.get("name", ""), item.get("install_path", ""))
    item["force_remove_allowed"] = not bool(reason)
    item["force_remove_reason"] = reason
    return item


def _measure_install_dir_fast(path: str, name: str = "") -> int:
    """快速估算安装目录大小：先尝试解析共享父目录，再完整递归统计。"""
    real_path = _resolve_app_subdir(name, path) if name else path
    if "steam" in (name or "").lower() and os.path.isdir(os.path.join(real_path, "steamapps")):
        return _dir_size_excluding(real_path, {"steamapps"})
    return _dir_size(real_path)


def _dir_size_excluding(path: str, excluded_dir_names: set[str]) -> int:
    total = 0
    excluded = {name.lower() for name in excluded_dir_names}
    try:
        for root, dirs, files in os.walk(path):
            dirs[:] = [directory for directory in dirs if directory.lower() not in excluded]
            for file_name in files:
                try:
                    total += os.path.getsize(os.path.join(root, file_name))
                except OSError:
                    pass
    except (PermissionError, OSError):
        pass
    return total


def _hydrate_app(app: dict) -> dict:
    item = dict(app)
    install_path = item.get("install_path") or ""
    estimated_size = int(item.get("estimated_size") or 0)
    measured_size = _get_cached_dir_size(install_path) if _is_quick_measure_candidate(install_path) else None

    if measured_size is not None:
        item["size"] = measured_size
        item["size_source"] = "measured"
    elif estimated_size > 0:
        item["size"] = estimated_size
        item["size_source"] = "estimated"
    else:
        item["size"] = 0
        item["size_source"] = "unknown"
    return item


def preview_uninstall_targets(name, install_path=""):
    residue_dirs = _find_residue_dirs(name, install_path)
    dir_entries = []
    for path in residue_dirs:
        try:
            dir_entries.append({"path": path, "size": _measure_preview_dir_size(path)})
        except Exception:
            dir_entries.append({"path": path, "size": 0})
    dir_entries.sort(key=lambda item: item["size"], reverse=True)

    return {
        "install_path": install_path if install_path and os.path.exists(install_path) else "",
        "install_size": _measure_preview_dir_size(install_path) if install_path and os.path.isdir(install_path) else 0,
        "dirs": dir_entries,
        "registry_keys": _find_registry_residue(name),
        "shortcuts": _find_shortcuts(name),
        "startup_entries": _find_startup_entries(name),
        "services": _find_services(name),
        "tasks": _find_scheduled_tasks(name),
    }


def uninstall_app(name, uninstall_cmd, install_path="", force=False, on_progress=None):
    """Run uninstall + optional residue cleanup. Calls on_progress(dict) for each phase."""
    # force=True 直接走强力卸载引擎，跳过软件自带 uninstaller
    if force:
        from core.force_remove import force_remove as _force_remove
        _force_remove(name, install_path, on_progress)
        invalidate_apps_cache()
        return

    def emit(data):
        if on_progress:
            on_progress(data)

    proc = None  # 初始化，防止 except 分支 NameError

    emit({"phase": "starting", "name": name})

    if not uninstall_cmd:
        log_event("uninstall_failed", app=name, code="missing_uninstall_cmd")
        emit({"phase": "error", "message": "No uninstall command found", "code": "missing_uninstall_cmd"})
        return

    try:
        # 优先用 ShellExecute runas 触发 UAC，确保卸载程序能获得管理员权限
        if is_admin():
            proc = subprocess.Popen(
                uninstall_cmd, shell=True,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
            emit({"phase": "uninstalling", "name": name})
            try:
                proc.wait(timeout=180)
            except subprocess.TimeoutExpired:
                proc.kill()
                log_event("uninstall_failed", app=name, code="timeout")
                emit({"phase": "error", "message": "卸载超时", "code": "timeout"})
                return
            raw_code = proc.returncode
        else:
            # 非管理员：通过 ShellExecuteEx runas 提权执行
            emit({"phase": "uninstalling", "name": name})
            result = run_as_admin(uninstall_cmd, wait=True, timeout=180)
            # code 为 None 表示超时或未知，不能视为成功
            raw_code = result.get("code")
            if raw_code is None:
                raw_code = -1
            if result.get("error"):
                log_event("uninstall_failed", app=name, code="uac_denied", error=result["error"])
                emit({"phase": "cancelled", "message": "UAC 提权被拒绝或取消", "code": "uac_denied"})
                return
        exit_state = _classify_uninstall_exit_code(raw_code)
        if exit_state == "cancelled":
            log_event("uninstall_cancelled", app=name, code=raw_code)
            emit({"phase": "cancelled", "message": "用户已取消卸载", "code": raw_code})
            return
        if exit_state == "error":
            # 退出码异常，但不立即报错——先检查软件是否真的还在
            # 360/腾讯管家等软件卸载成功后会返回非标准退出码（1、101等）
            check = _wait_for_uninstall_state(name, install_path, uninstall_cmd, attempts=3, delay=1.0)
            if not check["still_installed"]:
                # 软件已经不在了，卸载实际成功，忽略退出码
                log_event("uninstall_done", app=name, code=raw_code, note="non-zero exit but app gone")
                emit({"phase": "uninstalled", "name": name, "verified": True})
                emit({"phase": "done", "freed": 0, "dirs_removed": 0, "registry_keys_removed": 0,
                      "shortcuts_removed": 0, "startup_removed": 0, "services_removed": 0,
                      "tasks_removed": 0, "verified": True})
                invalidate_apps_cache()
                return
            # 软件还在，才真正报错
            log_event("uninstall_failed", app=name, code=raw_code)
            emit({"phase": "error", "message": f"卸载程序退出码 {raw_code}", "code": raw_code})
            return
        if exit_state == "warning":
            log_event("uninstall_warning", app=name, code=raw_code)
            # warning 不中断流程，继续做验证
    except Exception as e:
        # TimeoutExpired 已在内层捕获，这里兜底其他异常
        if proc is not None:
            try:
                proc.kill()
            except Exception:
                pass
        log_event("uninstall_failed", app=name, code="exception", error=str(e))
        emit({"phase": "error", "message": str(e), "code": "exception"})
        return
        emit({"phase": "error", "message": str(e), "code": "exception"})
        return

    initial_status = _wait_for_uninstall_state(name, install_path, uninstall_cmd)
    if initial_status["still_installed"] and not force:
        # 软件还在 — 判断是用户取消还是真的失败
        # 如果卸载程序正常退出（exit_state != error）但软件还在，大概率是用户在卸载向导里点了取消
        log_event("uninstall_cancelled_by_user", app=name, status=initial_status)
        emit({
            "phase": "cancelled",
            "message": "卸载已取消（软件仍在运行）",
            "code": "user_cancelled",
        })
        return

    emit({"phase": "uninstalled", "name": name, "verified": not initial_status["still_installed"]})

    if not force:
        emit({
            "phase": "done",
            "freed": 0,
            "dirs_removed": 0,
            "registry_keys_removed": 0,
            "shortcuts_removed": 0,
            "startup_removed": 0,
            "services_removed": 0,
            "tasks_removed": 0,
            "verified": True,
        })
        invalidate_apps_cache()
        return


def _classify_uninstall_exit_code(code: int) -> str:
    # Common "success with reboot/already handled" codes.
    if code in (0, 3010):
        return "success"
    # Common cancellation codes from MSI/UAC/installer wrappers.
    if code in (2, 5, 1223, 1602):
        return "cancelled"
    # Keep 1603 as warning because many uninstallers return it despite partially succeeding.
    if code == 1603:
        return "warning"
    return "error"


def _normalize_path(path: str) -> str:
    if not path:
        return ""
    return os.path.normcase(os.path.normpath(path))


def _get_cached_dir_size(path: str) -> int | None:
    normalized = _normalize_path(path)
    if not normalized or not os.path.isdir(path):
        return None
    with _SIZE_CACHE_LOCK:
        cached = _SIZE_CACHE.get(normalized)
    if cached is not None:
        return cached
    size = _dir_size(path)
    with _SIZE_CACHE_LOCK:
        _SIZE_CACHE[normalized] = size
    return size


def _is_quick_measure_candidate(path: str) -> bool:
    """所有存在的安装目录都测量，不再限制条目数。"""
    return bool(path and os.path.isdir(path))


def _measure_preview_dir_size(path: str) -> int:
    measured = _get_cached_dir_size(path) if _is_quick_measure_candidate(path) else None
    return measured if measured is not None else 0


def _wait_for_uninstall_state(name: str, install_path: str, uninstall_cmd: str, attempts: int = 10, delay: float = 1.0) -> dict:
    status = _get_installation_state(name, install_path, uninstall_cmd)
    for _ in range(max(attempts - 1, 0)):
        if not status["still_installed"]:
            return status
        time.sleep(delay)
        status = _get_installation_state(name, install_path, uninstall_cmd)
    return status


def _get_installation_state(name: str, install_path: str, uninstall_cmd: str) -> dict:
    # 只查标准注册表卸载键，不走 _read_unregistered_bloatware
    # 避免360等软件卸载后目录残留导致被重新发现、误判为"还在"
    registry_entry = _find_registered_app_registry_only(name, install_path, uninstall_cmd)
    path_exists = bool(install_path and os.path.exists(install_path))
    path_non_empty = bool(install_path and os.path.isdir(install_path) and _directory_has_entries(install_path))
    # 注册表键已消失时，不再靠目录判断（360等卸载后目录有驱动锁定的残留文件）
    still_installed = registry_entry is not None
    return {
        "registry_present": registry_entry is not None,
        "path_present": path_exists,
        "path_non_empty": path_non_empty,
        "still_installed": still_installed,
    }


def _find_registered_app_registry_only(name: str, install_path: str, uninstall_cmd: str) -> dict | None:
    """只扫标准注册表卸载键，不包含 bloatware 扫描，用于卸载后验证。"""
    target_name = (name or "").strip().lower()
    target_path = _normalize_path(install_path)
    target_cmd  = (uninstall_cmd or "").strip().lower()

    uninstall_roots = [
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_CURRENT_USER,  r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    ]
    for hive, root in uninstall_roots:
        try:
            key = winreg.OpenKey(hive, root, access=winreg.KEY_READ)
            i = 0
            while True:
                try:
                    sub_name = winreg.EnumKey(key, i)
                    sub = winreg.OpenKey(key, sub_name, access=winreg.KEY_READ)
                    display_name = (_reg_val(sub, "DisplayName") or "").strip().lower()
                    entry_path   = _normalize_path(_reg_val(sub, "InstallLocation") or "")
                    entry_cmd    = (_reg_val(sub, "UninstallString") or "").strip().lower()
                    winreg.CloseKey(sub)
                    if display_name == target_name:
                        same_path = bool(target_path and entry_path and entry_path == target_path)
                        same_cmd  = bool(target_cmd  and entry_cmd  and entry_cmd  == target_cmd)
                        if target_path or target_cmd:
                            if same_path or same_cmd:
                                winreg.CloseKey(key)
                                return {"name": display_name}
                        else:
                            winreg.CloseKey(key)
                            return {"name": display_name}
                    i += 1
                except OSError:
                    break
            winreg.CloseKey(key)
        except OSError:
            pass
    return None


def _find_registered_app(name: str, install_path: str, uninstall_cmd: str) -> dict | None:
    target_name = (name or "").strip().lower()
    target_path = _normalize_path(install_path)
    target_cmd = (uninstall_cmd or "").strip().lower()
    for entry in _list_apps_raw():
        if entry["name"].strip().lower() != target_name:
            continue
        entry_path = _normalize_path(entry.get("install_path") or "")
        entry_cmd = (entry.get("uninstall_cmd") or "").strip().lower()
        same_path = bool(target_path and entry_path and entry_path == target_path)
        same_cmd = bool(target_cmd and entry_cmd and entry_cmd == target_cmd)
        if target_path or target_cmd:
            if same_path or same_cmd:
                return entry
        else:
            return entry
    return None


def _directory_has_entries(path: str) -> bool:
    try:
        with os.scandir(path) as iterator:
            return next(iterator, None) is not None
    except (PermissionError, OSError):
        return os.path.exists(path)


def _build_still_installed_message(status: dict) -> str:
    reasons = []
    if status.get("registry_present"):
        reasons.append("registry entry still exists")
    if status.get("path_non_empty"):
        reasons.append("install folder still has files")
    elif status.get("path_present"):
        reasons.append("install folder still exists")
    detail = ", ".join(reasons) if reasons else "removal could not be verified"
    return f"Uninstall did not complete cleanly: {detail}"


# ── Registry helpers ─────────────────────────────────────────────────────────

def _read_registry_apps(out, hive, subkey):
    import re as _re
    try:
        key = winreg.OpenKey(hive, subkey)
    except OSError:
        return
    i = 0
    while True:
        try:
            sub_name = winreg.EnumKey(key, i)
            sub = winreg.OpenKey(key, sub_name)
            try:
                name = _reg_val(sub, "DisplayName")
                if not name:
                    i += 1
                    continue

                # ── 完全对齐 Windows「程序和功能」的过滤逻辑 ──
                # Windows 只用这几个注册表标志位决定是否显示，我们也只用这些

                # SystemComponent=1 → 系统组件，隐藏（Windows 自己的规则）
                sys_comp = _reg_val(sub, "SystemComponent")
                try:
                    if sys_comp is not None and int(sys_comp) == 1:
                        i += 1
                        continue
                except (ValueError, TypeError):
                    pass

                # NoRemove=1 → 不可卸载，隐藏（Windows 自己的规则）
                no_remove = _reg_val(sub, "NoRemove")
                try:
                    if no_remove is not None and int(no_remove) == 1:
                        i += 1
                        continue
                except (ValueError, TypeError):
                    pass

                # ReleaseType 存在且不为空 → Windows Update / Hotfix，隐藏
                release_type = _reg_val(sub, "ReleaseType")
                if release_type and str(release_type).strip():
                    i += 1
                    continue

                # ParentKeyName 存在 → 是某个父安装项的子组件，隐藏
                parent_key = _reg_val(sub, "ParentKeyName")
                if parent_key and str(parent_key).strip():
                    i += 1
                    continue

                # ── 以下为补充过滤：DisplayName 是机器生成的内部名，不是真实软件名 ──
                # Windows「程序和功能」不显示这类条目，原因是软件写注册表时本应设
                # SystemComponent=1 或 NoRemove=1，但写了个错误/不规范的条目

                _name_stripped = name.strip()
                _nl = _name_stripped.lower()

                # GUID 格式名字（{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}）
                if _re.match(r'^\{?[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}?$', _name_stripped):
                    i += 1
                    continue

                # AppX/UWP 点分包名（已在 _read_uwp_apps 处理，这里跳过避免重复）
                # 匹配 Publisher.AppName 或 Publisher.AppName.Version 格式
                if _re.match(r'^[A-Za-z][A-Za-z0-9]+\.[A-Za-z][A-Za-z0-9]{3,}', _name_stripped) and _name_stripped.count('.') >= 1:
                    i += 1
                    continue

                # vs_/icecap_/vcpp_ 前缀 → Visual Studio 内部安装组件
                if _re.match(r'^(vs_|icecap_|vcpp_)', _nl):
                    i += 1
                    continue

                # 已知的内部组件/子包关键词 —— 这些条目本应设 SystemComponent=1
                # 但软件写注册表不规范，只能用名字过滤
                # 原则：只过滤明确是「组件/插件/扩展/运行库」的，不过滤独立软件
                _COMPONENT_KW = (
                    # Visual Studio 系列组件
                    "asp.net", "targeting pack", "shared framework", "clr types",
                    "diagnosticshub", "application verifier", "dynamic application loader",
                    "jetbrains etw", "intellitrace", "kits configuration",
                    "visual studio setup", "setup configuration", "setup wmi",
                    "msi development", "msi center sdk", "sdk arm",
                    "vs script debugging", "winappdeployq", "winappdeployt",
                    "winrt intellisense", "wptx64", "incredibuild",
                    # Windows SDK/Extension SDK
                    "windows extension sdk", "extension sdk contracts", "extension sdk",
                    "windows app certification", "windows iot extension", "windows team extension",
                    "windows mobile extension", "windows desktop extension",
                    "windows desktop targeting", "windows desktop runtime",
                    "windows subsystem", "universal crt",
                    # Office/WPS 插件组件
                    "click-to-run extensibility", "click-to-run licensing", "click-to-run localization",
                    "office 16 click", "wpsappext", "qqextension", "pdfshellext",
                    # Autodesk 子组件
                    "for maya", "for 3ds max", "mayausd", "bifrost", "lookdevx", "mtoa",
                    "autodesk genuine", "autodesk identity",
                    # 其他 shell 扩展/上下文菜单
                    "hrcontextmenu", "context menu", "shell ext",
                    "ksystemshare", "obsm", "aimgr", "weixinshare", "weixin share", "thundershell",
                    # .NET workload manifests
                    "microsoft.net.sdk", "microsoft.net.workload",
                    # 其他
                    "nvidia frameview", "winappruntime", "uxp webview",
                    "windows.printdialog", "windows.immersivecontrolpanel",
                    "microsoftwindows.",
                )
                if any(kw in _nl for kw in _COMPONENT_KW):
                    i += 1
                    continue

                publisher = _reg_val(sub, "Publisher") or ""
                uninst = _reg_val(sub, "UninstallString") or ""
                quiet_uninst = _reg_val(sub, "QuietUninstallString") or ""
                display_icon = _reg_val(sub, "DisplayIcon") or ""
                win_installer = _reg_val(sub, "WindowsInstaller")
                if not uninst and not quiet_uninst:
                    if win_installer and int(win_installer) == 1:
                        uninst = f'msiexec /x {sub_name} /qn'
                    else:
                        i += 1
                        continue
                size_kb = _reg_val(sub, "EstimatedSize") or 0
                install_path = _infer_install_path(name, _reg_val(sub, "InstallLocation") or "", uninst or quiet_uninst, display_icon)
                if _is_internal_component(name, install_path, uninst or quiet_uninst, publisher):
                    i += 1
                    continue
                # InstallLocation 存在但目录不在 → 已卸载但有注册表残留，仍显示（让用户清理）
                # 没有 InstallLocation → 直接显示（和 Windows"程序和功能"行为一致）
                # 注：不再因为目录不存在就跳过，卸载不干净的残留条目也有价值显示
                # 优先用实测目录大小，EstimatedSize 只作兜底
                # 实测放在 _hydrate_app/_hydrate_app_fast 阶段，这里先存 estimated
                # 注意：EstimatedSize 单位是 KB，且是软件自报值，仅供参考
                estimated = int(size_kb) * 1024 if size_kb else 0
                # 安装目录已不存在 → 标记为孤立残留（已卸载但注册表未清干净）
                _is_orphan = bool(install_path and not os.path.isdir(install_path))
                out.append({
                    "name": name,
                    "size": 0,
                    "estimated_size": estimated,
                    "size_source": "estimated" if estimated > 0 else "unknown",
                    "install_path": install_path,
                    "uninstall_cmd": uninst or quiet_uninst,
                    "publisher": publisher,
                    "residue_risk": _guess_risk(name, install_path),
                    "is_orphan": _is_orphan,
                })
            finally:
                winreg.CloseKey(sub)
            i += 1
        except OSError:
            break
    winreg.CloseKey(key)


def _reg_val(key, name):
    try:
        val, _ = winreg.QueryValueEx(key, name)
        return val
    except OSError:
        return None


def _extract_executable_path(command: str) -> str:
    raw = (command or "").strip()
    if not raw:
        return ""

    candidates: list[str] = []
    if raw.startswith('"'):
        end = raw.find('"', 1)
        if end > 1:
            candidates.append(raw[1:end])

    parts = raw.split()
    if parts:
        candidates.append(parts[0])

    for candidate in candidates:
        cleaned = os.path.expandvars(candidate.strip().strip('"').strip())
        lowered = cleaned.lower()
        if lowered.startswith('rundll32') or lowered.startswith('msiexec'):
            continue
        if lowered.endswith(('.exe', '.msi', '.bat', '.cmd')):
            return cleaned
    return ""


def _infer_install_path(name: str, install_path: str = "", uninstall_cmd: str = "", display_icon: str = "") -> str:
    current = _normalize_path(install_path)
    if current and os.path.isdir(current):
        return current

    for candidate in (display_icon, uninstall_cmd):
        exe_path = _extract_executable_path(candidate)
        if not exe_path:
            continue
        base = exe_path
        if os.path.isfile(base):
            base = os.path.dirname(base)
        elif not os.path.isdir(base):
            continue
        normalized = _normalize_path(base)
        if normalized and os.path.isdir(normalized) and _path_matches_app_name(name, normalized):
            return normalized

    # Fuzzy matches are useful for discovery, but unsafe as deletion targets.
    # Accept only an exact directory-name match; reject broad guesses such as
    # "Python Launcher" -> "python310" or "QQ" -> a shared "Answer" folder.
    guessed = _fuzzy_find_install_dir(name, install_path)
    if guessed and os.path.isdir(guessed) and _path_exactly_matches_app_name(name, guessed):
        return _normalize_path(guessed)
    return current


def _path_matches_app_name(name: str, path: str) -> bool:
    import re
    base = re.sub(r"[^a-z0-9]+", "", os.path.basename(os.path.normpath(path)).lower())
    clean_name = re.sub(r"[^a-z0-9]+", "", (name or "").lower())
    if len(clean_name) >= 2 and clean_name in base:
        return True
    words = [
        re.sub(r"[^a-z0-9]+", "", word.lower())
        for word in re.split(r"[\s\-_:™®]+", name or "")
    ]
    return any(len(word) >= 3 and word in base for word in words)


def _path_exactly_matches_app_name(name: str, path: str) -> bool:
    import re
    base = re.sub(r"[^a-z0-9]+", "", os.path.basename(os.path.normpath(path)).lower())
    clean_name = re.sub(r"[^a-z0-9]+", "", (name or "").lower())
    return bool(base and clean_name and base == clean_name)


def _is_internal_component(name: str, install_path: str = "", uninstall_cmd: str = "", publisher: str = "") -> bool:
    nl = (name or "").strip().lower()
    pl = _normalize_path(install_path).lower()
    ul = (uninstall_cmd or "").strip().lower()
    pub = (publisher or "").strip().lower()

    if any(token in nl for token in (
        'hrcontextmenu', 'aimgr', 'weixinshare', 'weixin share', 'share to weixin',
        'thundershell', 'shell extension', 'share extension', 'contextmenu', 'shellext',
        'update helper', 'maintenance service', 'crash handler', 'webview runtime',
    )):
        return True

    if any(token in pl for token in (
        r'\hrcontextmenu', r'\aimgr', r'\weixin share', r'\weixinshare',
        r'\thundershell', r'\shell extension', r'\contextmenu', r'\shellext',
    )):
        return True

    if pub in {
        'tencent',
        'tencent technology (shenzhen) company limited',
        '腾讯科技（深圳）有限公司',
        '腾讯科技(深圳)有限公司',
        'beijing kingsoft office software, inc.',
    }:
        if any(token in nl for token in ('share', 'context', 'shell', 'helper', 'plugin', 'extension')):
            return True

    return ul.startswith('rundll32 ')


def _guess_risk(name, path):
    nl = name.lower()
    pl = path.lower()
    high = ["driver", "virtual", "vmware", "virtualbox", "wsl",
            "docker", "android studio", "visual studio", "hyper-v"]
    medium = ["adobe", "game", "launcher", "sdk", "gradle",
              "conda", "unity", "unreal", "blender"]
    # 杀毒/安全软件：有内核驱动保护，强力卸载可能不彻底，建议普通卸载
    antivirus = ["360", "卫士", "杀毒", "管家", "毒霸", "火绒", "卡巴斯基",
                 "norton", "mcafee", "avast", "avg", "bitdefender", "eset",
                 "kaspersky", "defender", "安全", "防护", "antivirus"]
    for kw in antivirus:
        if kw in nl:
            return "antivirus"
    for kw in high:
        if kw in nl or kw in pl:
            return "high"
    for kw in medium:
        if kw in nl:
            return "medium"
    return "low"


# ── Residue helpers ──────────────────────────────────────────────────────────

def _find_residue_dirs(app_name, install_path=""):
    keywords = _build_match_keywords(app_name, install_path)
    roots = [
        os.environ.get("LOCALAPPDATA", ""),
        os.environ.get("APPDATA", ""),
        os.path.join(os.environ.get("USERPROFILE", ""), "AppData", "LocalLow"),
        os.environ.get("PROGRAMDATA", "C:\\ProgramData"),
        tempfile_path(),
        # 主要安装目录 — 强力卸载必须搜这里
        os.environ.get("PROGRAMFILES", "C:\\Program Files"),
        os.environ.get("PROGRAMFILES(X86)", "C:\\Program Files (x86)"),
        # 用户 Documents/Desktop 下的残留
        os.path.join(os.environ.get("USERPROFILE", ""), "Documents"),
        os.path.join(os.environ.get("USERPROFILE", ""), "Desktop"),
    ]

    results = []
    seen = set()

    for root in roots:
        if not root or not os.path.isdir(root):
            continue

        direct = _pick_matching_dirs(root, keywords, max_depth=2)
        for path in direct:
            norm = os.path.normcase(path)
            if norm not in seen:
                seen.add(norm)
                results.append(path)

    return results


def _build_match_keywords(app_name, install_path=""):
    raw = {app_name.strip()}
    if install_path:
        raw.add(os.path.basename(os.path.normpath(install_path)))
        parent = Path(install_path)
        if parent.name:
            raw.add(parent.name)

    expanded = set()
    for item in raw:
        if not item:
            continue
        expanded.add(item.lower())
        expanded.add(item.lower().replace(" ", ""))
        for part in item.replace("-", " ").replace("_", " ").split():
            if len(part) >= 3:
                expanded.add(part.lower())
    return {value for value in expanded if value}


def _pick_matching_dirs(root, keywords, max_depth=2):
    matches = []
    root_depth = root.rstrip("\\").count("\\")
    try:
        for current_root, dirs, _ in os.walk(root):
            depth = current_root.rstrip("\\").count("\\") - root_depth
            if depth > max_depth:
                dirs[:] = []
                continue

            for dir_name in list(dirs):
                normalized = dir_name.lower().replace(" ", "")
                lowered = dir_name.lower()
                if any(keyword in lowered or keyword in normalized for keyword in keywords):
                    matches.append(os.path.join(current_root, dir_name))
    except (PermissionError, OSError):
        pass
    return matches


def tempfile_path():
    return os.environ.get("TEMP") or os.environ.get("TMP") or ""


def _clean_registry_residue(app_name):
    removed = []
    for entry in _find_registry_residue(app_name):
        try:
            key = winreg.OpenKey(entry["hive"], entry["parent"], access=winreg.KEY_ALL_ACCESS)
            winreg.DeleteKey(key, entry["name"])
            winreg.CloseKey(key)
            removed.append(entry)
        except OSError:
            pass
    return removed


def _remove_shortcuts(app_name):
    removed = []
    for path in _find_shortcuts(app_name):
        try:
            os.remove(path)
            removed.append(path)
        except OSError:
            pass
    return removed


def _clean_startup_entries(app_name):
    removed = []
    for entry in _find_startup_entries(app_name):
        try:
            key = winreg.OpenKey(entry["hive"], entry["subkey"], access=winreg.KEY_ALL_ACCESS)
            winreg.DeleteValue(key, entry["name"])
            winreg.CloseKey(key)
            removed.append(entry)
        except OSError:
            pass
    return removed


def _remove_services(app_name):
    removed = []
    for svc in _find_services(app_name):
        try:
            subprocess.run(["sc", "stop", svc], capture_output=True, timeout=10,
                           creationflags=subprocess.CREATE_NO_WINDOW)
            result = subprocess.run(["sc", "delete", svc], capture_output=True, timeout=10,
                                    creationflags=subprocess.CREATE_NO_WINDOW)
            if result.returncode == 0:
                removed.append(svc)
        except Exception:
            pass
    return removed


def _remove_scheduled_tasks(app_name):
    removed = []
    for task_name in _find_scheduled_tasks(app_name):
        try:
            del_result = subprocess.run(
                ["schtasks", "/delete", "/tn", task_name, "/f"],
                capture_output=True, timeout=10,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
            if del_result.returncode == 0:
                removed.append(task_name)
        except Exception:
            pass
    return removed


def _find_registry_residue(app_name):
    """
    查找软件卸载后遗留的注册表键。
    只搜索 SOFTWARE 根（厂商自己写的注册表项），
    不搜索 Uninstall 键（那是软件正常安装时的登记，不是残留）。
    """
    matches = []
    name_lower = app_name.lower()
    # 只搜索软件自己写的 SOFTWARE 根，不包含 Uninstall 登记键
    search_roots = [
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE"),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node"),
    ]
    # 排除标准系统路径（这些下面的键基本都是系统管理的，不是软件残留）
    _SKIP_PATHS = {
        r"software\microsoft",
        r"software\classes",
        r"software\policies",
        r"software\wow6432node\microsoft",
    }
    seen = set()
    for hive, root in search_roots:
        try:
            key = winreg.OpenKey(hive, root, access=winreg.KEY_READ)
            i = 0
            while True:
                try:
                    sub_name = winreg.EnumKey(key, i)
                    full_path = f"{root}\\{sub_name}"
                    # 跳过系统路径
                    if full_path.lower() in _SKIP_PATHS:
                        i += 1
                        continue
                    if name_lower in sub_name.lower() and full_path not in seen:
                        seen.add(full_path)
                        matches.append({"hive": hive, "parent": root, "name": sub_name, "path": full_path})
                    i += 1
                except OSError:
                    break
            winreg.CloseKey(key)
        except OSError:
            pass
    return matches


def _find_shortcuts(app_name):
    matches = []
    name_lower = app_name.lower().split()[0] if app_name else ""
    roaming = os.environ.get("APPDATA", "")
    public = os.environ.get("PUBLIC", "C:\\Users\\Public")
    search_dirs = [
        os.path.join(os.environ.get("USERPROFILE", ""), "Desktop"),
        os.path.join(public, "Desktop"),
        os.path.join(roaming, "Microsoft", "Windows", "Start Menu", "Programs"),
        os.path.join(os.environ.get("PROGRAMDATA", "C:\\ProgramData"), "Microsoft", "Windows", "Start Menu", "Programs"),
        os.path.join(roaming, "Microsoft", "Windows", "Start Menu", "Programs", "Startup"),
    ]
    for directory in search_dirs:
        if not os.path.isdir(directory):
            continue
        try:
            for root, _, files in os.walk(directory):
                for file_name in files:
                    if file_name.lower().endswith(".lnk") and name_lower in file_name.lower():
                        matches.append(os.path.join(root, file_name))
        except (PermissionError, OSError):
            pass
    return matches


def _find_startup_entries(app_name):
    matches = []
    name_lower = app_name.lower()
    run_keys = [
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
    ]
    for hive, subkey in run_keys:
        try:
            key = winreg.OpenKey(hive, subkey, access=winreg.KEY_READ)
            i = 0
            while True:
                try:
                    val_name, val_data, _ = winreg.EnumValue(key, i)
                    if name_lower in val_name.lower() or name_lower in str(val_data).lower():
                        matches.append({"hive": hive, "subkey": subkey, "name": val_name, "value": str(val_data)})
                    i += 1
                except OSError:
                    break
            winreg.CloseKey(key)
        except OSError:
            pass
    return matches


def _find_services(app_name):
    matches = []
    name_lower = app_name.lower().split()[0] if app_name else ""
    try:
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services", access=winreg.KEY_READ)
        i = 0
        while True:
            try:
                svc_name = winreg.EnumKey(key, i)
                if name_lower in svc_name.lower():
                    matches.append(svc_name)
                i += 1
            except OSError:
                break
        winreg.CloseKey(key)
    except OSError:
        pass
    return matches


def _find_scheduled_tasks(app_name):
    matches = []
    name_lower = app_name.lower().split()[0] if app_name else ""
    try:
        result = subprocess.run(
            ["schtasks", "/query", "/fo", "CSV", "/nh"],
            capture_output=True, text=True, timeout=15,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        for line in result.stdout.splitlines():
            parts = line.strip('"').split('","')
            if not parts:
                continue
            task_name = parts[0].strip('"')
            if name_lower in task_name.lower():
                matches.append(task_name)
    except Exception:
        pass
    return matches


def _dir_size(path: str) -> int:
    try:
        from core.disk import _scan_dir_size, _get_cluster_size
        cluster = _get_cluster_size(path[:3] if len(path) >= 3 else "C:\\")
        return _scan_dir_size(path, cluster)
    except Exception:
        total = 0
        try:
            for root, _, files in os.walk(path):
                for f in files:
                    try:
                        total += os.path.getsize(os.path.join(root, f))
                    except OSError:
                        pass
        except (PermissionError, OSError):
            pass
        return total


def measure_app_size(name: str, install_path: str) -> dict:
    """Resolve an app's install directory and measure its files."""
    resolved_path = install_path
    entry = _find_registered_app(name, install_path, "")
    if entry:
        resolved_path = _infer_install_path(
            name,
            install_path or (entry.get("install_path") or ""),
            entry.get("uninstall_cmd") or "",
            "",
        )

    if resolved_path and os.path.isdir(resolved_path):
        real_path = _resolve_app_subdir(name, resolved_path)
        try:
            size = _dir_size(real_path)
            if size > 0:
                normalized = _normalize_path(real_path)
                with _SIZE_CACHE_LOCK:
                    _SIZE_CACHE[normalized] = size
                payload = {"resolved_path": real_path} if real_path != install_path else {}
                return {"size": size, "size_source": "measured", **payload}
        except Exception:
            pass

    found_path = _fuzzy_find_install_dir(name, resolved_path or install_path)
    if found_path:
        try:
            size = _dir_size(found_path)
            if size > 0:
                normalized = _normalize_path(found_path)
                with _SIZE_CACHE_LOCK:
                    _SIZE_CACHE[normalized] = size
                return {"size": size, "size_source": "measured", "resolved_path": found_path}
        except Exception:
            pass

    if entry:
        estimated = int(entry.get("estimated_size") or 0)
        if estimated > 0:
            return {"size": estimated, "size_source": "estimated"}
    return {"size": 0, "size_source": "unknown"}


def _resolve_app_subdir(name: str, install_path: str) -> str:
    """
    判断 install_path 是否是多应用共享的父目录。
    如果在该目录下能找到与应用名匹配的子目录，返回子目录路径；否则返回原路径。

    场景：用户把 Maya、Blender 都装到 E:\\Answer\\，注册表 InstallLocation 都写了 E:\\Answer\\，
    导致两个应用都显示父目录总大小。

    保护：如果 install_path 本身就有可执行文件（不只是子目录里有），说明它就是应用目录，不做子目录解析。
    """
    try:
        children = [e for e in os.scandir(install_path) if e.is_dir(follow_symlinks=False)]
    except (PermissionError, OSError):
        return install_path

    if not children:
        return install_path

    # 如果 install_path 根目录下直接有 .exe 文件，说明这就是应用自己的目录，不是共享父目录
    try:
        with os.scandir(install_path) as entries:
            for entry in entries:
                if entry.is_file() and entry.name.lower().endswith(".exe"):
                    return install_path
    except (PermissionError, OSError):
        pass

    # 如果子目录只有一个，直接用它（单应用安装到自定义目录的常见情况）
    if len(children) == 1:
        return children[0].path

    # 多个子目录：用关键词匹配找最相关的那个
    keywords = _build_app_keywords(name)
    best: str | None = None
    best_score = 0
    for child in children:
        child_lower = child.name.lower()
        score = sum(1 for kw in keywords if kw in child_lower)
        if score > best_score:
            best_score = score
            best = child.path

    # 有明确匹配才用子目录，否则说明 install_path 本身就是应用目录
    return best if best and best_score > 0 else install_path


def _build_app_keywords(name: str) -> list[str]:
    """从应用名提取用于目录匹配的关键词列表。"""
    # 去掉版本号、括号等噪音
    import re
    cleaned = re.sub(r"[\d]{4}|v[\d.]+|\(.*?\)|\[.*?\]", "", name, flags=re.IGNORECASE)
    words = [w.lower() for w in re.split(r"[\s\-_]+", cleaned) if len(w) >= 3]
    return words[:4]


def _fuzzy_find_install_dir(name: str, hint_path: str = "") -> str:
    """
    在常见安装目录下搜索与应用名匹配的目录。
    用于注册表路径不存在或路径大小写不对的情况（Steam 游戏常见）。
    """
    search_roots = []

    # 从 hint_path 提取父目录（最高优先级）
    if hint_path:
        parent = os.path.dirname(hint_path.rstrip("\\"))
        if parent and os.path.isdir(parent):
            search_roots.append(parent)

    # 标准安装目录
    search_roots += [
        os.environ.get("PROGRAMFILES", "C:\\Program Files"),
        os.environ.get("PROGRAMFILES(X86)", "C:\\Program Files (x86)"),
    ]

    # 所有盘符：根目录 + 常见子目录（覆盖 E:\Answer 这类自定义目录）
    import psutil
    for part in psutil.disk_partitions(all=False):
        if part.fstype == "" or "cdrom" in part.opts.lower():
            continue
        drive = part.mountpoint.rstrip("\\")
        search_roots.append(drive + "\\")
        for sub in [
            "Steam\\steamapps\\common", "Games", "Game",
            "Program Files", "Program Files (x86)",
            "Software", "Apps", "Applications",
            "Tools", "Dev", "Work",
        ]:
            p = os.path.join(drive, sub)
            if os.path.isdir(p):
                search_roots.append(p)

    keywords = _build_app_keywords(name)
    if not keywords:
        return ""

    seen: set[str] = set()
    for root in search_roots:
        norm_root = os.path.normcase(root)
        if norm_root in seen or not os.path.isdir(root):
            continue
        seen.add(norm_root)
        try:
            for entry in os.scandir(root):
                if not entry.is_dir(follow_symlinks=False):
                    continue
                entry_lower = entry.name.lower()
                if any(kw in entry_lower for kw in keywords):
                    return entry.path
        except (PermissionError, OSError):
            pass
    return ""
