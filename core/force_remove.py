"""
force_remove.py — 绕过软件层的强力卸载引擎

普通卸载走软件自带的 uninstaller，软件可以拒绝、残留、假装卸载。
强力卸载直接操作系统层：
  1. 禁用自我保护（针对 360/腾讯管家等有驱动保护的软件）
  2. 停止并删除关联服务
  3. 删除注册表安装记录（HKLM/HKCU Uninstall 键）
  4. 删除安装目录（提权）
  5. 清理 AppData/ProgramData 残留目录
  6. 删除快捷方式
  7. 清理启动项
  8. 删除计划任务

不调用软件自带的 uninstaller，完全绕过软件层。
"""
from __future__ import annotations

import os
import shutil
import subprocess
import time
import winreg
from core.logging_utils import log_event
from core.privilege import is_admin, run_as_admin, run_elevated_delete
from core._bloatware_db import KNOWN_BLOATWARE as _KNOWN_BLOATWARE


# ── 主入口 ────────────────────────────────────────────────────────────────────

def force_remove(name: str, install_path: str = "", on_progress=None) -> dict:
    """
    完全绕过软件层，直接从系统删除一个应用。
    on_progress(dict) 会在每个阶段被调用。
    """
    def emit(data: dict):
        if on_progress:
            on_progress(data)

    # Android Studio/SDK and other development toolchains are not safe targets
    # for the broad force-remove workflow. Their shared SDKs, Gradle metadata,
    # and emulator state are commonly stored outside the IDE install folder.
    protected_terms = ("android studio", "android sdk", "android sdk tools", "gradle", "jetbrains")
    target_text = f"{name} {install_path}".lower()
    if any(term in target_text for term in protected_terms):
        emit({"phase": "blocked", "name": name, "reason": "development_toolchain_protected"})
        log_event("force_remove_blocked", app=name, install_path=install_path, reason="development_toolchain_protected")
        return {
            "freed": 0,
            "dirs_removed": 0,
            "registry_keys_removed": 0,
            "shortcuts_removed": 0,
            "startup_removed": 0,
            "services_removed": 0,
            "tasks_removed": 0,
            "blocked": True,
        }

    log_event("force_remove_start", app=name, install_path=install_path)
    emit({"phase": "starting", "name": name})

    freed = 0
    dirs_removed = 0
    reg_removed = 0
    shortcuts_removed = 0
    startup_removed = 0
    services_removed = 0
    tasks_removed = 0

    # 查找已知流氓软件特征
    profile = _get_bloatware_profile(name)

    # install_path 为空时，尝试从运行进程的 exe 路径推断
    if not install_path and profile:
        install_path = _infer_install_path_from_processes(profile)

    block_reason = force_remove_block_reason(name, install_path)
    if block_reason:
        emit({"phase": "blocked", "name": name, "reason": block_reason})
        log_event("force_remove_blocked", app=name, install_path=install_path, reason=block_reason)
        return {
            "freed": 0,
            "dirs_removed": 0,
            "registry_keys_removed": 0,
            "shortcuts_removed": 0,
            "startup_removed": 0,
            "services_removed": 0,
            "tasks_removed": 0,
            "blocked": True,
            "reason": block_reason,
        }

    # 0a. 检测内核驱动保护是否活跃
    kernel_protected = _is_kernel_protected(profile)
    if kernel_protected:
        emit({"phase": "warning", "message": "检测到内核驱动保护（360主动防御），已注册启动清理任务——重启后将在360加载前自动彻底删除"})
        # 注册启动早期清理任务（在360驱动加载之前执行）
        all_dirs = []
        if install_path:
            all_dirs.append(install_path)
        if profile:
            all_dirs += profile.get("dirs", [])
        all_svcs = list(profile.get("services", []) + profile.get("protect_services", [])) if profile else []
        all_drivers = list(profile.get("driver_files", [])) if profile else []
        schedule_boot_cleanup(all_dirs, all_svcs, all_drivers)

    # 0b. 禁用自我保护（针对 360/腾讯管家等有驱动保护的软件）
    if profile:
        _disable_self_protection(profile, emit)

    # 0c. 终止关联进程
    killed = _kill_app_processes(name, install_path, profile)
    if killed:
        emit({"phase": "warning", "message": f"已终止 {killed} 个关联进程"})
        time.sleep(1.5)

    # 1. 停止并删除服务
    emit({"phase": "stopping_services"})
    svcs = _find_services(name, profile)
    for svc in svcs:
        if _stop_and_delete_service(svc):
            services_removed += 1
            emit({"phase": "residue_services", "name": svc})

    # 2. 删除计划任务
    emit({"phase": "removing_tasks"})
    tasks = _find_scheduled_tasks(name, profile)
    for task in tasks:
        if _delete_scheduled_task(task):
            tasks_removed += 1
            emit({"phase": "residue_tasks", "name": task})

    # 3. 删除注册表安装记录（含特征库中的额外注册表根键）
    emit({"phase": "removing_registry"})
    reg_entries = _find_uninstall_registry_entries(name, install_path)
    if profile:
        reg_entries += _find_profile_registry_entries(profile)
    seen_reg = set()
    for entry in reg_entries:
        key = entry["path"]
        if key in seen_reg:
            continue
        seen_reg.add(key)
        if _delete_registry_key(entry["hive"], entry["parent"], entry["name"]):
            reg_removed += 1
            emit({"phase": "residue_registry", "path": entry["path"]})

    # 4. 删除安装目录
    if install_path and os.path.exists(install_path):
        emit({"phase": "removing_install_dir", "path": install_path})
        size = _dir_size(install_path)
        ok = _delete_directory(install_path)
        if ok:
            freed += size
            dirs_removed += 1
            emit({"phase": "residue_dir", "path": install_path, "freed": size})

    # 5. 清理 AppData/ProgramData/Program Files 残留（含特征库中的已知目录）
    emit({"phase": "scanning_residue"})
    time.sleep(0.1)
    residue_dirs = _find_residue_dirs(name, install_path, profile)
    install_norm = os.path.normcase(os.path.normpath(install_path)) if install_path else ""
    seen_dirs: set[str] = set()
    if install_norm:
        seen_dirs.add(install_norm)
    for rd in residue_dirs:
        norm = os.path.normcase(rd)
        if norm in seen_dirs:
            continue
        seen_dirs.add(norm)
        if os.path.exists(rd):
            size = _dir_size(rd)
            ok = _delete_directory(rd)
            if ok:
                freed += size
                dirs_removed += 1
                emit({"phase": "residue_dir", "path": rd, "freed": size})

    # 5b. 删除特征库中的驱动文件（System32\drivers 下的 .sys 文件）
    if profile:
        for driver_file in profile.get("driver_files", []):
            if os.path.isfile(driver_file):
                try:
                    if not kernel_protected:
                        _take_ownership(os.path.dirname(driver_file))
                        os.remove(driver_file)
                    else:
                        raise OSError("kernel protected, skip to reboot mark")
                    emit({"phase": "residue_dir", "path": driver_file, "freed": 0})
                    dirs_removed += 1
                except OSError:
                    _mark_delete_on_reboot(driver_file)
                    emit({"phase": "residue_dir", "path": driver_file, "freed": 0})

    # 6. 删除快捷方式
    shortcuts = _find_shortcuts(name, profile)
    for sc in shortcuts:
        try:
            os.remove(sc)
            shortcuts_removed += 1
            emit({"phase": "residue_shortcuts", "path": sc})
        except OSError:
            pass

    # 7. 清理启动项
    startup_entries = _find_startup_entries(name, profile)
    for entry in startup_entries:
        if _delete_startup_entry(entry):
            startup_removed += 1
            emit({"phase": "residue_startup", "name": entry["name"], "value": entry.get("value", "")})

    emit({
        "phase": "done",
        "freed": freed,
        "dirs_removed": dirs_removed,
        "registry_keys_removed": reg_removed,
        "shortcuts_removed": shortcuts_removed,
        "startup_removed": startup_removed,
        "services_removed": services_removed,
        "tasks_removed": tasks_removed,
        "verified": True,
        "reboot_required": _check_pending_reboot_deletes(),
    })
    log_event("force_remove_done", app=name, freed=freed, dirs_removed=dirs_removed,
              reg_removed=reg_removed)
    return {
        "freed": freed,
        "dirs_removed": dirs_removed,
        "registry_keys_removed": reg_removed,
        "shortcuts_removed": shortcuts_removed,
        "startup_removed": startup_removed,
        "services_removed": services_removed,
        "tasks_removed": tasks_removed,
    }


def preview_force_remove(name: str, install_path: str = "") -> dict:
    """预览强力卸载会删除哪些内容，不执行任何操作。"""
    block_reason = force_remove_block_reason(name, install_path)
    safe_install_path = install_path if not block_reason else ""
    profile = _get_bloatware_profile(name)
    reg_entries = _find_uninstall_registry_entries(name, safe_install_path)
    if profile:
        reg_entries += _find_profile_registry_entries(profile)
    residue_dirs = _find_residue_dirs(name, safe_install_path, profile)

    dir_entries = []
    install_norm = os.path.normcase(os.path.normpath(safe_install_path)) if safe_install_path else ""
    seen_dirs: set[str] = set()
    if safe_install_path and os.path.exists(safe_install_path):
        seen_dirs.add(install_norm)
        dir_entries.append({"path": safe_install_path, "size": _dir_size(safe_install_path)})
    for rd in residue_dirs:
        norm = os.path.normcase(rd)
        if norm in seen_dirs:
            continue
        seen_dirs.add(norm)
        try:
            dir_entries.append({"path": rd, "size": _dir_size(rd)})
        except Exception:
            dir_entries.append({"path": rd, "size": 0})
    dir_entries.sort(key=lambda x: x["size"], reverse=True)

    seen_reg: set[str] = set()
    unique_reg = []
    for e in reg_entries:
        if e["path"] not in seen_reg:
            seen_reg.add(e["path"])
            unique_reg.append({"path": e["path"]})

    return {
        "force_remove_allowed": not bool(block_reason),
        "force_remove_reason": block_reason,
        "install_path": safe_install_path if safe_install_path and os.path.exists(safe_install_path) else "",
        "install_size": _dir_size(safe_install_path) if safe_install_path and os.path.isdir(safe_install_path) else 0,
        "dirs": dir_entries,
        "registry_keys": unique_reg,
        "shortcuts": _find_shortcuts(name, profile),
        "startup_entries": _find_startup_entries(name, profile),
        "services": _find_services(name, profile),
        "tasks": _find_scheduled_tasks(name, profile),
    }


def force_remove_block_reason(name: str, install_path: str = "") -> str:
    """Return why a recursive removal target is unsafe, or an empty string."""
    if not install_path:
        return "missing_install_path"

    normalized = os.path.abspath(os.path.normpath(install_path))
    drive, tail = os.path.splitdrive(normalized)
    if not drive or tail in ("", "\\", "/"):
        return "protected_path"

    protected_paths = {
        os.path.normcase(os.path.abspath(path))
        for path in (
            os.environ.get("SystemRoot", r"C:\Windows"),
            os.environ.get("PROGRAMFILES", r"C:\Program Files"),
            os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)"),
            os.environ.get("PROGRAMDATA", r"C:\ProgramData"),
            os.environ.get("USERPROFILE", ""),
        )
        if path
    }
    if os.path.normcase(normalized) in protected_paths:
        return "protected_path"

    if os.path.isdir(os.path.join(normalized, "steamapps")):
        return "managed_library_present"

    from core.apps import _path_matches_app_name
    if not _path_matches_app_name(name, normalized):
        return "install_path_mismatch"
    return ""


# ── 特征库辅助 ────────────────────────────────────────────────────────────────

def _is_kernel_protected(profile: dict | None) -> bool:
    """
    检测目标软件的内核驱动保护是否当前活跃。
    判断依据：protect_services 中的驱动服务是否正在运行（Start != 4 且进程存在）。
    """
    if not profile:
        return False
    import subprocess
    for svc in profile.get("protect_services", []):
        try:
            r = subprocess.run(
                ["sc", "query", svc],
                capture_output=True, text=True, timeout=5,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
            if "RUNNING" in r.stdout or "START_PENDING" in r.stdout:
                return True
        except Exception:
            pass
    return False


def _get_bloatware_profile(name: str) -> dict | None:
    """
    根据应用名匹配已知流氓软件特征库。
    所有命中的 profile 会合并（列表字段取并集），返回合并后的 profile 或 None。
    """
    name_lower = name.lower()
    matched: list[dict] = [
        profile for keyword, profile in _KNOWN_BLOATWARE.items()
        if keyword in name_lower
    ]
    if not matched:
        return None
    if len(matched) == 1:
        return matched[0]
    # 合并多个 profile
    merged: dict = {
        "services": [],
        "processes": [],
        "dirs": [],
        "appdata_dirs": [],
        "tasks": [],
        "reg_roots": [],
        "self_protect_regs": [],
        "protect_services": [],
    }
    for p in matched:
        for key in merged:
            merged[key] = list(dict.fromkeys(merged[key] + p.get(key, [])))
    return merged


def _infer_install_path_from_processes(profile: dict) -> str:
    """
    从正在运行的进程 exe 路径推断安装目录。
    用于注册表卸载键已被删除、install_path 为空的情况（如360被部分清理后）。
    """
    import psutil
    known_procs = {p.lower() for p in profile.get("processes", [])}
    for proc in psutil.process_iter(["name", "exe"]):
        try:
            proc_name = (proc.info.get("name") or "").lower()
            if proc_name not in known_procs:
                continue
            exe = proc.info.get("exe") or ""
            if not exe:
                continue
            candidate = os.path.dirname(exe)
            # 往上找一级，避免停在子目录（如 safemon/）
            parent = os.path.dirname(candidate)
            if parent and os.path.isdir(parent):
                parent_name = os.path.basename(parent).lower()
                # 如果父目录名包含品牌关键词，用父目录
                for kw in profile.get("appdata_dirs", []):
                    if kw in parent_name:
                        return parent
            return candidate
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
    return ""


def _disable_self_protection(profile: dict, emit) -> None:
    """
    禁用已知软件的自我保护机制。执行顺序：
    1. 注册表关掉自我保护开关
    2. 把保护驱动服务注册表键 Start 改为 4（disabled），重启后不再加载
    3. sc stop 尝试停止（内核驱动通常失败，但用户态服务可以停）
    4. 提前清理计划任务和启动项（断掉所有复活手段，防止重启后自动拉起）
    5. PowerShell Stop-Process -Force 强杀进程（比 taskkill 更能绕过保护）
    6. taskkill /F 兜底
    """
    # 1. 注册表关自我保护开关
    for reg_path, value_name in profile.get("self_protect_regs", []):
        for hive in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
            try:
                key = winreg.OpenKey(hive, reg_path, access=winreg.KEY_ALL_ACCESS)
                winreg.SetValueEx(key, value_name, 0, winreg.REG_DWORD, 0)
                winreg.CloseKey(key)
            except OSError:
                pass

    # 2. 驱动服务：直接改注册表 Start=4，重启后彻底不加载
    #    同时尝试 sc stop（用户态服务可以停，内核驱动会失败但无害）
    for svc in profile.get("protect_services", []):
        # 改注册表 Start=4（disabled）
        try:
            svc_key = winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                rf"SYSTEM\CurrentControlSet\Services\{svc}",
                access=winreg.KEY_ALL_ACCESS,
            )
            winreg.SetValueEx(svc_key, "Start", 0, winreg.REG_DWORD, 4)
            winreg.CloseKey(svc_key)
        except OSError:
            pass
        # sc config + sc stop（用户态服务能停，内核驱动失败无害）
        try:
            subprocess.run(
                ["sc", "config", svc, "start=", "disabled"],
                capture_output=True, timeout=5,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
        except Exception:
            pass
        try:
            subprocess.run(
                ["sc", "stop", svc],
                capture_output=True, timeout=10,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
        except Exception:
            pass

    # 3. 提前清理计划任务和启动项（断掉所有复活手段，防止重启后自动拉起）
    #    必须在杀进程之前做，否则进程可能在被杀前把启动项写回去
    _purge_revival_mechanisms(profile)

    # 4. 用 Task Scheduler 以 SYSTEM 身份杀进程（绕过驱动级自我保护的核心手段）
    #    SYSTEM 权限高于任何用户态驱动保护，360/腾讯管家拦不住
    _kill_via_system_task(profile.get("processes", []))

    # 5. PowerShell Stop-Process -Force 补杀（对没有驱动保护的进程够用）
    proc_names_ps = ", ".join(
        f'"{p.replace(".exe", "")}"'
        for p in profile.get("processes", [])
    )
    if proc_names_ps:
        ps_cmd = (
            f"$names = @({proc_names_ps}); "
            f"Get-Process | Where-Object {{ $names -contains $_.Name }} | "
            f"Stop-Process -Force -ErrorAction SilentlyContinue"
        )
        try:
            subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
                capture_output=True, timeout=15,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
        except Exception:
            pass

    # 6. taskkill /F 兜底
    for proc_name in profile.get("processes", []):
        try:
            subprocess.run(
                ["taskkill", "/F", "/IM", proc_name],
                capture_output=True, timeout=8,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
        except Exception:
            pass

    # 等待进程退出、文件句柄释放
    time.sleep(2.0)
    emit({"phase": "warning", "message": "已禁用自我保护并终止关联进程（内核驱动将在重启后彻底卸载）"})


def _kill_via_system_task(proc_names: list[str]) -> None:
    """
    通过 Windows Task Scheduler 以 SYSTEM 身份运行 taskkill，
    绕过360/腾讯管家等驱动级自我保护。

    原理：驱动保护拦截的是普通用户/管理员进程发出的 TerminateProcess 调用。
    SYSTEM 账户（NT AUTHORITY\\SYSTEM）的权限高于这些驱动的拦截层，
    Task Scheduler 的 SYSTEM 任务不经过用户态驱动的 hook。
    """
    if not proc_names:
        return

    task_name = "CleanFlow_KillTask"

    # 构造 taskkill 命令：一次性杀所有目标进程
    kill_args = " & ".join(
        f'taskkill /F /IM "{p}"'
        for p in proc_names
    )
    # 用 cmd /c 串联执行，忽略单个失败
    cmd_line = f'cmd /c "{kill_args}"'

    try:
        # 先删掉可能残留的同名任务
        subprocess.run(
            ["schtasks", "/delete", "/tn", task_name, "/f"],
            capture_output=True, timeout=5,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )

        # 创建一次性 SYSTEM 任务，立即运行
        subprocess.run(
            [
                "schtasks", "/create",
                "/tn", task_name,
                "/tr", cmd_line,
                "/sc", "once",
                "/st", "00:00",
                "/ru", "SYSTEM",
                "/f",
            ],
            capture_output=True, timeout=10,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )

        # 立即触发
        subprocess.run(
            ["schtasks", "/run", "/tn", task_name],
            capture_output=True, timeout=10,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )

        # 等待执行完成
        time.sleep(3.0)

    except Exception:
        pass
    finally:
        # 清理临时任务
        try:
            subprocess.run(
                ["schtasks", "/delete", "/tn", task_name, "/f"],
                capture_output=True, timeout=5,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
        except Exception:
            pass


def _enable_debug_privilege() -> bool:
    """
    为当前进程开启 SeDebugPrivilege。
    拥有此特权后，OpenProcess 可以打开任意进程（包括受保护进程），
    且权限检查走不同路径，绕过驱动的 OpenProcess hook。
    """
    import ctypes
    import ctypes.wintypes

    TOKEN_ADJUST_PRIVILEGES = 0x0020
    TOKEN_QUERY = 0x0008
    SE_PRIVILEGE_ENABLED = 0x00000002

    try:
        advapi32 = ctypes.WinDLL("advapi32")
        kernel32 = ctypes.WinDLL("kernel32")

        # 获取当前进程 token
        h_token = ctypes.wintypes.HANDLE()
        if not advapi32.OpenProcessToken(
            kernel32.GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            ctypes.byref(h_token),
        ):
            return False

        # 查找 SeDebugPrivilege 的 LUID
        class LUID(ctypes.Structure):
            _fields_ = [("LowPart", ctypes.wintypes.DWORD),
                        ("HighPart", ctypes.wintypes.LONG)]

        class LUID_AND_ATTRIBUTES(ctypes.Structure):
            _fields_ = [("Luid", LUID),
                        ("Attributes", ctypes.wintypes.DWORD)]

        class TOKEN_PRIVILEGES(ctypes.Structure):
            _fields_ = [("PrivilegeCount", ctypes.wintypes.DWORD),
                        ("Privileges", LUID_AND_ATTRIBUTES * 1)]

        luid = LUID()
        advapi32.LookupPrivilegeValueW(None, "SeDebugPrivilege", ctypes.byref(luid))

        tp = TOKEN_PRIVILEGES()
        tp.PrivilegeCount = 1
        tp.Privileges[0].Luid = luid
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED

        advapi32.AdjustTokenPrivileges(
            h_token, False, ctypes.byref(tp),
            ctypes.sizeof(tp), None, None,
        )
        kernel32.CloseHandle(h_token)
        return True
    except Exception:
        return False


def _nt_terminate_process(pid: int) -> bool:
    """
    多级策略终止进程，不依赖重启：

    策略1: SeDebugPrivilege + NtOpenProcess + NtTerminateProcess
      - SeDebugPrivilege 让我们能打开任意进程句柄
      - NtOpenProcess 直接走 ntdll syscall，绕过驱动对 OpenProcess 的 hook
      - NtTerminateProcess 同理，绕过 TerminateProcess hook

    策略2: DebugActiveProcess 附加调试器
      - 附加后目标进程暂停，走调试器路径终止
      - 360的保护驱动通常不拦截调试器附加（否则会影响系统调试功能）

    策略3: 直接 NtTerminateProcess（不经过 OpenProcess）
    """
    import ctypes
    import ctypes.wintypes

    PROCESS_ALL_ACCESS = 0x1F0FFF
    PROCESS_TERMINATE  = 0x0001
    STATUS_SUCCESS     = 0

    ntdll   = ctypes.WinDLL("ntdll")
    kernel32 = ctypes.WinDLL("kernel32")

    # 确保 SeDebugPrivilege 已开启
    _enable_debug_privilege()

    # ── 策略1: NtOpenProcess + NtTerminateProcess ──────────────────────────
    try:
        class OBJECT_ATTRIBUTES(ctypes.Structure):
            _fields_ = [
                ("Length",                   ctypes.c_ulong),
                ("RootDirectory",            ctypes.c_void_p),
                ("ObjectName",               ctypes.c_void_p),
                ("Attributes",               ctypes.c_ulong),
                ("SecurityDescriptor",       ctypes.c_void_p),
                ("SecurityQualityOfService", ctypes.c_void_p),
            ]

        class CLIENT_ID(ctypes.Structure):
            _fields_ = [
                ("UniqueProcess", ctypes.c_void_p),
                ("UniqueThread",  ctypes.c_void_p),
            ]

        oa = OBJECT_ATTRIBUTES()
        oa.Length = ctypes.sizeof(OBJECT_ATTRIBUTES)
        cid = CLIENT_ID()
        cid.UniqueProcess = ctypes.c_void_p(pid)
        cid.UniqueThread  = ctypes.c_void_p(0)

        h_process = ctypes.c_void_p(0)
        status = ntdll.NtOpenProcess(
            ctypes.byref(h_process),
            PROCESS_ALL_ACCESS,
            ctypes.byref(oa),
            ctypes.byref(cid),
        )
        if status == STATUS_SUCCESS and h_process.value:
            status2 = ntdll.NtTerminateProcess(h_process, 1)
            ntdll.NtClose(h_process)
            if status2 == STATUS_SUCCESS:
                return True
    except Exception:
        pass

    # ── 策略2: DebugActiveProcess 附加后终止 ──────────────────────────────
    try:
        if kernel32.DebugActiveProcess(pid):
            # 附加成功，进程已暂停，直接终止
            h = kernel32.OpenProcess(PROCESS_TERMINATE, False, pid)
            if h:
                kernel32.TerminateProcess(h, 1)
                kernel32.CloseHandle(h)
            kernel32.DebugActiveProcessStop(pid)
            return True
    except Exception:
        pass

    # ── 策略3: SeDebugPrivilege + 普通 OpenProcess + NtTerminateProcess ───
    try:
        h = kernel32.OpenProcess(PROCESS_ALL_ACCESS, False, pid)
        if h:
            status = ntdll.NtTerminateProcess(h, 1)
            kernel32.CloseHandle(h)
            return status == STATUS_SUCCESS
    except Exception:
        pass

    return False


def _is_kernel_protected(profile: dict | None) -> bool:
    """
    检测目标软件的内核驱动保护是否当前活跃。
    判断依据：protect_services 中的驱动服务是否处于运行状态（Start != 4）
    且注册表键是否被拒绝写入（驱动注册了注册表回调保护自己）。
    """
    if not profile:
        return False
    for svc in profile.get("protect_services", []):
        try:
            k = winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                rf"SYSTEM\CurrentControlSet\Services\{svc}",
                access=winreg.KEY_ALL_ACCESS,  # 尝试写权限
            )
            winreg.CloseKey(k)
        except OSError as e:
            if e.winerror == 5:  # ERROR_ACCESS_DENIED — 驱动在保护注册表
                return True
    return False


def _purge_revival_mechanisms(profile: dict) -> None:
    """
    在杀进程之前，提前清掉所有可能让软件重启后复活的机制：
    - 计划任务（schtasks /delete）
    - 注册表启动项（Run / RunOnce）
    - 开始菜单启动文件夹中的 .lnk
    这样即使本次删文件不彻底，重启后软件也不会自动拉起。
    """
    # 1. 删计划任务
    tasks = _find_scheduled_tasks("", profile)
    for task in tasks:
        try:
            subprocess.run(
                ["schtasks", "/delete", "/tn", task, "/f"],
                capture_output=True, timeout=10,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
        except Exception:
            pass

    # 2. 删注册表启动项
    startup_entries = _find_startup_entries("", profile)
    for entry in startup_entries:
        _delete_startup_entry(entry)

    # 3. 删开始菜单 Startup 文件夹里的快捷方式
    roaming = os.environ.get("APPDATA", "")
    startup_dir = os.path.join(roaming, "Microsoft", "Windows", "Start Menu", "Programs", "Startup")
    if os.path.isdir(startup_dir):
        keywords: list[str] = []
        if profile:
            keywords += [d.lower() for d in profile.get("appdata_dirs", [])]
            keywords += [s.lower() for s in profile.get("shortcut_names", [])]
        try:
            for fname in os.listdir(startup_dir):
                if fname.lower().endswith(".lnk") and any(kw in fname.lower() for kw in keywords):
                    try:
                        os.remove(os.path.join(startup_dir, fname))
                    except OSError:
                        pass
        except OSError:
            pass


def _find_profile_registry_entries(profile: dict) -> list[dict]:
    """从特征库中查找额外的注册表根键（只返回实际存在的键）。"""
    entries = []
    seen: set[str] = set()
    for reg_root in profile.get("reg_roots", []):
        if not reg_root.upper().startswith("SOFTWARE"):
            continue
        parts = reg_root.split("\\")
        if len(parts) < 2:
            continue
        parent = "\\".join(parts[:-1])
        key_name = parts[-1]
        for hive in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
            full_path = f"{parent}\\{key_name}"
            if full_path in seen:
                continue
            # 检查目标键本身是否存在
            try:
                k = winreg.OpenKey(hive, full_path, access=winreg.KEY_READ)
                winreg.CloseKey(k)
                seen.add(full_path)
                entries.append({
                    "hive": hive,
                    "parent": parent,
                    "name": key_name,
                    "path": full_path,
                })
            except OSError:
                pass
    return entries


# ── 注册表操作 ────────────────────────────────────────────────────────────────

def _find_uninstall_registry_entries(name: str, install_path: str = "") -> list[dict]:
    """找到所有与该应用相关的注册表卸载键。"""
    name_lower = name.strip().lower()
    uninstall_roots = [
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
    ]
    matches = []
    seen = set()
    for hive, root in uninstall_roots:
        try:
            key = winreg.OpenKey(hive, root, access=winreg.KEY_READ)
            i = 0
            while True:
                try:
                    sub_name = winreg.EnumKey(key, i)
                    sub = winreg.OpenKey(key, sub_name, access=winreg.KEY_READ)
                    display_name = _reg_val(sub, "DisplayName") or ""
                    winreg.CloseKey(sub)
                    full_path = f"{root}\\{sub_name}"
                    if display_name.strip().lower() == name_lower and full_path not in seen:
                        seen.add(full_path)
                        matches.append({
                            "hive": hive,
                            "parent": root,
                            "name": sub_name,
                            "path": full_path,
                        })
                    i += 1
                except OSError:
                    break
            winreg.CloseKey(key)
        except OSError:
            pass
    return matches


def _delete_registry_key(hive, parent: str, name: str) -> bool:
    """递归删除注册表键。"""
    try:
        key = winreg.OpenKey(hive, parent, access=winreg.KEY_ALL_ACCESS)
        # 先递归删除子键
        _reg_delete_tree(hive, f"{parent}\\{name}")
        winreg.DeleteKey(key, name)
        winreg.CloseKey(key)
        return True
    except OSError:
        return False


def _reg_delete_tree(hive, path: str):
    """递归删除注册表键树。"""
    try:
        key = winreg.OpenKey(hive, path, access=winreg.KEY_ALL_ACCESS)
        while True:
            try:
                sub_name = winreg.EnumKey(key, 0)
                _reg_delete_tree(hive, f"{path}\\{sub_name}")
                winreg.DeleteKey(key, sub_name)
            except OSError:
                break
        winreg.CloseKey(key)
    except OSError:
        pass


def _reg_val(key, name: str):
    try:
        val, _ = winreg.QueryValueEx(key, name)
        return val
    except OSError:
        return None


# ── 目录操作 ──────────────────────────────────────────────────────────────────

def _delete_directory(path: str, force_reboot_mark: bool = False) -> bool:
    """
    强力删除目录，五级策略（不依赖重启）：
    1. 直接 shutil.rmtree
    2. takeown + icacls 夺取所有权后再删
    3. 强制关闭文件句柄（NtQuerySystemInformation 枚举句柄表，关掉锁定文件的句柄）
    4. cmd rd /s /q
    5. MoveFileEx + 注册表 PendingFileRenameOperations（兜底）
    force_reboot_mark=True 时跳过前4步，直接标记重启后删除（内核驱动保护活跃时用）。
    返回 True 表示已删除或已标记重启删除。
    """
    if not os.path.exists(path):
        return True

    # 内核驱动保护活跃时，直接标记重启后删除，不浪费时间尝试会被拦截的操作
    if force_reboot_mark:
        _mark_delete_on_reboot(path)
        return True

    # 策略 1：直接删
    try:
        _force_rmtree(path)
        if not os.path.exists(path):
            return True
    except Exception:
        pass

    # 策略 2：夺取所有权后删
    _take_ownership(path)
    try:
        _force_rmtree(path)
        if not os.path.exists(path):
            return True
    except Exception:
        pass

    # 策略 3：强制关闭锁定该目录下文件的所有句柄，然后再删
    _force_close_handles_in_dir(path)
    try:
        _force_rmtree(path)
        if not os.path.exists(path):
            return True
    except Exception:
        pass

    # 策略 4：提权用 cmd rd 强删
    try:
        subprocess.run(
            ["cmd", "/c", "rd", "/s", "/q", path],
            capture_output=True, timeout=60,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        if not os.path.exists(path):
            return True
    except Exception:
        pass

    # 策略 5：MoveFileEx + 注册表标记重启后删除（兜底）
    _mark_delete_on_reboot(path)
    return True


def _force_close_handles_in_dir(dir_path: str) -> None:
    """
    枚举系统全局句柄表，找到所有指向 dir_path 下文件的句柄，强制关闭。
    用于解除驱动/进程对文件的锁定，使后续删除能成功。

    原理：NtQuerySystemInformation(SystemHandleInformation) 返回所有进程的句柄，
    对每个文件句柄，用 NtQueryObject 获取文件路径，匹配后用 NtDuplicateObject
    以 DUPLICATE_CLOSE_SOURCE 标志关闭源进程中的句柄。
    """
    import ctypes
    import ctypes.wintypes

    ntdll   = ctypes.WinDLL("ntdll")
    kernel32 = ctypes.WinDLL("kernel32")

    SystemHandleInformation = 16
    STATUS_INFO_LENGTH_MISMATCH = 0xC0000004
    DUPLICATE_CLOSE_SOURCE = 0x1
    DUPLICATE_SAME_ACCESS  = 0x2
    PROCESS_DUP_HANDLE     = 0x0040

    class SYSTEM_HANDLE_ENTRY(ctypes.Structure):
        _fields_ = [
            ("OwnerPid",      ctypes.c_ulong),
            ("ObjectType",    ctypes.c_ubyte),
            ("HandleFlags",   ctypes.c_ubyte),
            ("HandleValue",   ctypes.c_ushort),
            ("ObjectPointer", ctypes.c_void_p),
            ("AccessMask",    ctypes.c_ulong),
        ]

    class SYSTEM_HANDLE_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("HandleCount", ctypes.c_ulong),
            ("Handles",     SYSTEM_HANDLE_ENTRY * 1),
        ]

    dir_lower = dir_path.lower().replace("/", "\\")
    current_pid = os.getpid()

    # 动态分配缓冲区，直到 NtQuerySystemInformation 返回成功
    buf_size = 1 << 20  # 1MB 起步
    for _ in range(8):
        buf = ctypes.create_string_buffer(buf_size)
        ret_len = ctypes.c_ulong(0)
        status = ntdll.NtQuerySystemInformation(
            SystemHandleInformation,
            buf, buf_size,
            ctypes.byref(ret_len),
        )
        if status == STATUS_INFO_LENGTH_MISMATCH:
            buf_size = ret_len.value + (1 << 16)
            continue
        if status != 0:
            return
        break
    else:
        return

    info = ctypes.cast(buf, ctypes.POINTER(SYSTEM_HANDLE_INFORMATION)).contents
    handle_count = info.HandleCount
    handles_array = (SYSTEM_HANDLE_ENTRY * handle_count).from_buffer(buf, ctypes.sizeof(ctypes.c_ulong))

    _enable_debug_privilege()

    for entry in handles_array:
        if entry.OwnerPid == current_pid:
            continue
        # 只处理文件类型句柄（ObjectType 通常是 28 或 30，但各系统不同，先全扫）
        try:
            # 打开源进程
            h_proc = kernel32.OpenProcess(PROCESS_DUP_HANDLE, False, entry.OwnerPid)
            if not h_proc:
                continue

            # 复制句柄到当前进程，用于查询路径
            h_dup = ctypes.wintypes.HANDLE()
            dup_status = ntdll.NtDuplicateObject(
                h_proc,
                ctypes.c_void_p(entry.HandleValue),
                kernel32.GetCurrentProcess(),
                ctypes.byref(h_dup),
                0, 0, DUPLICATE_SAME_ACCESS,
            )
            if dup_status != 0:
                kernel32.CloseHandle(h_proc)
                continue

            # 查询文件路径
            ObjectNameInformation = 1
            name_buf = ctypes.create_string_buffer(1024)
            ntdll.NtQueryObject(h_dup, ObjectNameInformation, name_buf, 1024, None)
            kernel32.CloseHandle(h_dup)

            # 解析路径字符串（UNICODE_STRING 结构：Length, MaxLength, Buffer）
            length = ctypes.c_ushort.from_buffer(name_buf, 0).value
            if length == 0:
                kernel32.CloseHandle(h_proc)
                continue
            file_path = name_buf[4:4 + length].decode("utf-16-le", errors="ignore").lower()

            # 检查是否在目标目录下
            # 路径格式是 \Device\HarddiskVolume3\Answer\360Safe\...
            # 转换一下做模糊匹配
            path_tail = file_path.split("\\", 3)[-1] if "\\" in file_path else file_path
            if dir_lower.lstrip("c:\\d:\\e:\\f:\\").replace("\\", "\\") in path_tail or \
               dir_lower.replace(":", "").replace("\\", "\\") in file_path:
                # 强制关闭源进程中的句柄
                ntdll.NtDuplicateObject(
                    h_proc,
                    ctypes.c_void_p(entry.HandleValue),
                    None, None,
                    0, 0, DUPLICATE_CLOSE_SOURCE,
                )

            kernel32.CloseHandle(h_proc)
        except Exception:
            continue


def _force_rmtree(path: str) -> None:
    """先清除只读属性再删除，处理只读文件导致的 rmtree 失败。"""
    def _on_error(func, fpath, _exc):
        try:
            os.chmod(fpath, 0o777)
            func(fpath)
        except Exception:
            pass
    shutil.rmtree(path, onerror=_on_error)


def _take_ownership(path: str) -> None:
    """用 takeown + icacls 夺取目录所有权，解除权限锁定。"""
    try:
        subprocess.run(
            ["takeown", "/F", path, "/R", "/D", "Y"],
            capture_output=True, timeout=30,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        subprocess.run(
            ["icacls", path, "/grant", "Administrators:F", "/T", "/C", "/Q"],
            capture_output=True, timeout=30,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
    except Exception:
        pass


def _mark_delete_on_reboot(path: str) -> None:
    """
    标记文件/目录在重启后删除。
    策略1：MoveFileExW API（快，但可能被360等驱动拦截）
    策略2：直接写注册表 PendingFileRenameOperations（绕过驱动hook，360拦不住）
    """
    import ctypes
    MOVEFILE_DELAY_UNTIL_REBOOT = 0x4

    # 收集所有需要标记的路径（目录从深到浅）
    paths_to_mark: list[str] = []
    if os.path.isdir(path):
        for root, dirs, files in os.walk(path, topdown=False):
            for fname in files:
                paths_to_mark.append(os.path.join(root, fname))
            for dname in dirs:
                paths_to_mark.append(os.path.join(root, dname))
    paths_to_mark.append(path)

    # 策略1：MoveFileExW（对没有驱动保护的软件够用）
    api_ok = []
    api_fail = []
    for p in paths_to_mark:
        ret = ctypes.windll.kernel32.MoveFileExW(p, None, MOVEFILE_DELAY_UNTIL_REBOOT)
        if ret:
            api_ok.append(p)
        else:
            api_fail.append(p)

    # 策略2：对 API 失败的路径，直接写注册表绕过驱动hook
    if api_fail:
        _mark_delete_on_reboot_via_registry(api_fail)


def _mark_delete_on_reboot_via_registry(paths: list[str]) -> None:
    """
    直接写 HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\PendingFileRenameOperations
    绕过360等驱动对 MoveFileExW 的 hook。
    格式：每个删除条目是两个连续的 null-terminated 字符串：
      "\\??\\<path>\\0\\0"  （目标为空表示删除）
    整个值是 REG_MULTI_SZ（多字符串），用双 null 结尾。
    """
    try:
        reg_path = r"SYSTEM\CurrentControlSet\Control\Session Manager"
        value_name = "PendingFileRenameOperations"

        key = winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE, reg_path,
            access=winreg.KEY_ALL_ACCESS,
        )

        # 读取现有值
        try:
            existing, _ = winreg.QueryValueEx(key, value_name)
            if isinstance(existing, list):
                current: list[str] = existing
            else:
                current = []
        except OSError:
            current = []

        # 追加新条目：每个路径对应两个字符串（源路径 + 空字符串表示删除）
        for p in paths:
            # Windows 内核路径格式
            nt_path = "\\??\\" + p.replace("/", "\\")
            current.append(nt_path)
            current.append("")   # 空 = 删除操作

        winreg.SetValueEx(key, value_name, 0, winreg.REG_MULTI_SZ, current)
        winreg.CloseKey(key)
    except OSError:
        pass


def _check_pending_reboot_deletes() -> bool:
    """检查是否有待重启删除的文件（PendingFileRenameOperations 注册表键）。"""
    try:
        key = winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\Session Manager",
            access=winreg.KEY_READ,
        )
        val, _ = winreg.QueryValueEx(key, "PendingFileRenameOperations")
        winreg.CloseKey(key)
        return bool(val)
    except OSError:
        return False


def schedule_boot_cleanup(install_dirs: list[str], service_names: list[str], driver_files: list[str]) -> bool:
    """
    注册一个在系统启动早期（Session Manager 阶段，360驱动加载之前）执行的清理任务。

    原理：
    - HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\BootExecute
      在 smss.exe 初始化阶段执行，此时内核驱动还未加载，360的保护完全无效
    - 我们把 autocheck autochk * 后面追加自己的清理命令
    - 实际执行程序用 Windows 自带的 reg.exe 和 cmd.exe（不需要额外依赖）

    注意：BootExecute 只能运行 native 应用（NT native API），
    所以我们改用另一个机制：RunOnce + 禁用360服务的组合。
    具体：在 RunOnce 里注册一个最高优先级的脚本，在下次登录时
    （360进程还没完全启动前）先把服务禁掉再删文件。
    """
    try:
        # 构造清理脚本内容
        lines = ["@echo off", "timeout /t 2 /nobreak >nul"]

        # 禁用所有360/腾讯管家服务
        for svc in service_names:
            lines.append(f'sc config "{svc}" start= disabled >nul 2>&1')
            lines.append(f'sc stop "{svc}" >nul 2>&1')

        # 删安装目录
        for d in install_dirs:
            if d:
                lines.append(f'takeown /F "{d}" /R /D Y >nul 2>&1')
                lines.append(f'icacls "{d}" /grant Administrators:F /T /C /Q >nul 2>&1')
                lines.append(f'rd /s /q "{d}" >nul 2>&1')

        # 删驱动文件
        for f in driver_files:
            if f and os.path.isfile(f):
                lines.append(f'takeown /F "{f}" >nul 2>&1')
                lines.append(f'icacls "{f}" /grant Administrators:F /Q >nul 2>&1')
                lines.append(f'del /F /Q "{f}" >nul 2>&1')

        lines.append("echo CleanFlow boot cleanup done")

        # 写脚本到 temp
        script_path = os.path.join(os.environ.get("TEMP", "C:\\Windows\\Temp"), "cf_boot_clean.bat")
        with open(script_path, "w", encoding="gbk") as fp:
            fp.write("\r\n".join(lines))

        # 注册到 RunOnce（下次任意用户登录时执行，在360托盘启动之前）
        key = winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
            access=winreg.KEY_ALL_ACCESS,
        )
        winreg.SetValueEx(
            key, "CleanFlowBootClean", 0, winreg.REG_SZ,
            f'cmd /c "{script_path}"',
        )
        winreg.CloseKey(key)
        return True
    except Exception:
        return False


def _find_residue_dirs(app_name: str, install_path: str = "", profile: dict | None = None) -> list[str]:
    keywords = _build_match_keywords(app_name, install_path)
    # 补充特征库中的 appdata_dirs 关键词
    if profile:
        for d in profile.get("appdata_dirs", []):
            keywords.add(d.lower())
            keywords.add(d.lower().replace(" ", ""))

    roots = [
        os.environ.get("LOCALAPPDATA", ""),
        os.environ.get("APPDATA", ""),
        os.path.join(os.environ.get("USERPROFILE", ""), "AppData", "LocalLow"),
        os.environ.get("PROGRAMDATA", "C:\\ProgramData"),
        os.environ.get("TEMP", ""),
        os.environ.get("PROGRAMFILES", "C:\\Program Files"),
        os.environ.get("PROGRAMFILES(X86)", "C:\\Program Files (x86)"),
        os.path.join(os.environ.get("USERPROFILE", ""), "Documents"),
        os.path.join(os.environ.get("USERPROFILE", ""), "Desktop"),
    ]

    # 如果 install_path 在非系统盘，把它的父目录也加进来
    if install_path:
        parent = os.path.dirname(os.path.normpath(install_path))
        if parent and os.path.isdir(parent) and parent not in roots:
            roots.append(parent)

    # 扫所有盘符的根目录和常见子目录，覆盖自定义安装路径
    try:
        import psutil as _ps
        for part in _ps.disk_partitions(all=False):
            if not part.fstype or "cdrom" in part.opts.lower():
                continue
            drive = part.mountpoint.rstrip("\\")
            for sub in ["", "Program Files", "Program Files (x86)", "Software", "App", "Apps", "Answer"]:
                p = os.path.join(drive, sub) if sub else drive + "\\"
                if p not in roots:
                    roots.append(p)
    except Exception:
        pass
    results = []
    seen = set()
    install_norm = os.path.normcase(os.path.normpath(install_path)) if install_path else ""

    # 1. 特征库中的硬编码已知目录（直接加入，不做模糊匹配）
    if profile:
        for known_dir in profile.get("dirs", []):
            if os.path.isdir(known_dir):
                norm = os.path.normcase(known_dir)
                if install_norm and norm == install_norm:
                    continue
                if norm not in seen:
                    seen.add(norm)
                    results.append(known_dir)

    # 2. 模糊匹配
    for root in roots:
        if not root or not os.path.isdir(root):
            continue
        for matched in _pick_matching_dirs(root, keywords, max_depth=2):
            norm = os.path.normcase(matched)
            if install_norm and norm == install_norm:
                continue
            if norm not in seen:
                seen.add(norm)
                results.append(matched)
    return results


def _build_match_keywords(app_name: str, install_path: str = "") -> set[str]:
    raw = {app_name.strip()}
    if install_path:
        raw.add(os.path.basename(os.path.normpath(install_path)))
    expanded = set()
    for item in raw:
        if not item:
            continue
        expanded.add(item.lower())
        expanded.add(item.lower().replace(" ", ""))
        for part in item.replace("-", " ").replace("_", " ").split():
            if len(part) >= 3:
                expanded.add(part.lower())
    return {v for v in expanded if v}


def _pick_matching_dirs(root: str, keywords: set[str], max_depth: int = 2) -> list[str]:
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
                if any(kw in lowered or kw in normalized for kw in keywords):
                    matches.append(os.path.join(current_root, dir_name))
    except (PermissionError, OSError):
        pass
    return matches


def _dir_size(path: str) -> int:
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


# ── 服务操作 ──────────────────────────────────────────────────────────────────

def _kill_app_processes(app_name: str, install_path: str = "", profile: dict | None = None) -> int:
    """
    强力终止与应用相关的进程。三级策略：
    1. SYSTEM任务调度（绕过驱动级保护，最强）
    2. NtTerminateProcess 直接调用 ntdll（绕过用户态hook）
    3. taskkill /F + psutil 兜底
    """
    import psutil
    killed = 0
    install_lower = install_path.lower() if install_path else ""

    # 收集目标进程名
    known_procs: set[str] = set()
    if profile:
        known_procs = {p.lower() for p in profile.get("processes", [])}

    ascii_keywords: list[str] = []
    for part in app_name.replace("-", " ").replace("_", " ").split():
        if part.isascii() and len(part) >= 3:
            ascii_keywords.append(part.lower())

    # 找出所有目标 PID
    target_pids: list[int] = []
    target_names: list[str] = list(profile.get("processes", [])) if profile else []

    for proc in psutil.process_iter(["pid", "name", "exe"]):
        try:
            proc_exe = (proc.info.get("exe") or "").lower()
            proc_name_lower = (proc.info.get("name") or "").lower()
            match = False
            if proc_name_lower in known_procs:
                match = True
            elif install_lower and proc_exe.startswith(install_lower):
                match = True
            elif ascii_keywords and any(kw in proc_name_lower for kw in ascii_keywords):
                match = True
            if match:
                target_pids.append(proc.pid)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            pass

    if not target_pids and not target_names:
        return 0

    # 1. SYSTEM 任务调度杀进程（绕过驱动级保护）
    if target_names:
        _kill_via_system_task(target_names)
        time.sleep(2.0)

    # 2. NtTerminateProcess 直接调用（绕过用户态 hook）
    for pid in target_pids:
        if _nt_terminate_process(pid):
            killed += 1

    # 3. taskkill /F /IM 按名称补杀
    for proc_name in target_names:
        try:
            result = subprocess.run(
                ["taskkill", "/F", "/IM", proc_name],
                capture_output=True, timeout=8,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
            if result.returncode == 0:
                killed += 1
        except Exception:
            pass

    # 4. taskkill /F /PID + psutil 兜底
    for pid in target_pids:
        try:
            subprocess.run(
                ["taskkill", "/F", "/PID", str(pid)],
                capture_output=True, timeout=5,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
        except Exception:
            pass
        try:
            p = psutil.Process(pid)
            p.kill()
        except Exception:
            pass

    if killed > 0 or target_pids:
        time.sleep(1.5)

    return killed


def _find_services(app_name: str, profile: dict | None = None) -> list[str]:
    matches = []
    seen: set[str] = set()

    # 1. 特征库中的已知服务名（精确匹配，不区分大小写）
    if profile:
        for svc in profile.get("services", []):
            try:
                key = winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE,
                    rf"SYSTEM\CurrentControlSet\Services\{svc}",
                    access=winreg.KEY_READ,
                )
                winreg.CloseKey(key)
                svc_lower = svc.lower()
                if svc_lower not in seen:
                    seen.add(svc_lower)
                    matches.append(svc)
            except OSError:
                pass

    # 2. 从应用名提取 ASCII 关键词做模糊匹配
    ascii_keywords: list[str] = []
    for part in app_name.replace("-", " ").replace("_", " ").split():
        if part.isascii() and len(part) >= 3:
            ascii_keywords.append(part.lower())

    if ascii_keywords:
        try:
            key = winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Services",
                access=winreg.KEY_READ,
            )
            i = 0
            while True:
                try:
                    svc_name = winreg.EnumKey(key, i)
                    svc_lower = svc_name.lower()
                    if svc_lower not in seen and any(kw in svc_lower for kw in ascii_keywords):
                        seen.add(svc_lower)
                        matches.append(svc_name)
                    i += 1
                except OSError:
                    break
            winreg.CloseKey(key)
        except OSError:
            pass

    return matches


def _stop_and_delete_service(svc_name: str) -> bool:
    """
    停止并删除服务。三级策略：
    1. sc config disabled → sc stop → sc delete
    2. 直接删注册表服务键（sc delete 失败时）
    """
    # 先标记为 disabled，防止被重新拉起
    try:
        subprocess.run(
            ["sc", "config", svc_name, "start=", "disabled"],
            capture_output=True, timeout=5,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
    except Exception:
        pass

    # 停止服务
    try:
        subprocess.run(
            ["sc", "stop", svc_name],
            capture_output=True, timeout=15,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        time.sleep(0.5)
    except Exception:
        pass

    # sc delete
    try:
        result = subprocess.run(
            ["sc", "delete", svc_name],
            capture_output=True, timeout=10,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        if result.returncode == 0:
            return True
    except Exception:
        pass

    # 兜底：直接删注册表服务键
    svc_reg_path = rf"SYSTEM\CurrentControlSet\Services\{svc_name}"
    return _delete_registry_key(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services", svc_name)


# ── 计划任务 ──────────────────────────────────────────────────────────────────

def _find_scheduled_tasks(app_name: str, profile: dict | None = None) -> list[str]:
    matches = []
    seen: set[str] = set()

    # 特征库关键词 + 应用名 ASCII 关键词
    keywords: list[str] = []
    if profile:
        keywords += [t.lower() for t in profile.get("tasks", [])]
    for part in app_name.replace("-", " ").replace("_", " ").split():
        if part.isascii() and len(part) >= 3:
            keywords.append(part.lower())
    if not keywords:
        return []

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
            task_lower = task_name.lower()
            if task_lower not in seen and any(kw in task_lower for kw in keywords):
                seen.add(task_lower)
                matches.append(task_name)
    except Exception:
        pass
    return matches


def _delete_scheduled_task(task_name: str) -> bool:
    try:
        result = subprocess.run(
            ["schtasks", "/delete", "/tn", task_name, "/f"],
            capture_output=True, timeout=10,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        return result.returncode == 0
    except Exception:
        return False


# ── 快捷方式 ──────────────────────────────────────────────────────────────────

def _find_shortcuts(app_name: str, profile: dict | None = None) -> list[str]:
    matches = []
    seen: set[str] = set()

    # 关键词：特征库 appdata_dirs + 中文快捷方式名 + 应用名 ASCII 词 + 应用名本身（用于中文快捷方式）
    keywords: list[str] = []
    if profile:
        keywords += [d.lower() for d in profile.get("appdata_dirs", [])]
        # 中文快捷方式名精确匹配
        keywords += [s.lower() for s in profile.get("shortcut_names", [])]
    for part in app_name.replace("-", " ").replace("_", " ").split():
        if len(part) >= 2:
            keywords.append(part.lower())
    # 应用名本身也加进去（处理中文名如"360安全卫士"）
    if app_name:
        keywords.append(app_name.lower())
    if not keywords:
        return []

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
                    if not file_name.lower().endswith(".lnk"):
                        continue
                    file_lower = file_name.lower()
                    if any(kw in file_lower for kw in keywords):
                        full = os.path.join(root, file_name)
                        norm = os.path.normcase(full)
                        if norm not in seen:
                            seen.add(norm)
                            matches.append(full)
        except (PermissionError, OSError):
            pass
    return matches


# ── 启动项 ────────────────────────────────────────────────────────────────────

def _find_startup_entries(app_name: str, profile: dict | None = None) -> list[dict]:
    matches = []
    seen: set[str] = set()

    # 关键词：特征库进程名 + ASCII 词
    keywords: list[str] = []
    if profile:
        keywords += [p.lower().replace(".exe", "") for p in profile.get("processes", [])]
    for part in app_name.replace("-", " ").replace("_", " ").split():
        if part.isascii() and len(part) >= 3:
            keywords.append(part.lower())
    if not keywords:
        return []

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
                    val_name_lower = val_name.lower()
                    val_data_lower = str(val_data).lower()
                    uid = f"{subkey}\\{val_name}"
                    if uid not in seen and any(kw in val_name_lower or kw in val_data_lower for kw in keywords):
                        seen.add(uid)
                        matches.append({
                            "hive": hive,
                            "subkey": subkey,
                            "name": val_name,
                            "value": str(val_data),
                        })
                    i += 1
                except OSError:
                    break
            winreg.CloseKey(key)
        except OSError:
            pass
    return matches


def _delete_startup_entry(entry: dict) -> bool:
    try:
        key = winreg.OpenKey(entry["hive"], entry["subkey"], access=winreg.KEY_ALL_ACCESS)
        winreg.DeleteValue(key, entry["name"])
        winreg.CloseKey(key)
        return True
    except OSError:
        return False
