"""启动项和计划任务管理模块 - 付费功能"""
from __future__ import annotations

import os
import subprocess
import winreg
from typing import Callable

from core.logging_utils import log_event

ProgressCallback = Callable[[dict], None]

_DISABLED_SUBKEY = "CleanFlowDisabled"
_HIVES = {
    "HKCU": winreg.HKEY_CURRENT_USER,
    "HKLM": winreg.HKEY_LOCAL_MACHINE,
}


def _resolve_hive(value):
    """Resolve the JSON-safe hive name received from the desktop bridge."""
    if isinstance(value, str):
        if value not in _HIVES:
            raise ValueError(f"unsupported registry hive: {value}")
        return _HIVES[value]
    if value in _HIVES.values():
        return value
    raise ValueError("unsupported registry hive")


def _read_registry_items(hive, hive_name: str, path: str, scope: str, enabled: bool) -> list[dict]:
    items = []
    source_path = path if enabled else path + "\\" + _DISABLED_SUBKEY
    try:
        key = winreg.OpenKey(hive, source_path, access=winreg.KEY_READ)
        index = 0
        while True:
            try:
                name, value, _ = winreg.EnumValue(key, index)
            except OSError:
                break
            items.append({
                "name": name,
                "command": str(value),
                "type": "registry",
                "scope": scope,
                "location": path,
                "hive": hive_name,
                "enabled": enabled,
            })
            index += 1
        winreg.CloseKey(key)
    except OSError:
        pass
    return items


def scan_startup_items() -> list[dict]:
    """扫描所有启动项（注册表 + 启动文件夹）"""
    items = []
    
    # 注册表启动项
    run_keys = [
        (winreg.HKEY_CURRENT_USER, "HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "user"),
        (winreg.HKEY_CURRENT_USER, "HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "user_once"),
        (winreg.HKEY_CURRENT_USER, "HKCU", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "user_wow64"),
        (winreg.HKEY_LOCAL_MACHINE, "HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "system"),
        (winreg.HKEY_LOCAL_MACHINE, "HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "system_once"),
        (winreg.HKEY_LOCAL_MACHINE, "HKLM", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "system_wow64"),
    ]

    for hive, hive_name, path, scope in run_keys:
        items.extend(_read_registry_items(hive, hive_name, path, scope, True))
        items.extend(_read_registry_items(hive, hive_name, path, scope, False))
    
    # 启动文件夹
    startup_folders = [
        (os.path.join(os.environ.get("APPDATA", ""), r"Microsoft\Windows\Start Menu\Programs\Startup"), "user"),
        (os.path.join(os.environ.get("PROGRAMDATA", "C:\\ProgramData"), r"Microsoft\Windows\Start Menu\Programs\Startup"), "system"),
    ]
    
    for folder, scope in startup_folders:
        if not os.path.isdir(folder):
            continue
        try:
            for entry in os.scandir(folder):
                if entry.is_file() and entry.name.lower().endswith(".lnk"):
                    items.append({
                        "name": entry.name,
                        "command": entry.path,
                        "type": "shortcut",
                        "scope": scope,
                        "location": folder,
                        "enabled": True,
                    })
            disabled_folder = os.path.join(folder, "disabled")
            if os.path.isdir(disabled_folder):
                for entry in os.scandir(disabled_folder):
                    if entry.is_file() and entry.name.lower().endswith(".lnk"):
                        items.append({
                            "name": entry.name,
                            "command": entry.path,
                            "type": "shortcut",
                            "scope": scope,
                            "location": folder,
                            "enabled": False,
                        })
        except OSError:
            pass
    
    return items


def disable_startup_item(item: dict) -> dict:
    """禁用启动项（移出 Run 主键，或移入启动文件夹的 disabled 子目录）。"""
    try:
        if item["type"] == "registry":
            hive = _resolve_hive(item["hive"])
            key = winreg.OpenKey(hive, item["location"], access=winreg.KEY_ALL_ACCESS)
            value, vtype = winreg.QueryValueEx(key, item["name"])
            disabled_key = winreg.CreateKeyEx(
                hive,
                item["location"] + "\\" + _DISABLED_SUBKEY,
                0,
                winreg.KEY_ALL_ACCESS,
            )
            winreg.SetValueEx(disabled_key, item["name"], 0, vtype, value)
            winreg.DeleteValue(key, item["name"])
            winreg.CloseKey(disabled_key)
            winreg.CloseKey(key)
            log_event("startup_disabled", name=item["name"], type="registry")
            return {"ok": True}
        elif item["type"] == "shortcut":
            disabled_dir = os.path.join(item["location"], "disabled")
            os.makedirs(disabled_dir, exist_ok=True)
            new_path = os.path.join(disabled_dir, item["name"])
            os.rename(item["command"], new_path)
            log_event("startup_disabled", name=item["name"], type="shortcut")
            return {"ok": True}
    except Exception as e:
        return {"ok": False, "error": str(e)}
    return {"ok": False}


def enable_startup_item(item: dict) -> dict:
    """恢复启动项"""
    try:
        if item["type"] == "registry":
            hive = _resolve_hive(item["hive"])
            key = winreg.OpenKey(hive, item["location"], access=winreg.KEY_ALL_ACCESS)
            disabled_key = winreg.OpenKey(
                hive,
                item["location"] + "\\" + _DISABLED_SUBKEY,
                access=winreg.KEY_ALL_ACCESS,
            )
            value, vtype = winreg.QueryValueEx(disabled_key, item["name"])
            winreg.SetValueEx(key, item["name"], 0, vtype, value)
            winreg.DeleteValue(disabled_key, item["name"])
            winreg.CloseKey(disabled_key)
            winreg.CloseKey(key)
            return {"ok": True}
        elif item["type"] == "shortcut":
            disabled_path = os.path.join(item["location"], "disabled", item["name"])
            original_path = os.path.join(item["location"], item["name"])
            os.rename(disabled_path, original_path)
            return {"ok": True}
    except Exception as e:
        return {"ok": False, "error": str(e)}
    return {"ok": False}


def delete_startup_item(item: dict) -> dict:
    """永久删除启动项"""
    try:
        if item["type"] == "registry":
            hive = _resolve_hive(item["hive"])
            path = item["location"] if item.get("enabled", True) else item["location"] + "\\" + _DISABLED_SUBKEY
            key = winreg.OpenKey(hive, path, access=winreg.KEY_ALL_ACCESS)
            winreg.DeleteValue(key, item["name"])
            winreg.CloseKey(key)
            log_event("startup_deleted", name=item["name"], type="registry")
            return {"ok": True}
        elif item["type"] == "shortcut":
            os.remove(item["command"])
            log_event("startup_deleted", name=item["name"], type="shortcut")
            return {"ok": True}
    except Exception as e:
        return {"ok": False, "error": str(e)}
    return {"ok": False}


def scan_scheduled_tasks() -> list[dict]:
    """扫描计划任务"""
    tasks = []
    try:
        result = subprocess.run(
            ["schtasks", "/query", "/fo", "CSV", "/v", "/nh"],
            capture_output=True, text=True, timeout=30,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        if result.returncode != 0:
            return tasks
        
        for line in result.stdout.splitlines():
            if not line.strip():
                continue
            parts = [p.strip('"') for p in line.split('","')]
            if len(parts) < 10:
                continue
            
            task_name = parts[0]
            status = parts[2] if len(parts) > 2 else ""
            author = parts[4] if len(parts) > 4 else ""
            
            # 过滤系统任务
            if task_name.startswith("\\Microsoft\\"):
                continue
            
            tasks.append({
                "name": task_name,
                "status": status,
                "author": author,
                "enabled": status.lower() == "ready",
            })
    except Exception:
        pass
    
    return tasks


def disable_scheduled_task(task_name: str) -> dict:
    """禁用计划任务"""
    try:
        result = subprocess.run(
            ["schtasks", "/change", "/tn", task_name, "/disable"],
            capture_output=True, timeout=10,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        if result.returncode == 0:
            log_event("task_disabled", name=task_name)
            return {"ok": True}
        return {"ok": False, "error": result.stderr.decode("utf-8", errors="ignore")}
    except Exception as e:
        return {"ok": False, "error": str(e)}


def enable_scheduled_task(task_name: str) -> dict:
    """启用计划任务"""
    try:
        result = subprocess.run(
            ["schtasks", "/change", "/tn", task_name, "/enable"],
            capture_output=True, timeout=10,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        if result.returncode == 0:
            return {"ok": True}
        return {"ok": False, "error": result.stderr.decode("utf-8", errors="ignore")}
    except Exception as e:
        return {"ok": False, "error": str(e)}


def delete_scheduled_task(task_name: str) -> dict:
    """删除计划任务"""
    try:
        result = subprocess.run(
            ["schtasks", "/delete", "/tn", task_name, "/f"],
            capture_output=True, timeout=10,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        if result.returncode == 0:
            log_event("task_deleted", name=task_name)
            return {"ok": True}
        return {"ok": False, "error": result.stderr.decode("utf-8", errors="ignore")}
    except Exception as e:
        return {"ok": False, "error": str(e)}
