import os
import platform
import subprocess
import sys
import ctypes
import shutil
from importlib.util import find_spec
from core.logging_utils import log_event


def open_folder(path: str) -> dict:
    if not os.path.exists(path):
        log_event("open_folder_failed", path=path, code="path_missing")
        return {"ok": False, "message": "Path not found", "code": "path_missing"}
    explorer = shutil.which("explorer") or shutil.which("explorer.exe")
    if not explorer:
        log_event("open_folder_failed", path=path, code="explorer_missing")
        return {"ok": False, "message": "Windows Explorer was not found", "code": "explorer_missing"}
    try:
        subprocess.Popen([explorer, os.path.normpath(path)])
        log_event("open_folder_ok", path=os.path.normpath(path))
        return {"ok": True}
    except PermissionError:
        log_event("open_folder_failed", path=path, code="permission_denied")
        return {"ok": False, "message": "Permission denied while opening folder", "code": "permission_denied"}
    except Exception as e:
        log_event("open_folder_failed", path=path, code="open_failed", error=str(e))
        return {"ok": False, "message": str(e), "code": "open_failed"}


def _command_available(*names: str) -> bool:
    return any(bool(shutil.which(name)) for name in names)


def _capability_flags() -> dict:
    return {
        "powercfg_available": _command_available("powercfg", "powercfg.exe"),
        "fsutil_available": _command_available("fsutil", "fsutil.exe"),
        "defrag_available": _command_available("defrag", "defrag.exe"),
        "wevtutil_available": _command_available("wevtutil", "wevtutil.exe"),
        "ie4uinit_available": _command_available("ie4uinit.exe", "ie4uinit"),
        "sc_available": _command_available("sc", "sc.exe"),
        "net_available": _command_available("net", "net.exe"),
    }


def get_runtime_info() -> dict:
    version = sys.getwindowsversion()
    build = f"{version.major}.{version.minor}.{version.build}"
    release_name = _detect_windows_release(version.build)
    supported = platform.system() == "Windows" and version.major >= 10
    info = {
        "platform": platform.system(),
        "release": release_name,
        "version": build,
        "build": version.build,
        "is_windows_10": release_name == "Windows 10",
        "is_windows_11": release_name == "Windows 11",
        "is_supported": supported,
        "is_admin": _is_admin(),
        "machine": platform.machine(),
        "python_bits": 64 if sys.maxsize > 2**32 else 32,
        "explorer_available": bool(shutil.which("explorer") or shutil.which("explorer.exe")),
    }
    info.update(_capability_flags())
    return info


def get_environment_health(frontend_dist_path: str | None = None, desktop_mode: bool = False) -> dict:
    runtime = get_runtime_info()
    missing_modules = [
        module for module in _required_modules(desktop_mode=desktop_mode)
        if find_spec(module) is None
    ]
    checks = {
        "runtime": runtime,
        "desktop_mode": desktop_mode,
        "frontend_ready": bool(frontend_dist_path and os.path.isfile(frontend_dist_path)),
        "missing_modules": missing_modules,
        "issues": [],
    }

    if runtime["platform"] != "Windows":
        checks["issues"].append("CleanFlow currently supports Windows only.")
    elif not runtime["is_supported"]:
        checks["issues"].append("CleanFlow requires Windows 10 or Windows 11.")

    if desktop_mode and not checks["frontend_ready"]:
        checks["issues"].append("Built frontend was not found at frontend/dist/index.html.")

    if missing_modules:
        checks["issues"].append(f"Missing Python modules: {', '.join(missing_modules)}")

    if not runtime["explorer_available"]:
        checks["issues"].append("Windows Explorer is unavailable.")

    checks["ok"] = not checks["issues"]
    return checks


def ensure_desktop_environment(frontend_dist_path: str) -> None:
    health = get_environment_health(frontend_dist_path=frontend_dist_path, desktop_mode=True)
    if health["ok"]:
        log_event("desktop_environment_ok", frontend_dist_path=frontend_dist_path)
        return
    message = "\n".join(health["issues"])
    log_event("desktop_environment_failed", frontend_dist_path=frontend_dist_path, issues=health["issues"])
    _show_error_dialog("CleanFlow 无法启动", message or "Desktop environment check failed.")
    raise SystemExit(message or "Desktop environment check failed.")


def _show_error_dialog(title: str, message: str) -> None:
    try:
        ctypes.windll.user32.MessageBoxW(0, message, title, 0x00000010)
    except Exception:
        pass


def _required_modules(desktop_mode: bool) -> list[str]:
    modules = ["psutil"]
    if desktop_mode:
        modules.extend(["webview", "win32api"])
    return modules


def _detect_windows_release(build: int) -> str:
    if build >= 22000:
        return "Windows 11"
    return "Windows 10"


def _is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False
