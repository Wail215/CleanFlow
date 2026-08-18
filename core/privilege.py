"""
privilege.py — Windows 权限检测与提权工具。

改进点：
- 优先使用 PowerShell Start-Process -Verb RunAs，参数转义更稳
- 支持等待提权进程结束并获取退出码
- run_elevated_delete 默认清空目录内容，不直接删除系统目录根目录
- 对 UAC 取消、超时、执行失败给出更清晰的返回
"""
from __future__ import annotations

import ctypes
import os
import subprocess
import sys
import tempfile
from pathlib import Path


def is_admin() -> bool:
    """检测当前进程是否以管理员权限运行。"""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _quote_ps_single(text: str) -> str:
    return "'" + text.replace("'", "''") + "'"


def _list2cmdline(cmd: str | list[str]) -> str:
    if isinstance(cmd, str):
        return cmd
    return subprocess.list2cmdline([str(part) for part in cmd])


def _wait_process(handle, timeout: int) -> tuple[bool, int | None]:
    import ctypes.wintypes as wt

    WAIT_OBJECT_0 = 0x00000000
    WAIT_TIMEOUT = 0x00000102
    wait_rc = ctypes.windll.kernel32.WaitForSingleObject(handle, timeout * 1000)
    if wait_rc == WAIT_TIMEOUT:
        ctypes.windll.kernel32.CloseHandle(handle)
        return False, None

    code = wt.DWORD()
    ctypes.windll.kernel32.GetExitCodeProcess(handle, ctypes.byref(code))
    ctypes.windll.kernel32.CloseHandle(handle)
    return wait_rc == WAIT_OBJECT_0, code.value


def run_as_admin(cmd: str | list[str], wait: bool = True, timeout: int = 300) -> dict:
    """
    以管理员权限执行命令。

    - cmd: 字符串命令或 argv 列表
    - wait=True: 等待结束，返回 {ok, code}
    - wait=False: 仅拉起，返回 {ok, code: None}
    """
    cmd_str = _list2cmdline(cmd)

    ps_command = (
        "$p = Start-Process -FilePath 'cmd.exe' "
        f"-ArgumentList '/d','/s','/c',{_quote_ps_single(cmd_str)} "
        "-Verb RunAs -WindowStyle Hidden -PassThru; "
        "if ($p) { $p.Id }"
    )

    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                ps_command,
            ],
            capture_output=True,
            text=True,
            timeout=min(timeout, 60),
            creationflags=creationflags,
        )
        stdout = (proc.stdout or "").strip()
        pid_text = stdout.splitlines()[-1].strip() if stdout else ""
        if proc.returncode == 0 and pid_text.isdigit():
            if not wait:
                return {"ok": True, "code": None}

            SYNCHRONIZE = 0x00100000
            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            access = SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION
            handle = ctypes.windll.kernel32.OpenProcess(access, False, int(pid_text))
            if handle:
                waited, code = _wait_process(handle, timeout)
                if code is None:
                    return {"ok": False, "code": -2, "error": "timeout"}
                return {"ok": code == 0, "code": code}
            return {
                "ok": True,
                "code": None if not wait else 0,
                "warning": "process_started_but_not_waitable",
            }
        if proc.returncode != 0:
            return {
                "ok": False,
                "code": proc.returncode,
                "error": (proc.stderr or proc.stdout or "uac_cancelled_or_start_failed").strip(),
            }
    except subprocess.TimeoutExpired:
        return {"ok": False, "code": -2, "error": "timeout"}
    except Exception:
        pass

    # fallback: ShellExecuteExW
    try:
        import ctypes.wintypes as wt

        SEE_MASK_NOCLOSEPROCESS = 0x00000040
        SW_HIDE = 0

        class SHELLEXECUTEINFO(ctypes.Structure):
            _fields_ = [
                ("cbSize", wt.DWORD),
                ("fMask", wt.ULONG),
                ("hwnd", wt.HWND),
                ("lpVerb", wt.LPCWSTR),
                ("lpFile", wt.LPCWSTR),
                ("lpParameters", wt.LPCWSTR),
                ("lpDirectory", wt.LPCWSTR),
                ("nShow", ctypes.c_int),
                ("hInstApp", wt.HINSTANCE),
                ("lpIDList", ctypes.c_void_p),
                ("lpClass", wt.LPCWSTR),
                ("hkeyClass", wt.HKEY),
                ("dwHotKey", wt.DWORD),
                ("hIconOrMonitor", wt.HANDLE),
                ("hProcess", wt.HANDLE),
            ]

        sei = SHELLEXECUTEINFO()
        sei.cbSize = ctypes.sizeof(sei)
        sei.fMask = SEE_MASK_NOCLOSEPROCESS
        sei.lpVerb = "runas"
        sei.lpFile = "cmd.exe"
        sei.lpParameters = f'/d /s /c "{cmd_str}"'
        sei.nShow = SW_HIDE

        ok = ctypes.windll.shell32.ShellExecuteExW(ctypes.byref(sei))
        if not ok:
            err = ctypes.GetLastError() or 1223
            if err == 1223:
                return {"ok": False, "code": err, "error": "uac_cancelled"}
            return {"ok": False, "code": err, "error": f"ShellExecuteEx failed: {err}"}

        if wait and sei.hProcess:
            waited, code = _wait_process(sei.hProcess, timeout)
            if code is None:
                return {"ok": False, "code": -2, "error": "timeout"}
            return {"ok": code == 0, "code": code}

        return {"ok": True, "code": None}
    except Exception as exc:
        return {"ok": False, "code": -1, "error": str(exc)}


def elevate_self() -> None:
    """以管理员权限重启当前 Python 进程。"""
    if is_admin():
        return

    script = os.path.abspath(sys.argv[0])
    params = subprocess.list2cmdline(sys.argv[1:])
    rc = ctypes.windll.shell32.ShellExecuteW(
        None,
        "runas",
        sys.executable,
        f'"{script}" {params}'.strip(),
        None,
        1,
    )
    if rc <= 32:
        raise RuntimeError(f"elevate failed: {rc}")
    sys.exit(0)


def _build_delete_bat(paths: list[str]) -> str:
    lines = [
        "@echo off",
        "setlocal EnableExtensions EnableDelayedExpansion",
    ]
    for raw in paths:
        path = os.path.expandvars(str(raw or "")).replace('"', "").strip()
        if not path:
            continue
        lines.append(f'set "TARGET={path}"')
        lines.append('if not exist "%TARGET%" goto :next_item')
        # 文件：直接删
        lines.append('if not exist "%TARGET%\\*" (del /f /q "%TARGET%" >nul 2>nul & goto :next_item)')
        # 目录：删内容，不删根目录
        lines.append(r'for /f "delims=" %%F in (\'dir /a:-d /b /s "%TARGET%" 2^>nul\') do del /f /q "%%F" >nul 2>nul')
        lines.append(r'for /f "delims=" %%D in (\'dir /a:d /b /s "%TARGET%" 2^>nul ^| sort /r\') do rd /s /q "%%D" >nul 2>nul')
        lines.append(":next_item")
    lines.append("exit /b 0")
    fd, bat_path = tempfile.mkstemp(prefix="cleanflow_elev_", suffix=".bat")
    os.close(fd)
    Path(bat_path).write_text("\r\n".join(lines), encoding="gbk", errors="ignore")
    return bat_path


def run_elevated_delete(paths: list[str]) -> dict:
    """
    以管理员权限删除一批路径（文件或目录内容）。
    目录默认清空内容而不是删除根目录，适合 Windows\\Temp / SoftwareDistribution 等系统目录。
    """
    normalized: list[str] = []
    for path in paths:
        expanded = os.path.expandvars(str(path or "")).replace('"', "").strip()
        if expanded:
            normalized.append(expanded)

    if not normalized:
        return {"ok": True, "deleted": 0, "failed": 0}

    bat_path = _build_delete_bat(normalized)
    try:
        result = run_as_admin([bat_path], wait=True, timeout=600)
        return {
            "ok": bool(result.get("ok")),
            "code": result.get("code"),
            "deleted": len(normalized) if result.get("ok") else 0,
            "failed": 0 if result.get("ok") else len(normalized),
            **({"error": result["error"]} if result.get("error") else {}),
        }
    finally:
        try:
            os.remove(bat_path)
        except OSError:
            pass
