from typing import List

def get_running_processes() -> set[str]:
    """快速获取当前运行的进程名集合（小写）"""
    import subprocess
    try:
        # 使用 tasklist 快速获取，比 psutil 轻量且不需要额外依赖
        output = subprocess.check_output(['tasklist', '/FO', 'CSV', '/NH'], creationflags=subprocess.CREATE_NO_WINDOW).decode('mbcs', errors='ignore')
        processes = set()
        for line in output.splitlines():
            if line.startswith('"'):
                name = line.split('","')[0].strip('"').lower()
                processes.add(name)
        return processes
    except Exception:
        return set()

def kill_processes(process_names: List[str]) -> bool:
    """强制结束指定进程"""
    if not process_names:
        return True
    import subprocess
    success = True
    for name in process_names:
        if not name.lower().endswith('.exe'):
            name += '.exe'
        try:
            subprocess.run(['taskkill', '/F', '/IM', name], 
                           capture_output=True, 
                           creationflags=subprocess.CREATE_NO_WINDOW)
        except Exception:
            success = False
    return success
