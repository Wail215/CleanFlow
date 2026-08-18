from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path


LOG_DIR = Path(__file__).resolve().parents[1] / "logs"
LOG_FILE = LOG_DIR / "cleanflow.log"
MAX_LOG_SIZE = 1_000_000
MAX_LOG_BACKUPS = 3


def log_event(event: str, **fields) -> None:
    try:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        _rotate_logs_if_needed()
        payload = {
            "ts": datetime.now().isoformat(timespec="seconds"),
            "event": event,
            **fields,
        }
        with LOG_FILE.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(payload, ensure_ascii=False) + "\n")
    except Exception:
        pass


def _rotate_logs_if_needed() -> None:
    if not LOG_FILE.exists():
        return
    if LOG_FILE.stat().st_size < MAX_LOG_SIZE:
        return
    for index in range(MAX_LOG_BACKUPS, 0, -1):
        src = LOG_DIR / f"cleanflow.log.{index}"
        dst = LOG_DIR / f"cleanflow.log.{index + 1}"
        if src.exists():
            if index >= MAX_LOG_BACKUPS:
                src.unlink(missing_ok=True)
            else:
                src.replace(dst)
    LOG_FILE.replace(LOG_DIR / "cleanflow.log.1")
