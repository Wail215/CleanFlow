import os
import shutil
import tempfile
from pathlib import Path

from core import cleanup


def test_scan_and_clean_round_trip() -> None:
    """Use a temp target so the discrepancy check never cleans real user data."""
    sandbox = Path(tempfile.mkdtemp(prefix="cleanflow-test-"))
    root = sandbox / "cache"
    root.mkdir(parents=True, exist_ok=True)

    sample_files = {
        root / "a.tmp": 128 * 1024,
        root / "b.log": 64 * 1024,
        root / "nested" / "c.bin": 32 * 1024,
    }

    try:
        old_ts = 1_700_000_000
        for file_path, size in sample_files.items():
            file_path.parent.mkdir(parents=True, exist_ok=True)
            file_path.write_bytes(b"x" * size)
            os.utime(file_path, (old_ts, old_ts))

        original_get_targets = cleanup._get_targets
        cleanup._get_targets = lambda: {
            "test_temp": {
                "id": "test_temp",
                "name_zh": "Test Temp Directory",
                "name_en": "Test Temp Directory",
                "name_ja": "Test Temp Directory",
                "category": "system_temp",
                "risk": "low",
                "warn_zh": "",
                "warn_en": "",
                "paths": [str(root)],
            }
        }
        try:
            items = cleanup.scan(ids=["test_temp"])
            assert len(items) == 1, items
            item = items[0]
            expected_size = sum(sample_files.values())
            assert item["size"] == expected_size, item
            assert len(item.get("manifest", [])) == len(sample_files), item

            progress_events: list[dict] = []
            result = cleanup.execute_clean(["test_temp"], progress_events.append, scanned_items=items)

            assert result["estimated_freed"] == expected_size, result
            assert result["freed"] == expected_size, result
            assert result["skipped"] == 0, result
            assert not any(root.rglob("*.*")), list(root.rglob("*"))
            assert any(event.get("phase") == "done" for event in progress_events), progress_events
        finally:
            cleanup._get_targets = original_get_targets
    finally:
        shutil.rmtree(sandbox, ignore_errors=True)


def test_locked_files_are_excluded_from_scan() -> None:
    """Locked files should not be counted in the scan manifest."""
    sandbox = Path(tempfile.mkdtemp(prefix="cleanflow-lock-test-"))
    root = sandbox / "cache"
    root.mkdir(parents=True, exist_ok=True)
    locked_file = root / "locked.log"
    locked_file.write_bytes(b"x" * 4096)
    old_ts = 1_700_000_000
    os.utime(locked_file, (old_ts, old_ts))

    original_get_targets = cleanup._get_targets
    cleanup._get_targets = lambda: {
        "test_temp": {
            "id": "test_temp",
            "name_zh": "Test Temp Directory",
            "name_en": "Test Temp Directory",
            "name_ja": "Test Temp Directory",
            "category": "system_temp",
            "risk": "low",
            "warn_zh": "",
            "warn_en": "",
            "paths": [str(root)],
        }
    }
    handle = None
    try:
        import msvcrt
        handle = open(locked_file, "r+b")
        msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        items = cleanup.scan(ids=["test_temp"])
        assert len(items) == 0, items
    finally:
        if handle is not None:
            try:
                import msvcrt
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            except OSError:
                pass
            handle.close()
        cleanup._get_targets = original_get_targets
        shutil.rmtree(sandbox, ignore_errors=True)


def test_protected_uwp_packages_are_skipped() -> None:
    assert cleanup._is_protected_uwp_package("Microsoft.ScreenSketch_8wekyb3d8bbwe")
    assert cleanup._is_protected_uwp_package("Microsoft.Windows.StartMenuExperienceHost_8wekyb3d8bbwe")
    assert cleanup._is_protected_uwp_package("Microsoft.Windows.ShellExperienceHost_8wekyb3d8bbwe")
    assert not cleanup._is_protected_uwp_package("Contoso.TestApp_123")



if __name__ == "__main__":
    test_scan_and_clean_round_trip()
    test_locked_files_are_excluded_from_scan()
    test_protected_uwp_packages_are_skipped()
    print("cleanup discrepancy test passed")
