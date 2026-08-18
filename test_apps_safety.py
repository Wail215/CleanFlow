from __future__ import annotations

from pathlib import Path

import pytest

from core import apps, force_remove


def test_uninstaller_in_shared_parent_is_not_claimed_as_app_directory(tmp_path: Path):
    shared = tmp_path / "Answer"
    shared.mkdir()
    uninstaller = shared / "Uninstall.exe"
    uninstaller.write_bytes(b"stub")

    resolved = apps._infer_install_path("QQ", "", str(uninstaller), "")

    assert resolved == ""


def test_msi_launcher_does_not_fuzzy_claim_full_python_install(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(apps, "_fuzzy_find_install_dir", lambda _name, _hint="": r"D:\python310")

    resolved = apps._infer_install_path(
        "Python Launcher",
        "",
        r"MsiExec.exe /X{00000000-0000-0000-0000-000000000000}",
        "",
    )

    assert resolved == ""


def test_fuzzy_path_with_exact_app_directory_name_is_accepted(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    steam = tmp_path / "Steam"
    steam.mkdir()
    monkeypatch.setattr(apps, "_fuzzy_find_install_dir", lambda _name, _hint="": str(steam))

    resolved = apps._infer_install_path("Steam", "", r"C:\missing\uninstall.exe", "")

    assert resolved == str(steam).lower()


def test_steam_launcher_measurement_excludes_managed_game_library(tmp_path: Path):
    steam = tmp_path / "Steam"
    steam.mkdir()
    (steam / "steam.exe").write_bytes(b"launcher")
    game = steam / "steamapps" / "common" / "Example Game"
    game.mkdir(parents=True)
    (game / "game.bin").write_bytes(b"x" * 2_000_000)

    measured = apps._measure_install_dir_fast(str(steam), "Steam")

    assert 0 < measured < 1_000_000


def test_force_remove_blocks_mismatched_shared_parent(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    shared = tmp_path / "Answer"
    shared.mkdir()
    unrelated = shared / "unrelated-user-file.txt"
    unrelated.write_text("keep", encoding="utf-8")

    monkeypatch.setattr(force_remove, "_get_bloatware_profile", lambda _name: None)
    monkeypatch.setattr(force_remove, "_kill_app_processes", lambda *_args: 0)
    monkeypatch.setattr(force_remove, "_find_services", lambda *_args: [])
    monkeypatch.setattr(force_remove, "_find_scheduled_tasks", lambda *_args: [])
    monkeypatch.setattr(force_remove, "_find_uninstall_registry_entries", lambda *_args: [])
    monkeypatch.setattr(force_remove, "_find_residue_dirs", lambda *_args: [])
    monkeypatch.setattr(force_remove, "_find_shortcuts", lambda *_args: [])
    monkeypatch.setattr(force_remove, "_find_startup_entries", lambda *_args: [])
    events: list[dict] = []

    result = force_remove.force_remove("QQ", str(shared), events.append)

    assert unrelated.exists()
    assert result.get("blocked") is True
    assert any(event.get("phase") == "blocked" for event in events)


def test_force_remove_blocks_launcher_directory_with_managed_library(tmp_path: Path):
    steam = tmp_path / "Steam"
    (steam / "steamapps" / "common").mkdir(parents=True)

    reason = force_remove.force_remove_block_reason("Steam", str(steam))

    assert reason == "managed_library_present"
