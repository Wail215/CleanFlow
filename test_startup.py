from __future__ import annotations

import json

import pytest

from core import startup


class FakeRegistry:
    def __init__(self, monkeypatch: pytest.MonkeyPatch, values: dict[tuple[int, str], dict[str, tuple[str, int]]]):
        self.values = values
        monkeypatch.setattr(startup.winreg, "OpenKey", self.open_key)
        monkeypatch.setattr(startup.winreg, "CreateKeyEx", self.create_key)
        monkeypatch.setattr(startup.winreg, "EnumValue", self.enum_value)
        monkeypatch.setattr(startup.winreg, "QueryValueEx", self.query_value)
        monkeypatch.setattr(startup.winreg, "SetValueEx", self.set_value)
        monkeypatch.setattr(startup.winreg, "DeleteValue", self.delete_value)
        monkeypatch.setattr(startup.winreg, "CloseKey", lambda _key: None)

    def open_key(self, hive, path, *_args, **_kwargs):
        key = (int(hive), path)
        if key not in self.values:
            raise FileNotFoundError(path)
        return key

    def create_key(self, hive, path, *_args, **_kwargs):
        key = (int(hive), path)
        self.values.setdefault(key, {})
        return key

    def enum_value(self, key, index):
        entries = list(self.values[key].items())
        if index >= len(entries):
            raise OSError
        name, (value, value_type) = entries[index]
        return name, value, value_type

    def query_value(self, key, name):
        return self.values[key][name]

    def set_value(self, key, name, _reserved, value_type, value):
        self.values[key][name] = (value, value_type)

    def delete_value(self, key, name):
        del self.values[key][name]


@pytest.fixture
def run_path() -> str:
    return r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"


def test_scan_returns_json_safe_hive_name(monkeypatch: pytest.MonkeyPatch, run_path: str):
    FakeRegistry(
        monkeypatch,
        {(int(startup.winreg.HKEY_CURRENT_USER), run_path): {"DingTalk": (r"C:\Apps\DingTalk.exe /autorun", 1)}},
    )
    monkeypatch.setattr(startup.os.path, "isdir", lambda _path: False)

    items = startup.scan_startup_items()

    assert items[0]["hive"] == "HKCU"
    assert items[0]["name"] == "DingTalk"
    json.dumps(items)


def test_disable_moves_run_value_to_non_executing_subkey(monkeypatch: pytest.MonkeyPatch, run_path: str):
    registry = FakeRegistry(
        monkeypatch,
        {(int(startup.winreg.HKEY_CURRENT_USER), run_path): {"DingTalk": (r"C:\Apps\DingTalk.exe /autorun", 1)}},
    )
    item = {
        "name": "DingTalk",
        "type": "registry",
        "hive": "HKCU",
        "location": run_path,
        "enabled": True,
    }

    result = startup.disable_startup_item(item)

    assert result == {"ok": True}
    assert "DingTalk" not in registry.values[(int(startup.winreg.HKEY_CURRENT_USER), run_path)]
    assert registry.values[(int(startup.winreg.HKEY_CURRENT_USER), run_path + r"\CleanFlowDisabled")]["DingTalk"] == (
        r"C:\Apps\DingTalk.exe /autorun",
        1,
    )


def test_scan_keeps_disabled_run_value_available_for_restore(monkeypatch: pytest.MonkeyPatch, run_path: str):
    FakeRegistry(
        monkeypatch,
        {
            (int(startup.winreg.HKEY_CURRENT_USER), run_path): {},
            (int(startup.winreg.HKEY_CURRENT_USER), run_path + r"\CleanFlowDisabled"): {
                "DingTalk": (r"C:\Apps\DingTalk.exe /autorun", 1)
            },
        },
    )
    monkeypatch.setattr(startup.os.path, "isdir", lambda _path: False)

    items = startup.scan_startup_items()

    assert items == [
        {
            "name": "DingTalk",
            "command": r"C:\Apps\DingTalk.exe /autorun",
            "type": "registry",
            "scope": "user",
            "location": run_path,
            "hive": "HKCU",
            "enabled": False,
        }
    ]
