import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent


class OpenSourceHygieneTests(unittest.TestCase):
    def test_application_cache_target_uses_brand_neutral_public_copy(self) -> None:
        from core.cleanup import _get_targets

        targets = _get_targets()
        selected = [targets["electron_app_cache"], targets["chinese_app_cache"]]
        public_copy = " ".join(
            str(target.get(field, ""))
            for target in selected
            for field in ("name_zh", "name_en", "name_ja", "warn_zh", "warn_en")
        ).lower()
        forbidden = ("国产", "chinese", "微信", "wechat", "qq", "钉钉", "dingtalk", "wps", "飞书", "lark")

        self.assertTrue(all(target["paths"] for target in selected))
        self.assertFalse(any(term in public_copy for term in forbidden), public_copy)

    def test_internal_and_legacy_files_are_absent(self) -> None:
        forbidden = [
            ".env.example",
            "CLEANUP_BUG_FIX.md",
            "FIXES_SUMMARY.md",
            "IMPROVEMENTS.md",
            "RELEASE_CHECKLIST.md",
            "diagnose_cleanup.py",
            "fix_cleanup_bug.py",
            "validate_release_contract.py",
            "core/cleanup.py.backup.20260328_114051",
            "core/license.py",
            "core/paywall.py",
            "frontend/src/components/LicenseGate.tsx",
            "core/cleanup_feedback.py",
            "kill_bloatware.ps1",
            "docs/superpowers",
        ]

        present = [path for path in forbidden if (ROOT / path).exists()]
        self.assertEqual([], present)

    def test_runtime_and_ui_have_no_release_channel_or_license_flow(self) -> None:
        files = [
            ROOT / "app.py",
            ROOT / "config.example.py",
            ROOT / "frontend/src/pages/SettingsPage.tsx",
            ROOT / "frontend/src/i18n/types.ts",
            ROOT / "frontend/src/i18n/zh.ts",
            ROOT / "frontend/src/i18n/en.ts",
            ROOT / "frontend/src/i18n/ja.ts",
        ]
        forbidden_terms = (
            "microsoft store",
            "release channel",
            "发布渠道",
            "配信チャネル",
            "activate_license",
            "check_license",
            "get_feature_map",
            "license_secret",
        )

        matches = []
        for path in files:
            content = path.read_text(encoding="utf-8").lower()
            matches.extend(f"{path.relative_to(ROOT)}: {term}" for term in forbidden_terms if term in content)
        self.assertEqual([], matches)

    def test_license_is_plain_mit_without_proprietary_exclusions(self) -> None:
        license_text = (ROOT / "LICENSE").read_text(encoding="utf-8")
        self.assertIn("MIT License", license_text)
        self.assertNotIn("PROPRIETARY MODULES", license_text)
        self.assertNotIn("not open source", license_text.lower())


if __name__ == "__main__":
    unittest.main()
