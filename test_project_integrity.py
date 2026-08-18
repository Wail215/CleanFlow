import os
import subprocess
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent


class RuntimeContractTests(unittest.TestCase):
    def test_desktop_api_exposes_environment_health(self) -> None:
        from app import Api

        result = Api().get_environment_health()

        self.assertIsInstance(result, dict)
        self.assertIn("ok", result)
        self.assertIn("issues", result)


class ToolingContractTests(unittest.TestCase):
    def test_security_check_runs_with_gbk_console_encoding(self) -> None:
        env = os.environ.copy()
        env["PYTHONIOENCODING"] = "gbk"
        completed = subprocess.run(
            [sys.executable, "check_security.py"],
            cwd=ROOT,
            env=env,
            capture_output=True,
            timeout=30,
        )

        output = (completed.stdout + completed.stderr).decode("gbk", errors="replace")
        self.assertNotIn("UnicodeEncodeError", output)
        self.assertIn(completed.returncode, (0, 1), output)


if __name__ == "__main__":
    unittest.main()
