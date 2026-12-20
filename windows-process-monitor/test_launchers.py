"""Check launcher arguments without starting a monitoring service."""
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest


@unittest.skipUnless(sys.platform == "win32", "CMD launchers require Windows")
class LauncherTests(unittest.TestCase):
    def test_calibrated_launcher_forwards_user_arguments(self):
        source = Path(__file__).parent / "start-calibrated.cmd"
        with TemporaryDirectory(prefix="monitor-launcher-") as temporary:
            folder = Path(temporary)
            launcher = folder / source.name
            shutil.copyfile(source, launcher)
            (folder / "start-ai.cmd").write_text(
                "@echo off\necho FORWARDED_ARGS=%*\n", encoding="utf-8"
            )
            result = subprocess.run(
                ["cmd.exe", "/d", "/c", str(launcher), "--help", "--port", "18766"],
                capture_output=True, text=True, timeout=10, check=True,
            )
            self.assertIn("--port 8766", result.stdout)
            self.assertIn("--help --port 18766", result.stdout)


if __name__ == "__main__":
    unittest.main()
