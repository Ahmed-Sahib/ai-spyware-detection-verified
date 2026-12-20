"""Verify that a transient file-scan error does not stop download monitoring."""
from pathlib import Path
import unittest

from download_scan import DownloadScanner


class ControlledStop:
    def __init__(self, watcher):
        self.watcher = watcher
        self.iterations = 0
        self.stopped = False
        self.observed = []

    def is_set(self):
        return self.stopped

    def wait(self, seconds):
        self.observed.append(self.watcher.status())
        self.iterations += 1
        self.stopped = self.iterations >= 5
        return self.stopped


class DownloadScannerTests(unittest.TestCase):
    def test_transient_scan_error_retries_and_other_files_continue(self):
        retry_file, other_file = Path("retry.pdf"), Path("other.pdf")
        calls = []

        def scan(path):
            calls.append(path)
            if path == retry_file and calls.count(retry_file) == 1:
                raise OSError("simulated transient scan failure")
            return {"verdict": "no_threats", "file_model": {"flagged": True}}

        watcher = DownloadScanner(Path("unused-fixture-folder"), scan)
        stop = ControlledStop(watcher)
        watcher.files = lambda: {} if stop.iterations == 0 else {
            retry_file: (10, 1, 1), other_file: (10, 1, 1),
        }
        watcher.run(stop)
        self.assertEqual(calls, [retry_file, other_file, retry_file])
        self.assertTrue(any(state["error"] and "retried" in state["error"] for state in stop.observed))
        self.assertIsNone(watcher.status()["error"])
        self.assertEqual(watcher.status()["latest"]["name"], retry_file.name)
        self.assertEqual(watcher.status()["alerts"], 2)


if __name__ == "__main__":
    unittest.main()
