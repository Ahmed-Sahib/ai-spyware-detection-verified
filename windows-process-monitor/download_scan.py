"""Scan new files in the download folder after their writes settle."""
import threading


class DownloadScanner:
    def __init__(self, folder, scan):
        self.folder = folder
        self.scan = scan
        self.lock = threading.Lock()
        self.result = None
        self.alerts = 0
        self.error = None

    def status(self):
        with self.lock:
            return {"folder": str(self.folder), "latest": self.result,
                    "alerts": self.alerts, "error": self.error}

    def files(self):
        files = {}
        for path in self.folder.iterdir():
            if path.suffix.lower() in {".crdownload", ".part", ".partial", ".tmp", ".download"}:
                continue
            try:
                if path.is_symlink() or not path.is_file():
                    continue
                stat = path.stat()
                files[path] = (stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns)
            except OSError:
                continue
        return files

    def run(self, stop):
        handled = None
        previous = {}
        while not stop.is_set():
            try:
                current = self.files()
            except OSError:
                with self.lock:
                    self.error = "The download folder is unavailable."
            else:
                with self.lock:
                    self.error = None
                if handled is None:
                    handled = current.copy()
                handled = {path: stamp for path, stamp in handled.items() if path in current}
                for path, stamp in current.items():
                    if stop.is_set():
                        return
                    if previous.get(path) != stamp or handled.get(path) == stamp:
                        continue
                    try:
                        result = self.scan(path)
                    except OSError:
                        with self.lock:
                            self.error = "A completed download could not be scanned. It will be retried."
                        continue
                    handled[path] = stamp
                    with self.lock:
                        self.result = {"name": path.name, **result}
                        self.alerts += int(result["verdict"] == "detected" or
                                           bool((result.get("file_model") or {}).get("flagged")))
                previous = current
            stop.wait(2)
