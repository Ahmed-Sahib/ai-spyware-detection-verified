"""Local Windows process telemetry server and collector."""
import argparse
from collections import deque
from contextlib import closing
import hmac
import json
import logging
import os
from pathlib import Path
import re
import secrets
import sqlite3
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlencode, urlsplit, urlunsplit
from urllib.request import ProxyHandler, Request, build_opener

from binary_model import MODEL_PATH as BINARY_MODEL_PATH, load_model as load_binary_model, score_binary
from download_scan import DownloadScanner
from gmail_scan import GmailScanner, TOKEN_PATH
from url_model import MODEL_PATH as URL_MODEL_PATH, score_url
from windows_processes import collect, process_image

MAX_ATTACHMENT_BYTES = 25 * 1024 * 1024
MAX_EDGE_FILE_BYTES = 1024 * 1024
PAGE_SIGNALS = {"password_over_http", "password_to_other_host"}


def edge_alerted(visit):
    return (visit["verdict"] == "flagged" or bool(visit["page_signals"])
            or visit["file_verdict"] in ("detected", "blocked"))


def scan_edge_file(kind, content, lock):
    if not lock.acquire(timeout=5):
        return "busy"
    try:
        with tempfile.TemporaryDirectory(prefix="monitor-edge-") as directory:
            path = Path(directory) / f"page.{kind}"
            path.write_bytes(content)
            return scan_attachment(path)
    except OSError as error:
        if getattr(error, "winerror", None) in (225, 226):
            return "blocked"
        return "inconclusive"
    except (subprocess.SubprocessError, KeyError):
        return "inconclusive"
    finally:
        lock.release()


def check_web_reputation(url, api_key):
    if not api_key:
        return "disabled", []
    query = urlencode({
        "uri": url, "threatTypes": ("MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"),
    }, doseq=True)
    request = Request("https://webrisk.googleapis.com/v1/uris:search?" + query,
                      headers={"X-Goog-Api-Key": api_key})
    try:
        with LOCAL_HTTP.open(request, timeout=5) as response:
            result = json.load(response)
        if result == {}:
            return "no_match", []
        types = result["threat"]["threatTypes"]
        if isinstance(types, list) and types and all(isinstance(item, str) for item in types):
            return "flagged", types
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return "unavailable", []


def scan_attachment(path):
    platform = Path(os.environ["ProgramData"]) / "Microsoft" / "Windows Defender" / "Platform"
    versions = sorted(platform.glob("[0-9]*/MpCmdRun.exe"), reverse=True)
    fallback = Path(os.environ["ProgramFiles"]) / "Windows Defender" / "MpCmdRun.exe"
    executable = next((candidate for candidate in versions if candidate.is_file()), fallback)
    if not executable.is_file():
        return "unavailable"
    scan = subprocess.run(
        [str(executable), "-Scan", "-ScanType", "3", "-File", str(path), "-DisableRemediation"],
        capture_output=True, timeout=120, creationflags=subprocess.CREATE_NO_WINDOW,
    )
    output = scan.stdout.lower()
    if scan.returncode in (0, 2) and re.search(rb"(?m)^\s*threat\s*:\s*\S", output):
        return "detected"
    if scan.returncode == 0 and b"found no threats." in output and path.is_file():
        return "no_threats"
    return "inconclusive"


def scan_download(path, lock, stop):
    while not stop.is_set():
        if lock.acquire(timeout=0.25):
            try:
                return scan_attachment(path)
            except (OSError, subprocess.SubprocessError, KeyError):
                logging.exception("Could not scan download")
                return "inconclusive"
            finally:
                lock.release()
    return "inconclusive"


def score_file(server, body):
    if server.binary_model is not None:
        result = score_binary(body, server.binary_model)
        if result is not None:
            return result
    result = server.pdf_scorer(body) if server.pdf_scorer else None
    if result is None:
        return None
    return {"format": "PDF", **result}


def scan_completed_download(server, path, stop):
    model_result = None
    try:
        with path.open("rb") as stream:
            body = stream.read(MAX_ATTACHMENT_BYTES + 1)
        if len(body) <= MAX_ATTACHMENT_BYTES:
            model_result = score_file(server, body)
    except (OSError, ImportError, ValueError):
        logging.warning("Local file model could not score a download")
    verdict = scan_download(path, server.attachment_scan_lock, stop)
    return {"verdict": verdict, "file_model": model_result}

ROOT = Path(__file__).resolve().parent
INTERVAL = 5
STALE_AFTER = 3 * INTERVAL
MAX_SNAPSHOTS = 24
MAX_PROCESSES = 4096
MAX_BODY = 1024 * 1024
MAX_HISTORY_BYTES = 6 * MAX_BODY
LOCAL_HTTP = build_opener(ProxyHandler({}))
ASSETS = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/dashboard.js": ("dashboard.js", "text/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
}


class SnapshotStore:
    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        self.current = None
        with closing(self.connect()) as db, db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS snapshots "
                "(id INTEGER PRIMARY KEY, received REAL NOT NULL, payload TEXT NOT NULL)"
            )

    def connect(self):
        db = sqlite3.connect(self.path)
        try:
            db.execute("PRAGMA journal_mode=TRUNCATE")
            db.execute("PRAGMA max_page_count=2560")  # 10 MiB with 4 KiB SQLite pages
            return db
        except sqlite3.Error:
            db.close()
            raise

    def save(self, payload):
        with self.lock:
            received = time.time()
            persisted = True
            try:
                self.write_snapshot(received, payload)
            except sqlite3.Error as error:
                if getattr(error, "sqlite_errorcode", None) != sqlite3.SQLITE_FULL:
                    raise
                persisted = False
                if self.current is None or self.current[2]:
                    logging.warning("SQLite storage is full. Live telemetry is kept in memory.")
            if persisted and self.current is not None and not self.current[2]:
                logging.info("SQLite telemetry writes recovered.")
            self.current = (received, payload, persisted)
        return persisted

    def write_snapshot(self, received, payload):
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            # Leave room for page overhead and large incoming samples.
            db.execute(
                "DELETE FROM snapshots WHERE id IN ("
                "SELECT id FROM (SELECT id, "
                "ROW_NUMBER() OVER (ORDER BY id DESC) AS position, "
                "SUM(length(CAST(payload AS BLOB))) OVER (ORDER BY id DESC) AS bytes "
                "FROM snapshots) WHERE position >= ? OR bytes > ?)",
                (MAX_SNAPSHOTS, MAX_HISTORY_BYTES - len(payload.encode("utf-8"))),
            )
            db.execute(
                "INSERT INTO snapshots (received, payload) VALUES (?, ?)",
                (received, payload),
            )

    def latest(self):
        with self.lock:
            row = self.current
            if row is None:
                with closing(self.connect()) as db:
                    saved = db.execute(
                        "SELECT received, payload FROM snapshots ORDER BY id DESC LIMIT 1"
                    ).fetchone()
                if saved is None:
                    return {"status": "waiting", "last_seen": None, "processes": [], "persisted": True}
                row = (*saved, True)
        received, payload, persisted = row
        status = "stale" if time.time() - received >= STALE_AFTER else "live"
        return {"status": status, "last_seen": received,
                "processes": json.loads(payload), "persisted": persisted}


def valid_process(item):
    if not isinstance(item, dict):
        return False
    pid, name = item.get("pid"), item.get("name")
    started, cpu, memory = (
        item.get("started"), item.get("cpu_seconds"), item.get("memory_bytes")
    )
    return (
        item.keys() == {"pid", "name", "started", "cpu_seconds", "memory_bytes"}
        and type(pid) is int and 0 <= pid <= 2**32 - 1
        and isinstance(name, str) and 0 < len(name) <= 260
        and (started is None or isinstance(started, str) and 1 <= len(started) <= 20
             and started.isascii() and started.isdigit())
        and (cpu is None or type(cpu) in (int, float) and 0 <= cpu <= 1e12)
        and (memory is None or type(memory) is int and 0 <= memory <= 2**63 - 1)
    )


class Handler(BaseHTTPRequestHandler):
    def send_content(self, status, mime, content):
        try:
            self.send_response(status)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
            self.end_headers()
            self.wfile.write(content)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            self.close_connection = True

    def send_json(self, status, data):
        self.send_content(status, "application/json", json.dumps(data).encode("utf-8"))

    def valid_host(self):
        host = self.headers.get("Host")
        port = self.server.server_port
        if host in (f"127.0.0.1:{port}", f"localhost:{port}"):
            return True
        self.send_json(403, {"error": "Use the local dashboard address."})
        return False

    def do_GET(self):
        if not self.valid_host():
            return
        if self.path == "/api/status":
            try:
                data = self.server.store.latest()
            except sqlite3.Error:
                logging.exception("Could not read telemetry")
                self.send_json(503, {"error": "Telemetry storage is unavailable."})
                return
            self.send_json(200, data)
        elif self.path == "/api/ai":
            self.send_json(200, self.server.scorer.status() if self.server.scorer else None)
        elif self.path == "/api/downloads":
            watcher = self.server.download_watcher
            self.send_json(200, watcher.status() if watcher else None)
        elif self.path == "/api/gmail":
            watcher = self.server.gmail_watcher
            self.send_json(200, watcher.status() if watcher else None)
        elif self.path == "/api/edge-visits":
            with self.server.edge_lock:
                cutoff = time.time() - 300
                visits = [visit for visit in self.server.edge_visits if visit["at"] >= cutoff]
                alerts = self.server.edge_alerts
            self.send_json(200, {"visits": visits, "alerts": alerts,
                                 "model_enabled": self.server.url_model is not None,
                                 "enabled": bool(self.server.web_risk_key)})
        elif self.path.startswith("/api/alert-image/"):
            self.alert_image()
        elif self.path in ASSETS:
            name, mime = ASSETS[self.path]
            self.send_content(200, mime, (ROOT / "web" / name).read_bytes())
        else:
            self.send_json(404, {"error": "Page not found."})

    def do_POST(self):
        if not self.valid_host():
            return
        if self.path == "/api/edge-visits":
            self.record_edge_visit()
            return
        if self.path == "/api/attachment-scan":
            self.handle_attachment_scan()
            return
        if self.path != "/api/telemetry":
            self.send_json(404, {"error": "Endpoint not found."})
            return
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= MAX_BODY:
                self.send_json(413, {"error": "Invalid telemetry body size."})
                return
            self.connection.settimeout(5)
            body = self.rfile.read(size)
            expected = f"Bearer {self.server.token}".encode()
            supplied = self.headers.get("Authorization", "").encode("latin-1")
            if not hmac.compare_digest(supplied, expected):
                self.send_json(401, {"error": "Agent authorization required."})
                return
            processes = json.loads(body)
            if (not isinstance(processes, list) or len(processes) > MAX_PROCESSES
                    or not all(valid_process(item) for item in processes)):
                raise ValueError("Invalid process records")
            payload = json.dumps(processes, ensure_ascii=False, separators=(",", ":"))
        except (ValueError, TimeoutError, RecursionError):
            self.send_json(400, {"error": "Invalid telemetry payload."})
            return
        try:
            persisted = self.server.store.save(payload)
        except sqlite3.Error:
            logging.exception("Could not save telemetry")
            self.send_json(503, {"error": "Telemetry storage is unavailable."})
            return
        self.send_json(201 if persisted else 202, {"accepted": len(processes), "persisted": persisted})

    def record_edge_visit(self):
        origin = self.headers.get("Origin", "")
        if (not re.fullmatch(r"chrome-extension://[a-p]{32}", origin)
                or self.headers.get("X-Monitor-Edge") != "1"):
            self.send_json(403, {"error": "Only the browser extension can report visits."})
            return
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= MAX_EDGE_FILE_BYTES * 6 + 8192:
                raise ValueError
            self.connection.settimeout(3)
            data = json.loads(self.rfile.read(size))
            url = data.get("url") if isinstance(data, dict) else None
            if not isinstance(url, str) or any(ord(char) < 33 for char in url):
                raise ValueError
            parts = urlsplit(url)
            if (parts.scheme not in ("http", "https") or not parts.hostname
                    or parts.username is not None
                    or parts.hostname in ("localhost", "127.0.0.1", "::1")):
                raise ValueError
            clean_url = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
            document_id = data.get("document_id")
            page_signals = data.get("page_signals", [])
            page_file = data.get("page_file")
            content = None
            kind = None
            if page_file is not None:
                if not isinstance(page_file, dict) or page_file.get("kind") not in ("html", "txt"):
                    raise ValueError
                kind = page_file["kind"]
                raw_content = page_file["content"]
                if raw_content is not None:
                    if not isinstance(raw_content, str):
                        raise ValueError
                    content = raw_content.encode("utf-8")
                    if len(content) > MAX_EDGE_FILE_BYTES:
                        raise ValueError
            if (document_id is not None and
                    (not isinstance(document_id, str) or not re.fullmatch(r"[a-zA-Z0-9-]{1,64}", document_id))):
                raise ValueError
            if (not isinstance(page_signals, list) or len(page_signals) > len(PAGE_SIGNALS)
                    or any(not isinstance(signal, str) or signal not in PAGE_SIGNALS
                           for signal in page_signals)):
                raise ValueError
        except (ValueError, OSError, KeyError, RecursionError):
            self.send_json(400, {"error": "Invalid browser visit."})
            return
        model_score = None
        if self.server.url_model is not None:
            try:
                model_score = score_url(clean_url, self.server.url_model)
            except ValueError:
                self.send_json(400, {"error": "Invalid browser visit."})
                return
        visit = {"url": clean_url, "at": time.time(), "verdict": "checking", "types": [],
                 "model_score": model_score,
                 "document_id": document_id, "page_signals": sorted(set(page_signals)),
                 "file_verdict": None}
        with self.server.edge_lock:
            existing = next((entry for entry in reversed(self.server.edge_visits)
                             if document_id and entry["document_id"] == document_id
                             and entry["url"] == clean_url), None)
            if existing is None:
                self.server.edge_visits.append(visit)
                self.server.edge_alerts += int(bool(page_signals))
            else:
                visit = existing
                was_flagged = edge_alerted(existing)
                existing["page_signals"] = sorted(set(existing["page_signals"]).union(page_signals))
                self.server.edge_alerts += int(bool(page_signals) and not was_flagged)
            scan_file = kind is not None and visit["file_verdict"] is None
            if scan_file:
                visit["file_verdict"] = "checking" if content is not None else "too_large"
        self.send_json(201, {"accepted": True})
        if scan_file and content is not None:
            file_verdict = scan_edge_file(kind, content, self.server.attachment_scan_lock)
            with self.server.edge_lock:
                was_flagged = edge_alerted(visit)
                visit["file_verdict"] = file_verdict
                self.server.edge_alerts += int(edge_alerted(visit) and not was_flagged)
        if existing is not None:
            return
        if not self.server.edge_scan_slots.acquire(blocking=False):
            verdict, types = "unavailable", []
        else:
            try:
                verdict, types = check_web_reputation(clean_url, self.server.web_risk_key)
            finally:
                self.server.edge_scan_slots.release()
        with self.server.edge_lock:
            was_flagged = edge_alerted(visit)
            visit.update(verdict=verdict, types=types)
            self.server.edge_alerts += int(edge_alerted(visit) and not was_flagged)

    def handle_attachment_scan(self):
        if (self.headers.get("Origin") != f"http://{self.headers.get('Host')}"
                or self.headers.get("X-Attachment-Scan") != "1"):
            self.send_json(403, {"error": "Select the attachment from the local dashboard."})
            return
        try:
            size = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            size = 0
        if not 0 < size <= MAX_ATTACHMENT_BYTES:
            self.send_json(413, {"error": "Choose a nonempty file up to 25 MiB."})
            return
        if not self.server.attachment_scan_lock.acquire(blocking=False):
            self.send_json(409, {"error": "A scan is already running. Try again when it finishes."})
            return
        try:
            self.connection.settimeout(10)
            body = self.rfile.read(size)
            if len(body) != size:
                self.send_json(400, {"error": "The attachment was not received in full."})
                return
            suffix = self.headers.get("X-File-Extension", "")
            if not re.fullmatch(r"\.[a-zA-Z0-9]{1,12}", suffix):
                suffix = ""
            try:
                file_result = score_file(self.server, body)
            except (ImportError, ValueError):
                logging.warning("Local file model could not score an attachment")
                file_result = None
            try:
                with tempfile.TemporaryDirectory(prefix="monitor-scan-") as directory:
                    path = Path(directory) / ("attachment" + suffix)
                    path.write_bytes(body)
                    verdict = scan_attachment(path)
            except (OSError, subprocess.SubprocessError, KeyError):
                logging.exception("Microsoft Defender attachment scan failed")
                verdict = "inconclusive"
        except OSError:
            self.send_json(400, {"error": "The attachment could not be read."})
            return
        finally:
            self.server.attachment_scan_lock.release()
        self.send_json(200, {"verdict": verdict, "file_model": file_result,
                             "pdf_model": file_result if file_result and file_result["format"] == "PDF" else None})

    def alert_image(self):
        parts = self.path.split("/")
        if len(parts) != 4 or not all(value.isascii() and value.isdigit() for value in parts[2:]):
            self.send_json(400, {"error": "Invalid process identity."})
            return
        pid_text, started = parts[2:]
        if len(pid_text) > 10 or len(started) > 20 or int(pid_text) > 2**32 - 1:
            self.send_json(400, {"error": "Invalid process identity."})
            return
        pid = int(pid_text)
        state = self.server.scorer.status() if self.server.scorer else None
        if not state or not any(a["pid"] == pid and a["started"] == started for a in state["list"]):
            self.send_json(404, {"error": "This alert is no longer in the live scan."})
            return
        path = process_image(pid, started)
        if path is None:
            self.send_json(409, {"error": "Windows could not verify this running process or read its executable."})
            return
        self.send_json(200, {"path": path})

    def log_message(self, format, *args):
        if self.path not in ("/api/telemetry", "/api/status", "/api/ai", "/api/downloads", "/api/gmail"):
            super().log_message(format, *args)


def submit_snapshot(base_url, token):
    data = json.dumps(collect(), ensure_ascii=False).encode("utf-8")
    request = Request(
        f"{base_url}/api/telemetry", data=data,
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
    )
    with LOCAL_HTTP.open(request, timeout=5) as response:
        return json.load(response)


def agent_loop(base_url, token, stop):
    while not stop.is_set():
        started = time.monotonic()
        try:
            submit_snapshot(base_url, token)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            logging.warning("Process collection or delivery failed: %s", error)
        stop.wait(max(0, INTERVAL - (time.monotonic() - started)))


def make_server(port, database):
    database.parent.mkdir(parents=True, exist_ok=True)
    store = SnapshotStore(database)
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.store = store
    server.scorer = None
    server.download_watcher = None
    server.gmail_watcher = None
    server.attachment_scan_lock = threading.Lock()
    server.edge_lock = threading.Lock()
    server.edge_visits = deque(maxlen=100)
    server.edge_alerts = 0
    server.edge_scan_slots = threading.BoundedSemaphore(4)
    server.web_risk_key = os.environ.get("MONITOR_WEB_RISK_KEY", "").strip()
    server.url_model = None
    try:
        server.url_model = json.loads(URL_MODEL_PATH.read_text(encoding="utf-8"))
    except FileNotFoundError:
        pass
    except (OSError, ValueError):
        logging.exception("Could not load the URL classifier")
    server.pdf_scorer = None
    server.binary_model = None
    if BINARY_MODEL_PATH.is_file():
        try:
            server.binary_model = load_binary_model()
        except (ImportError, KeyError, OSError, TypeError, ValueError):
            logging.exception("Could not load the executable file model")
    if (ROOT / "data" / "pdf-model.json").is_file():
        try:
            from pdf_model import load_model, score_pdf
            model = load_model()
            server.pdf_scorer = lambda body: score_pdf(body, model)
        except (ImportError, OSError, TypeError, ValueError):
            logging.exception("Could not load the PDF attachment model")
    server.token = secrets.token_urlsafe(32)
    return server


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--database", type=Path, default=ROOT / "data" / "telemetry.sqlite3")
    parser.add_argument("--model", type=Path, help="Locally generated model.joblib file.")
    parser.add_argument("--ai-interval", type=float, default=2)
    parser.add_argument("--ai-samples", type=int, default=4)
    parser.add_argument("--downloads", type=Path, default=Path.home() / "Downloads",
                        help="Folder to watch for completed downloads.")
    options = parser.parse_args()
    if os.name != "nt":
        parser.error("The collector requires Windows.")
    if not 1 <= options.ai_interval <= 10 or not 2 <= options.ai_samples <= 12:
        parser.error("AI sampling requires a 1–10 second interval and 2–12 samples.")
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    stop = threading.Event()
    with make_server(options.port, options.database) as server:
        ai_thread = None
        if options.model:
            try:
                from live_model import LiveScorer
                server.scorer = LiveScorer(options.model, options.ai_interval, options.ai_samples)
            except (ImportError, OSError, ValueError) as error:
                parser.error(f"Unable to start the AI model: {error}")
            ai_thread = threading.Thread(target=server.scorer.run, args=(stop,), daemon=True)
            ai_thread.start()
        server.download_watcher = DownloadScanner(
            options.downloads.absolute(),
            lambda path: scan_completed_download(server, path, stop),
        )
        threading.Thread(target=server.download_watcher.run, args=(stop,), daemon=True).start()
        if TOKEN_PATH.is_file():
            def scan_gmail_attachment(name, data):
                suffix = Path(name).suffix
                if not re.fullmatch(r"\.[a-zA-Z0-9]{1,12}", suffix):
                    suffix = ""
                with tempfile.TemporaryDirectory(prefix="monitor-gmail-") as directory:
                    path = Path(directory) / ("attachment" + suffix)
                    path.write_bytes(data)
                    return scan_download(path, server.attachment_scan_lock, stop)

            server.gmail_watcher = GmailScanner(scan_gmail_attachment, MAX_ATTACHMENT_BYTES)
            threading.Thread(target=server.gmail_watcher.run, args=(stop,), daemon=True).start()
        address = f"http://127.0.0.1:{server.server_port}"
        agent = threading.Thread(
            target=agent_loop, args=(address, server.token, stop), daemon=True
        )
        agent.start()
        print(f"Open the Windows process dashboard at {address}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            stop.set()
            agent.join(timeout=26)
            if ai_thread:
                ai_thread.join(timeout=33)


if __name__ == "__main__":
    main()

