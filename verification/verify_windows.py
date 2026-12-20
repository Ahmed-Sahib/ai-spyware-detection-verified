"""Run real Windows integration checks with harmless local fixtures.

Uses a separate monitor process, loopback port, database, and download folder.
Does not connect Gmail or Google Web Risk, or execute uploaded fixture files.
Run with the project's .venv Python from any working directory.
"""
import argparse
from datetime import datetime, timezone
import http.client
import json
import math
import os
from pathlib import Path
import platform
import socket
import subprocess
import sys
import time
import traceback


PROJECT = Path(__file__).resolve().parents[1]
MONITOR = PROJECT / "windows-process-monitor"


def pdf_fixture():
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 200] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    stream = b"BT /F1 12 Tf 30 100 Td (Local Windows verification fixture) Tj ET\n"
    objects.append(b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"endstream")
    data = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for number, obj in enumerate(objects, 1):
        offsets.append(len(data))
        data.extend(f"{number} 0 obj\n".encode() + obj + b"\nendobj\n")
    xref = len(data)
    data.extend(f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode())
    for offset in offsets[1:]:
        data.extend(f"{offset:010d} 00000 n \n".encode())
    data.extend(f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode())
    return bytes(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=PROJECT / "verification" / "windows-runtime.json")
    args = parser.parse_args()
    if os.name != "nt":
        parser.error("These integration checks require Windows.")
    started = datetime.now(timezone.utc)
    work = PROJECT.parent / ".verification-work" / ("windows-runtime-" + started.strftime("%Y%m%d-%H%M%S"))
    work.mkdir(parents=True, exist_ok=False)
    downloads = work / "downloads"
    downloads.mkdir()
    report = {
        "started_utc": started.isoformat(),
        "platform": platform.platform(),
        "python": sys.version,
        "python_executable": sys.executable,
        "work_directory": str(work),
        "checks": [],
        "limitations": [
            "Harmless fixture checks do not measure malware detection accuracy.",
            "Supplied training/test/challenge benchmarks were not rerun.",
            "Gmail OAuth and live Google Web Risk were not exercised.",
            "Edge HTTP protocol checks do not establish that the extension is installed in a browser.",
        ],
    }

    def record(name, action):
        when = datetime.now(timezone.utc).isoformat()
        try:
            details = action()
            result = {"name": name, "status": "passed", "at_utc": when, "details": details}
        except Exception as error:
            result = {"name": name, "status": "failed", "at_utc": when,
                      "error": str(error), "traceback": traceback.format_exc()}
        report["checks"].append(result)
        print(json.dumps(result), flush=True)
        return result

    def dependencies():
        run = subprocess.run([sys.executable, "-m", "pip", "check"], capture_output=True, text=True)
        assert run.returncode == 0, run.stdout + run.stderr
        return {"command": [sys.executable, "-m", "pip", "check"], "exit_code": run.returncode,
                "stdout": run.stdout.strip(), "stderr": run.stderr.strip()}

    def unit_tests():
        command = [sys.executable, "-B", "-m", "unittest", "discover", "-v"]
        run = subprocess.run(command, cwd=MONITOR, capture_output=True, text=True)
        assert run.returncode == 0, run.stdout + run.stderr
        return {"command": command, "exit_code": run.returncode,
                "stdout": run.stdout, "stderr": run.stderr}

    record("unit-and-regression-tests", unit_tests)
    record("installed-dependency-consistency", dependencies)
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    base = f"http://127.0.0.1:{port}"
    command = [sys.executable, "-u", "-B", str(MONITOR / "monitor.py"), "--port", str(port),
               "--model", str(MONITOR / "data/calibration/20261118-200506-27712e/model.joblib"),
               "--database", str(work / "telemetry.sqlite3"), "--downloads", str(downloads),
               "--ai-interval", "1", "--ai-samples", "3"]
    report["monitor_command"] = command
    environment = os.environ.copy()
    environment.pop("MONITOR_WEB_RISK_KEY", None)
    (work / "local-app-data").mkdir()
    environment["LOCALAPPDATA"] = str(work / "local-app-data")
    environment["PYTHONUNBUFFERED"] = "1"

    def request(method, path, body=None, headers=None, timeout=130):
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
        try:
            connection.request(method, path, body=body, headers=headers or {})
            response = connection.getresponse()
            data = response.read()
            if "application/json" in response.getheader("Content-Type", ""):
                data = json.loads(data)
            return response.status, data
        finally:
            connection.close()

    def wait_for(action, predicate, seconds=35):
        deadline = time.monotonic() + seconds
        last = None
        while time.monotonic() < deadline:
            try:
                last = action()
                if predicate(last):
                    return last
            except (OSError, http.client.HTTPException):
                pass
            time.sleep(0.4)
        raise AssertionError(f"Timed out waiting for expected state; last response: {last!r}")

    with (work / "monitor-stdout.txt").open("w", encoding="utf-8") as stdout, (work / "monitor-stderr.txt").open("w", encoding="utf-8") as stderr:
        process = subprocess.Popen(command, cwd=MONITOR, env=environment, stdout=stdout, stderr=stderr,
                                   creationflags=subprocess.CREATE_NO_WINDOW)
        report["monitor_process_id"] = process.pid
        try:
            def startup():
                status, page = wait_for(lambda: request("GET", "/", timeout=3), lambda value: value[0] == 200)
                assert b"Windows Process Monitor" in page
                return {"http_status": status, "base_url": base, "process_id": process.pid}
            ready = record("fresh-monitor-startup", startup)
            if ready["status"] != "passed":
                raise RuntimeError("Fresh monitor failed to start; subsequent checks were not run.")

            def assets():
                for path, marker in (("/dashboard.js", b"fetch("), ("/style.css", b"body")):
                    status, content = request("GET", path)
                    assert status == 200 and marker in content, (path, status)
                return {"paths": ["/", "/dashboard.js", "/style.css"], "http_status": 200}
            record("dashboard-static-assets", assets)

            def telemetry():
                _, data = wait_for(lambda: request("GET", "/api/status"),
                                   lambda value: value[0] == 200 and value[1]["status"] == "live" and bool(value[1]["processes"]))
                assert data["persisted"] is True
                return {"status": data["status"], "process_count": len(data["processes"]), "persisted": data["persisted"]}
            record("real-windows-process-telemetry", telemetry)

            def behavior():
                _, data = wait_for(lambda: request("GET", "/api/ai"),
                                   lambda value: value[0] == 200 and value[1] and value[1]["scored"] > 0)
                assert data["model"] == "isolation_forest" and data["error"] is None
                return {"model": data["model"], "scored_windows": data["scored"], "error": data["error"]}
            record("real-process-isolation-forest-scoring", behavior)

            def authorization():
                status, data = request("POST", "/api/telemetry", b"[]", {"Content-Type": "application/json"})
                assert status == 401, (status, data)
                status2, data2 = request("POST", "/api/attachment-scan", b"test")
                assert status2 == 403, (status2, data2)
                status3, data3 = request("POST", "/api/edge-visits", b"{}")
                assert status3 == 403, (status3, data3)
                return {"telemetry_without_token": status, "attachment_without_origin": status2,
                        "edge_without_extension_headers": status3}
            record("http-input-authorization", authorization)

            edge_headers = {"Origin": "chrome-extension://" + "a" * 32,
                            "X-Monitor-Edge": "1", "Content-Type": "application/json"}
            def edge_protocol():
                visit = {"url": "https://example.com/review?private=fixture#fragment", "document_id": "verification-edge-1"}
                status, response = request("POST", "/api/edge-visits", json.dumps(visit).encode(), edge_headers)
                assert status == 201 and response["accepted"] is True
                _, state = wait_for(lambda: request("GET", "/api/edge-visits"),
                                    lambda value: any(v["verdict"] == "disabled" for v in value[1]["visits"]))
                first = state["visits"][0]
                assert first["url"] == "https://example.com/review"
                assert isinstance(first["model_score"], (int, float)) and math.isfinite(first["model_score"])
                assert state["enabled"] is False and state["model_enabled"] is True
                visit["page_signals"] = ["password_to_other_host"]
                status, _ = request("POST", "/api/edge-visits", json.dumps(visit).encode(), edge_headers)
                assert status == 201
                _, after = request("GET", "/api/edge-visits")
                assert len(after["visits"]) == 1 and after["alerts"] == 1
                return {"http_status": status, "url": first["url"], "logistic_score": first["model_score"],
                        "deduplicated_visits": len(after["visits"]), "synthetic_page_signal_alerts": after["alerts"],
                        "web_risk": "disabled for isolated verification"}
            record("url-model-and-extension-http-protocol", edge_protocol)

            def malformed_edge():
                cases = [b"{", json.dumps({"url": "https://example.com/", "page_file": {"kind": "txt"}}).encode(),
                         json.dumps({"url": "https://example.com:bad/"}).encode(),
                         json.dumps({"url": "https://example.com/", "page_signals": ["unknown"]}).encode()]
                for body in cases:
                    status, data = request("POST", "/api/edge-visits", body, edge_headers)
                    assert status == 400, (status, data)
                return {"invalid_request_cases": len(cases), "http_status": 400}
            record("malformed-edge-requests-return-json-errors", malformed_edge)

            def attachment(body, extension, expected_format):
                headers = {"Origin": base, "X-Attachment-Scan": "1", "X-File-Extension": extension,
                           "Content-Type": "application/octet-stream"}
                status, result = request("POST", "/api/attachment-scan", body, headers)
                assert status == 200, (status, result)
                model = result["file_model"]
                assert model and model["format"] == expected_format, result
                assert math.isfinite(model["score"]) and 0 <= model["score"] <= 1
                assert type(model["flagged"]) is bool
                assert result["verdict"] == "no_threats", result
                return {"http_status": status, "fixture": "locally generated PDF" if expected_format == "PDF" else "project Python executable",
                        "bytes": len(body), "model": model, "defender_verdict": result["verdict"],
                        "note": "Confirms scan plumbing, not model accuracy or a malware detection benchmark."}
            pdf = pdf_fixture()
            record("pdf-attachment-http-and-actual-defender", lambda: attachment(pdf, ".pdf", "PDF"))
            record("win64-pe-attachment-http-and-actual-defender", lambda: attachment(Path(sys.executable).read_bytes(), ".exe", "Win64"))

            def automatic_download():
                wait_for(lambda: request("GET", "/api/downloads"), lambda value: value[0] == 200 and value[1]["error"] is None)
                time.sleep(2.2)
                (downloads / "verification.pdf").write_bytes(pdf)
                _, state = wait_for(lambda: request("GET", "/api/downloads"),
                                    lambda value: value[0] == 200 and value[1]["latest"] is not None,
                                    seconds=140)
                assert state["error"] is None and state["latest"]["name"] == "verification.pdf"
                assert state["latest"]["file_model"]["format"] == "PDF"
                return {"latest": state["latest"], "alerts": state["alerts"], "error": state["error"]}
            record("automatic-completed-download-scanning", automatic_download)
        except Exception as error:
            report["runner_error"] = {"error": str(error), "traceback": traceback.format_exc()}
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=15)
            report["verification_process_stopped"] = process.poll() is not None
    report["monitor_stdout"] = (work / "monitor-stdout.txt").read_text(encoding="utf-8", errors="replace")
    report["monitor_stderr"] = (work / "monitor-stderr.txt").read_text(encoding="utf-8", errors="replace")
    def unhandled_exceptions():
        assert "Traceback (most recent call last)" not in report["monitor_stderr"], report["monitor_stderr"]
        assert "Exception occurred during processing of request" not in report["monitor_stderr"], report["monitor_stderr"]
        return {"unhandled_tracebacks": 0, "scope": "this isolated verification run"}
    record("monitor-log-unhandled-exceptions", unhandled_exceptions)
    report["finished_utc"] = datetime.now(timezone.utc).isoformat()
    report["passed"] = sum(check["status"] == "passed" for check in report["checks"])
    report["failed"] = sum(check["status"] == "failed" for check in report["checks"])
    report["success"] = not report["failed"] and "runner_error" not in report
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"result_file": str(args.output), "passed": report["passed"], "failed": report["failed"], "success": report["success"]}), flush=True)
    return 0 if report["success"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
