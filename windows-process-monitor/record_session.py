"""Collect labeled Windows process windows from ordinary and controlled activity."""
import argparse
from collections import Counter, defaultdict
import csv
import mmap
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
from uuid import uuid4

from windows_processes import collect

FEATURES = (
    "cpu_seconds_per_second", "memory_mib", "memory_change_mib",
    "active_tcp_mean", "active_tcp_peak", "active_tcp_increase",
)
EXTENDED_FEATURES = FEATURES + ("active_tcp_decrease", "active_tcp_range")
MIB = 1024 ** 2
NETSTAT = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "netstat.exe"
WORKLOADS = {
    "benign-burst": ((16, 32, .44, 0, False),),
    "simulation-a": ((4, 3, .15, 0, False), (14, 20, .15, 0, True)),
    "simulation-b": ((9, 7, .28, 0, False), (21, 25, .28, 0, True)),
    "simulation-c": ((8, 22, .21, 0, False), (18, 15, .21, 0, True)),
    "simulation-pulse": ((14, 32, .4, 0, False), (15, 8, .08, 2.3, True)),
    "simulation-wave": ((18, 24, .5, 0, False), (21, 12, .18, 3.5, True)),
    "simulation-short": ((19, 28, .32, 0, False), (12, 16, .06, 1.8, True)),
    "simulation-staggered": ((16, 36, .26, 0, False), (19, 10, .25, 2.7, True)),
}


def snapshot():
    processes = collect()
    output = subprocess.check_output(
        [str(NETSTAT), "-ano"], timeout=12, text=True,
        errors="replace", creationflags=subprocess.CREATE_NO_WINDOW,
    )
    active = Counter()
    for line in output.splitlines():
        fields = line.split()
        if len(fields) == 5 and fields[0].upper() == "TCP" and fields[3] == "ESTABLISHED":
            active[int(fields[4])] += 1
    return time.monotonic(), {
        (proc["pid"], proc["started"]): (proc["cpu_seconds"], proc["memory_bytes"], active[proc["pid"]])
        for proc in processes if proc["started"] is not None
    }


def feature_rows(samples):
    histories = defaultdict(list)
    for observed_at, processes in samples:
        for identity, values in processes.items():
            histories[identity].append((observed_at, *values))
    for identity, rows in histories.items():
        if len(rows) < 2:
            continue
        first, last = rows[0], rows[-1]
        duration = last[0] - first[0]
        if duration <= 0 or first[1] is None or last[1] is None:
            continue
        memory = [row[2] for row in rows if row[2] is not None]
        if len(memory) < 2:
            continue
        counts = [row[3] for row in rows]
        yield identity, {
            "cpu_seconds_per_second": max(0, last[1] - first[1]) / duration,
            "memory_mib": memory[-1] / MIB,
            "memory_change_mib": (memory[-1] - memory[0]) / MIB,
            "active_tcp_mean": sum(counts) / len(counts),
            "active_tcp_peak": max(counts),
            "active_tcp_increase": sum(max(0, b - a) for a, b in zip(counts, counts[1:])),
            "active_tcp_decrease": sum(max(0, a - b) for a, b in zip(counts, counts[1:])),
            "active_tcp_range": max(counts) - min(counts),
        }


def worker(port, connections, step, lifetime, memory_mib, cooldown=0, *, burst_offsets=None):
    """Generate bounded memory activity and local TCP connections."""
    chunk = bytearray(memory_mib * MIB)
    for offset in range(0, len(chunk), 4096):
        chunk[offset] = 1
    deadline = time.monotonic() + lifetime
    offsets = burst_offsets if burst_offsets is not None else ((0, 0, 0) if cooldown else (0,))
    for offset in offsets:
        opened = []
        scratch = None
        try:
            if burst_offsets is not None:
                # Reproduce the memory change seen at the start of the recorded test.
                # The mapping is private, in RAM, and released before the next burst.
                scratch = mmap.mmap(-1, 2 * memory_mib * MIB)
                for position in range(0, len(scratch), 4096):
                    scratch[position] = 1
            for _ in range(connections):
                opened.append(socket.create_connection(("127.0.0.1", port), timeout=2))
                time.sleep(step)
            if not cooldown:
                time.sleep(max(0, deadline - time.monotonic()))
            else:
                time.sleep(1.6)
        finally:
            for connection in opened:
                connection.close()
            if scratch is not None:
                scratch.close()
        if cooldown:
            time.sleep(cooldown + offset)


def record(output, profile, windows, interval, samples_per_window, extended=False):
    features_to_write = EXTENDED_FEATURES if extended else FEATURES
    fields = ("session", "profile", "window", "pid", "started", "label",
              "window_end_seconds", "window_seconds", "scenario_seconds", *features_to_write)
    session = uuid4().hex
    output.mkdir(parents=True, exist_ok=True)
    path = output / f"{session}.csv"
    temporary = path.with_suffix(".partial")
    listener = socket.socket()
    children = []
    positive_pid = None
    scenario_started = None
    positive_rows = 0
    total = 0
    try:
        if profile != "ordinary":
            listener.bind(("127.0.0.1", 0))
            # A bounded maximum of 81 connections is opened across both workers.
            listener.listen(128)
            port = listener.getsockname()[1]
            lifetime = windows * interval * samples_per_window + 30
            # Same worker code handles the benign and simulated labels.
            for count, memory, step, cooldown, is_positive in WORKLOADS[profile]:
                child = subprocess.Popen(
                    [sys.executable, str(Path(__file__).resolve()), "--worker",
                     str(port), str(count), str(step), str(lifetime), str(memory), str(cooldown)],
                    creationflags=subprocess.CREATE_NO_WINDOW,
                )
                children.append(child)
                if is_positive:
                    positive_pid = child.pid
                    scenario_started = time.monotonic()

        print(f"Recording {profile} session {session[:8]}", flush=True)
        session_started = time.monotonic()
        with temporary.open("x", newline="", encoding="utf-8") as stream:
            writer = csv.DictWriter(stream, fieldnames=fields)
            writer.writeheader()
            positive_identity = None
            for window in range(windows):
                window_started = time.monotonic()
                samples = []
                for _ in range(samples_per_window):
                    started = time.monotonic()
                    current = snapshot()
                    samples.append(current)
                    if positive_pid is not None and positive_identity is None:
                        positive_identity = next(
                            (identity for identity in current[1] if identity[0] == positive_pid), None
                        )
                    time.sleep(max(0, interval - (time.monotonic() - started)))
                finished = time.monotonic()
                for (pid, created), features in feature_rows(samples):
                    label = int((pid, created) == positive_identity)
                    writer.writerow(dict(session=session, profile=profile, window=window, pid=pid,
                                         started=created, label=label,
                                         window_end_seconds=finished - session_started,
                                         window_seconds=finished - window_started,
                                         scenario_seconds=finished - scenario_started if label else "",
                                         **{key: features[key] for key in features_to_write}))
                    total += 1
                    positive_rows += label
        if not total or (positive_pid is not None and positive_rows == 0):
            raise RuntimeError("Recording failed to observe enough activity. The partial CSV was kept for diagnosis.")
        temporary.replace(path)
        print(f"Saved {total} feature rows ({positive_rows} simulated positives) to {path}", flush=True)
        return path
    finally:
        listener.close()
        for child in children:
            if child.poll() is None:
                child.terminate()
            child.wait(timeout=5)


def main():
    if len(sys.argv) in (7, 8) and sys.argv[1] == "--worker":
        worker(int(sys.argv[2]), int(sys.argv[3]), float(sys.argv[4]), float(sys.argv[5]),
               int(sys.argv[6]), float(sys.argv[7]) if len(sys.argv) == 8 else 0)
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", choices=("ordinary", *WORKLOADS))
    parser.add_argument("--output", type=Path, default=Path(__file__).parent / "data" / "sessions")
    parser.add_argument("--windows", type=int, default=4)
    parser.add_argument("--interval", type=float, default=2)
    parser.add_argument("--samples", type=int, default=4)
    parser.add_argument("--extended", action="store_true")
    args = parser.parse_args()
    if not 1 <= args.windows <= 90 or not 1 <= args.interval <= 10 or not 2 <= args.samples <= 12:
        parser.error("Use 1–90 windows, a 1–10 second interval, and 2–12 samples per window.")
    record(args.output, args.profile, args.windows, args.interval, args.samples, args.extended)


if __name__ == "__main__":
    main()

