"""Record, train, and evaluate a model on the local Windows desktop."""
import argparse
import csv
from datetime import datetime
from pathlib import Path
import shutil
import subprocess
import sys
from uuid import uuid4

from record_session import record

ROOT = Path(__file__).resolve().parent
INTERVAL = 1
SAMPLES = 3
MIB = 1024 ** 2
SESSION_PLAN = (
    ("ordinary", 15), ("first_simulation", 5), ("benign-burst", 5),
    ("ordinary", 15), ("second_simulation", 5),
)
SPLITS = {
    "train": ("simulation-a", "simulation-b"),
    "validation": ("simulation-a", "simulation-b"),
    "test": ("simulation-c", "simulation-c"),
}
EXTENDED_SPLITS = {
    "train": ("simulation-a", "simulation-pulse", "simulation-wave", "simulation-pulse"),
    "validation": ("simulation-b", "simulation-wave", "simulation-pulse", "simulation-wave"),
    "test": ("simulation-short", "simulation-staggered", "simulation-short", "simulation-staggered"),
}


def session_plans(extended):
    if extended:
        return {
            split: [
                ("ordinary", 70), (a, 9), ("benign-burst", 9), (b, 9),
                ("ordinary", 70), (c, 9), ("ordinary", 70), (d, 9),
            ]
            for split, (a, b, c, d) in EXTENDED_SPLITS.items()
        }
    return {
        split: [(dict(first_simulation=a, second_simulation=b).get(entry, entry), windows)
                for entry, windows in SESSION_PLAN]
        for split, (a, b) in SPLITS.items()
    }


def verify_tcp(path):
    with path.open(newline="", encoding="utf-8") as stream:
        positives = [float(row["active_tcp_peak"]) for row in csv.DictReader(stream)
                     if row["label"] == "1"]
    if not positives or max(positives) <= 0:
        raise RuntimeError(
            "Windows reported no TCP connections for the controlled process. "
            "Run calibration from your regular Windows desktop session. "
            "The pilot model and its results were preserved."
        )


def require_space(path, needed):
    free = shutil.disk_usage(path).free
    if free < needed:
        raise RuntimeError(f"{path.drive or path} has {free / MIB:.1f} MiB free. "
                           f"This run needs about {needed / MIB:.1f} MiB available. "
                           "Use --output with a folder on another drive.")


def completed_sessions(folder, plan):
    files = sorted(folder.glob("*.csv"), key=lambda path: (path.stat().st_mtime_ns, path.name))
    if len(files) > len(plan):
        raise ValueError(f"Unexpected recording count in {folder}")
    for path, (profile, windows) in zip(files, plan):
        with path.open(newline="", encoding="utf-8") as stream:
            rows = list(csv.DictReader(stream))
        if ({row["profile"] for row in rows} != {profile}
                or {int(row["window"]) for row in rows} != set(range(windows))):
            raise ValueError(f"Saved recording does not match the session plan: {path}")
    return files


def calibrate(run, launch, resume=False, extended=False):
    if resume:
        print("Checking saved calibration sessions...", flush=True)
        preflight = list((run / "preflight").glob("*.csv"))
        if len(preflight) != 1:
            raise ValueError("The selected run has no complete TCP preflight.")
        check = preflight[0]
    else:
        require_space(run.parent, 2 * MIB)
        run.mkdir(parents=True, exist_ok=False)
        print(f"Run folder: {run}", flush=True)
        print("Checking TCP visibility on this desktop...", flush=True)
        check = record(run / "preflight", "simulation-a", 2, INTERVAL, SAMPLES)
    verify_tcp(check)
    # Scale the measured two-window CSV to the complete plan with 50% headroom.
    bytes_per_window = check.stat().st_size / 2
    sessions = run / "sessions"
    pending = {}
    for partition, plan in session_plans(extended).items():
        output = sessions / partition
        saved = completed_sessions(output, plan) if resume else []
        for path, (profile, windows) in zip(saved, plan):
            if profile.startswith("simulation-"):
                verify_tcp(path)
            bytes_per_window = max(bytes_per_window, path.stat().st_size / windows)
        pending[partition] = plan[len(saved):]
        if saved:
            print(f"Keeping {len(saved)} completed {partition} sessions.", flush=True)
    total_windows = sum(windows for plan in pending.values() for _, windows in plan)
    reserve = (22 if launch else 2) * MIB
    require_space(run, int(bytes_per_window * total_windows * 1.5 + reserve))
    print("TCP visibility verified. Continue normal desktop use while recording runs.", flush=True)
    print("Use your usual browser tabs, editor, and other applications during ordinary sessions.", flush=True)
    for partition, plan in pending.items():
        print(f"\nRecording {partition} sessions...", flush=True)
        folder = sessions / partition
        for profile, windows in plan:
            require_space(run, int(bytes_per_window * windows * 1.5 + reserve))
            path = record(folder, profile, windows, INTERVAL, SAMPLES, extended=extended)
            bytes_per_window = max(bytes_per_window, path.stat().st_size / windows)
            if profile.startswith("simulation-"):
                verify_tcp(path)
    print("\nRecording complete. Loading scikit-learn for model training...", flush=True)
    from train_model import EXTENDED_ALERT_BUDGET, train

    print("Training both forests and evaluating on held-out desktop sessions...", flush=True)
    report = train(sessions, run, desktop=True, extended=extended)
    result = report["models"][report["selected_on_validation"]]["test_operations"]
    print(f"\nFull test report: {run / 'evaluation.json'}", flush=True)
    if not result["detected_scenarios"]:
        print("The selected model missed every held-out scenario. Its artifact is available for investigation.")
        return
    if extended and (
        2 * result["detected_scenarios"] < result["scenarios"]
        or result["false_alert_episodes_per_hour"] > EXTENDED_ALERT_BUDGET
    ):
        print("The candidate did not meet the held-out deployment targets. See the evaluation report.")
        return
    if launch:
        print("Opening calibrated-model server on port 8766. Press Ctrl+C to stop it.", flush=True)
        subprocess.run(
            [sys.executable, "-B", str(ROOT / "monitor.py"), "--port", "8766",
             "--database", str(run / "live.sqlite3"), "--model", str(run / "model.joblib"),
             "--ai-interval", str(INTERVAL), "--ai-samples", str(SAMPLES)],
            check=True,
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--launch", action="store_true")
    parser.add_argument("--report-only", action="store_true", help="Skip starting the live dashboard.")
    parser.add_argument("--resume", type=Path, help="Resume an existing calibration run folder.")
    parser.add_argument("--extended", action="store_true", help="Run the longer 24-session desktop study.")
    parser.add_argument("--preflight", action="store_true", help="Only verify Windows TCP visibility.")
    parser.add_argument("--output", type=Path, default=ROOT / "data" / "calibration",
                        help="Parent folder for per-run recordings and results.")
    args = parser.parse_args()
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    try:
        output = args.output.resolve()
        output.mkdir(parents=True, exist_ok=True)
        run = output / f"{stamp}-{uuid4().hex[:6]}"
        if args.resume:
            if args.preflight:
                parser.error("--resume cannot be combined with --preflight.")
            calibrate(args.resume.resolve(), args.launch and not args.report_only,
                      resume=True, extended=args.extended)
        elif args.preflight:
            verify_tcp(record(run / "preflight", "simulation-a", 2, INTERVAL, SAMPLES))
            print("TCP visibility verified.", flush=True)
        else:
            calibrate(run, args.launch and not args.report_only, extended=args.extended)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Calibration stopped: {error}\n")


if __name__ == "__main__":
    main()

