# Windows verification

Run from `windows-process-monitor` using the documented Python 3.12 environment:

```powershell
.\.venv\Scripts\python.exe -B -m unittest discover -v
.\.venv\Scripts\python.exe -B ..\verification\verify_windows.py
```

`verify_windows.py` starts a separate local monitor with its own loopback port,
database, and download folder. It scans a locally generated PDF and the installed
Python executable with the real application and Microsoft Defender. It leaves
Gmail and Google Web Risk disconnected in that verification process. It saves
results to `windows-runtime.json`; raw temporary telemetry stays outside the
project under `.verification-work`.

The saved Windows run completed 13 checks with no failures, including all 10 unit
and regression tests. Exact commands, output, timestamps, model scores, Defender
verdicts, and the server log are in `windows-runtime.json`. Additional model and
isolated JavaScript checks are recorded in `model-checks.json` and
`integration-review.txt`.

The generated PDF was flagged by the PDF logistic classifier while Defender
returned `no_threats`; this is a fixture false positive, not evidence of benign
file accuracy. The Win64 executable scored below its LightGBM threshold, and
Defender returned `no_threats`. These checks verify operation on this PC. They do
not rerun the supplied training benchmarks or measure malware detection accuracy.
Gmail authentication, live Web Risk responses, and actual Edge extension
installation were not tested.

The source includes fixes and regression coverage for calibrated launcher
argument forwarding, retrying transient download scan errors, and handling
clients that disconnect during HTTP response writes.
