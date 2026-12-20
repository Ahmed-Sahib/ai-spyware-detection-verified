AI SPYWARE DETECTION - FINAL CODE AND PICTURES PACKAGE

The final project report is supplied separately. REPORT.docx, REPORT.md,
REPORT-NOTES.txt, report PDFs, and report-format diagnostics are excluded.

Included: all project source, Windows launchers, unit/regression tests, dashboard
and Edge extension assets, both training notebooks, trained models, original
Win64-training.zip export, evaluation JSON, and PNG/SVG metrics pictures.
The active Win64 LightGBM model is already imported in data/binary-model.json.

Use the project and monitor READMEs for setup. From windows-process-monitor:
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-ai.txt
.\.venv\Scripts\python.exe .\import_colab.py ..\training-results\Win64-training.zip
.\start-calibrated.cmd

Expected import output:
Win64: installed lightgbm_pe_v3 at threshold 0.635192
Dashboard: http://127.0.0.1:8766
If the py launcher cannot find Python, use your installed Python 3.12 executable
with -m venv .venv. Dependencies require internet access and Git.

Verified on this Windows 11 PC with 64-bit Python 3.12.2:
13 final checks passed, including 10 unit/regression tests. The actual calibrated
CMD launcher returned a live HTTP 200 dashboard and process scoring.
Exact results and commands are included under verification/.
The generated harmless PDF was flagged by the PDF logistic model despite
Defender reporting no_threats. This observed false positive is documented.

Models remain separate: Win64 PE LightGBM, PDF logistic regression, URL logistic
regression, and process Isolation Forest. The Win64 exported benchmark has
98.32% test accuracy but only 31.58% evasive challenge recall.
These are supplied benchmark results, not a newly rerun training evaluation.
Gmail authentication, live Web Risk responses, and actual Edge extension
installation were not exercised. JavaScript API/DOM fixtures were checked.

Excluded runtime content: .venv, caches, Git metadata, live telemetry databases,
and raw runtime logs. Install dependencies separately using requirements-ai.txt;
environment-freeze.txt records the installed versions from the working PC.
Training datasets, raw process recordings, and Colab checkpoints were not present
in the supplied files and are not bundled.

PACKAGE-MANIFEST.json lists a byte size and SHA-256 for every included file
except itself. SHA-256/CRC integrity and the report exclusions were checked.
