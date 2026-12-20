# Windows Process Monitor

First milestone of the AI-Powered Spyware Detection and Protection System. The collector reads process metadata through Windows APIs, sends it to a local HTTP endpoint, and shows the latest snapshot in the browser. Requires Windows and Python 3.11 or newer. Basic process monitoring has no third-party dependencies.

## Set up on Windows

In PowerShell, open this folder and install the AI dependencies into a project environment:

~~~powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-ai.txt
.\.venv\Scripts\python.exe .\import_colab.py ..\training-results\Win64-training.zip
.\start-calibrated.cmd
~~~

Open [the dashboard](http://127.0.0.1:8766). The calibrated launcher enables the process model, local file scanning, and the dashboard endpoint used by the Edge extension. For process telemetry without the process AI model, run `.\.venv\Scripts\python.exe .\monitor.py` and open port 8765. Press Ctrl+C to stop.

The bundled import should print `Win64: installed lightgbm_pe_v3 at threshold 0.635192`. LightGBM scores executable files; the dashboard's Isolation Forest label describes the separate process detector. The Win64 export achieved 98.32% test accuracy but only 31.58% recall on the evasive challenge set. The calibrated launcher forwards monitor options; `.\start-calibrated.cmd --help` lists them.

## What the dashboard shows

The collector samples every five seconds and the dashboard refreshes every three seconds. CPU time is cumulative processor time in seconds. Working set is current resident memory. Fields Windows restricts appear as unavailable. The recorded process creation timestamp can help distinguish reused PIDs when available. The dashboard shows a stale heartbeat after 15 seconds without a successful write.

The server listens on IPv4 loopback and uses a per-run bearer token for collector writes. The database stores up to 24 snapshots and caps the SQLite database file at 10 MiB. SQLite may also use a transient rollback journal. Process telemetry stays on this PC. Keep the database private on shared computers.

The download watcher skips existing files at startup and scans new or modified files after their size and timestamps remain unchanged across polls. Incomplete-download suffixes are ignored. If a scan raises a temporary file-access error, the status reports it and the file is retried on the next poll while other downloads continue.

## Run the AI pilot on this PC

Run `.\start-ai.cmd` and open [port 8765](http://127.0.0.1:8765) to use the original pilot. The AI panel shows scored and flagged process windows. Its feature sensitivity hints show how the score changes when a feature is replaced with a normal training median.

To run a controlled workload while the pilot is open:

~~~powershell
.\.venv\Scripts\python.exe .\record_session.py simulation-b --windows 6 --samples 3 --interval 1
~~~

Compare the resulting model scores with ordinary activity. The model is evaluated against simulated workload labels rather than malware samples.

## Reproduce and expand the experiment

### Calibrate on your Windows desktop

For the second experiment, run `study-desktop.cmd` from the regular desktop session. Plan for about 40 minutes. Use your normal apps and vary the workload as the script announces the ordinary sessions. The script schedules 24 sessions, with about 31.5 minutes of ordinary activity across three splits. It adds controlled bursts that repeatedly open and close loopback connections and reserves two unseen patterns for the final test. To resume an interrupted study, run the same launcher with `--resume` and its run folder.

The second experiment trains both forests with TCP increase, decrease, and range features. It selects a threshold and model using validation scenario detection under a budget of 12 false alert episodes per benign hour. The candidate starts on port 8766 only if it catches at least half the held-out scenarios and meets the same alert budget in test. This initial budget is an experimental target, and the short exposure still limits how confidently false alerts can be estimated. The earlier calibration report remains the baseline.

Run `calibrate-desktop.cmd` directly from your ordinary Windows desktop. Keep the window open and use the PC normally for about 6–9 minutes. A short preflight checks that Windows can observe TCP connections made by the controlled worker. If the preflight fails, calibration stops before training.

The launcher estimates disk use from the size of the preflight recording and checks remaining space before each session. To store the results on another drive, pass `--output` to the launcher, for example `calibrate-desktop.cmd --output "D:\AI-calibration"` from Command Prompt.

To recover an interrupted run, pass `--resume` with the run folder under `data/calibration`. Complete recordings are reused, and partial recordings are kept for diagnosis. Add `--report-only` to train and write the report without starting another dashboard database.

Calibration collects 15 separate recordings. Each split has two ordinary recordings, one benign workload with sustained connections and elevated memory, and two controlled simulation runs. The held-out test split uses a different simulation profile. The desktop models exclude absolute working-set size and tune for zero alerts in the benign-only validation sessions. The report includes standard classification metrics, new false-alert episodes per hour on benign-only recordings, scenario detection counts, and the median time to the first flagged window among detected scenarios. Consecutive flags for the same process within a session count as one episode.

Each run writes its own recordings and results below `data/calibration`. The launcher serves the candidate at [port 8766](http://127.0.0.1:8766) if it detects at least one held-out controlled run. Review false alerts per hour before relying on the candidate. The original pilot on port 8765 is preserved.

On another Windows PC with Python 3.11 or newer, install the AI dependencies with `python -m pip install -r requirements-ai.txt` from the project folder. Load only locally generated, trusted model files. The pilot report and model are included. To retrain using your own Windows recording folders:

```powershell
.\.venv\Scripts\python.exe .\train_model.py .\data\calibration\RUN\sessions --output .\pilot-rebuild
```

For a larger experiment, record independent `ordinary`, `benign-burst`, and simulation sessions using `record_session.py`. Set `--output` to the appropriate `train`, `validation`, or `test` folder. Each split needs ordinary and simulated examples. Keep each session in one split, reserve scenario variations for the test set, and match live sampling to the training recordings. PIDs, timestamps, profiles, and session IDs remain metadata. The six model inputs are CPU, working set, working set change, and three statistics from snapshots of established TCP connections. Short-lived connections can fall between snapshots.

The trainer compares Random Forest and Isolation Forest to a fixed rule based on peak TCP concurrency. It tunes model thresholds using validation sessions with a target of at most 5% false-positive windows, selects a model using validation F1, and reports test results separately. The pilot is a pipeline check. A graduation evaluation needs substantially more independent ordinary and controlled sessions, representative benign workloads, and timestamped runs to measure detection delay and false alerts per hour.

The included pilot has nine short sandbox sessions and 90 process windows. The held-out set has 28 comparison windows and two simulated positives from one run. Random Forest flagged one of those two positives with zero false positives. Isolation Forest and the fixed concurrency rule flagged neither. All three TCP features stayed at zero in the sandbox, so the pilot primarily tested sensitivity to CPU and memory behavior. See `pilot/evaluation.json` for the full results.

## PDF attachment model

The attachment and downloads panels report a static PDF review score alongside the Microsoft Defender scan. The deployed logistic classifier uses byte frequencies and file size. On 12,000 held-out EMBER2024 PDFs, it recalled 91.0% of malicious files and flagged 7.1% of benign files at its validation-selected threshold of about 0.288. The model registers review alerts. Defender supplies the antivirus verdict.

Use [the Colab notebook](../colab_training.ipynb) to train and evaluate file models on EMBER2024. The active model, pinned dataset hashes, and evaluation are in `data/pdf-model.json`.

## Edge URL phishing model

The Edge extension sends the origin and path of top-level HTTP and HTTPS visits to the local monitor on port 8766. The URL model scores address structure locally for review. Browser alerts require a suspicious password-form signal or a threat-list match from the optional Google Web Risk lookup, which uses `MONITOR_WEB_RISK_KEY`. Query strings and fragments are stripped before URL checks.

To retrain the logistic regression model, download the [PhiUSIIL dataset ZIP](https://archive.ics.uci.edu/dataset/967/phiusil%2Bphishing%2Burl%2Bdataset) and run `python url_model.py path-to-dataset.zip` with NumPy installed. The trainer uses only URL strings and labels, groups by hostname with the leading `www.` removed, and stores the validation threshold and held-out results in `data/url-model.json`.


## Install Colab results

Open [the EMBER2024 PE retraining notebook](../colab_training_ember2024.ipynb) in Colab. It downloads the dataset inside Colab, trains LightGBM with EMBER v3 features, and reports results on the official future-period test set and evasive challenge set. The notebook mounts Drive and saves staged downloads, completed feature vectors, 25-iteration training checkpoints, evaluation JSON, and the final export there. If Colab disconnects, reconnect Drive and run all cells again to resume. The default run is Win64 and needs at least 30 GB free Colab runtime disk and 20 GB Drive free space during preparation; Win32 needs 60 GB runtime disk and 40 GB Drive. Copy the output ZIP to Windows and install it from the monitor folder:

~~~powershell
.\.venv\Scripts\python.exe .\import_colab.py "$env:USERPROFILE\Downloads\ember2024-pe-training.zip"
~~~

The installer checks that the model, feature definition, selected threshold, and evaluation agree, then updates only formats in the ZIP. Win32 and Win64 exports can be installed separately; the other format is preserved. Restart the monitor to load it. New models calculate EMBER v3 PE features from the scanned bytes, so install `requirements-ai.txt` on Windows. Challenge recall is reported separately and may be lower than ordinary test recall; benchmark metrics do not promise 90–95% real-world spyware detection. This retrains static PE file review only. Process behavior, PDFs, and URL phishing retain their separate detectors and evaluations.

## Connect Gmail and Edge

For Gmail, install the optional dependencies and authorize your Google desktop OAuth client:

~~~powershell
.\.venv\Scripts\python.exe -m pip install google-auth-oauthlib requests
.\connect-gmail.cmd "C:\path\to\client.json"
~~~

Restart the monitor, then check the Gmail status in the dashboard. Gmail uses Defender to scan incoming attachments. For Edge, load the project's extension folder through Edge's extension manager and run the calibrated monitor on port 8766. Check the Recent Edge pages panel after visiting an ordinary HTTPS page.

## Verify the installation

From this folder, run the regression tests and the separate Windows integration checks:

~~~powershell
.\.venv\Scripts\python.exe -B -m unittest discover -v
.\.venv\Scripts\python.exe -B ..\verification\verify_windows.py
~~~

The integration runner starts its own monitor on an available loopback port, uses separate local fixtures and storage, and stops that verification process when finished. It checks Windows telemetry, local model scores, HTTP scan paths, and Microsoft Defender with harmless files. It does not measure malware detection accuracy or connect Gmail or Google Web Risk.

Recorded results are in [`../verification/`](../verification/): `windows-runtime.json` contains integration outcomes, `model-checks.json` records model/dependency checks, and `integration-review.txt` contains launcher and JavaScript fixture evidence. Edge API/DOM fixtures and HTTP checks do not establish that the extension is installed in Edge. Authenticated Gmail polling and live Web Risk responses remain unverified when credentials are not configured.
