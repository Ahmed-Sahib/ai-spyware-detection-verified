const statusBadge = document.querySelector("#status");
const count = document.querySelector("#count");
const lastSeen = document.querySelector("#last-seen");
const filter = document.querySelector("#filter");
const message = document.querySelector("#message");
const storageWarning = document.querySelector("#storage-warning");
const rows = document.querySelector("#processes");
const states = {live: "Agent online", stale: "Agent stale", waiting: "Waiting for agent"};
let snapshot = null;
function renderRows() {
  const search = filter.value.trim().toLowerCase();
  const processes = snapshot?.processes ?? [];
  const matching = processes.filter(process =>
    process.name.toLowerCase().includes(search) || String(process.pid).includes(search)
  );
  const fragment = document.createDocumentFragment();
  for (const process of matching) {
    const {pid, cpu_seconds, memory_bytes} = process;
    const row = document.createElement("tr");
    const values = [
      process.name,
      pid,
      cpu_seconds === null ? "Unavailable" : cpu_seconds.toFixed(2) + " s",
      memory_bytes === null ? "Unavailable" : (memory_bytes / (1024 ** 2)).toFixed(1) + " MiB",
    ];
    for (const value of values) {
      const cell = row.insertCell();
      cell.textContent = value;
    }
    fragment.append(row);
  }
  rows.replaceChildren(fragment);
  message.textContent = !snapshot || snapshot.status === "waiting"
    ? "Waiting for the first observation."
    : matching.length ? "" : "No matching processes.";
}

async function refresh() {
  try {
    const response = await fetch("/api/status", {signal: AbortSignal.timeout(4500)});
    if (!response.ok) throw new Error("Telemetry unavailable");
    snapshot = await response.json();
    storageWarning.hidden = snapshot.persisted !== false;
    statusBadge.dataset.state = snapshot.status;
    statusBadge.textContent = states[snapshot.status];
    count.textContent = snapshot.last_seen === null ? "—" : snapshot.processes.length;
    lastSeen.textContent = snapshot.last_seen === null
      ? "—" : new Date(snapshot.last_seen * 1000).toLocaleTimeString();
    renderRows();
  } catch {
    statusBadge.dataset.state = "stale";
    statusBadge.textContent = "Dashboard disconnected";
  } finally {
    window.setTimeout(refresh, 3000);
  }
}

filter.addEventListener("input", renderRows);
refresh();

const aiStatus = document.querySelector("#ai-status");
const liveAlertCount = document.querySelector("#live-alert-count");
const alertBreakdown = document.querySelector("#alert-breakdown");
let processAlerts = null;
let downloadAlerts = null;
let gmailAlerts = null;
let webAlerts = null;

function renderAlertCount() {
  const total = (processAlerts ?? 0) + (downloadAlerts ?? 0) + (gmailAlerts ?? 0) + (webAlerts ?? 0);
  const processLabel = processAlerts === 12 ? "12+" : processAlerts ?? "—";
  liveAlertCount.textContent = [processAlerts, downloadAlerts, gmailAlerts, webAlerts].every(value => value === null)
    ? "—" : total + (processAlerts === 12 ? "+" : "");
  alertBreakdown.textContent =
    `${processLabel} process (latest scan) · ${downloadAlerts ?? "—"} download (this session)` +
    (gmailAlerts === null ? "" : ` · ${gmailAlerts} Gmail (this session)`) +
    (webAlerts === null ? "" : ` · ${webAlerts} web (this session)`);
}
const aiEvaluation = document.querySelector("#ai-evaluation");
const aiAlerts = document.querySelector("#ai-alerts");
const recentAlertLabel = document.querySelector("#recent-alert-label");
const recentAlerts = new Map();
const edgeStatus = document.querySelector("#edge-status");
const edgeVisitList = document.querySelector("#edge-visits");
let edgeVisits = [];

async function refreshEdgeVisits() {
  try {
    const response = await fetch("/api/edge-visits", {signal: AbortSignal.timeout(2500)});
    if (!response.ok) throw new Error("Edge activity unavailable");
    const state = await response.json();
    edgeVisits = state.visits;
    if (state.alerts > (webAlerts ?? 0)) {
      const flagged = [...edgeVisits].reverse().find(visit =>
        visit.verdict === "flagged" || visit.page_signals?.length ||
        ["detected", "blocked"].includes(visit.file_verdict));
      const title = {
        detected: "Defender detected a threat in page content",
        blocked: "Windows blocked the page scan copy",
      }[flagged?.file_verdict] ?? (flagged?.verdict === "flagged" ? "Unsafe URL detected" : "Suspicious password form");
      notifyAlert(title, flagged?.url ?? "Review Recent Edge pages.");
    }
    webAlerts = state.alerts;
    edgeStatus.textContent = [state.model_enabled ? "URL scores for review" : "URL scores unavailable",
      state.enabled ? "URL reputation on" : "URL reputation off", "Password-form checks",
      "Defender HTML and text scans"].join(" · ");
    edgeVisitList.replaceChildren(...edgeVisits.slice(-10).reverse().map(visit => {
      const item = document.createElement("li");
      const verdict = {
        checking: "Checking URL",
        flagged: `Unsafe URL · ${visit.types.join(", ")}`,
        no_match: "No threat-list match", unavailable: "URL check unavailable",
      }[visit.verdict];
      const modelResult = visit.model_score == null ? "" : ` · URL model score ${visit.model_score.toFixed(3)}`;
      const labels = {
        password_over_http: "Password form sends over HTTP",
        password_to_other_host: "Password form sends to another host",
      };
      const evidence = (visit.page_signals ?? []).map(signal => labels[signal]).join("; ");
      const fileResult = {
        checking: "Scanning page content with Defender",
        detected: "Defender detected a threat in page content",
        blocked: "Windows blocked the temporary scan copy",
        no_threats: "Defender found no threats in the scanned content",
        too_large: "Content exceeds the 1 MiB scan limit",
        busy: "Defender scanner busy",
        unavailable: "Defender unavailable",
        inconclusive: "Defender scan inconclusive",
      }[visit.file_verdict];
      item.textContent = `${new Date(visit.at * 1000).toLocaleTimeString()} · ${visit.url}` +
        (verdict ? ` · ${verdict}` : "") + modelResult + (evidence ? ` · ${evidence}` : "") +
        (fileResult ? ` · ${fileResult}` : "");
      item.classList.toggle("storage-warning", visit.verdict === "flagged" || Boolean(evidence) ||
        ["detected", "blocked"].includes(visit.file_verdict));
      return item;
    }));
  } catch {
    edgeVisits = [];
    webAlerts = null;
    edgeVisitList.replaceChildren();
    edgeStatus.textContent = "Edge activity is unavailable.";
  } finally {
    renderAlertCount();
    window.setTimeout(refreshEdgeVisits, 2000);
  }
}

refreshEdgeVisits();
const enableNotifications = document.querySelector("#enable-notifications");
const notificationStatus = document.querySelector("#notification-status");

function updateNotificationStatus() {
  const permission = globalThis.Notification?.permission;
  enableNotifications.hidden = permission !== "default";
  notificationStatus.textContent = {
    granted: "Desktop notifications enabled. Keep this dashboard open.",
    denied: "Desktop notifications are blocked in this browser’s site settings.",
    default: "",
  }[permission] ?? "Desktop notifications are unavailable in this browser.";
}

function notifyAlert(title, body) {
  if (globalThis.Notification?.permission !== "granted") return;
  try {
    new Notification(title, {body});
  } catch {
    notificationStatus.textContent = "The browser couldn’t show a desktop notification.";
  }
}

enableNotifications.addEventListener("click", async () => {
  try {
    await Notification.requestPermission();
    updateNotificationStatus();
  } catch {
    notificationStatus.textContent = "The browser couldn’t request notification permission.";
  }
});
updateNotificationStatus();
const alertRetentionMs = 5 * 60 * 1000;
const responseSelection = document.querySelector("#response-selection");
const responseExport = document.querySelector("#response-export");
const responsePanel = document.querySelector("#response-panel");
let reviewedAlert = null;
const aiFeatures = {
  cpu_seconds_per_second: "CPU seconds per second",
  memory_mib: "Working set (MiB)",
  memory_change_mib: "Working set change (MiB)",
  active_tcp_mean: "Mean open TCP connections",
  active_tcp_peak: "Peak open TCP connections",
  active_tcp_increase: "Increase in open TCP connections",
  active_tcp_decrease: "Decrease in open TCP connections",
  active_tcp_range: "Range of open TCP connections",
};

async function refreshAi() {
  try {
    const response = await fetch("/api/ai", {signal: AbortSignal.timeout(3500)});
    if (!response.ok) throw new Error("Model endpoint unavailable");
    const ai = await response.json();
    if (!ai) {
      aiStatus.textContent = "Load a trained model to score live Windows activity.";
      processAlerts = null;
      renderAlertCount();
      aiEvaluation.textContent = "";
      aiAlerts.replaceChildren();
      recentAlertLabel.hidden = true;
      return;
    }
    const model = ai.model === "random_forest" ? "Random Forest" : "Isolation Forest";
    processAlerts = ai.updated && !ai.error ? ai.list.length : null;
    renderAlertCount();
    aiStatus.textContent = ai.error || (ai.updated
      ? `${model} · ${ai.scored} process windows scored`
      : `${model} is collecting its first process window.`);
    const operations = ai.test_operations;
    if (ai.dataset === "desktop_calibration" && operations) {
      const minutes = (operations.benign_only_seconds / 60).toFixed(1);
      const rate = operations.false_alert_episodes_per_hour?.toFixed(1) ?? "unavailable";
      const delay = operations.median_first_detection_seconds?.toFixed(1);
      aiEvaluation.textContent = `Held-out desktop sessions · ${operations.detected_scenarios}/${operations.scenarios} scenarios detected · ${rate} false alert episodes per hour (${minutes} benign minutes observed)` +
        (delay ? ` · ${delay}s median detection delay.` : ".");
    } else {
      aiEvaluation.textContent = `Pilot only · ${ai.test_partition.positives} simulated positives · ${(100 * ai.test.recall).toFixed(1)}% recall · ${(100 * ai.test.false_positive_rate).toFixed(1)}% false-positive rate in sandbox tests. Desktop calibration required.`;
    }
    if (ai.updated && !ai.error) {
      for (const alert of ai.list) {
        const identity = `${alert.pid}:${alert.started}`;
        const previous = recentAlerts.get(identity);
        const firstObservedAt = previous?.firstObservedAt ?? ai.updated * 1000;
        if (!previous) {
          notifyAlert("Unusual process activity", `Isolation Forest flagged PID ${alert.pid}.`);
        }
        recentAlerts.set(identity, {
          alert, model, threshold: ai.threshold, observedAt: ai.updated * 1000, firstObservedAt,
        });
      }
    }
    const cutoff = Date.now() - alertRetentionMs;
    for (const [identity, entry] of recentAlerts) {
      if (entry.observedAt < cutoff) recentAlerts.delete(identity);
    }
    const recent = [...recentAlerts.values()].sort((a, b) => b.observedAt - a.observedAt).slice(0, 12);
    recentAlertLabel.hidden = recent.length === 0;
    aiAlerts.replaceChildren(...recent.map(({alert, model, threshold, observedAt, firstObservedAt}) => {
      const {pid, started, score, contributors} = alert;
      const item = document.createElement("li");
      const evidence = contributors.map(({feature, observed, typical, score_drop}) =>
        `${aiFeatures[feature]} ${observed.toFixed(2)} vs. training median ${typical.toFixed(2)} (score drop ${score_drop.toFixed(3)})`
      ).join("; ");
      item.textContent = `${new Date(observedAt).toLocaleTimeString()} · PID ${pid} · score ${score.toFixed(3)}` +
        (evidence ? ` · ${evidence}` : " · No single median replacement lowered the score.");
      const observed = snapshot?.processes.find(process =>
        process.pid === pid && process.started === started);
      if (/^msedge(?:\.exe)?$/i.test(observed?.name ?? "")) {
        const nearby = edgeVisits.filter(({at}) => {
          const age = firstObservedAt - at * 1000;
          return age >= 0 && age <= 30000;
        }).reverse();
        const pages = [...new Set(nearby.map(visit => visit.url))].slice(0, 3);
        if (pages.length) {
          const context = document.createElement("p");
          context.textContent = `Possible sources by timing · ${pages.join(" · ")}`;
          item.append(context);
        }
      }
      const review = document.createElement("button");
      review.type = "button";
      review.textContent = "Review alert";
      review.addEventListener("click", () => {
        reviewedAlert = {
          model, threshold, observed_at: new Date(observedAt).toISOString(),
          pid, process_name: observed?.name ?? null, windows_creation_filetime: started,
          score, contributors, classification: "unverified anomaly",
        };
        responseSelection.textContent = `${reviewedAlert.classification} · ${observed?.name ?? "Process name unavailable"} · PID ${pid} · score ${score.toFixed(4)} · ${new Date(observedAt).toLocaleString()}`;
        responseExport.disabled = false;
        responsePanel.open = true;
        responseExport.focus();
      });
      item.append(" ", review);
      return item;
    }));
  } catch {
    aiStatus.textContent = "AI status unavailable.";
    processAlerts = null;
    renderAlertCount();
    aiAlerts.replaceChildren();
    recentAlertLabel.hidden = true;
  } finally {
    window.setTimeout(refreshAi, 2400);
  }
}

responseExport.addEventListener("click", () => {
  if (!reviewedAlert) return;
  const data = new Blob([JSON.stringify(reviewedAlert, null, 2)], {type: "application/json"});
  const url = URL.createObjectURL(data);
  const link = document.createElement("a");
  link.href = url;
  link.download = `windows-ai-alert-${reviewedAlert.pid}.json`;
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
});
refreshAi();

const downloadResult = document.querySelector("#download-result");
const downloadFolder = document.querySelector("#download-folder");

function describeFileModel(model) {
  if (!model) return "No local model verdict for this file.";
  const result = model.flagged ? "Model warning" : "Model did not flag";
  return `${result} · ${model.format} · score ${model.score.toFixed(3)} · threshold ${model.threshold.toFixed(3)}`;
}

async function refreshDownloads() {
  try {
    const response = await fetch("/api/downloads", {signal: AbortSignal.timeout(3500)});
    if (!response.ok) throw new Error("Download scanner unavailable");
    const state = await response.json();
    if (state?.alerts > (downloadAlerts ?? 0)) {
      const title = state.latest?.file_model?.flagged ? "Downloaded file flagged by local model" : "Download threat alert";
      notifyAlert(title, state.latest?.name ?? "Check the dashboard for the download alert.");
    }
    downloadAlerts = state?.alerts ?? null;
    renderAlertCount();
    downloadFolder.textContent = state?.folder ?? "";
    const latest = state?.latest;
    const messages = {
      detected: "Threat detected in",
      no_threats: "Microsoft Defender found no threats in",
      inconclusive: "Microsoft Defender did not return a verdict for",
      unavailable: "Microsoft Defender was unavailable while scanning",
    };
    downloadResult.textContent = state?.error ?? (latest
      ? `${messages[latest.verdict]} ${latest.name}. ${describeFileModel(latest.file_model)}`
      : state ? "Waiting for a new download." : "Automatic download scanning is unavailable.");
    downloadResult.classList.toggle("storage-warning", !state?.error &&
      (latest?.verdict === "detected" || latest?.file_model?.flagged === true));
  } catch {
    downloadAlerts = null;
    renderAlertCount();
    downloadResult.textContent = "Automatic download scanning is unavailable.";
    downloadResult.classList.remove("storage-warning");
  } finally {
    window.setTimeout(refreshDownloads, 2000);
  }
}

refreshDownloads();

const gmailResult = document.querySelector("#gmail-result");

async function refreshGmail() {
  try {
    const response = await fetch("/api/gmail", {signal: AbortSignal.timeout(3500)});
    if (!response.ok) throw new Error("Gmail scan unavailable");
    const state = await response.json();
    if (state?.alerts > (gmailAlerts ?? 0)) {
      notifyAlert("Gmail attachment threat alert", state.latest?.verdict === "detected"
        ? state.latest.name : "Check the dashboard for the Gmail alert.");
    }
    gmailAlerts = state?.alerts ?? null;
    const item = state?.latest;
    const verdicts = {
      detected: "Defender detected a threat in Gmail attachment",
      no_threats: "Defender found no threats in Gmail attachment",
      unavailable: "Defender was unavailable for Gmail attachment",
      inconclusive: "No scan verdict for Gmail attachment",
    };
    gmailResult.textContent = state?.error ?? (item
      ? `${verdicts[item.verdict]} ${item.name}.`
      : state ? "Waiting for a new Gmail attachment." : "Gmail attachment scanning is disconnected.");
    gmailResult.classList.toggle("storage-warning", !state?.error && item?.verdict === "detected");
  } catch {
    gmailAlerts = null;
    gmailResult.textContent = "Gmail scan unavailable.";
    gmailResult.classList.remove("storage-warning");
  } finally {
    renderAlertCount();
    window.setTimeout(refreshGmail, 5000);
  }
}

refreshGmail();

const chooseAttachment = document.querySelector("#choose-attachment");
const attachmentFile = document.querySelector("#attachment-file");
const attachmentResult = document.querySelector("#attachment-result");
const attachmentAlertCount = document.querySelector("#attachment-alert-count");
const attachmentModelResult = document.querySelector("#attachment-model-result");
chooseAttachment.addEventListener("click", () => attachmentFile.click());
attachmentFile.addEventListener("change", async () => {
  const file = attachmentFile.files[0];
  if (!file) return;
  attachmentFile.value = "";
  chooseAttachment.disabled = true;
  attachmentResult.textContent = "Scanning with Microsoft Defender…";
  attachmentAlertCount.textContent = "—";
  attachmentResult.classList.remove("storage-warning");
  attachmentModelResult.textContent = "";
  attachmentModelResult.classList.remove("storage-warning");
  try {
    if (!file.size || file.size > 25 * 1024 * 1024) {
      attachmentResult.textContent = "Choose a nonempty file up to 25 MiB.";
      return;
    }
    const response = await fetch("/api/attachment-scan", {
      method: "POST",
      headers: {
        "Content-Type": "application/octet-stream",
        "X-Attachment-Scan": "1",
        "X-File-Extension": file.name.match(/\.[a-z0-9]{1,12}$/i)?.[0] ?? "",
      },
      body: file,
    });
    const result = await response.json();
    const messages = {
      detected: `Microsoft Defender detected a threat in ${file.name}.`,
      no_threats: `Microsoft Defender found no threats in ${file.name}.`,
      unavailable: "Microsoft Defender is unavailable on this PC.",
      inconclusive: "Microsoft Defender did not return a definitive verdict.",
    };
    attachmentResult.textContent = result.error ?? messages[result.verdict] ?? messages.inconclusive;
    if (result.verdict === "detected" || result.file_model?.flagged) {
      attachmentAlertCount.textContent = "1";
      notifyAlert(result.verdict === "detected" ? "Attachment threat detected" : "Attachment flagged by local model", file.name);
    } else if (result.verdict === "no_threats") {
      attachmentAlertCount.textContent = "0";
    }
    attachmentResult.classList.toggle("storage-warning", result.verdict === "detected");
    if (response.ok) {
      attachmentModelResult.textContent = describeFileModel(result.file_model);
      attachmentModelResult.classList.toggle("storage-warning", result.file_model?.flagged === true);
    }
  } catch {
    attachmentResult.textContent = "Could not check the attachment. Select the file again.";
  } finally {
    chooseAttachment.disabled = false;
  }
});

