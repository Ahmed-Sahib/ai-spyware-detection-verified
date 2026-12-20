async function reportVisit(event, pageSignals = [], pageFile = null) {
  const url = new URL(event.url);
  if (!["http:", "https:"].includes(url.protocol)) return;
  if (["127.0.0.1", "localhost", "[::1]"].includes(url.hostname)) return;
  // Send only the origin and path. Search parameters can contain private tokens.
  try {
    await fetch("http://127.0.0.1:8766/api/edge-visits", {
      method: "POST",
      headers: {"Content-Type": "application/json", "X-Monitor-Edge": "1"},
      body: JSON.stringify({
        url: url.origin + url.pathname, document_id: event.documentId,
        page_signals: pageSignals, page_file: pageFile,
      }),
      signal: AbortSignal.timeout(3000),
    });
  } catch {
    // The local monitor may be stopped.
  }
}

chrome.webNavigation.onCommitted.addListener(event => {
  if (event.frameId === 0 && event.documentLifecycle === "active") reportVisit(event);
});

chrome.runtime.onMessage.addListener((message, sender) => {
  if (sender.frameId !== 0 || !sender.url || !sender.documentId) return;
  if (message?.type === "phishing-signals") reportVisit(sender, message.signals);
  if (message?.type === "page-file") reportVisit(sender, [], message.file);
});
