// Inspect destinations without reading entered password values.
const reported = new Set();
let scheduled = false;

function inspectPasswordForms() {
  scheduled = false;
  const signals = new Set();
  for (const input of document.querySelectorAll('input[type="password"]')) {
    const form = input.form;
    if (!form) continue;
    const actions = [form.action, ...Array.from(form.elements)
      .filter(control => control.hasAttribute("formaction"))
      .map(control => control.formAction)];
    for (const action of actions) {
      try {
        const destination = new URL(action || location.href, document.baseURI);
        if (destination.protocol === "http:") signals.add("password_over_http");
        if (["http:", "https:"].includes(destination.protocol)
            && destination.hostname !== location.hostname) {
          signals.add("password_to_other_host");
        }
      } catch {
        // A malformed destination cannot be classified.
      }
    }
  }
  const fresh = [...signals].filter(signal => !reported.has(signal));
  if (!fresh.length) return;
  fresh.forEach(signal => reported.add(signal));
  chrome.runtime.sendMessage({type: "phishing-signals", signals: fresh}).catch(() => {});
}

inspectPasswordForms();

function reportPageFile() {
  const kind = {"text/plain": "txt", "text/html": "html"}[document.contentType];
  if (!kind || !document.documentElement ||
      ["127.0.0.1", "localhost", "[::1]"].includes(location.hostname)) return;
  const content = kind === "txt"
    ? document.querySelector("body > pre")?.textContent ?? document.body?.textContent ?? ""
    : document.documentElement.outerHTML;
  const tooLarge = new TextEncoder().encode(content).length > 1024 * 1024;
  const file = {kind, content: tooLarge ? null : content};
  chrome.runtime.sendMessage({type: "page-file", file}).catch(() => {});
}

reportPageFile();
new MutationObserver(() => {
  if (scheduled || reported.size === 2) return;
  scheduled = true;
  setTimeout(inspectPasswordForms, 350);
}).observe(document.documentElement, {
  childList: true, subtree: true, attributes: true,
  attributeFilter: ["type", "action", "formaction", "form", "href", "id"],
});
