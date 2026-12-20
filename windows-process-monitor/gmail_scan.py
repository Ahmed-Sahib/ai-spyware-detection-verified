"""Read incoming Gmail attachments using a user-authorized read-only token."""
import argparse
import base64
import logging
import os
from pathlib import Path
import threading
import time
from urllib.parse import quote, urlencode

SCOPE = "https://www.googleapis.com/auth/gmail.readonly"
TOKEN_PATH = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "WindowsProcessMonitor" / "gmail-token.json"
API = "https://gmail.googleapis.com/gmail/v1/users/me/"


def attachment_parts(part):
    if part.get("filename") and part.get("body"):
        yield part
    for child in part.get("parts", ()):
        yield from attachment_parts(child)


class GmailScanner:
    def __init__(self, scan, max_bytes):
        self.scan = scan
        self.max_bytes = max_bytes
        self.lock = threading.Lock()
        self.latest = None
        self.alerts = 0
        self.error = "Gmail authorization required."

    def status(self):
        with self.lock:
            return {"latest": self.latest, "alerts": self.alerts, "error": self.error}

    def poll(self, get, since, completed, stop):
        query = {"q": f"in:inbox has:attachment after:{since}", "maxResults": 100}
        while not stop.is_set():
            page = get("messages?" + urlencode(query))
            for message in reversed(page.get("messages", ())):
                message_id = quote(message["id"], safe="")
                if message_id in completed:
                    continue
                details = get(f"messages/{message_id}?format=full")
                for part in attachment_parts(details["payload"]):
                    if stop.is_set():
                        return
                    key = (message_id, part["partId"])
                    if key in completed:
                        continue
                    name = part["filename"]
                    body = part["body"]
                    verdict = "inconclusive"
                    if 0 < body.get("size", 0) <= self.max_bytes:
                        attachment_id = body.get("attachmentId")
                        if attachment_id:
                            body = get(f"messages/{message_id}/attachments/{quote(attachment_id, safe='')}")
                        encoded = body.get("data", "")
                        if len(encoded) <= (self.max_bytes + 2) // 3 * 4:
                            data = base64.b64decode(encoded + "=" * (-len(encoded) % 4),
                                                    altchars=b"-_", validate=True)
                            if data and len(data) <= self.max_bytes:
                                verdict = self.scan(name, data)
                    completed.add(key)
                    with self.lock:
                        self.latest = {"name": name, "verdict": verdict}
                        self.alerts += int(verdict == "detected")
                completed.add(message_id)
            if not page.get("nextPageToken"):
                return
            query["pageToken"] = page["nextPageToken"]

    def run(self, stop):
        since = int(time.time())
        completed = set()
        try:
            from google.auth.transport.requests import AuthorizedSession
            from google.oauth2.credentials import Credentials

            credentials = Credentials.from_authorized_user_file(TOKEN_PATH, [SCOPE])
        except (ImportError, OSError, ValueError):
            with self.lock:
                self.error = "Gmail authorization could not be loaded. Run connect-gmail.cmd again."
            return
        with AuthorizedSession(credentials) as session:
            def get(route):
                response = session.get(API + route, timeout=20)
                response.raise_for_status()
                return response.json()

            while not stop.is_set():
                try:
                    self.poll(get, since, completed, stop)
                except Exception as error:
                    logging.warning("Gmail attachment check failed (%s)", type(error).__name__)
                    with self.lock:
                        self.error = "Gmail could not be checked. Retrying shortly."
                else:
                    with self.lock:
                        self.error = None
                stop.wait(15)


def authorize():
    from google_auth_oauthlib.flow import InstalledAppFlow

    parser = argparse.ArgumentParser(description="Authorize Gmail attachment scanning.")
    parser.add_argument("client_json", type=Path)
    options = parser.parse_args()
    flow = InstalledAppFlow.from_client_secrets_file(options.client_json, [SCOPE])
    credentials = flow.run_local_server(host="127.0.0.1", port=0, prompt="consent")
    TOKEN_PATH.parent.mkdir(parents=True, exist_ok=True)
    TOKEN_PATH.write_text(credentials.to_json(), encoding="utf-8")
    print("Gmail authorized. Restart Windows Process Monitor.")


if __name__ == "__main__":
    authorize()
