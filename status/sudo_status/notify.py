"""Optional alert delivery. Delivery problems never change recorded observations."""

from datetime import datetime, timezone
from threading import Lock, Thread
import urllib.request
from urllib.parse import urlsplit

from . import config


def valid_url(value):
    if not value:
        return None
    parsed = urlsplit(value)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("notification_url_must_be_plain_https")
    return value


def post(url, text, token=None):
    headers = {"Content-Type": "text/plain; charset=utf-8", "Title": "SUDO status"}
    if token:
        headers["Authorization"] = "Bearer " + token
    request = urllib.request.Request(url, data=text.encode(), headers=headers, method="POST")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(request, timeout=10) as response:
        response.read(4096)


def ping(url):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(url, timeout=10) as response:
        response.read(4096)


class Notifier:
    def __init__(self, url=None, token=None, heartbeat_url=None, *, deliver=None, beat=None):
        self.url = valid_url(url)
        self.token = token or None
        self.heartbeat_url = valid_url(heartbeat_url)
        self.deliver = deliver or post
        self.beat = beat or ping
        self.state = {
            series: {"down": False, "failures": 0, "successes": 0} for series in config.SERIES
        }
        self.failed_deliveries = 0
        self.lock = Lock()
        self.threads = []

    def background(self, function, *arguments):
        def attempt():
            try:
                function(*arguments)
            except Exception:
                with self.lock:
                    self.failed_deliveries += 1

        thread = Thread(target=attempt, daemon=True)
        thread.start()
        self.threads = [item for item in self.threads if item.is_alive()] + [thread]

    def wait(self, timeout=15):
        for thread in list(self.threads):
            thread.join(timeout)

    def send(self, text):
        if self.url:
            self.background(self.deliver, self.url, text, self.token)

    def started(self, version):
        self.send(f"SUDO status collector {version} started.")

    def observe(self, slot, samples):
        """Return alert lines for state changes in this slot and send them as one message."""
        minute = datetime.fromtimestamp(slot, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        lines = []
        for sample in samples:
            state = self.state[sample["series"]]
            if sample["outcome"] == "success":
                state["failures"] = 0
                state["successes"] += 1
                if state["down"] and state["successes"] >= config.UP_AFTER_SUCCESSES:
                    state["down"] = False
                    lines.append(f"RECOVERED {sample['series']} at {minute}")
            elif sample["outcome"] == "failure":
                state["successes"] = 0
                state["failures"] += 1
                if not state["down"] and state["failures"] >= config.DOWN_AFTER_FAILURES:
                    state["down"] = True
                    lines.append(
                        f"DOWN {sample['series']}: {state['failures']} consecutive failures, "
                        f"latest {minute} ({sample['reason']})"
                    )
        if lines:
            self.send("\n".join(lines))
        if self.heartbeat_url:
            self.background(self.beat, self.heartbeat_url)
        return lines
