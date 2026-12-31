"""Link with Wazuh, in both directions, through two files in data/wazuh (no network port is opened).

  xdr_events.json  written here, read by Wazuh: every decision of the detector, one JSON per line.
                   The rules in configs/wazuh/xdr_phishing_rules.xml turn them into Wazuh alerts.
  alerts_in.jsonl  written by Wazuh (configs/wazuh/custom-xdr), read here: network-sensor alerts
                   that name a domain. A recent one counts as confirmation in the decision engine.

A problem with these files never stops the detection; it is reported by GET /health.
XDR_WAZUH_DIR moves the folder.
"""
from __future__ import annotations

import json
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

TAIL_BYTES = 1_000_000  # only the end of the alerts file is read


class WazuhLink:
    def __init__(self, folder: Path | str, hours: int = 24):
        self.out, self.inbox = Path(folder) / "xdr_events.json", Path(folder) / "alerts_in.jsonl"
        self.hours, self.error, self._lock = hours, None, threading.Lock()

    def send(self, kind, url=None, domain=None, probability=None, level=None, action=None, details=()):
        xdr = {"kind": kind, "action": action, "level": level, "domain": domain, "url": (url or "")[:500] or None,
               "risk_score": None if probability is None else f"{probability * 100:.1f}",  # text: Wazuh shows 57.6 as 57.600000
               "reasons": "; ".join(details)[:1000] or None}
        line = json.dumps({"integration": "xdr_phishing", "timestamp": datetime.now(timezone.utc).isoformat(),
                           "xdr": {k: v for k, v in xdr.items() if v is not None}})
        try:
            with self._lock:
                self.out.parent.mkdir(parents=True, exist_ok=True)
                with open(self.out, "a", encoding="utf-8", newline="\n") as f:
                    f.write(line + "\n")
            self.error = None
        except OSError as e:
            self.error = f"{type(e).__name__}: event not written"

    def recent(self, domain: str | None = None) -> list[dict]:
        """Alerts received in the last hours, newest first; only those about `domain` if given."""
        try:
            with open(self.inbox, "rb") as f:
                f.seek(0, 2)
                f.seek(max(f.tell() - TAIL_BYTES, 0))
                lines = f.read().decode("utf-8", "ignore").splitlines()
        except OSError:
            return []
        now, found = datetime.now(timezone.utc), []
        for line in reversed(lines):
            try:
                a = json.loads(line)
                age = now - datetime.fromisoformat(a["time"])
                if a["source"] in ("suricata", "wazuh") and age <= timedelta(hours=self.hours) \
                        and (domain is None or a["domain"] == domain):
                    found.append({"source": a["source"], "signature": str(a["signature"])[:300],
                                  "domain": str(a["domain"]), "time": a["time"]})
            except (ValueError, KeyError, TypeError):
                continue  # half-written or foreign line
        return found
