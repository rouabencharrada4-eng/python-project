"""A small stand-in for a web proxy: fetch pages as text, send them to the detector, print its answers.

The pages are only read; nothing in them is opened or executed.

    python lab/sensor.py URL [URL ...]      (detector address: XDR_API, default http://127.0.0.1:8000)
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.fetch import FetchError, fetch  # noqa: E402

API = os.environ.get("XDR_API", "http://127.0.0.1:8000")


def main(urls: list[str]) -> int:
    key = os.environ.get("XDR_API_KEY")
    failed = 0
    for url in urls:
        try:
            final, html = fetch(url)
            r = httpx.post(API + "/analyze", json={"html": html or " ", "url": final}, timeout=90,
                           headers={"X-API-Key": key} if key else {})
            r.raise_for_status()
        except (FetchError, httpx.HTTPError) as e:
            print(f"{url}\n  not analysed: {e}"[:300])
            failed += 1
            continue
        a = r.json()
        score = "-" if a["risk_score"] is None else a["risk_score"]
        print(f"{url}\n  {a['action'].upper():5}  risk {score}  ({'; '.join(a['reasons'])[:200]})")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]) if sys.argv[1:] else print(__doc__))
