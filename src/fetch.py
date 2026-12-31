"""Download a page as text, for the dashboard's link checker and the lab sensor. Nothing is run.

Only http and https are followed, at most MAX_BYTES are read, and addresses inside this computer
or the local network are refused (at every redirect too), so that a link cannot be used to reach
them. (A name that changes its answer between that check and the download is not covered.)
XDR_LAB_HOSTS names the pages of our own Docker lab, which are allowed.
"""
from __future__ import annotations

import ipaddress
import os
import socket
from urllib.parse import urljoin, urlsplit

import httpx

MAX_BYTES = 8_000_000
MAX_REDIRECTS = 10
# ask as a browser does: some sites (Google) send unknown programs a stripped-down page, which the
# model judges differently
HEADERS = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
                         "Chrome/141.0 Safari/537.36 XDR-sensor/1.0",
           "Accept": "text/html,application/xhtml+xml"}
# Wikimedia refuses programs that pose as a browser: it wants a name and a way to reach the authors
WIKIMEDIA = ("wikipedia.org", "wikimedia.org", "wiktionary.org", "wikidata.org")
WIKIMEDIA_AGENT = "XDR-sensor/1.0 (https://github.com/rouabencharrada4-eng/python-project)"


class FetchError(Exception):
    """Why no page was obtained, in words for the person who asked."""


def normalise(link: str) -> str:
    """The link as it will be requested; https:// is added when no scheme is given."""
    link = link.strip()
    if not link:
        raise FetchError("Paste a link first.")
    if "://" not in link:
        link = "https://" + link
    try:
        parts = urlsplit(link)
        if parts.scheme.lower() in ("http", "https") and parts.hostname and " " not in parts.netloc:
            return link
    except ValueError:
        pass
    raise FetchError("Only web links (http or https) can be checked.")


def _refuse_internal(host: str) -> None:
    lab = {h.strip().lower() for h in os.environ.get("XDR_LAB_HOSTS", "").split(",") if h.strip()}
    if host.lower() in lab:
        return
    try:
        found = socket.getaddrinfo(host, None)
    except (OSError, UnicodeError):
        raise FetchError("This address does not exist. Check the spelling.") from None
    for info in found:
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        ip = getattr(ip, "ipv4_mapped", None) or ip
        if not ip.is_global:
            raise FetchError("This is an internal address (this computer or the local network): not allowed.")


def _agent(host: str) -> str:
    host = host.lower().rstrip(".")
    ours = any(host == d or host.endswith("." + d) for d in WIKIMEDIA)
    return WIKIMEDIA_AGENT if ours else HEADERS["User-Agent"]


def _refusal(status: int) -> str:
    if status in (401, 403, 429):
        return (f"The site refuses to send its page to programs (error {status}). To check it, open the page, "
                "press Ctrl+U, copy everything and paste it in the Analyse a page tab.")
    if status == 404:
        return "That page does not exist on the site (error 404)."
    return f"The site answered with an error ({status})."


def fetch(link: str, transport: httpx.BaseTransport | None = None) -> tuple[str, str]:
    """(final address after redirects, the HTML received). Raises FetchError."""
    url = normalise(link)
    try:
        with httpx.Client(headers=HEADERS, timeout=20, transport=transport) as client:
            for _ in range(MAX_REDIRECTS + 1):
                _refuse_internal(urlsplit(url).hostname)
                agent = {"User-Agent": _agent(urlsplit(url).hostname)}
                with client.stream("GET", url, headers=agent) as r:
                    if r.is_redirect and "location" in r.headers:
                        url = normalise(urljoin(url, r.headers["location"]))
                        continue
                    if r.status_code >= 400:
                        raise FetchError(_refusal(r.status_code))
                    kind = r.headers.get("content-type", "text/html").lower()
                    if not ("html" in kind or kind.startswith("text/")):
                        raise FetchError("This link is not a web page (it is a file or an image).")
                    body = bytearray()
                    for chunk in r.iter_bytes():
                        body += chunk
                        if len(body) >= MAX_BYTES:
                            break
                    return url, bytes(body[:MAX_BYTES]).decode(r.encoding or "utf-8", errors="replace")
    except httpx.TimeoutException:
        raise FetchError("The site took too long to answer.") from None
    except (httpx.HTTPError, httpx.InvalidURL, UnicodeError, ValueError):
        raise FetchError("The site could not be reached.") from None
    raise FetchError("The link redirects too many times.")