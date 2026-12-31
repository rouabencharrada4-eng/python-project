"""What the page's address says, next to what the model says.

The model only sees the HTML, and a good copy of a real page has the same HTML. Two checks use
the address the page came from:

  official  the address is a known service's own host (paypal.com, accounts.google.com...), over
            https: the model's alarm is not believed. Only listed hosts count, never their other
            sub-domains, because many platforms let anyone publish there (sites.google.com,
            forms.office.com, *.sharepoint.com...).
  copy      the page states its own address (canonical link or og:url) and it is another site's:
            the sign of a page copied from there.

Neither check fetches anything. A copy that removes those two tags is not seen by the second one.
"""
from __future__ import annotations

import html as _html
import re
from urllib.parse import urlparse

OFFICIAL_HOSTS = """
paypal.com apple.com appleid.apple.com idmsa.apple.com icloud.com
google.com accounts.google.com mail.google.com google.fr google.tn youtube.com
microsoft.com account.microsoft.com login.microsoftonline.com login.live.com outlook.live.com outlook.office.com office.com
amazon.com amazon.fr amazon.de amazon.co.uk netflix.com
facebook.com web.facebook.com m.facebook.com instagram.com whatsapp.com web.whatsapp.com
linkedin.com dropbox.com docusign.com account.docusign.com adobe.com account.adobe.com
dhl.com fedex.com ups.com usps.com laposte.fr laposte.net labanquepostale.fr
chase.com secure.chase.com wellsfargo.com bankofamerica.com citi.com online.citi.com hsbc.com santander.com barclays.co.uk
binance.com accounts.binance.com coinbase.com login.coinbase.com metamask.io
steampowered.com store.steampowered.com steamcommunity.com ebay.com signin.ebay.com ebay.fr ebay.de
telegram.org web.telegram.org spotify.com accounts.spotify.com open.spotify.com
att.com verizon.com yahoo.com login.yahoo.com mail.yahoo.com orange.fr login.orange.fr sfr.fr credit-agricole.fr
github.com wikipedia.org en.wikipedia.org fr.wikipedia.org ar.wikipedia.org de.wikipedia.org es.wikipedia.org
""".split()
_OFFICIAL = {h for host in OFFICIAL_HOSTS for h in (host, "www." + host)}

# endings under which every name belongs to a different owner
SHARED_HOSTING = ("github.io", "gitlab.io", "web.app", "firebaseapp.com", "blogspot.com", "weebly.com", "wixsite.com",
                  "000webhostapp.com", "herokuapp.com", "netlify.app", "vercel.app", "pages.dev", "workers.dev",
                  "azurewebsites.net", "windows.net", "amazonaws.com", "cloudfront.net", "glitch.me", "repl.co",
                  "onrender.com", "myshopify.com", "wordpress.com", "godaddysites.com", "webflow.io", "r2.dev")
_COUNTRY_SECOND = {"co", "com", "net", "org", "gov", "gouv", "edu", "ac", "rnu", "nat", "rns", "info"}
_PLACEHOLDER = (".test", ".example", ".invalid", ".localhost")  # reserved names, never a real place

_LINK = re.compile(r"<(?:link|meta)\b[^<>]{0,3000}>", re.I)
_CANONICAL = re.compile(r"\brel\s*=\s*[\"']?canonical\b", re.I)
_OG_URL = re.compile(r"\bproperty\s*=\s*[\"']?og:url\b", re.I)
_HREF = re.compile(r"\bhref\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s>]+))", re.I)
_CONTENT = re.compile(r"\bcontent\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s>]+))", re.I)


def host_of(url: str | None) -> str:
    """Host name of a web address, '' when there is none."""
    try:
        return (urlparse(url if "//" in url else "//" + url).hostname or "").rstrip(".") if url else ""
    except ValueError:
        return ""


def site_of(host: str) -> str:
    """The part of a host name that has one owner: 'login.example.co.uk' -> 'example.co.uk'."""
    host = host.lower().rstrip(".")
    parts = host.split(".")
    if len(parts) < 3 or parts[-1].isdigit():
        return host
    shared = next((s for s in SHARED_HOSTING if host.endswith("." + s)), None)
    if shared:
        return ".".join(parts[-(shared.count(".") + 2):])
    country = len(parts[-1]) == 2 and parts[-2] in _COUNTRY_SECOND
    return ".".join(parts[-3:] if country else parts[-2:])


def stated_hosts(html: str) -> list[str]:
    """Hosts of the addresses the page gives as its own (absolute canonical link and og:url)."""
    found: list[str] = []
    for n, tag in enumerate(_LINK.finditer(html)):
        if n >= 500 or len(found) >= 4:
            break
        t = tag.group(0)
        value = _HREF if _CANONICAL.search(t) else _CONTENT if _OG_URL.search(t) else None
        m = value.search(t) if value else None
        if not m:
            continue
        address = _html.unescape(next(g for g in m.groups() if g is not None)).strip()
        if address.lower().startswith(("http://", "https://", "//")):
            host = host_of(address)
            if "." in host and host not in found:
                found.append(host)
    return found


def check_address(url: str | None, stated: list[str] | tuple = ()) -> str:
    """'official', 'copy' or '' (nothing to say)."""
    host = host_of(url)
    if not host:
        return ""
    if host in _OFFICIAL and url.strip().lower().startswith("https://"):
        return "official"
    if host == "localhost" or host.endswith(_PLACEHOLDER):
        return ""
    if stated and all(site_of(s) != site_of(host) for s in stated):
        return "copy"
    return ""
