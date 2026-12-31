"""Is this a real page, or only a notice shown in place of one?

Part of what a browser receives is not a page of the site at all: an error page ("404 Not Found"),
an anti-robot wait page ("Just a moment..."), a notice that the site was suspended or taken down,
or the default page of an empty server. A notice says nothing about the site behind it. The
dataset labels each one by where its address came from, so the same notice carries both labels
("Just a moment...": legitimate 32 times, phishing 8 times).

Notices are therefore set aside: they are not used to train or to test, and at run time the
detector answers "not a real page" instead of guessing.

The rule is deliberately narrow. A page is never set aside when it asks for a password, has more
than one field to fill in, hides code (unescape, atob, document.write...: a fake "404" could build
its form that way) or shows 1,500 characters of text or more; and the notice must be
announced by the page title (or, for a page without a title, be nearly all of its text).

    python -m src.models.page_kind     (every dataset page -> data/processed/page_info.csv)
"""
from __future__ import annotations

import hashlib
import html as _html
import re
import zipfile
from concurrent.futures import ProcessPoolExecutor

import pandas as pd

from src.models.html_extra_features import PAGES, ROOT, _R

INFO = ROOT / "data" / "processed" / "page_info.csv"
MAX_TEXT = 1500  # characters of visible text
_I = re.I
_TITLE = re.compile(r"<title[^>]*>(.*?)</title>", _I | re.S)
_SCRIPT = re.compile(r"<(script|style)\b.*?</\1\s*>", _I | re.S)
_TAG = re.compile(r"<[^>]+>")
_WS = re.compile(r"\s+")
_FAMILY_TITLE = re.compile(r"<title[^>]*>([^<]{1,300})", _I)
_FAMILY_TAG = re.compile(r"<([a-zA-Z][a-zA-Z0-9]*)")
_PASSWORD = re.compile(r"<input[^>]*?type\s*=\s*[\"']?password", _I)
_FIELD = re.compile(r"<(?:textarea\b|input\b(?![^>]*?type\s*=\s*[\"']?(?:hidden|submit|button|image|reset|checkbox|radio)))", _I)

RULES = [
    ("takedown notice", re.compile(
        r"suspected phishing|deceptive site ahead|(reported|flagged) (as )?(unsafe|phishing|malicious)|"
        r"there might be a problem with the requested link|"
        r"^account suspended$|(web ?site|site|domain|hosting|page)( has been| is| was)?( currently)? (suspended|disabled|deactivated|terminated|taken down)|"
        r"bandwidth limit exceeded|web ?site (is )?(expired|not (available|configured|published))|domain (name )?(has )?expired|"
        r"(sitio|cuenta|compte|site) (suspendid[oa]|suspendu)", _I)),
    ("block page", re.compile(
        r"^just a moment|attention required|access (to this page )?(has been |is |was )?denied|^(401|403)\b|\b403\b.{0,15}(forbidden|blocked|denied)|"
        r"^forbidden$|access forbidden|captcha|^security check|^please wait\.\.\. \| cloudflare|you are being redirected|"
        r"request could not be satisfied|pardon our interruption|are you a (robot|human)|verif(y|ying) (that )?you are (a )?human|"
        r"human verification|checking your browser|request (was )?(blocked|rejected)|^stackpath$|unusual traffic|(bot|ddos) protection|"
        r"used cloudflare to restrict access|you have been blocked|too many requests|^429\b|firewall.{0,25}(denied|blocked)|"
        r"bots? verification|verifying your (request|connection)|making sure you'?re not a (ro)?bot|^unsupported (client|browser)", _I)),
    ("server default page", re.compile(
        r"^index of /|apache2 (ubuntu|debian) default page|^welcome to nginx|^iis windows|^it works!?$|default (web ?site|server|web) page|"
        r"web server'?s? default page|^test page for|(domain|web ?site|site) (is )?(for sale|parked)|buy this domain|^coming soon|"
        r"under construction|^future home of|parked (free|domain)|^site (en construction|en maintenance)|maintenance mode|"
        r"^site maintenance|^welcome to your new (web ?)?site", _I)),
    ("error page", re.compile(
        r"^404$|\b404\b.{0,25}(not found|error|page)|(error|erreur|erro|fehler) ?404|not found|"
        r"page (can(no|')t be|could not be|was not|not) found|\b50[0234]\b.{0,25}(error|bad gateway|unavailable|time-?out)|"
        r"(error|erreur|erro|fehler) ?50[0234]|internal server error|bad gateway|service (temporarily )?unavailable|gateway time-?out|"
        r"error report$|^error$|^(an )?error (has )?occurr?ed|page (introuvable|non trouv)|seite nicht gefunden|"
        r"p[aá]gina (no|n[aã]o) encontrada|pagina non trovata|^(this )?(page|site) (is )?(unavailable|not available|no longer available)", _I)),
]


def page_kind(html: str | bytes) -> str:
    """'' for a real page, otherwise the kind of notice it is."""
    t = html.decode("utf-8", errors="ignore") if isinstance(html, bytes) else html
    if _PASSWORD.search(t) or len(_FIELD.findall(t)) > 1 or _R["obf"].search(t):
        return ""
    text = _WS.sub(" ", _html.unescape(_TAG.sub(" ", _SCRIPT.sub(" ", t)))).strip()
    if len(text) >= MAX_TEXT:
        return ""
    m = _TITLE.search(t)
    title = _WS.sub(" ", _html.unescape(m.group(1))).strip() if m else ""
    announced = title or (text if len(text) < 300 else "")
    return next((name for name, rule in RULES if rule.search(announced)), "")


def _work(sources: list[str]) -> list[tuple]:
    zips = {k: zipfile.ZipFile(PAGES / f"{k}_HTML.zip") for k in ("Malicious", "Benign")}
    rows = []
    for s in sources:
        raw = zips[s.split("-")[0]].read(f"{s.split('-')[0]}-HTML/{s.split('/')[1]}").decode("utf-8", "ignore")
        title = _FAMILY_TITLE.search(raw)
        tags = " ".join(m.group(1).lower() for _, m in zip(range(150), _FAMILY_TAG.finditer(raw)))
        rows.append((s, page_kind(raw), hashlib.md5(tags.encode()).hexdigest(),
                     _WS.sub(" ", re.sub(r"\W+", " ", title.group(1))).strip().lower() if title else ""))
    return rows


def families(tags: list[str], titles: list[str]) -> list[int]:
    """Group number per page: pages sharing a title or the order of their first 150 tags are linked
    (copies of one phishing kit, or one site template)."""
    parent = list(range(len(tags)))

    def root(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    seen: dict[str, int] = {}
    for i, (tag, title) in enumerate(zip(tags, titles)):
        for key in ["s" + tag] + (["t" + title] if title else []):
            if key in seen:
                parent[root(i)] = root(seen[key])
            else:
                seen[key] = i
    return [root(i) for i in range(len(tags))]


def build(workers: int = 9) -> pd.DataFrame:
    """For every dataset page: the kind of notice it is ('' = real page) and its family."""
    d = pd.read_csv(ROOT / "data" / "processed" / "html_features.csv", usecols=["source", "label"])
    src = d.source.tolist()
    with ProcessPoolExecutor(workers) as pool:
        rows = [r for part in pool.map(_work, [src[i:i + 80] for i in range(0, len(src), 80)]) for r in part]
    r = pd.DataFrame(rows, columns=["source", "kind", "tags", "title"])
    assert r.source.tolist() == src
    d["kind"], d["family"] = r.kind, families(r.tags.tolist(), r.title.tolist())
    d[["source", "kind", "family"]].to_csv(INFO, index=False)
    n = d[d.kind != ""]
    print(f"{len(d)} pages | {len(n)} are not real pages ({len(n) / len(d):.1%}) | {d.family.nunique()} families")
    print(pd.crosstab(n.kind, n.label.map({0: "legitimate", 1: "phishing"}), margins=True).to_string())
    return d


if __name__ == "__main__":
    build()
