"""Raw HTML -> the features the model uses, measured on one common page layout.

Why a common layout: most pages of the dataset were re-indented when they were collected, which
adds line breaks and spaces that real pages do not have. A model trained on them as they are takes
"few spaces" for a sign of phishing and flags sites such as Google or Wikipedia. canonical()
removes that difference: the same page gives the same features however its code is indented.

    python -m src.models.page_features     (every page of html_clean.csv -> html_features.csv)
"""
from __future__ import annotations

import re
import time
import zipfile
from concurrent.futures import ProcessPoolExecutor

import pandas as pd
from bs4 import BeautifulSoup

from src.models.html_extra_features import CLEAN, PAGES, ROOT, extract_extra_features
from src.models.html_features import _features_from_normalised_html, deep_recursion

FEATURES = ROOT / "data" / "processed" / "html_features.csv"
DROPPED = (
    "external_links_count",  # a copy of external_link_count
    "line_count",  # always 0 in the common layout
    "x_mirrored",  # "saved from url": browsers write it in any page saved with Ctrl+S, so it is no sign of phishing
)
_SPACES = re.compile(r"\s+")
_AROUND_TAGS = re.compile(r" ?(<[^<>]*>) ?")


def canonical(html: str | bytes) -> str:
    """The page re-written by the parser, without indentation: no space next to a tag, single
    spaces elsewhere (scripts and styles included)."""
    if isinstance(html, bytes):
        html = html.decode("utf-8", errors="ignore")
    if len(html.strip()) < 100:
        raise ValueError("File too small or empty")
    with deep_recursion():
        text = str(BeautifulSoup(html, "html.parser"))
    return _AROUND_TAGS.sub(r"\1", _SPACES.sub(" ", text)).strip()


def page_features(html: str | bytes) -> dict:
    page = canonical(html)
    with deep_recursion():
        f = {**_features_from_normalised_html(page), **extract_extra_features(page)}
    return {k: v for k, v in f.items() if k not in DROPPED}


def _work(sources: list[str]) -> list[dict]:
    zips = {k: zipfile.ZipFile(PAGES / f"{k}_HTML.zip") for k in ("Malicious", "Benign")}
    rows = []
    for src in sources:
        kind = src.split("-")[0]
        try:
            rows.append({"source": src, **page_features(zips[kind].read(f"{kind}-HTML/{src.split('/')[1]}"))})
        except ValueError:
            rows.append({"source": src})
    return rows


def build(workers: int = 9) -> pd.DataFrame:
    """Measure every clean page, then remove pages that became identical in the common layout.
    When twins sit in different parts, the one in train (then val) is kept, never the test one."""
    t0 = time.time()
    clean = pd.read_csv(CLEAN, usecols=["source", "label"])
    src = clean.source.tolist()
    with ProcessPoolExecutor(workers) as pool:
        rows = [r for part in pool.map(_work, [src[i:i + 40] for i in range(0, len(src), 40)]) for r in part]
    d = pd.DataFrame(rows).merge(clean, on="source", validate="one_to_one")
    n0 = len(d)
    d = d.dropna()
    feats = [c for c in d.columns if c not in ("source", "label")]
    key = d[feats].round(9).astype(str).agg("|".join, axis=1)
    mixed = d.groupby(key).label.transform("nunique") > 1
    split = pd.read_csv(ROOT / "data" / "processed" / "split.csv").set_index("source").split
    order = d.source.map(split).map({"train": 0, "val": 1, "test": 2})
    keep = d.assign(key=key, order=order)[~mixed].sort_values("order", kind="stable").drop_duplicates("key")
    out = d.loc[keep.index].sort_index()
    out.to_csv(FEATURES, index=False)
    print(f"{n0} pages | unreadable {n0 - len(d)} | contradictory {int(mixed.sum())} | identical "
          f"{int((~mixed).sum()) - len(out)} | kept {len(out)} | {len(feats)} features | {time.time() - t0:.0f}s")
    return out


if __name__ == "__main__":
    build()
