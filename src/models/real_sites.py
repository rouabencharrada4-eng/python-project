"""Does the detector accept real websites as they are today, and notice copies of them?

data/processed/real_pages.csv holds what was measured on legitimate pages downloaded in December
2026 (as text; nothing was executed): their features, address and the address they state as their
own. Error and anti-robot pages were left out. The split is by company, so none is on two sides.
The raw pages are not part of the project. Column "split":

  train       added to the training data, as legitimate pages
  test        companies absent from training; never used to fit or choose anything
  test_hard   a second such set, of the kinds the detector finds hardest: login pages, French and
              Arabic sites, pages with little text
  ..._with_form  the same test pages with a password form that sends to an unknown server added,
              and served from a stranger's address: a stand-in for a phishing copy of the page

    python -m src.models.real_sites      score the held-out sets with the saved model and policy
"""
from __future__ import annotations

import joblib
import pandas as pd

from src.decision.address import check_address, site_of
from src.decision.engine import decide, is_small_page, load_policy
from src.models.explain import explain
from src.models.phishing import MODEL_PATH, REAL, ROOT

OUT = ROOT / "docs" / "report" / "results"
STRANGER = "http://203.0.113.9/login"  # a documentation address: where the altered copies "come from"
SETS = (("test", "real sites of companies never seen"),
        ("test_hard", "never-seen sites of the hard kinds (login, French, Arabic, little text)"))


def score(pages: pd.DataFrame, url: str | None = None, address_check: bool = True) -> pd.DataFrame:
    """The detector's answer for each row; url replaces the page's own address."""
    bundle, policy, rows = joblib.load(MODEL_PATH), load_policy(), []
    probability = bundle["model"].predict_proba(pages[bundle["features"]].astype(float))[:, 1]
    for p, (_, r) in zip(probability, pages.iterrows()):
        stated = str(r.stated).split()
        address = check_address(url or r.url, stated) if address_check else ""
        d = decide(policy, float(p), has_url=True, small_page=is_small_page(r.file_size, r.x_text_len),
                   address=address, stated=site_of(stated[0]) if address == "copy" else "")
        rows.append({"site": r["name"], "risk_score": round(100 * float(p), 1), "address": address,
                     "response": d.action})
    return pd.DataFrame(rows, index=pages.index)


def clues(pages: pd.DataFrame) -> list[str]:
    bundle = joblib.load(MODEL_PATH)
    return ["; ".join(e["clue"] for e in explain(bundle["model"], pd.DataFrame([r[bundle["features"]].astype(float)]), 5)
                      if e["points"] > 0) for _, r in pages.iterrows()]


def main():
    d = pd.read_csv(REAL, keep_default_na=False)
    summary, listed = [], []
    for split, title in SETS:
        legit, copies = d[d.split == split], d[d.split == split + "_with_form"]
        for label, pages, url in (("legitimate page, wrongly flagged", legit, None),
                                  ("altered copy, caught", copies, STRANGER)):
            for what, check in (("model only", False), ("whole detector", True)):
                t = score(pages, url, check)
                summary.append({"set": title, "pages": len(t), "measure": label, "with": what,
                                "flagged": round(float((t.response != "log").mean()), 4),
                                "blocked": round(float((t.response == "block").mean()), 4)})
        t = score(legit)
        t["clues_towards_phishing"] = [c if a != "log" else "" for c, a in zip(clues(legit), t.response)]
        listed.append(t.assign(set=split))
    s = pd.DataFrame(summary)
    s.to_csv(OUT / "real_sites_summary.csv", index=False)
    pd.concat(listed).sort_values("risk_score", ascending=False).to_csv(OUT / "real_sites.csv", index=False)
    print(s.to_string(index=False))


if __name__ == "__main__":
    main()
