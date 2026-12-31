"""Supervision dashboard (Streamlit). It reads and changes everything through the REST API.

The first tab checks a link: the page is downloaded as text (src/fetch.py) and sent to the API.

    python -m uvicorn src.api.app:app --host 127.0.0.1 --port 8000
    python -m streamlit run src/dashboard/app.py

XDR_API changes the API address; XDR_API_KEY is sent when the API requires it.
URLs and signatures come from attackers, so they are only shown as plain text, with URLs
"defanged" (hxxp) so that nobody opens one by accident. Pages are never rendered.
"""
from __future__ import annotations

import os
import sys
import zipfile
from datetime import datetime
from pathlib import Path

import altair as alt
import httpx
import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from src.dashboard import theme  # noqa: E402
from src.fetch import FetchError, fetch  # noqa: E402

API = os.environ.get("XDR_API", "http://127.0.0.1:8000").rstrip("/")
LOGO = str(Path(__file__).resolve().parent / "assets" / "tekup_logo.png")
PAGES = Path(__file__).resolve().parents[2] / "data" / "raw" / "pages"
RESULTS = Path(__file__).resolve().parents[2] / "docs" / "report" / "results"
ACTIONS = ["log", "alert", "block"]
COLORS = [theme.GREEN, theme.YELLOW, theme.RED]  # log, alert, block
ICONS = {"log": "✅ log", "alert": "⚠️ alert", "block": "⛔ block"}


# one-click examples for a demonstration: (button, link, file of samples/ to use instead of downloading)
LAB = os.environ.get("XDR_LAB_HOSTS")  # set under Docker, where our test web site can be reached
EXAMPLES = [("Google", "https://www.google.com", None),
            ("Wikipedia", "https://fr.wikipedia.org/wiki/Tunisie", None),
            ("Our fake login page", "http://account-check.test:8080/suspicious_login.html",
             None if LAB else "suspicious_login.html")]
# the API's reasons in words for someone who just wants to know whether a link is safe
PLAIN = {"domain is on the whitelist": "You marked this site as trusted.",
         "this is a known service's own address": "This is the real address of a well-known service.",
         "page too small to block on the model alone": "The page is very small, so the site is not blocked automatically.",
         "confirmed by Suricata/Wazuh alert": "A network sensor also reported this site.",
         "but Suricata/Wazuh raised an alert": "A network sensor reported this site.",
         "Suricata/Wazuh alert, although the model sees little risk":
             "A network sensor reported this site, although the page itself looks normal.",
         "the page was suspended or reported as unsafe": "The page was suspended or reported as unsafe."}

VERDICTS = ["Phishing", "Not phishing", "Not judged"]
VERDICT_COLORS = [theme.RED, theme.GREEN, theme.GREY]
ROW_STYLES = {ICONS["log"]: "background-color: #E7F6EC", ICONS["alert"]: "background-color: #FFF5CC",
              ICONS["block"]: "background-color: #FDECEC"}


def call(method: str, path: str, **kwargs) -> httpx.Response:
    key = os.environ.get("XDR_API_KEY")
    return httpx.request(method, API + path, headers={"X-API-Key": key} if key else {}, timeout=90, **kwargs)  # large pages take up to 60 s


def defang(url: str | None) -> str:
    return (url or "").replace("http", "hxxp").replace(".", "[.]")


def local(times: pd.Series) -> pd.Series:
    tz = datetime.now().astimezone().tzinfo
    return pd.to_datetime(times, utc=True, format="ISO8601").dt.tz_convert(tz).dt.tz_localize(None)


def act(method: str, path: str, done: str, **kwargs):
    """Run a change through the API and report the outcome after the page reloads."""
    r = call(method, path, **kwargs)
    st.session_state["flash"] = ("success", done) if r.is_success else ("error", f"Refused ({r.status_code}): {r.text[:200]}")
    st.rerun()


def verdict_donut(df: pd.DataFrame):
    """Share of analysed pages that were flagged (alert or block). Pages without a score were not judged."""
    verdict = pd.Series(["Not judged" if pd.isna(p) else "Not phishing" if a == "log" else "Phishing"
                         for p, a in zip(df.probability, df.action)])
    counts = verdict.value_counts().rename_axis("verdict").reset_index(name="pages")
    counts["share"] = counts.pages / counts.pages.sum()
    counts["rank"] = counts.verdict.map(VERDICTS.index)
    counts["label"] = [f"{v}: {n} ({x:.0%})" for v, n, x in zip(counts.verdict, counts.pages, counts.share)]
    counts = counts.sort_values("rank")
    colors = [VERDICT_COLORS[i] for i in counts["rank"]]
    ring = alt.Chart(counts).mark_arc(innerRadius=62, outerRadius=100, padAngle=0.02).encode(
        theta=alt.Theta("pages:Q", stack=True), order=alt.Order("rank:Q"),
        color=alt.Color("label:N", title="Verdict",
                        scale=alt.Scale(domain=counts.label.tolist(), range=colors),
                        legend=alt.Legend(orient="bottom", direction="vertical", symbolStrokeWidth=0)),
        tooltip=["verdict:N", alt.Tooltip("pages:Q", title="Pages"), alt.Tooltip("share:Q", title="Share", format=".1%")])
    total = alt.Chart(pd.DataFrame({"t": [f"{len(df)} pages"]})).mark_text(
        fontSize=18, fontWeight="bold", color=theme.NAVY).encode(text="t:N")
    st.altair_chart((ring + total).properties(height=320), width="stretch")


def verdict(res: dict, url: str):
    """The answer in large letters, then the score and the reasons."""
    score, notice = res["risk_score"], res["page_kind"] != "page"
    already = "domain is already on the blocklist" in res["reasons"]
    if already:
        st.error("## ⛔ Phishing\nThis site is already blocked: it was judged phishing earlier.")
    elif res["action"] == "block":
        st.error("## ⛔ Phishing\nDo not type a password or a card number on this page.")
    elif res["action"] == "alert" and (notice or score is not None):
        st.warning("## ⚠️ Suspicious\nBe careful: check the address before typing anything.")
    elif notice:
        st.info("## ❔ Could not judge\nThe site sent an error, waiting or anti-robot page instead of its real page.")
    elif score is None:
        st.info("## ❔ Could not judge\nThe page could not be analysed.")
    else:
        st.success("## ✅ Not phishing\nNo sign of phishing was found. No detector is perfect: check the address too.")
    st.text(f"Address checked: {defang(url)}")
    trusted = res["address"] == "official"  # then the address decides, not the score
    if score is not None and not notice and not trusted:
        with st.container(key=f"risk-{res['action']}"):
            st.progress(score / 100, text=f"Risk score: {score} out of 100")
    for reason in res["reasons"]:
        if reason.startswith("the page says it belongs to"):
            st.text(f"• {reason[0].upper()}{reason[1:]}.")
        elif reason in PLAIN:
            st.text(f"• {PLAIN[reason]}")
    if res["action"] == "block" and not already:
        st.text(f"• {defang(res['domain'])} is now blocked for {res['blocked_for_hours']} hours (see Blocklist).")
    if res["explanation"]:
        raised = [c["clue"] for c in res["explanation"] if c["points"] > 0][:3]
        if raised and res["action"] != "log":
            st.markdown("**What raised the score:** " + " · ".join(raised))
        with st.expander("Details for the curious"):
            if trusted:
                st.text(f"The page's content alone scores {score} out of 100. Its address is the service's own.")
            why(res["explanation"])


def check(link: str, sample: str | None):
    """Download the page (or read one of our samples), have it analysed, show the verdict."""
    try:
        with st.spinner("Reading the page…"):
            if sample:
                url, html = link, (ROOT / "samples" / sample).read_text(encoding="utf-8")
            else:
                url, html = fetch(link)
            r = call("POST", "/analyze", json={"html": html or " ", "url": url})
    except FetchError as e:
        st.info(f"❔ **Could not check this link.** {e}")
        return
    if not r.is_success:
        st.error(f"Refused ({r.status_code}): {r.text[:200]}")
        return
    verdict(r.json(), url)


def check_link():
    st.markdown("Paste a web address. The page is downloaded and read, never run, "
                "and you are told whether it looks like phishing.")
    with st.form("link_form"):
        left, right = st.columns([6, 1], vertical_alignment="bottom")
        link = left.text_input("Link", key="link", placeholder="https://www.example.com/login")
        submitted = right.form_submit_button("Check", key="check", type="primary", width="stretch")
    chosen = (link, None) if submitted else None
    st.caption("Or try one of these:")
    for column, (label, url, sample) in zip(st.columns(len(EXAMPLES)), EXAMPLES):
        if column.button(label, key=f"example {label}", width="stretch",
                         on_click=st.session_state.update, kwargs={"link": url}):
            chosen = (url, sample)
    if chosen:
        check(*chosen)


@st.fragment(run_every=5)
def overview():
    health = call("GET", "/health").json()
    st.caption(f"Alert from risk score {health['alert_threshold'] * 100:.0f} · block from "
               f"{health['block_threshold'] * 100:.0f}, or earlier when Suricata/Wazuh confirm · "
               + (f"Wazuh link problem: {health['wazuh']['error']}" if health["wazuh"]["error"] else
                  f"{health['wazuh']['alerts_24h']} sensor alerts received from Wazuh in 24 h"))
    events = [e for e in call("GET", "/events", params={"limit": 1000}).json() if e["kind"] == "analysis"]
    blocked = call("GET", "/blocklist").json()
    count = {a: sum(e["action"] == a for e in events) for a in ACTIONS}
    figures = [("total", "Pages analysed", len(events)), ("alert", "⚠️ Alerts", count["alert"]),
               ("block", "⛔ Block decisions", count["block"]), ("domains", "Domains blocked now", len(blocked))]
    for col, (key, label, value) in zip(st.columns(4), figures):
        col.container(key=f"metric-{key}").metric(label, value, border=True)
    if not events:
        st.info("No analysis yet. Check a link, or send pages to the API.")
        return
    df = pd.DataFrame(events)
    df["time"] = local(df["time"])

    span = df.time.max() - df.time.min()
    step, fmt = ("1min", "%H:%M") if span < pd.Timedelta("3h") else \
                ("1h", "%d %b %Hh") if span < pd.Timedelta("4D") else ("1D", "%d %b")
    counts = df.assign(start=df.time.dt.floor(step)).groupby(["start", "action"]).size().reset_index(name="pages")
    counts["period"] = counts.start.dt.strftime(fmt)
    counts["rank"] = counts.action.map(ACTIONS.index)
    left, right = st.columns([2, 3])
    with left:
        st.subheader("Phishing or not")
        verdict_donut(df)
    with right:
        st.subheader("Responses over time")
        st.altair_chart(alt.Chart(counts).mark_bar(size=24).encode(
            x=alt.X("period:O", title=None, sort=counts.sort_values("start").period.unique().tolist(), axis=alt.Axis(labelAngle=0)),
            y=alt.Y("pages:Q", title="Pages", axis=alt.Axis(tickMinStep=1)),
            color=alt.Color("action:N", title="Response", scale=alt.Scale(domain=ACTIONS, range=COLORS),
                            legend=alt.Legend(symbolStrokeWidth=0)),
            order=alt.Order("rank:Q"),
            tooltip=[alt.Tooltip("period:O", title="Time"), "action:N", alt.Tooltip("pages:Q", title="Pages")],
        ).properties(height=320), width="stretch")

    st.subheader("Recent analyses")
    chosen = st.multiselect("Show responses", ACTIONS, default=ACTIONS)
    table = df[df.action.isin(chosen)]
    rows = pd.DataFrame({
        "Time": table.time.dt.strftime("%Y-%m-%d %H:%M:%S"),
        "Response": table.action.map(ICONS),
        "Severity": table.level,
        "Risk score": (table.probability * 100).round(1),
        "URL (defanged)": table.url.map(lambda u: defang(u) if isinstance(u, str) else ""),
        "Why": table.details.map("; ".join),
    })
    st.dataframe(rows.style.map(lambda v: ROW_STYLES.get(v, ""), subset=["Response"]).format(precision=1, na_rep="—"),
                 hide_index=True, width="stretch", placeholder="—")  # no score: not judged, or not analysed
    st.caption("Latest 1000 events. Refreshes every 5 seconds.")


def blocklist():
    entries = call("GET", "/blocklist").json()
    st.caption("A block is an entry in this list. Wazuh receives it as an alert; it is not enforced on the network.")
    if not entries:
        st.info("Nothing is blocked.")
        return
    until = local(pd.Series([e["expires"] for e in entries])).dt.strftime("%Y-%m-%d %H:%M")
    st.dataframe(pd.DataFrame({"Domain (defanged)": [defang(e["domain"]) for e in entries], "Blocked until": until,
                               "Reason": [e["reason"] for e in entries]}), hide_index=True, width="stretch")
    domain = st.selectbox("Blocked domain", [e["domain"] for e in entries], format_func=defang, key="blocked_domain")
    left, right = st.columns(2)
    if left.button("Unblock", key="unblock", width="stretch"):
        act("DELETE", f"/blocklist/{domain}", "Domain unblocked.")
    if right.button("Unblock and whitelist (false alarm)", key="false_alarm", width="stretch"):
        act("POST", "/whitelist", "Domain unblocked and whitelisted.", json={"domain": domain})


def whitelist():
    st.caption("Whitelisted domains, including their sub-domains, are never blocked.")
    with st.form("add", clear_on_submit=True):
        new = st.text_input("Domain to protect", placeholder="example.com", key="new_domain")
        if st.form_submit_button("Add to whitelist", key="add_domain"):
            if new.strip():
                act("POST", "/whitelist", "Domain added to the whitelist.", json={"domain": new.strip()})
    domains = call("GET", "/whitelist").json()
    if not domains:
        st.info("The whitelist is empty.")
        return
    st.dataframe(pd.DataFrame({"Domain": domains}), hide_index=True, width="stretch")
    domain = st.selectbox("Whitelisted domain", domains, key="white_domain")
    if st.button("Remove from whitelist", key="remove_domain"):
        act("DELETE", f"/whitelist/{domain}", "Domain removed from the whitelist.")


@st.cache_data
def sample_pages() -> dict:
    """A few validation pages (never used for training), so none has to be opened from disk."""
    split = RESULTS.parents[2] / "data" / "processed" / "split.csv"
    if not split.exists():
        return {}
    d = pd.read_csv(split)
    d = d[d.split == "val"]
    samples = {}
    for kind, name in (("Malicious", "phishing"), ("Benign", "legitimate")):
        if (PAGES / f"{kind}_HTML.zip").exists():
            for i, src in enumerate(d[d.source.str.startswith(kind)].source.sample(8, random_state=1), 1):
                samples[f"Sample {name} page {i}"] = (kind, src.split("/")[1])
    return samples


def read_sample(kind: str, filename: str) -> str:
    with zipfile.ZipFile(PAGES / f"{kind}_HTML.zip") as z:
        return z.read(f"{kind}-HTML/{filename}").decode("utf-8", "ignore")


def why(clues: list[dict]):
    """Which clues moved the score, and in which direction."""
    st.subheader("Why this score")
    df = pd.DataFrame(clues)
    df["effect"] = df.points.map(lambda p: "Towards phishing" if p > 0 else "Towards legitimate")
    st.altair_chart(alt.Chart(df).mark_bar(cornerRadiusEnd=4, size=16).encode(
        x=alt.X("points:Q", title="← legitimate     effect on the score     phishing →"),
        y=alt.Y("clue:N", sort=None, title=None, axis=alt.Axis(labelLimit=320)),
        color=alt.Color("effect:N", title=None, legend=alt.Legend(orient="top", symbolStrokeWidth=0),
                        scale=alt.Scale(domain=["Towards phishing", "Towards legitimate"],
                                        range=[theme.RED, theme.GREEN])),
        tooltip=["clue:N", alt.Tooltip("value:Q", title="This page"),
                 alt.Tooltip("typical:Q", title="Typical legitimate page"), alt.Tooltip("points:Q", title="Effect")],
    ).properties(height=34 * len(df) + 40), width="stretch")
    number = lambda v: f"{v:,.0f}" if float(v).is_integer() else f"{v:,.3f}"  # noqa: E731
    st.dataframe(pd.DataFrame({"Clue": df.clue, "This page": df.value.map(number),
                               "Typical legitimate page": df.typical.map(number), "Pushes": df.effect}),
                 hide_index=True, width="stretch")
    st.caption("The 8 strongest of 64 clues. They show what moved the score, not proof of what the page does.")


def analyse():
    st.caption("The page is read as text only. It is not displayed, executed or stored.")
    with st.form("analyse"):
        url = st.text_input("URL of the page (needed to block its domain)", key="url")
        samples = sample_pages()
        sample = st.selectbox("Sample page from the dataset", ["—", *samples], key="sample",
                              help="Without a URL above, a made-up address is used.") if samples else "—"
        upload = st.file_uploader("HTML file (two examples are in the samples folder)", type=["html", "htm"])
        pasted = st.text_area("…or paste the HTML", key="html", height=150)
        st.caption("Give the page as the server sends it: in the browser press Ctrl+U and copy everything. "
                   "A page saved after its scripts have run is often flagged wrongly.")
        alerts = st.multiselect("Also reported by", ["suricata", "wazuh"], key="alerts",
                                help="Adds a sensor alert by hand. Alerts received from Wazuh are used automatically.")
        if not st.form_submit_button("Analyse", key="run"):
            return
    html = upload.getvalue().decode("utf-8", "ignore") if upload else pasted
    if sample != "—" and not html.strip():
        html = read_sample(*samples[sample])
        url = url.strip() or f"http://{sample.lower().replace(' ', '-')}.example.test/"
    if not html.strip():
        st.warning("Choose a sample, provide an HTML file or paste the HTML.")
        return
    r = call("POST", "/analyze", json={"html": html, "url": url.strip() or None,
                                       "external_alerts": [{"source": s} for s in alerts]})
    if not r.is_success:
        st.error(f"Refused ({r.status_code}): {r.text[:200]}")
        return
    res = r.json()
    show = {"log": st.success, "alert": st.warning, "block": st.error}[res["action"]]
    score = "not available" if res["risk_score"] is None else f"{res['risk_score']} / 100"
    if res["page_kind"] != "page" and res["action"] == "log":
        st.info(f"ℹ️ Not a real page ({res['page_kind']}): there is nothing to judge.")
    else:
        show(f"{ICONS[res['action']]} — risk score {score}")
    st.text("\n".join(res["reasons"]))
    if res["explanation"]:
        why(res["explanation"])


def performance():
    st.caption("Measured on pages the model never saw during training (held-out test set).")
    table = RESULTS / "model_comparison_test.csv"
    if table.exists():
        st.dataframe(pd.read_csv(table), hide_index=True, width="stretch")
    for png in sorted((RESULTS / "plots").glob("*.png")):
        st.image(str(png))


st.set_page_config(page_title="XDR phishing supervision", page_icon=LOGO, layout="wide")
theme.apply()
with st.container(key="banner"):
    logo, title = st.columns([1, 8], vertical_alignment="center")
    logo.image(LOGO, width=96)
    title.header("XDR — phishing detector")
message = st.empty()  # always present, so a message does not move the tabs and reset the chosen one
if "flash" in st.session_state:
    kind, text = st.session_state.pop("flash")
    getattr(message, kind)(text)
try:
    call("GET", "/health")
except httpx.HTTPError:
    st.error(f"The detection API at {API} is not answering. Start it, then reload this page.")
    st.code("python -m uvicorn src.api.app:app --host 127.0.0.1 --port 8000", language="powershell")
    st.stop()
for tab, page in zip(st.tabs(["Check a link", "Overview", "Blocklist", "Whitelist", "Analyse a page", "Model results"]),
                     [check_link, overview, blocklist, whitelist, analyse, performance]):
    with tab:
        page()