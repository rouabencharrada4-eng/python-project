"""Look of the dashboard: the colours and the style sheet. No logic lives here."""
import streamlit as st

NAVY, WHITE = "#0B1F4D", "#FFFFFF"
RED, YELLOW, GREEN, GREY = "#C62828", "#F5B700", "#1E8E4E", "#A7B0C2"

CSS = f"""
<style>
.block-container {{ padding-top: 3.5rem; max-width: 1150px; }}

/* navy title band */
.st-key-banner {{ background: {NAVY}; border-radius: 12px; padding: 1rem 1.5rem; }}
.st-key-banner h2, .st-key-banner p {{ color: {WHITE}; }}
.st-key-banner [data-testid="stImage"] img {{ background: {WHITE}; border-radius: 8px; padding: 6px; }}

/* tabs: the chosen one is a navy pill */
[data-testid="stTabs"] [role="tablist"] {{ gap: .4rem; }}
[data-testid="stTabs"] [role="tab"] {{ padding: 0 1rem; border-radius: 8px 8px 0 0; }}
[data-testid="stTabs"] [role="tab"][aria-selected="true"] {{ background: {NAVY}; }}
[data-testid="stTabs"] [role="tab"][aria-selected="true"] p {{ color: {WHITE}; font-weight: 600; }}

h3 {{ border-bottom: 2px solid {NAVY}; padding-bottom: .3rem; }}

/* buttons: outlined navy, filled on hover */
.stButton button:hover {{ background: {NAVY}; border-color: {NAVY}; }}
.stButton button:hover p {{ color: {WHITE}; }}

/* verdicts and messages */
[data-testid="stAlertContainer"] {{ border-left: 8px solid {NAVY}; border-radius: 10px; }}
[data-testid="stAlertContainer"]:has([data-testid="stAlertContentError"]) {{
    background: #FDECEC; border-color: {RED}; }}
[data-testid="stAlertContainer"]:has([data-testid="stAlertContentWarning"]) {{
    background: #FFF5CC; border-color: {YELLOW}; }}
[data-testid="stAlertContainer"]:has([data-testid="stAlertContentSuccess"]) {{
    background: #E7F6EC; border-color: {GREEN}; }}
[data-testid="stAlertContainer"]:has([data-testid="stAlertContentInfo"]) {{ background: #F3F6FB; }}

/* yellow while a page is being scanned */
[data-testid="stSpinner"] {{ background: #FFF5CC; border-left: 8px solid {YELLOW};
    border-radius: 10px; padding: .8rem 1rem; }}

/* the risk bar takes the colour of the decision */
.st-key-risk-log [data-testid="stProgressBarTrack"] > div {{ background-color: {GREEN}; }}
.st-key-risk-alert [data-testid="stProgressBarTrack"] > div {{ background-color: {YELLOW}; }}
.st-key-risk-block [data-testid="stProgressBarTrack"] > div {{ background-color: {RED}; }}

/* coloured edge on the four figures of the overview */
[class*="st-key-metric-"] [data-testid="stMetric"] {{ border-top: 6px solid {NAVY}; }}
.st-key-metric-alert [data-testid="stMetric"] {{ border-top-color: {YELLOW}; }}
.st-key-metric-block [data-testid="stMetric"] {{ border-top-color: {RED}; }}
</style>
"""


def apply() -> None:
    st.html(CSS)