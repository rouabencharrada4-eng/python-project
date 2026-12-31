<img src="src/dashboard/assets/tekup_logo.png" width="90" alt="TEK-UP logo">

# Intelligent XDR platform: phishing module

Project 20, TEK-UP. Authors: Roua Ben Charrada, Nour Gabtni, Mohamed Rayen Makki.

This project detects phishing web pages with machine learning and responds in proportion to the risk: it logs the page, alerts the analyst, or puts the domain on a temporary blocklist. An analyst supervises everything from a dashboard and can undo any block.

**To try it:** follow [Installation](#installation) and [Running it](#running-it), then paste a web address in **Check a link**.

![The Check a link screen: our fake login page judged as phishing](docs/report/check_a_link.png)

![Models compared on the test pages](docs/report/results/plots/1_overview.png)

## Results

On 2,229 test pages of the dataset (835 phishing, 1,394 legitimate), not used to train the model or to choose its settings:

| Measure | XGBoost (selected) | 95% interval |
|---|---|---|
| Phishing pages caught (recall) | **93.7%** (782 of 835) | 92.0 to 95.3% |
| Legitimate pages wrongly flagged | **6.5%** (91 of 1,394) | 5.2 to 7.9% |
| Precision | 89.6% | 87.6 to 91.7% |
| Accuracy | 93.5% | 92.6 to 94.5% |
| ROC-AUC | 0.983 | 0.979 to 0.988 |
| Time per page, from HTML to score | 131 ms (median) | 95% under 553 ms |

The test part also holds 79 entries that are only a notice (an error page, an anti-robot wait page, a suspension), which the detector does not judge. Counting them as the dataset labels them, it catches 92.1% of phishing and flags 6.3% of legitimate pages.

**On real websites** downloaded in December 2026, from companies absent from training. The "copies" are the same pages with a password-stealing form added and served from another address; we made them ourselves.

| Set | Real sites wrongly flagged | Wrongly blocked | Copies caught | Copies blocked |
|---|---|---|---|---|
| 173 sites | 9 (5.2%) | 0 | 167 (96.5%) | 60 |
| 77 harder sites: login, French, Arabic, little text | 4 (5.2%) | 1 | 73 (94.8%) | 25 |

Most copies are caught by the [address check](#how-it-works): the model alone catches only 41% and 43% of them. Details: [summary](docs/report/results/real_sites_summary.csv), [site by site](docs/report/results/real_sites.csv).

### Live test

On 30 December 2026 we asked the running system about 125 public home and login pages, 120 of them never seen by the model. Each was fetched in two ways: as the server sends it (what a proxy or mail gateway sees) and as a browser shows it after running its scripts.

| Never-seen sites that returned a page | As sent by the server | After scripts ran |
|---|---|---|
| Accepted | 40 of 47 (85%) | 33 of 58 (57%) |
| Alert | 7 | 17 |
| Wrongly blocked | 0 | 8 |

- **On pages as the server sends them it works, with more false alarms than in the tables above** (15% against 5%), all of them alerts. They are mostly pages with a sign-in box and pages that are almost empty until their scripts run.
- **On pages after their scripts have run it is not reliable.** Scripts add frames, outside links and code that the model, trained on pages as sent, reads as warning signs. The two columns are not the same sites (many large sites refuse a plain download); on the 34 obtained both ways, 6 were flagged as sent and 9 after scripts ran.
- Google and Wikipedia were accepted both ways. The address check raised no false alarm, and anti-robot pages were recognised as "not a real page".
- **Phishing:** through the same running system, 281 of 300 phishing pages of the dataset's test part were flagged (93.7%). So was every copy we made of the day's login pages with a password form added (16 as sent, 14 after scripts), even with the address tags removed.

## Three problems we found and corrected

**1. The layout of the code.** Our first model called Google and Wikipedia phishing. Most dataset pages had been re-indented when they were collected, which adds spaces and line breaks that live pages do not have, and the model had learned "few spaces" as a sign of phishing. Test results on the dataset could not show it, because the test pages had the same layout. Every page is now rewritten in one common layout before it is measured (`src/models/page_features.py`).

**2. Pages saved with a browser.** We then changed real pages one detail at a time to see whether the score reacted logically. Saving a page with Ctrl+S raised the pages flagged from 11 to 38 out of 45: browsers add a "saved from url" comment, and the model had learned it as a sign of phishing. That clue was removed.

After these two corrections, on 71 real websites the false alarms fell from 39 to 12 and the wrong blocks from 15 to 3.

**3. The training data.** 560 of the dataset's pages (3.6%) are not pages at all but notices (error, anti-robot wait, suspension), labelled by where their address came from, so the same notice carries both labels: "Just a moment..." is "legitimate" 32 times and "phishing" 8 times. Phishing pages also come in large families of copies, and the legitimate pages are older and mostly in English. So we:

- set the notices aside (`src/models/page_kind.py`);
- made each family of look-alike pages count less in training, the larger it is;
- added 639 recent legitimate pages to the training data only, including login pages and French and Arabic sites;
- added the address check.

Before and after, on pages that neither version learned from:

| | Before | After |
|---|---|---|
| Real sites wrongly flagged (173) | 9.8% | **5.2%** |
| Harder real sites wrongly flagged (77) | 15.6% | **5.2%** |
| Dataset test: legitimate pages wrongly flagged | 7.7% | **6.5%** |
| Dataset test: phishing caught | 94.7% | 93.7% |
| Copies with a password form caught (173) | 49% | **97%** |
| The same copies with their address tags removed | 49% | 42% |

The test pages were scored again after each correction. They played no part in choosing the corrections or the settings.

**Why XGBoost?** It has the highest ROC-AUC of the single models and beats Random Forest in 10 out of 10 cross-validation rounds. On the test pages its lead over a tuned Random Forest is tiny (0.983 against 0.982, too close to be certain), but it scores a page about 12 times faster and takes 2 MB instead of 98 MB. Combining the two models (soft voting or stacking) gives an equivalent result, not a better one, so the simpler model was kept. The full comparison is in [model_comparison_test.csv](docs/report/results/model_comparison_test.csv).

## Are these results real, or luck?

`python -m src.models.validate` tries to break the result in six ways.

| Question | Check | Outcome |
|---|---|---|
| Can it be reproduced? | Retrain from the frozen settings | Identical scores |
| Is it chance? | Train 100 times on shuffled labels | Best shuffled ROC-AUC 0.588, against 0.983 for the real model (p = 0.01) |
| Was the split lucky? | 20 other random splits | Recall 95.2% ± 0.8, false alarms 6.9% ± 1.4, ROC-AUC 0.986 ± 0.002 |
| Does it only recognise the page's size? | Train on page size alone | ROC-AUC 0.775, far below the full model |
| Does it depend on a few clues? | Remove the 10 strongest of 64 | ROC-AUC still 0.979 |
| Does it only recognise pages it has already seen? | Keep look-alike pages on the same side of the split | **Partly**: see below |

![Validation](docs/report/results/plots/8_validation.png)

**The most important caveat.** Phishing pages are often copies of one another, so 806 test pages share a title or an HTML skeleton with a training page. On the 1,423 that do not, recall falls to **83.5%** (192 of 230 phishing pages) with 6.5% false alarms. When whole families of look-alike pages are kept out of training (grouped 5-fold cross-validation), ROC-AUC is **0.975** instead of 0.986, and catching 95% of phishing costs about 14% false alarms instead of 7%, with large differences from one fold to another. Expect results closer to these on completely new kinds of pages.

## How it works

```
HTML page -> real page? -> common layout -> 64 clues -> XGBoost -> risk score 0-100 -> decision engine -> log / alert / block -> dashboard and Wazuh
                                                                                    address check ^
```

| Situation | Response |
|---|---|
| Not a real page: error, wait page, default server page | Not judged: log only. Alert if it is a suspension or phishing warning, or if Suricata or Wazuh reported it |
| The address is a known service's own, over https | Log only (alert if a sensor reported it) |
| The page says it belongs to another site | Alert. Block if the model or a sensor agrees |
| Score below 15.7 | Log only |
| Score from 15.7 to 66 | Alert |
| Score of 66 or more | Block the domain for 24 hours |
| Score of 15.7 or more, confirmed by Suricata or Wazuh | Block |
| Very small page (under 2,000 characters, or under 60 of visible text) with a high score | Alert only, because the model is less reliable on these |
| Domain on the whitelist | Log only: never blocked and no alert, even if a sensor reported it |
| Page that cannot be analysed | Alert |

Both limits were chosen on the validation pages: 15.7 to catch 95% of phishing, 66 to block at most 1% of legitimate pages.

**The address check** (`src/decision/address.py`) fetches nothing. The model only sees the HTML, and a good copy of a real page has the same HTML, so two things are compared with the address the page came from:

- a short list of official hosts (paypal.com, accounts.google.com...). Only those exact hosts are trusted, not their other sub-domains, because platforms such as sites.google.com let anyone publish;
- the address the page gives as its own (its `canonical` link or `og:url` tag). A copy often keeps the original's.

The 64 clues describe how the page is built: forms and password boxes, links that go nowhere, outside sites, amount of text, scripts and so on. 38 come from the dataset; we added 26, which raised validation accuracy from 92.3% to 95.2%. For each page, the dashboard shows the 8 clues that moved the score the most (in **Check a link**, open **Details for the curious**).

## Installation

Python 3.12 is needed. In a terminal opened in this folder:

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

If PowerShell refuses to run `activate` ("running scripts is disabled"), type these commands in Command Prompt instead.

## Running it

**Simplest, on Windows once Docker is set up (below):** double-click `start_demo.cmd`. It starts everything and opens http://127.0.0.1:8501. Keep its window open: closing it stops the system. The first start takes a few minutes while Docker builds the image.

**Without Docker,** use two terminals, both in this folder with the environment activated. First the API:

```powershell
python -m uvicorn src.api.app:app --host 127.0.0.1 --port 8000
```

Then the dashboard:

```powershell
python -m streamlit run src/dashboard/app.py
```

Open http://127.0.0.1:8501. The API documentation is at http://127.0.0.1:8000/docs.

**Quick demo:** in **Check a link**, paste a web address and press **Check**. The answer is **Phishing**, **Suspicious**, **Not phishing**, or **Could not judge** when the site gives no real page. Three buttons try examples: Google, Wikipedia, and our own fake login page (`samples/suspicious_login.html`), which is judged phishing and its address blocked; undo that in **Blocklist**. Google and Wikipedia are accepted because their address is on the list of official hosts, so no risk score is shown for them. To judge a saved file or pasted code, use **Analyse a page**. We wrote the sample pages ourselves; they are harmless.

## Running it with Docker

This needs Docker with Compose (tested with Docker 29 inside Ubuntu 24.04 under WSL). On Ubuntu, `sudo bash configs/docker/install.sh` installs it; open a new terminal afterwards. In an Ubuntu terminal opened in this folder:

```bash
docker compose up -d --build     # API on http://127.0.0.1:8000, dashboard on http://127.0.0.1:8501
docker compose run --rm sensor http://intranet.test:8080/legitimate_page.html http://account-check.test:8080/suspicious_login.html
docker compose run --rm sensor https://fr.wikipedia.org/wiki/Tunisie https://github.com/login
docker compose run --rm tests
docker compose down              # add -v to also forget the history and the blocklist
```

| Service | What it is |
|---|---|
| `api` | The detector. It keeps its history in a Docker volume |
| `dashboard` | The same dashboard as above. Its link checker can also visit the lab's pages; it offers sample pages when the dataset is in `data/raw/pages` |
| `lab-web` | A small web site of our own that serves the two pages of `samples/` under two names |
| `sensor` | Stands in for a web proxy: it fetches a page and asks the detector. It only reads pages, it does not run them |
| `tests` | The automated tests |

The first `sensor` command above should answer **LOG** for the legitimate page and **BLOCK** for the phishing one. Both ports are open to this computer only. Under Windows, keep that Ubuntu terminal open while you use the system, as WSL switches Ubuntu off when nothing is open. If Wazuh is set up (below), the API in Docker already shares its files; we checked this in both directions.

The image uses Python 3.12.16, whose HTML reader has security fixes that the 3.12.10 on Windows lacks, which matters for a program that reads hostile pages. We measured all 15,392 dataset pages again inside the image: 120 came out slightly differently and 3 decisions changed (2 for the better, 1 legitimate page blocked instead of alerted). On the test pages the model caught and flagged the same shares as on Windows.

## API

| Request | Purpose |
|---|---|
| `POST /analyze` | Analyse a page: `{"html": "...", "url": "...", "external_alerts": []}` |
| `POST /analyze/features` | Score clues that were already extracted |
| `GET /events` | Audit log |
| `GET /blocklist`, `DELETE /blocklist/{domain}` | See blocks, undo one |
| `GET`, `POST /whitelist`, `DELETE /whitelist/{domain}` | Manage protected domains |
| `GET /wazuh/alerts` | Sensor alerts received from Wazuh |
| `GET /health` | Status, limits in use, Wazuh link |

Give `url` whenever you have it: without it nothing can be blocked and the address check does not run. Set the environment variable `XDR_API_KEY` before starting both programs to require a key for changes.

## Wazuh

The link works in both directions through two files in `data/wazuh`, so no network port is opened.

| Direction | What happens |
|---|---|
| Detector to Wazuh | Every decision is written as a line of JSON. Our rules turn it into a Wazuh alert: level 3 (nothing suspicious), 5 (list changed by an operator), 7 (page to check), 12 (domain blocked) |
| Wazuh to detector | When Suricata reports a domain, Wazuh passes the alert on. If the model also finds the page suspicious, the domain is blocked |

The Wazuh manager only runs on Linux; on Windows it is installed in Ubuntu (WSL). From this folder:

```powershell
wsl -d Ubuntu -- sudo bash configs/wazuh/install.sh
```

This downloads about 640 MB and installs Wazuh 4.14 without its web interface. Then show the alerts live:

```powershell
wsl -d Ubuntu -- sudo bash configs/wazuh/show_alerts.sh
```

Keep this window open while you use Wazuh: Windows stops Ubuntu, and Wazuh with it, when nothing uses it.

**Tested with a real Wazuh 4.14.12** on 30 December 2026. Every kind of decision produced the expected alert:

```
level  7  rule 100201  XDR: page to check, risk score 57.6 (sensor-test.example.test)
level  3  rule 86601   Suricata: Alert - TEST possible credential phishing
level 12  rule 100202  XDR: phishing domain blocked, risk score 57.6 (sensor-test.example.test)
level  3  rule 100200  XDR: page analysed, nothing suspicious (docs.example.test)
level  5  rule 100203  XDR: list changed by an operator, unblock (bad-login.example.test)
```

The Suricata alert was simulated: we wrote it in Suricata's format. It came back to the detector in about 2 seconds, and the same page went from "alert" to "blocked". The round trip was run again after the last retraining, with the same outcome. The rules, the integration script and the installer are in `configs/wazuh`.

## Security choices

- The detector reads pages as text. It never opens, executes or stores them, and the API visits no address.
- The link checker and the lab sensor download the address they are given (`src/fetch.py`): as text, at most 8 MB, running nothing. They refuse addresses on this computer or the local network, at every redirect too, apart from the names of our own lab. Check a doubtful link here rather than opening it in a browser.
- Analysis runs in a separate process with a time limit: about 10 seconds, plus 10 for each million characters, at most 60. Without it, on the Python used on Windows (3.12.10), a malformed 80 KB page could freeze the detector for more than 40 seconds (newer releases, like the one in the Docker image, read it at once); with a fixed limit, large honest pages (a 2 MB Wikipedia article) were reported as impossible to analyse.
- Both programs only accept connections from the same computer. The dashboard has no login.
- URLs are shown as `hxxp://bad[.]example` so nobody opens one by accident.

## Tests

```powershell
python -m pytest tests -q
```

Or inside Docker: `docker compose run --rm tests`.

Tests that need the raw dataset are skipped when it is absent.

## Reproducing the training

The cleaned data, the frozen split and the trained model are included, so most steps run as they are. The original pages are **not** included: they are real phishing pages and weigh 417 MB. Get them from the Canadian Institute for Cybersecurity (CIC) and place `Benign_HTML.zip`, `Malicious_HTML.zip` and `HTML_All_Features.csv` in `data/raw/pages/`. Do not open these pages in a browser.

| Step | Command | Needs raw pages |
|---|---|---|
| Clean the data (19,997 rows to 15,404) | `python -m src.models.clean_dataset` | yes |
| Split 70 / 15 / 15 | `python -m src.models.make_split` | no |
| Measure every page in the common layout (15,392 pages kept) | `python -m src.models.page_features` | yes |
| Find notices and families of look-alikes | `python -m src.models.page_kind` | yes |
| First models | `python -m src.models.phishing` | no |
| Tune XGBoost, choose the alert limit | `python -m src.models.tune` | no |
| Choose the block limit | `python -m src.decision.engine` | no |
| Autoencoder, Isolation Forest, KMeans | `python -m src.models.unsupervised` | no |
| Voting and stacking | `python -m src.models.ensemble` | no |
| Final test | `python -m src.models.final_eval` | yes |
| Model comparison and plots | `python -m src.models.compare_models` | no |
| Checks against luck and leakage | `python -m src.models.validate` | yes |
| Real websites, from their saved measurements | `python -m src.models.real_sites` | no |

The notebook `notebooks/01_supervised/phishing_rf_xgboost.ipynb` walks through the main results. The recent real pages are kept only as measurements (`data/processed/real_pages.csv`), not as pages.

## Folders

| Folder | Content |
|---|---|
| `src/models` | Clue extraction, cleaning, training, evaluation, explanations |
| `src/decision` | Decision engine and address check |
| `src/api` | REST API, storage, isolated analysis, Wazuh link |
| `configs/wazuh` | Wazuh rules, integration script, installer, live view |
| `src/dashboard` | Streamlit dashboard, with the link checker |
| `src/fetch.py`, `start_demo.cmd` | Page download for the link checker; one-click start on Windows |
| `tests` | Automated tests |
| `data/processed` | Clean data, split, trained models, limits |
| `docs/report/results` | Tables and plots |
| `notebooks` | Walk-through of the supervised results |
| `samples` | Four example pages: one legitimate, three fake login pages |
| `lab` | The sensor of the Docker test lab, and first containers for the other attack scenarios |
| `Dockerfile`, `compose.yaml`, `configs/docker` | Running the system with Docker |

## Limits and remaining work

- **Phishing only.** The specification covers six types of attack; the other five are not implemented here.
- **Suricata and Zeek are not installed.** Wazuh is configured to read Suricata's alerts once it is.
- **Nothing is blocked on the network yet.** A block is an entry in the detector's list and an alert in Wazuh.
- **The page is needed, as the server sends it.** The link checker downloads it; a proxy or a mail gateway would have to supply it. Some sites refuse programs (PayPal and Stack Overflow did) and cannot be checked by link. Copies saved by a browser after the scripts have run are often flagged wrongly (see the live test).
- **The address check is easy to get around.** An attacker who deletes two tags escapes it, and the detector then catches only 42 to 46% of the altered copies, slightly fewer than before (49%).
- **It can be wrong for renamed companies.** Two of the 250 real sites give their new name in their pages: one went from accepted to alert, the other from alert to blocked (app.hellosign.com). The whitelist is there for such cases.
- **Pages of big brands are imitated, so they are hard.** The Google, Wikipedia, LinkedIn, Netflix and Spotify pages we saved are part of the training data, so accepting them proves little: retrained without them, the model accepts 20 of their 34 pages, alerts on 12 and blocks 2. A listed official address overrides the model.
- **Small pages are hard:** 18 of the 30 legitimate test pages under 2,000 characters are wrongly flagged, which is why they are never blocked on the model alone.
- **No recent phishing was tested.** The real websites measure false alarms, and the copies are made by us. All phishing pages come from one dataset.
- **Code style is still a strong clue** (ROC-AUC 0.942 alone), so part of the signal may still come from how the dataset was collected. Without it the model reaches 0.982.
- **The Autoencoder uses scikit-learn** instead of TensorFlow, which could not be installed on our machine. Trained without phishing examples, it catches only 29% of phishing and is not used in the final decision.

## Dataset

Fatemeh Nejati et al., *A Comprehensive Multi-Format Malicious Attachment Dataset for Email Threat Detection*, Canadian Institute for Cybersecurity, University of New Brunswick, 2025. Licence CC BY-NC 4.0: non-commercial use with citation. The files in `data/processed` are derived from it (except `real_pages.csv`), and `src/models/html_features.py` adapts the authors' extraction notebook.
