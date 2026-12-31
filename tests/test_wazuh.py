"""Tests of the link with Wazuh, without Wazuh itself: what we write, what we read, and the script it calls."""
import json
import subprocess
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone

import joblib
import pytest
from fastapi.testclient import TestClient

from src.api.app import create_app
from src.api.wazuh import WazuhLink
from src.decision.engine import load_policy
from src.models.phishing import MODEL_PATH, ROOT, feature_columns, load_data

SCRIPT = ROOT / "configs" / "wazuh" / "custom-xdr"


def suricata(host="bad.example.test", groups=("ids", "suricata")):
    return {"rule": {"id": "86601", "level": 3, "groups": list(groups), "description": "Suricata: Alert - test"},
            "data": {"event_type": "alert", "http": {"hostname": host}}}


def run_script(folder, alert):
    (folder / "a.alert").write_text(json.dumps(alert))
    subprocess.run([sys.executable, SCRIPT, folder / "a.alert", "", folder / "alerts_in.jsonl"], check=True)
    return WazuhLink(folder).recent()


@pytest.fixture(scope="module")
def medium():
    """Clues of a page the model finds suspicious, but not enough to block alone."""
    d, p = load_data(), load_policy()
    v = d[d.split == "val"]
    s = joblib.load(MODEL_PATH)["model"].predict_proba(v[feature_columns(d)])[:, 1]
    row = v[(s > p.alert_threshold + .05) & (s < p.block_threshold - .05)].iloc[0]
    return {c: float(row[c]) for c in feature_columns(d)}


def test_sensor_alert_from_wazuh_confirms_the_model(tmp_path, medium):
    body = {"features": medium, "url": "http://bad.example.test/x"}
    with TestClient(create_app(tmp_path / "t.db", wazuh_dir=tmp_path)) as c:
        assert c.post("/analyze/features", json=body).json()["action"] == "alert"
        run_script(tmp_path, suricata())
        assert c.post("/analyze/features", json={**body, "url": "http://other.example.test/"}).json()["action"] == "alert"
        r = c.post("/analyze/features", json=body).json()
        assert r["action"] == "block" and "confirmed by Suricata/Wazuh alert" in r["reasons"]
        assert c.get("/health").json()["wazuh"] == {"error": None, "alerts_24h": 1}
        assert c.get("/wazuh/alerts").json()[0]["domain"] == "bad.example.test"
        c.post("/whitelist", json={"domain": "bad.example.test"})
        assert c.post("/analyze/features", json=body).json()["action"] == "log"
    sent = [json.loads(x) for x in (tmp_path / "xdr_events.json").read_text().splitlines()]
    assert [e["xdr"]["action"] for e in sent] == ["alert", "alert", "block", "allow", "log"]
    assert sent[0]["xdr"]["risk_score"].count(".") == 1 and len(sent[0]["xdr"]["risk_score"]) == 4  # "57.6"
    assert all(e["integration"] == "xdr_phishing" and "domain" in e["xdr"] for e in sent)


@pytest.mark.parametrize("alert", [suricata("not a domain"), suricata("a.test\n{}"), suricata("../../etc/passwd"),
                                   suricata(groups=("xdr_phishing",)), {"rule": {}}, suricata(None)])
def test_script_ignores_useless_or_hostile_alerts(tmp_path, alert):
    assert run_script(tmp_path, alert) == []


def test_old_and_damaged_lines_are_ignored(tmp_path):
    old = {"time": (datetime.now(timezone.utc) - timedelta(hours=25)).isoformat(), "domain": "a.test",
           "source": "suricata", "signature": "s"}
    (tmp_path / "alerts_in.jsonl").write_text(json.dumps(old) + '\n{"half": \n[1]\n"x"\n{"time": "2030-01-01T00:00:00"}\n')
    assert WazuhLink(tmp_path).recent() == []


def test_unwritable_folder_does_not_stop_detection(tmp_path):
    (tmp_path / "file").write_text("")
    link = WazuhLink(tmp_path / "file" / "sub")
    link.send("analysis", "http://a.test/", "a.test", .5, "medium", "alert", ["x"])
    assert link.error and link.recent() == []


def test_hostile_url_stays_on_one_line(tmp_path):
    WazuhLink(tmp_path).send("analysis", 'http://a.test/\n{"integration":"x"}', "a.test", .5, "medium", "alert")
    assert len((tmp_path / "xdr_events.json").read_text().splitlines()) == 1


def test_rules_file_is_valid_and_covers_every_action():
    rules = {r.get("id"): r for r in ET.parse(ROOT / "configs/wazuh/xdr_phishing_rules.xml").getroot().iter("rule")}
    assert [rules[i].find("field").text for i in ("100201", "100202")] == ["^alert$", "^block$"]
