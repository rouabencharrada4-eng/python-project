"""Tests of the decision engine and the REST API (temporary database, nothing is left behind)."""
import pytest
from fastapi.testclient import TestClient

from src.api.analyzer import Analyzer
from src.api.app import create_app
from src.api.store import domain_of
from src.decision.address import check_address, site_of, stated_hosts
from src.decision.engine import Policy, decide
from src.models.explain import LABELS
from src.models.phishing import ROOT, feature_columns, load_data

POLICY = Policy(alert_threshold=0.15, block_threshold=0.83)
LOGIN = ("<html><head><title>Sign in to your account</title></head><body>" + "<p>Please confirm</p>" * 200 +
         "<form action='http://203.0.113.9/post.php'><input type='email'><input type='password'>"
         "<input type='submit'></form></body></html>")


DOCS = (ROOT / "samples" / "legitimate_page.html").read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    with TestClient(create_app(tmp_path_factory.mktemp("db") / "t.db", analysis_timeout=8,
                               wazuh_dir=tmp_path_factory.mktemp("wazuh"))) as c:
        yield c


@pytest.mark.parametrize("p,kwargs,action", [
    (0.05, {}, "log"), (0.50, {}, "alert"), (0.95, {}, "block"),
    (0.95, {"small_page": True}, "alert"), (0.95, {"whitelisted": True}, "log"),
    (0.50, {"external_alerts": True}, "block"), (0.05, {"external_alerts": True}, "alert"),
    (None, {}, "alert"), (0.95, {"has_url": False}, "alert")])
def test_graded_response(p, kwargs, action):
    assert decide(POLICY, p, **{"has_url": True, **kwargs}).action == action


@pytest.mark.parametrize("p,kwargs,level,action", [
    (None, {"notice": "error page"}, "unknown", "log"),
    (None, {"notice": "takedown notice"}, "medium", "alert"),
    (None, {"notice": "block page", "external_alerts": True}, "medium", "alert"),
    (0.95, {"address": "official"}, "low", "log"),
    (0.95, {"address": "official", "external_alerts": True}, "medium", "alert"),
    (0.05, {"address": "copy"}, "medium", "alert"),
    (0.50, {"address": "copy"}, "high", "block"),
    (0.05, {"address": "copy", "external_alerts": True}, "high", "block"),
    (0.95, {"address": "copy", "whitelisted": True}, "low", "log")])
def test_response_to_notices_and_addresses(p, kwargs, level, action):
    d = decide(POLICY, p, has_url=True, **kwargs)
    assert (d.level, d.action) == (level, action)


def test_address_check():
    page = ('<link href="https://www.paypal.com/signin" rel="canonical">'
            '<meta property="og:url" content="https://www.paypal.com/">')
    stated = stated_hosts(page)
    assert stated == ["www.paypal.com"]
    assert check_address("https://www.paypal.com/x", stated) == "official"
    assert check_address("https://paypal.com.evil.example.net/x", stated) == "copy"
    assert check_address("https://www.paypal.com@evil.example.net/x", stated) == "copy"
    assert check_address("http://www.paypal.com/x", stated) == ""  # trusted over https only
    assert check_address("https://sites.google.com/view/x", []) == ""  # anyone can publish there
    assert check_address("http://bad.example.test/", stated) == "" and check_address(None, stated) == ""
    assert check_address("https://blog.example.org/a", ["www.example.org"]) == ""  # same owner
    assert check_address("https://evil.github.io/a", ["shop.github.io"]) == "copy"
    assert site_of("login.example.co.uk") == "example.co.uk" and site_of("www.biat.com.tn") == "biat.com.tn"
    assert stated_hosts('<link rel=canonical href="/local/page">') == []


def test_api_uses_the_address_and_recognises_notices(client):
    page = DOCS.replace("<head>", '<head><link rel="canonical" href="https://www.paypal.com/signin">', 1)
    r = client.post("/analyze", json={"html": page, "url": "https://account-check.example.net/x"}).json()
    assert r["address"] == "copy" and r["action"] in ("alert", "block") and r["class"] == "phishing"
    assert "paypal.com" in " ".join(r["reasons"])
    r = client.post("/analyze", json={"html": LOGIN, "url": "https://www.paypal.com/signin"}).json()
    assert r["address"] == "official" and r["action"] == "log" and r["class"] == "benign"
    notice = "<html><head><title>404 Not Found</title></head><body><h1>Not Found</h1></body></html>"
    r = client.post("/analyze", json={"html": notice, "url": "http://gone.example.net/"}).json()
    assert r["page_kind"] == "error page" and r["action"] == "log" and r["risk_score"] is None
    client.delete("/blocklist/account-check.example.net")


def test_time_limit_grows_with_the_page():
    a = Analyzer(10)
    assert a.limit(80_000) == pytest.approx(10.8) and a.limit(2_000_000) == 30 and a.limit(8_000_000) == 60
    assert Analyzer(90).limit(8_000_000) == 90  # a longer configured limit is kept


def test_domain_of():
    assert domain_of("http://Evil.Example.com:8080/a?b=1") == "evil.example.com"
    assert domain_of("example.com/login") == "example.com"
    assert domain_of("http://[bad") is None and domain_of("") is None and domain_of(None) is None


def test_block_list_rollback_and_whitelist(client):
    r = client.post("/analyze", json={"html": LOGIN, "url": "http://bad.example.test/login"}).json()
    assert r["class"] == "phishing" and r["domain"] == "bad.example.test"
    assert r["action"] in ("block", "alert")
    r = client.post("/analyze", json={"html": LOGIN, "url": "http://bad.example.test/login",
                                      "external_alerts": [{"source": "suricata", "signature": "test"}]}).json()
    assert r["action"] == "block"
    assert "bad.example.test" in [b["domain"] for b in client.get("/blocklist").json()]
    assert client.delete("/blocklist/bad.example.test").status_code == 200
    assert client.get("/blocklist").json() == []
    assert client.post("/whitelist", json={"domain": "example.test"}).status_code == 200
    r = client.post("/analyze", json={"html": LOGIN, "url": "http://sub.example.test/",
                                      "external_alerts": [{"source": "wazuh"}]}).json()
    assert r["action"] == "log"
    assert client.delete("/whitelist/example.test").status_code == 200
    kinds = {e["kind"] for e in client.get("/events").json()}
    assert {"analysis", "unblock", "whitelist_add", "whitelist_remove"} <= kinds


def test_benign_page_is_only_logged(client):
    r = client.post("/analyze", json={"html": DOCS, "url": "https://docs.example.org/"}).json()
    assert r["class"] == "benign" and r["action"] == "log"
    assert len(r["explanation"]) == 8 and {"clue", "value", "typical", "points"} <= set(r["explanation"][0])


def test_features_endpoint_matches_the_model(client):
    d = load_data()
    row = d[d.split == "val"].iloc[0]
    feats = {c: float(row[c]) for c in feature_columns(d)}
    assert client.post("/analyze/features", json={"features": feats}).status_code == 200
    feats.pop("file_size")
    assert client.post("/analyze/features", json={"features": feats}).status_code == 422


def test_every_feature_has_a_plain_name():
    assert set(feature_columns(load_data())) == set(LABELS)


def test_bad_input_and_slow_input(client, monkeypatch):
    assert client.post("/analyze", json={"html": ""}).status_code == 422
    r = client.post("/analyze", json={"html": "<p>hi</p>"}).json()
    assert r["risk_score"] is None and r["action"] == "alert"
    # how long a broken page takes depends on the Python release (minutes on 3.12.10, no time on
    # 3.12.16), so the limit is set to zero here: the worker cannot answer that fast
    with monkeypatch.context() as m:
        m.setattr(Analyzer, "limit", lambda self, chars: 0.0)
        r = client.post("/analyze", json={"html": "<form " * 20000, "url": "http://slow.example.net/"}).json()
    assert r["action"] == "alert" and "exceeded" in " ".join(r["reasons"])
    assert client.post("/analyze", json={"html": DOCS}).json()["class"] == "benign"  # worker restarted


def test_admin_key_and_foreign_host(client, monkeypatch):
    monkeypatch.setenv("XDR_API_KEY", "k-test")
    assert client.post("/whitelist", json={"domain": "a.test"}).status_code == 401
    assert client.post("/whitelist", json={"domain": "a.test"}, headers={"X-API-Key": "k-test"}).status_code == 200
    assert client.get("/health", headers={"host": "attacker.example"}).status_code == 400
