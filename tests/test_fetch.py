"""The page downloader used by the link checker. No test reaches the network."""
import socket

import httpx
import pytest

from src.fetch import FetchError, fetch, normalise

ADDRESSES = {"public.test": "93.184.216.34", "sneaky.test": "93.184.216.34", "lab.test": "172.18.0.5",
             "router.test": "192.168.1.1", "meta.test": "169.254.169.254", "me.test": "127.0.0.1"}


@pytest.fixture(autouse=True)
def names(monkeypatch):
    def lookup(host, *args, **kwargs):
        if host not in ADDRESSES:
            raise socket.gaierror("unknown name")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ADDRESSES[host], 0))]

    monkeypatch.setattr(socket, "getaddrinfo", lookup)
    monkeypatch.delenv("XDR_LAB_HOSTS", raising=False)


def site(request: httpx.Request) -> httpx.Response:
    path = request.url.path
    if path == "/moved":
        return httpx.Response(302, headers={"location": "/login"})
    if path == "/inside":
        return httpx.Response(302, headers={"location": "http://router.test/admin"})
    if path == "/loop":
        return httpx.Response(302, headers={"location": "/loop"})
    if path == "/blocked":
        return httpx.Response(403, headers={"content-type": "text/html"}, text="no robots")
    if path == "/file":
        return httpx.Response(200, headers={"content-type": "application/pdf"}, content=b"%PDF")
    return httpx.Response(200, headers={"content-type": "text/html; charset=utf-8"}, text="<p>sign in</p>")


def get(link):
    return fetch(link, transport=httpx.MockTransport(site))


def test_page_and_redirect():
    assert get("public.test/login") == ("https://public.test/login", "<p>sign in</p>")  # https is assumed
    assert get("http://public.test/moved")[0] == "http://public.test/login"


@pytest.mark.parametrize("link", ["http://router.test/", "http://meta.test/latest/", "http://me.test:8000/health",
                                  "http://sneaky.test/inside", "http://lab.test/"])
def test_internal_addresses_are_refused(link):
    with pytest.raises(FetchError, match="internal"):
        get(link)


def test_lab_names_are_allowed_when_listed(monkeypatch):
    monkeypatch.setenv("XDR_LAB_HOSTS", "intranet.test, lab.test")
    assert get("http://lab.test/")[1] == "<p>sign in</p>"


@pytest.mark.parametrize("link, why", [
    ("", "Paste a link"), ("ftp://public.test/x", "Only web links"), ("javascript://public.test/alert(1)", "Only web links"),
    ("not a link", "Only web links"), ("http://nowhere.test/", "does not exist"),
    ("http://public.test/blocked", "refuses"), ("http://public.test/file", "not a web page"),
    ("http://public.test/loop", "too many times")])
def test_reasons_for_no_page(link, why):
    with pytest.raises(FetchError, match=why):
        get(link)


def test_normalise_keeps_a_given_scheme():
    assert normalise("  http://a.example/x ") == "http://a.example/x"
