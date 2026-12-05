"""The distinctive parts: noise-aware change detection, learned latency baselines, certificate expiry,
and every alert channel."""
import asyncio
import http.server
import re
import socket
import ssl
import subprocess
import threading
import time

import pytest

from uptimehub import anomaly, certs, checker, fingerprint
from uptimehub.charts import latency_chart, uptime_bars
from uptimehub.db import connect
from conftest import DISCORD
from test_roles import add_monitor, monitor_id

PAGE = """<html><head><script>var t=1</script><style>p{}</style></head><body>
<h1>Pricing</h1><p>Basic plan costs 9 dollars per month with email support included.</p>
<p>Pro plan costs 29 dollars per month with phone support and a dedicated manager.</p>
<footer>Updated @STAMP@ - @VIEWS@ views - session @TOKEN@ - (c) 2026</footer></body></html>"""


def page(stamp="2026-12-04 10:00:00", views="12,345", token="a9f3c2d1e8b74a60f1c2d3e4f5a6b7c8"):
    return PAGE.replace("@STAMP@", stamp).replace("@VIEWS@", views).replace("@TOKEN@", token)


# ---------- fingerprint ----------
def test_noise_is_ignored():
    a = fingerprint.normalize(page())
    b = fingerprint.normalize(page(stamp="2026-12-05 23:59:01", views="98,765", token="00112233445566778899aabbccddeeff"))
    assert a == b
    assert fingerprint.change_ratio(a, b) == 0.0
    assert "var t" not in a and "p{}" not in a                       # scripts and styles are not content


def test_real_change_is_detected_and_described():
    old = fingerprint.normalize(page())
    new = fingerprint.normalize(page().replace("9 dollars", "12 dollars").replace("phone support", "chat support"))
    ratio = fingerprint.change_ratio(old, new)
    assert 0.05 < ratio < 0.8
    summary = fingerprint.describe_change(old, new)
    assert "+ Basic plan costs 12 dollars" in summary and "- Basic plan costs 9 dollars" in summary


def test_relative_times_and_ids_are_masked():
    text = fingerprint.normalize("<p>Posted 5 minutes ago by id 3f2504e0-4f89-11d3-9a0c-0305e82c3301 at 14:05</p>")
    assert "5 minutes" not in text and "3f2504e0" not in text and "14:05" not in text


def test_completely_different_page_scores_high():
    assert fingerprint.change_ratio(fingerprint.normalize(page()), fingerprint.normalize("<p>Site is under new management now</p>")) > 0.9
    assert fingerprint.change_ratio("", "") == 0.0


# ---------- anomaly ----------
def test_latency_baseline_is_learned_per_monitor():
    steady = [100.0 + (i % 5) for i in range(40)]
    assert anomaly.is_anomalous(450, steady)
    assert not anomaly.is_anomalous(130, steady)                      # a bit slower is not an incident
    slow_site = [2000.0 + (i % 7) * 120 for i in range(40)]
    assert not anomaly.is_anomalous(2600, slow_site)                  # normal for this site, though slow in absolute terms
    assert anomaly.is_anomalous(9000, slow_site)
    assert not anomaly.is_anomalous(5000, steady[:10])                # not enough history to judge


def test_one_outlier_does_not_move_the_baseline():
    history = [100.0] * 30 + [9000.0]
    mid, _ = anomaly.baseline(history)
    assert mid == 100.0


def seed_history(app, monitor_id: int, latency=50.0, n=30):
    conn = connect(app.state.settings.database_path)
    now = time.time()
    conn.executemany("INSERT INTO checks (monitor_id, ts, ok, status_code, latency_ms) VALUES (?,?,1,200,?)",
                     [(monitor_id, now - 3600 + i, latency) for i in range(n)])
    conn.commit()
    conn.close()


def test_slow_alert_after_three_anomalous_checks_then_back_to_normal(app, alice, world):
    world.pages["https://site.test/"] = (200, "ok")
    alice.post("/channels", {"kind": "discord", "target": DISCORD}, page="/channels")
    mid = monitor_id(add_monitor(alice))
    seed_history(app, mid)
    world.delay = 0.4
    for i in range(2):
        alice.post(f"/monitors/{mid}/check", page=f"/monitors/{mid}")
    assert world.posts == []                                          # two slow checks are not enough
    alice.post(f"/monitors/{mid}/check", page=f"/monitors/{mid}")
    assert len(world.posts) == 1 and "SLOW: Site" in world.posts[0][1]["content"]
    assert "normally about 50 ms" in world.posts[0][1]["content"]
    alice.post(f"/monitors/{mid}/check", page=f"/monitors/{mid}")
    assert len(world.posts) == 1                                      # no repeat
    world.delay = 0
    alice.post(f"/monitors/{mid}/check", page=f"/monitors/{mid}")
    assert "BACK TO NORMAL" in world.posts[-1][1]["content"]


def test_change_alert_ignores_noise_but_catches_real_edits(app, alice, world):
    world.pages["https://site.test/"] = (200, page())
    alice.post("/channels", {"kind": "discord", "target": DISCORD}, page="/channels")
    mid = monitor_id(add_monitor(alice, watch_changes="1", change_pct="5"))
    check = lambda: alice.post(f"/monitors/{mid}/check", page=f"/monitors/{mid}")
    check(); check()
    world.pages["https://site.test/"] = (200, page(stamp="2026-12-06 08:30:00", views="55,001", token="ffffffffffffffffffffffffffffffff"))
    check()
    assert world.posts == []                                          # only noise changed
    world.pages["https://site.test/"] = (200, page().replace("9 dollars", "12 dollars").replace("29 dollars", "39 dollars"))
    check()
    assert len(world.posts) == 1
    body = world.posts[0][1]["content"]
    assert "CHANGED: Site" in body and "+ Basic plan costs 12 dollars" in body
    check()
    assert len(world.posts) == 1                                      # the new version became the baseline


def test_change_below_threshold_is_ignored(app, alice, world):
    world.pages["https://site.test/"] = (200, page())
    alice.post("/channels", {"kind": "discord", "target": DISCORD}, page="/channels")
    mid = monitor_id(add_monitor(alice, watch_changes="1", change_pct="60"))
    for _ in range(2):
        alice.post(f"/monitors/{mid}/check", page=f"/monitors/{mid}")
    world.pages["https://site.test/"] = (200, page().replace("9 dollars", "12 dollars"))
    alice.post(f"/monitors/{mid}/check", page=f"/monitors/{mid}")
    assert world.posts == []


# ---------- certificates ----------
@pytest.fixture
def tls_server(tmp_path):
    cert, key = tmp_path / "c.pem", tmp_path / "k.pem"
    result = subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(cert),
                             "-days", "5", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost"], capture_output=True)
    if result.returncode:
        pytest.skip("openssl not available")
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200); self.end_headers(); self.wfile.write(b"secure ok")
        def log_message(self, *a): pass
    server = http.server.HTTPServer(("127.0.0.1", 0), H)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"https://localhost:{server.server_address[1]}/", str(cert)
    server.shutdown()


def test_certificate_days_left_reads_a_real_certificate(tls_server):
    url, ca = tls_server
    assert asyncio.run(certs.days_left(url, ca_file=ca)) in (4, 5)
    assert asyncio.run(certs.days_left(url)) is None                  # untrusted certificate: no reading
    assert asyncio.run(certs.days_left("http://plain.test/")) is None
    assert asyncio.run(certs.days_left("https://localhost:1/")) is None


def test_expiring_certificate_triggers_one_alert(app, alice, world, tls_server):
    url, ca = tls_server
    world.pages[url] = (200, "ok")
    alice.post("/channels", {"kind": "discord", "target": DISCORD}, page="/channels")
    mid = monitor_id(add_monitor(alice, url=url))
    app.state.ctx.ca_file = ca
    check = lambda: alice.post(f"/monitors/{mid}/check", page=f"/monitors/{mid}")
    check()
    posts = [p for p in world.posts if "CERTIFICATE EXPIRING" in p[1]["content"]]
    assert len(posts) == 1 and "expires in" in posts[0][1]["content"]
    conn = connect(app.state.settings.database_path)
    conn.execute("UPDATE monitors SET cert_checked=1 WHERE id=?", (mid,))
    conn.commit(); conn.close()
    check()
    assert len([p for p in world.posts if "CERTIFICATE EXPIRING" in p[1]["content"]]) == 1   # not repeated
    assert "certificate valid" in alice.get(f"/monitors/{mid}").text


# ---------- channels ----------
def test_telegram_and_email_alerts_are_delivered(make_app, browser, world, monkeypatch):
    sent = {}
    class FakeSMTP:
        def __init__(self, host, port, timeout=None): sent["server"] = (host, port)
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def starttls(self): sent["tls"] = True
        def login(self, user, password): sent["login"] = (user, password)
        def send_message(self, msg): sent["msg"] = msg
    monkeypatch.setattr("uptimehub.alerts.smtplib.SMTP", FakeSMTP)
    app = make_app(telegram_bot_token="111:tok", smtp_host="smtp.test", smtp_port=587, smtp_user="bot", smtp_password="pw", smtp_from="alerts@hub.test")
    b = browser(app).signup("u@example.com")
    b.post("/channels", {"kind": "telegram", "target": "424242", "label": "TG"}, page="/channels")
    b.post("/channels", {"kind": "email", "target": "me@example.com", "label": "Mail"}, page="/channels")
    world.pages["https://site.test/"] = (503, "down")
    mid = monitor_id(add_monitor(b))
    for _ in range(2):
        b.post(f"/monitors/{mid}/check", page=f"/monitors/{mid}")
    url, payload = world.posts[0]
    assert url == "https://api.telegram.org/bot111:tok/sendMessage" and payload["chat_id"] == "424242" and "DOWN: Site" in payload["text"]
    msg = sent["msg"]
    assert msg["To"] == "me@example.com" and msg["From"] == "alerts@hub.test" and "DOWN: Site" in msg["Subject"]
    assert sent["tls"] and sent["login"] == ("bot", "pw") and sent["server"] == ("smtp.test", 587)
    assert b.get(f"/monitors/{mid}").text.count("delivered") == 2


# ---------- engine ----------
def test_scheduler_loop_survives_a_failing_tick(app, monkeypatch):
    calls = []
    async def flaky(ctx):
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("database is locked")
    monkeypatch.setattr(checker, "run_due", flaky)
    app.state.ctx.settings.tick_seconds = 0.01
    async def go():
        task = asyncio.create_task(checker.scheduler_loop(app.state.ctx))
        await asyncio.sleep(0.2)
        task.cancel()
    asyncio.run(go())
    assert len(calls) >= 3                                            # it kept going after the first tick blew up


def test_old_data_is_pruned(app, alice, world):
    world.pages["https://site.test/"] = (200, "ok")
    mid = monitor_id(add_monitor(alice))
    conn = connect(app.state.settings.database_path)
    now = time.time()
    conn.execute("INSERT INTO checks (monitor_id, ts, ok, latency_ms) VALUES (?,?,1,5)", (mid, now - 40 * 86400))
    conn.execute("INSERT INTO checks (monitor_id, ts, ok, latency_ms) VALUES (?,?,1,5)", (mid, now - 86400))
    conn.commit()
    checker.prune(app.state.settings, now)
    assert conn.execute("SELECT COUNT(*) FROM checks WHERE ts < ?", (now - 30 * 86400,)).fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM checks WHERE ts > ?", (now - 2 * 86400,)).fetchone()[0] >= 1
    conn.close()


def test_charts_render_failures_and_missing_data():
    assert "Not enough data" in latency_chart([])
    svg = latency_chart([(1, True, 100.0), (2, False, None), (3, True, 250.0)])
    assert svg.startswith("<svg") and "polyline" in svg and "e5484d" in svg
    bars = uptime_bars([("Dec 01", 100.0), ("Dec 02", 98.5), ("Dec 03", 40.0), ("Dec 04", None)])
    assert bars.count('class="bar"') == 4 and "no data" in bars


def test_unreachable_host_is_reported_as_down(app, alice, world):
    mid = monitor_id(add_monitor(alice, url="https://nothing.test/"))     # the fake internet answers 404 for unknown pages
    for _ in range(2):
        alice.post(f"/monitors/{mid}/check", page=f"/monitors/{mid}")
    assert "HTTP 404" in alice.get(f"/monitors/{mid}").text and "down" in alice.get("/dashboard").text


def test_price_changes_are_never_masked_as_noise():
    old = fingerprint.normalize("<p>Pro plan costs 129 dollars a month</p><p>Free shipping on orders over 2000 EGP</p>")
    new = fingerprint.normalize("<p>Pro plan costs 149 dollars a month</p><p>Free shipping on orders over 2000 EGP</p>")
    assert old != new and fingerprint.change_ratio(old, new) > 0


def test_secret_key_is_generated_once_and_reused(tmp_path):
    from uptimehub.config import Settings, ensure_secret
    settings = Settings(database_path=str(tmp_path / "x.db"), secret_key="")
    first = ensure_secret(settings)
    assert len(first) > 40 and ensure_secret(settings) == first
    assert ensure_secret(Settings(database_path=str(tmp_path / "x.db"), secret_key="mine")) == "mine"
