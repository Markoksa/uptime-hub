"""End to end through the real HTML forms, once for each role: visitor, user and admin."""
import re
import time

from conftest import DISCORD


def add_monitor(b, name="Site", url="https://site.test/", **extra):
    data = {"name": name, "url": url, "interval": 60, **extra}
    return b.post("/monitors", data, page="/monitors/new")


def monitor_id(response) -> int:
    return int(re.search(r"/monitors/(\d+)", response.headers["location"]).group(1))


# ---------- visitor ----------
def test_visitor_is_sent_to_login_and_landing_page_works(app, browser):
    b = browser()
    assert b.get("/").status_code == 200
    for path in ("/dashboard", "/channels", "/account", "/admin", "/monitors/new"):
        r = b.get(path)
        assert r.status_code == 303 and r.headers["location"] == "/login", path
    assert b.http.get("/health").json() == {"status": "ok"}


def test_signup_rules_and_first_user_is_admin(app, browser):
    b = browser()
    assert b.http.post("/signup", data={"email": "nope", "password": "longenoughpass", "csrf": b.token("/signup")}).status_code == 400
    assert b.http.post("/signup", data={"email": "a@x.com", "password": "short", "csrf": b.token("/signup")}).status_code == 400
    b.signup("first@example.com")
    assert b.get("/admin").status_code == 200                                # first account became admin
    second = browser().signup("second@example.com")
    assert second.get("/admin").status_code == 403
    dup = browser()
    assert dup.http.post("/signup", data={"email": "SECOND@example.com", "password": "correct horse battery", "csrf": dup.token("/signup")}).status_code == 400


def test_login_logout_wrong_password_and_lockout(app, browser, alice):
    b = browser()
    assert b.login("alice@example.com", "wrong password!!").status_code == 400
    ok = b.login("alice@example.com")
    assert ok.status_code == 303 and b.get("/dashboard").status_code == 200
    b.post("/logout")
    assert b.get("/dashboard").status_code == 303
    attacker = browser()
    for _ in range(5):
        attacker.login("alice@example.com", "guess guess guess")
    assert attacker.login("alice@example.com").status_code == 429            # even the right password is locked out now


def test_forms_without_csrf_token_are_rejected(app, browser, alice):
    assert alice.http.post("/monitors", data={"name": "x", "url": "https://site.test/"}).status_code == 403
    assert alice.http.post("/logout").status_code == 403


def test_closed_signups(make_app, browser):
    closed = make_app(allow_signup=False)
    b = browser(closed)
    b.signup("owner@example.com")                                            # the very first account is still allowed
    other = browser(closed)
    assert other.http.get("/signup").status_code == 403
    assert other.http.post("/signup", data={"email": "x@y.com", "password": "correct horse battery", "csrf": "x"}).status_code == 403


# ---------- user ----------
def test_user_full_journey_down_and_recovery_with_alerts(app, browser, alice, world):
    world.pages["https://site.test/"] = (200, "<h1>Welcome</h1>")
    r = alice.post("/channels", {"kind": "discord", "target": DISCORD, "label": "Team"}, page="/channels")
    assert r.status_code == 303
    r = add_monitor(alice, expect_text="Welcome")
    mid = monitor_id(r)
    alice.post(f"/monitors/{mid}/check", page=f"/monitors/{mid}")
    assert "up" in alice.get("/dashboard").text and alice.get(f"/monitors/{mid}").status_code == 200

    world.pages["https://site.test/"] = (500, "boom")
    alice.post(f"/monitors/{mid}/check", page=f"/monitors/{mid}")
    assert world.posts == []                                                 # one failure is not an outage yet
    alice.post(f"/monitors/{mid}/check", page=f"/monitors/{mid}")
    assert len(world.posts) == 1 and "DOWN: Site" in world.posts[0][1]["content"]
    alice.post(f"/monitors/{mid}/check", page=f"/monitors/{mid}")
    assert len(world.posts) == 1                                             # no repeats while it stays down
    page = alice.get(f"/monitors/{mid}").text
    assert "ongoing" in page and "HTTP 500" in page and "delivered" in page

    world.pages["https://site.test/"] = (200, "<h1>Welcome back</h1>")
    alice.post(f"/monitors/{mid}/check", page=f"/monitors/{mid}")
    assert len(world.posts) == 2 and "RECOVERED: Site" in world.posts[1][1]["content"]
    assert "Was down for" in world.posts[1][1]["content"]


def test_expected_text_missing_counts_as_down(app, alice, world):
    world.pages["https://site.test/"] = (200, "maintenance page")
    mid = monitor_id(add_monitor(alice, expect_text="Welcome"))
    for _ in range(2):
        alice.post(f"/monitors/{mid}/check", page=f"/monitors/{mid}")
    assert "expected text missing" in alice.get(f"/monitors/{mid}").text


def test_monitor_form_validation(app, alice):
    assert add_monitor(alice, url="ftp://x").status_code == 400
    bad = alice.post("/monitors", {"name": "x", "url": "https://site.test/", "interval": 1}, page="/monitors/new")
    assert bad.status_code == 400 and "Interval" in bad.text
    assert alice.post("/monitors", {"name": " ", "url": "https://site.test/", "interval": 60}, page="/monitors/new").status_code == 400
    assert alice.post("/monitors", {"name": "x", "url": "https://site.test/", "interval": 60, "change_pct": 0}, page="/monitors/new").status_code == 400


def test_monitor_limit(make_app, browser, world):
    small = make_app(max_monitors=2)
    b = browser(small).signup("u@example.com")
    assert add_monitor(b, "a").status_code == 303 and add_monitor(b, "b").status_code == 303
    assert add_monitor(b, "c").status_code == 400


def test_pause_resume_delete(app, alice, world):
    world.pages["https://site.test/"] = (200, "ok")
    mid = monitor_id(add_monitor(alice))
    alice.post(f"/monitors/{mid}/pause", page=f"/monitors/{mid}")
    assert "paused" in alice.get("/dashboard").text
    alice.post(f"/monitors/{mid}/pause", page=f"/monitors/{mid}")
    alice.post(f"/monitors/{mid}/delete", page=f"/monitors/{mid}")
    assert alice.get(f"/monitors/{mid}").status_code == 404


def test_scheduler_respects_interval_pause_and_runs_all_due(app, alice, world):
    world.pages["https://site.test/"] = (200, "ok")
    world.pages["https://two.test/"] = (200, "ok")
    a = monitor_id(add_monitor(alice, "A"))
    add_monitor(alice, "B", url="https://two.test/")
    start = time.time() + 1000                                               # past the first check each monitor ran on creation
    assert alice.run_checks(now=start) == 2
    assert alice.run_checks(now=start + 30) == 0                             # interval is 60 s
    alice.post(f"/monitors/{a}/pause", page=f"/monitors/{a}")
    assert alice.run_checks(now=start + 100) == 1                            # paused one is skipped


def test_channel_rules(make_app, browser):
    full = make_app(telegram_bot_token="123:abc", smtp_host="smtp.test", max_channels=3)
    b = browser(full).signup("u@example.com")
    def add(kind, target):
        return b.post("/channels", {"kind": kind, "target": target}, page="/channels")
    assert add("discord", "https://evil.test/hook").status_code == 303
    assert "Use a Discord webhook" in b.get("/channels").text
    assert add("telegram", "not-a-number").status_code == 303
    assert "numeric Telegram chat id" in b.get("/channels").text
    assert add("email", "no-at-sign").status_code == 303
    assert "valid email" in b.get("/channels").text
    for kind, target in (("discord", DISCORD), ("telegram", "-100123"), ("email", "me@example.com"), ("discord", DISCORD)):
        add(kind, target)
    page = b.get("/channels").text
    assert page.count("Send test") == 3 and "at most 3" in page


def test_channels_unavailable_when_server_has_no_telegram_or_smtp(app, alice):
    alice.post("/channels", {"kind": "telegram", "target": "123"}, page="/channels")
    assert "not enabled" in alice.get("/channels").text


def test_channel_test_button_reports_success_and_failure(app, alice, world):
    alice.post("/channels", {"kind": "discord", "target": DISCORD, "label": "Team"}, page="/channels")
    cid = int(re.search(r"/channels/(\d+)/test", alice.get("/channels").text).group(1))
    alice.post(f"/channels/{cid}/test", page="/channels")
    assert "Test sent to Team" in alice.get("/channels").text and "Uptime Hub test" in world.posts[0][1]["content"]
    world.fail_posts = True
    alice.post(f"/channels/{cid}/test", page="/channels")
    assert "Test failed" in alice.get("/channels").text
    alice.post(f"/channels/{cid}/delete", page="/channels")
    assert "No channels yet" in alice.get("/channels").text


def test_failed_alert_is_logged_not_lost(app, alice, world):
    world.pages["https://site.test/"] = (500, "x")
    alice.post("/channels", {"kind": "discord", "target": DISCORD}, page="/channels")
    mid = monitor_id(add_monitor(alice))
    world.fail_posts = True
    for _ in range(2):
        alice.post(f"/monitors/{mid}/check", page=f"/monitors/{mid}")
    page = alice.get(f"/monitors/{mid}").text
    assert "<b>failed</b>" in page and "HTTPStatusError" in page


def test_password_change_and_account_delete(app, browser, alice):
    assert alice.post("/account/password", {"current": "wrong", "new": "a brand new password"}, page="/account").status_code == 400
    assert alice.post("/account/password", {"current": "correct horse battery", "new": "short"}, page="/account").status_code == 400
    assert alice.post("/account/password", {"current": "correct horse battery", "new": "a brand new password"}, page="/account").status_code == 303
    fresh = browser()
    assert fresh.login("alice@example.com").status_code == 400
    assert fresh.login("alice@example.com", "a brand new password").status_code == 303
    assert alice.post("/account/delete", {"password": "nope"}, page="/account").status_code == 400
    assert alice.post("/account/delete", {"password": "a brand new password"}, page="/account").status_code == 303
    assert browser().login("alice@example.com", "a brand new password").status_code == 400


# ---------- isolation between users ----------
def test_users_cannot_touch_each_others_data(app, browser, alice, world):
    world.pages["https://site.test/"] = (200, "ok")
    mid = monitor_id(add_monitor(alice))
    alice.post("/channels", {"kind": "discord", "target": DISCORD}, page="/channels")
    cid = int(re.search(r"/channels/(\d+)/test", alice.get("/channels").text).group(1))
    bob = browser().signup("bob@example.com")
    assert bob.get(f"/monitors/{mid}").status_code == 404
    for action in ("pause", "check", "delete"):
        assert bob.post(f"/monitors/{mid}/{action}", page="/dashboard").status_code == 404
    assert bob.post(f"/channels/{cid}/test", page="/dashboard").status_code == 404
    assert bob.post(f"/channels/{cid}/delete", page="/dashboard").status_code == 404
    assert "Site" not in bob.get("/dashboard").text and DISCORD[-6:] not in bob.get("/channels").text
    assert alice.get(f"/monitors/{mid}").status_code == 200


def test_bob_never_receives_alices_alerts(app, browser, alice, world):
    world.pages["https://site.test/"] = (500, "x")
    alice.post("/channels", {"kind": "discord", "target": DISCORD}, page="/channels")
    bob = browser().signup("bob@example.com")
    bob.post("/channels", {"kind": "discord", "target": "https://discord.com/api/webhooks/999/bob"}, page="/channels")
    mid = monitor_id(add_monitor(alice))
    for _ in range(2):
        alice.post(f"/monitors/{mid}/check", page=f"/monitors/{mid}")
    assert [url for url, _ in world.posts] == [DISCORD]


# ---------- public status page ----------
def test_public_status_page_shows_only_public_monitors(app, browser, alice, world):
    world.pages["https://site.test/"] = (200, "ok")
    world.pages["https://secret.test/"] = (200, "ok")
    add_monitor(alice, "Public site", public="1")
    add_monitor(alice, "Internal admin tool", url="https://secret.test/")
    alice.run_checks()
    uid = 2
    anon = browser()
    page = anon.get(f"/status/{uid}")
    assert page.status_code == 200 and "Public site" in page.text and "Internal admin tool" not in page.text
    assert "All systems operational" in page.text
    assert anon.get("/status/999").status_code == 404


# ---------- admin ----------
def test_admin_panel_and_user_management(app, browser, admin, alice, world):
    page = admin.get("/admin").text
    assert "admin@example.com" in page and "alice@example.com" in page
    alice_id = int(re.search(r"/admin/users/(\d+)/disable", page).group(1))
    assert admin.post(f"/admin/users/{alice_id}/disable", page="/admin").status_code == 303
    assert alice.get("/dashboard").status_code == 303                       # session stops working at once
    assert browser().login("alice@example.com").status_code == 400
    assert "disabled" in admin.get("/admin").text
    admin.post(f"/admin/users/{alice_id}/enable", page="/admin")
    assert alice.login("alice@example.com").status_code == 303
    admin.post(f"/admin/users/{alice_id}/promote", page="/admin")
    assert alice.get("/admin").status_code == 200
    admin.post(f"/admin/users/{alice_id}/demote", page="/admin")
    assert alice.get("/admin").status_code == 403
    assert admin.post("/admin/users/1/bogus", page="/admin").status_code == 404
    assert admin.post("/admin/users/9999/disable", page="/admin").status_code == 404


def test_admin_cannot_lock_themselves_out_and_regular_users_cannot_manage(app, browser, admin, alice):
    admin.post("/admin/users/1/disable", page="/admin")
    admin.post("/admin/users/1/demote", page="/admin")
    assert admin.get("/admin").status_code == 200
    assert alice.post("/admin/users/1/disable", page="/dashboard").status_code == 403
    assert alice.post("/admin/users/2/promote", page="/dashboard").status_code == 403


def test_last_admin_cannot_delete_account(app, admin):
    r = admin.post("/account/delete", {"password": "correct horse battery"}, page="/account")
    assert r.status_code == 400 and "only admin" in r.text


def test_disabled_users_monitors_are_not_checked(app, admin, alice, world):
    world.pages["https://site.test/"] = (200, "ok")
    add_monitor(alice)
    admin.post("/admin/users/2/disable", page="/admin")
    assert admin.run_checks() == 0


def test_admin_stats_count_failed_alerts(app, admin, alice, world):
    world.pages["https://site.test/"] = (500, "x")
    alice.post("/channels", {"kind": "discord", "target": DISCORD}, page="/channels")
    mid = monitor_id(add_monitor(alice))
    world.fail_posts = True
    for _ in range(2):
        alice.post(f"/monitors/{mid}/check", page=f"/monitors/{mid}")
    page = admin.get("/admin").text
    assert re.search(r"<b>1</b>failed alerts", page) and re.search(r"<b[^>]*>1</b>down now", page)


# ---------- safety ----------
def test_private_addresses_are_blocked_on_a_real_deployment(make_app, browser):
    public = make_app(allow_private_targets=False)
    b = browser(public).signup("u@example.com")
    for url in ("http://127.0.0.1/", "http://localhost:8080/", "http://169.254.169.254/latest/meta-data/", "http://10.0.0.5/", "http://[::1]/"):
        r = b.post("/monitors", {"name": "x", "url": url, "interval": 60}, page="/monitors/new")
        assert r.status_code == 400 and "cannot be monitored" in r.text, url
    assert b.post("/monitors", {"name": "x", "url": "file:///etc/passwd", "interval": 60}, page="/monitors/new").status_code == 400
