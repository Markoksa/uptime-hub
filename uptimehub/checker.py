import asyncio
import time
from dataclasses import dataclass

import httpx

from . import anomaly, certs, fingerprint
from .alerts import deliver
from .config import Settings
from .db import connect
from .security import target_error

CERT_WARN_DAYS = 14
CERT_RECHECK_SECONDS = 6 * 3600
BASELINE_CHECKS = 50


@dataclass
class Context:
    settings: Settings
    client: httpx.AsyncClient
    ca_file: str | None = None      # lets tests trust a local self-signed certificate


def human_duration(seconds: float) -> str:
    seconds = int(seconds)
    if seconds < 90:
        return f"{seconds}s"
    if seconds < 5400:
        return f"{seconds // 60} min"
    return f"{seconds / 3600:.1f} h"


async def notify(ctx: Context, conn, monitor, event: str, subject: str, body: str) -> None:
    for ch in conn.execute("SELECT * FROM channels WHERE user_id=?", (monitor["user_id"],)).fetchall():
        try:
            await deliver(ctx.client, ctx.settings, ch["kind"], ch["target"], subject, body)
            ok, detail = 1, None
        except Exception as exc:
            ok, detail = 0, f"{type(exc).__name__}: {exc}"[:300]
        conn.execute(
            "INSERT INTO alert_log (monitor_id, ts, channel_label, kind, event, ok, detail) VALUES (?,?,?,?,?,?,?)",
            (monitor["id"], time.time(), ch["label"], ch["kind"], event, ok, detail),
        )
    conn.commit()


async def probe(ctx: Context, monitor) -> tuple[bool, int | None, float, str | None, str]:
    """One HTTP request. Returns ok, status code, latency in ms, error and the response body."""
    blocked = await target_error(monitor["url"], ctx.settings.allow_private_targets)
    if blocked:
        return False, None, 0.0, blocked, ""
    start = time.perf_counter()
    try:
        resp = await ctx.client.get(monitor["url"], timeout=ctx.settings.request_timeout, follow_redirects=False)
    except httpx.TimeoutException:
        return False, None, (time.perf_counter() - start) * 1000, "timeout", ""
    except httpx.HTTPError as exc:
        return False, None, (time.perf_counter() - start) * 1000, type(exc).__name__, ""
    latency = (time.perf_counter() - start) * 1000
    text = resp.text
    if resp.status_code >= 400:
        return False, resp.status_code, latency, f"HTTP {resp.status_code}", text
    if monitor["expect_text"] and monitor["expect_text"] not in text:
        return False, resp.status_code, latency, "expected text missing", text
    return True, resp.status_code, latency, None, text


async def check_monitor(ctx: Context, monitor_id: int, now: float | None = None) -> None:
    """Run one check for a monitor, store it and send any alerts it triggers."""
    now = now or time.time()
    conn = connect(ctx.settings.database_path)
    try:
        monitor = conn.execute("SELECT * FROM monitors WHERE id=?", (monitor_id,)).fetchone()
        if monitor is None:
            return
        ok, code, latency, error, body = await probe(ctx, monitor)
        conn.execute(
            "INSERT INTO checks (monitor_id, ts, ok, status_code, latency_ms, error) VALUES (?,?,?,?,?,?)",
            (monitor_id, now, int(ok), code, round(latency, 1), error),
        )
        fail_count = 0 if ok else monitor["fail_count"] + 1
        status = monitor["status"]
        name = f'{monitor["name"]} ({monitor["url"]})'

        if not ok and fail_count >= ctx.settings.fail_threshold and status != "down":
            status = "down"
            conn.execute("INSERT INTO incidents (monitor_id, started, reason) VALUES (?,?,?)", (monitor_id, now, error))
            conn.execute("UPDATE monitors SET status=?, fail_count=?, last_checked=? WHERE id=?", (status, fail_count, now, monitor_id))
            conn.commit()
            await notify(ctx, conn, monitor, "down", f"DOWN: {monitor['name']}", f"{name}\nReason: {error}")
        elif ok and status == "down":
            incident = conn.execute("SELECT * FROM incidents WHERE monitor_id=? AND ended IS NULL ORDER BY id DESC LIMIT 1", (monitor_id,)).fetchone()
            conn.execute("UPDATE incidents SET ended=? WHERE monitor_id=? AND ended IS NULL", (now, monitor_id))
            status = "up"
            conn.execute("UPDATE monitors SET status=?, fail_count=0, last_checked=? WHERE id=?", (status, now, monitor_id))
            conn.commit()
            down_for = human_duration(now - incident["started"]) if incident else "unknown time"
            await notify(ctx, conn, monitor, "recovered", f"RECOVERED: {monitor['name']}", f"{name}\nWas down for {down_for}.")
        else:
            if ok and status == "unknown":
                status = "up"
            conn.execute("UPDATE monitors SET status=?, fail_count=?, last_checked=? WHERE id=?", (status, fail_count, now, monitor_id))
            conn.commit()

        if ok:
            await _after_success(ctx, conn, monitor, body, latency, now)
    finally:
        conn.close()


async def _after_success(ctx: Context, conn, monitor, body: str, latency: float, now: float) -> None:
    monitor_id, name = monitor["id"], f'{monitor["name"]} ({monitor["url"]})'

    if monitor["watch_changes"]:
        text = fingerprint.normalize(body)
        old = monitor["baseline_text"]
        if old is None:
            conn.execute("UPDATE monitors SET baseline_text=? WHERE id=?", (text, monitor_id))
        else:
            ratio = fingerprint.change_ratio(old, text)
            if ratio * 100 >= monitor["change_pct"]:
                conn.execute("UPDATE monitors SET baseline_text=? WHERE id=?", (text, monitor_id))
                conn.commit()
                summary = fingerprint.describe_change(old, text)
                await notify(ctx, conn, monitor, "changed", f"CHANGED: {monitor['name']}", f"{name}\n{ratio * 100:.0f}% of the page text changed.\n{summary}")
        conn.commit()

    rows = conn.execute(
        "SELECT latency_ms FROM checks WHERE monitor_id=? AND ok=1 AND ts<? ORDER BY ts DESC LIMIT ?", (monitor_id, now, BASELINE_CHECKS)
    ).fetchall()
    history = [r[0] for r in rows]
    if anomaly.is_anomalous(latency, history):
        streak = monitor["slow_streak"] + 1
        conn.execute("UPDATE monitors SET slow_streak=? WHERE id=?", (streak, monitor_id))
        if streak >= anomaly.STREAK_NEEDED and not monitor["slow"]:
            conn.execute("UPDATE monitors SET slow=1 WHERE id=?", (monitor_id,))
            conn.commit()
            mid, _ = anomaly.baseline(history)
            await notify(ctx, conn, monitor, "slow", f"SLOW: {monitor['name']}",
                         f"{name}\nResponses take {latency:.0f} ms, normally about {mid:.0f} ms (last {streak} checks).")
    elif monitor["slow_streak"] or monitor["slow"]:
        conn.execute("UPDATE monitors SET slow_streak=0, slow=0 WHERE id=?", (monitor_id,))
        if monitor["slow"]:
            conn.commit()
            await notify(ctx, conn, monitor, "slow_recovered", f"BACK TO NORMAL: {monitor['name']}", f"{name}\nResponse time is normal again ({latency:.0f} ms).")
    conn.commit()

    if monitor["url"].startswith("https://") and (monitor["cert_checked"] is None or now - monitor["cert_checked"] >= CERT_RECHECK_SECONDS):
        days = await certs.days_left(monitor["url"], ca_file=ctx.ca_file)
        conn.execute("UPDATE monitors SET cert_checked=?, cert_days=? WHERE id=?", (now, days, monitor_id))
        if days is not None and days <= CERT_WARN_DAYS and not monitor["cert_alerted"]:
            conn.execute("UPDATE monitors SET cert_alerted=1 WHERE id=?", (monitor_id,))
            conn.commit()
            await notify(ctx, conn, monitor, "cert", f"CERTIFICATE EXPIRING: {monitor['name']}",
                         f"{name}\nThe TLS certificate expires in {max(days, 0)} days.")
        elif days is not None and days > CERT_WARN_DAYS and monitor["cert_alerted"]:
            conn.execute("UPDATE monitors SET cert_alerted=0 WHERE id=?", (monitor_id,))
        conn.commit()


async def run_due(ctx: Context, now: float | None = None) -> int:
    """Check every monitor that is due. Returns how many were checked."""
    now = now or time.time()
    conn = connect(ctx.settings.database_path)
    try:
        due = conn.execute(
            """SELECT m.id FROM monitors m JOIN users u ON u.id = m.user_id
               WHERE m.paused = 0 AND u.disabled = 0 AND (m.last_checked IS NULL OR m.last_checked + m.interval_s <= ?)""",
            (now,),
        ).fetchall()
    finally:
        conn.close()
    await asyncio.gather(*(check_monitor(ctx, r["id"], now) for r in due))
    return len(due)


def prune(settings: Settings, now: float | None = None) -> None:
    cutoff = (now or time.time()) - settings.retention_days * 86400
    conn = connect(settings.database_path)
    try:
        conn.execute("DELETE FROM checks WHERE ts < ?", (cutoff,))
        conn.execute("DELETE FROM alert_log WHERE ts < ?", (cutoff,))
        conn.execute("DELETE FROM login_attempts WHERE ts < ?", (cutoff,))
        conn.commit()
    finally:
        conn.close()


async def scheduler_loop(ctx: Context) -> None:
    """Runs forever. A failing tick is logged and never stops the loop (self-healing)."""
    last_prune = 0.0
    while True:
        try:
            await run_due(ctx)
            if time.time() - last_prune > 3600:
                await asyncio.to_thread(prune, ctx.settings)
                last_prune = time.time()
        except Exception as exc:
            print(f"[scheduler] tick failed: {type(exc).__name__}: {exc}")
        await asyncio.sleep(ctx.settings.tick_seconds)
