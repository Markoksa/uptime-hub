import asyncio
import re
import sqlite3
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path

import httpx
from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware

from . import security
from .alerts import KINDS, deliver, validate_target
from .charts import latency_chart, uptime_bars
from .checker import Context, check_monitor, human_duration, scheduler_loop
from .config import Settings, ensure_secret
from .db import connect, init_db

BASE = Path(__file__).parent
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class NeedLogin(Exception):
    pass


def create_app(settings: Settings | None = None, client: httpx.AsyncClient | None = None) -> FastAPI:
    settings = settings or Settings()
    init_db(settings.database_path)
    templates = Jinja2Templates(directory=str(BASE / "templates"))
    templates.env.filters["ago"] = lambda ts: human_duration(time.time() - ts) + " ago" if ts else "never"
    templates.env.filters["stamp"] = lambda ts: datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC") if ts else ""

    http = client or httpx.AsyncClient(headers={"User-Agent": "uptime-hub/1.0"})
    ctx = Context(settings, http)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        task = asyncio.create_task(scheduler_loop(ctx)) if settings.run_scheduler else None
        yield
        if task:
            task.cancel()
        if client is None:
            await http.aclose()

    app = FastAPI(title="Uptime Hub", lifespan=lifespan)
    app.state.settings = settings
    app.state.ctx = ctx
    app.add_middleware(SessionMiddleware, secret_key=ensure_secret(settings), same_site="lax",
                       https_only=settings.secure_cookies, max_age=14 * 86400)

    def db():
        conn = connect(settings.database_path)
        try:
            yield conn
        finally:
            conn.close()

    def render(request: Request, name: str, status_code: int = 200, **ctx):
        token = request.session.get("csrf") or security.new_csrf_token()
        request.session["csrf"] = token
        flash = request.session.pop("flash", None)
        return templates.TemplateResponse(request, name, {"csrf": token, "flash": flash, "user": getattr(request.state, "user", None), **ctx}, status_code=status_code)

    def redirect(request: Request, url: str, message: str | None = None):
        if message:
            request.session["flash"] = message
        return RedirectResponse(url, status_code=303)

    def current_user(request: Request, conn: sqlite3.Connection = Depends(db)):
        uid = request.session.get("uid")
        user = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone() if uid else None
        if user is None or user["disabled"]:
            request.session.clear()
            raise NeedLogin()
        request.state.user = user
        return user

    def admin_only(user=Depends(current_user)):
        if not user["is_admin"]:
            raise HTTPException(403, "Admins only")
        return user

    async def csrf(request: Request):
        if request.method == "POST":
            form = await request.form()
            expected = request.session.get("csrf")
            if not expected or form.get("csrf") != expected:
                raise HTTPException(403, "Invalid or missing CSRF token")

    def own_monitor(conn, user, monitor_id: int):
        row = conn.execute("SELECT * FROM monitors WHERE id=? AND user_id=?", (monitor_id, user["id"])).fetchone()
        if row is None:
            raise HTTPException(404, "Monitor not found")
        return row

    @app.exception_handler(NeedLogin)
    async def _need_login(request: Request, exc: NeedLogin):
        return RedirectResponse("/login", status_code=303)

    @app.exception_handler(HTTPException)
    async def _http_error(request: Request, exc: HTTPException):
        if "text/html" in request.headers.get("accept", ""):
            return templates.TemplateResponse(request, "error.html", {"code": exc.status_code, "message": exc.detail, "user": None, "flash": None, "csrf": ""}, status_code=exc.status_code)
        return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)

    def uptime_pct(conn, monitor_id: int, since: float) -> float | None:
        row = conn.execute("SELECT COUNT(*), SUM(ok) FROM checks WHERE monitor_id=? AND ts>=?", (monitor_id, since)).fetchone()
        return None if not row[0] else 100.0 * (row[1] or 0) / row[0]

    def daily_uptime(conn, monitor_id: int, days: int = 30):
        now = time.time()
        start = now - days * 86400
        buckets: dict[int, list[int]] = {}
        for r in conn.execute("SELECT ts, ok FROM checks WHERE monitor_id=? AND ts>=?", (monitor_id, start)):
            b = buckets.setdefault(int((r["ts"] - start) // 86400), [0, 0])
            b[0] += 1
            b[1] += r["ok"]
        out = []
        for d in range(days):
            label = datetime.fromtimestamp(start + d * 86400, timezone.utc).strftime("%b %d")
            b = buckets.get(d)
            out.append((label, None if not b else 100.0 * b[1] / b[0]))
        return out

    # ---------- auth ----------
    @app.get("/health")
    def health():
        return {"status": "ok"}

    @app.get("/", response_class=HTMLResponse)
    def home(request: Request, conn=Depends(db)):
        uid = request.session.get("uid")
        if not uid:
            return render(request, "landing.html", allow_signup=settings.allow_signup)
        return redirect(request, "/dashboard")

    @app.get("/signup", response_class=HTMLResponse)
    def signup_page(request: Request, conn=Depends(db)):
        if not settings.allow_signup and conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] > 0:
            raise HTTPException(403, "Sign-ups are closed")
        return render(request, "signup.html")

    @app.post("/signup", dependencies=[Depends(csrf)])
    def signup(request: Request, email: str = Form(...), password: str = Form(...), conn=Depends(db)):
        email = email.strip().lower()
        first_user = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0
        if not settings.allow_signup and not first_user:
            raise HTTPException(403, "Sign-ups are closed")
        error = None
        if not EMAIL_RE.match(email):
            error = "Enter a valid email address."
        elif len(password) < 10:
            error = "Password must be at least 10 characters."
        elif conn.execute("SELECT 1 FROM users WHERE email=?", (email,)).fetchone():
            error = "That email is already registered."
        if error:
            return render(request, "signup.html", status_code=400, error=error, email=email)
        cur = conn.execute("INSERT INTO users (email, pw_hash, is_admin, created_at) VALUES (?,?,?,?)",
                           (email, security.hash_password(password), int(first_user), time.time()))
        conn.commit()
        request.session.clear()
        request.session["uid"] = cur.lastrowid
        return redirect(request, "/dashboard", "Welcome! Add your first monitor.")

    @app.get("/login", response_class=HTMLResponse)
    def login_page(request: Request):
        return render(request, "login.html")

    @app.post("/login", dependencies=[Depends(csrf)])
    def login(request: Request, email: str = Form(...), password: str = Form(...), conn=Depends(db)):
        email = email.strip().lower()
        key = f"{email}|{request.client.host if request.client else '-'}"
        if security.too_many_logins(conn, key):
            return render(request, "login.html", status_code=429, error="Too many failed attempts. Try again in 15 minutes.")
        user = conn.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        valid = user is not None and security.verify_password(password, user["pw_hash"])
        if user is None:
            security.verify_password(password, "scrypt$00$00")      # keep timing similar for unknown emails
        if not valid or user["disabled"]:
            security.record_login_failure(conn, key)
            return render(request, "login.html", status_code=400, error="Wrong email or password.")
        security.clear_login_failures(conn, key)
        request.session.clear()
        request.session["uid"] = user["id"]
        return redirect(request, "/dashboard")

    @app.post("/logout", dependencies=[Depends(csrf)])
    def logout(request: Request):
        request.session.clear()
        return redirect(request, "/")

    @app.get("/account", response_class=HTMLResponse)
    def account(request: Request, user=Depends(current_user)):
        return render(request, "account.html")

    @app.post("/account/password", dependencies=[Depends(csrf)])
    def change_password(request: Request, current: str = Form(...), new: str = Form(...), user=Depends(current_user), conn=Depends(db)):
        if not security.verify_password(current, user["pw_hash"]):
            return render(request, "account.html", status_code=400, error="Current password is wrong.")
        if len(new) < 10:
            return render(request, "account.html", status_code=400, error="New password must be at least 10 characters.")
        conn.execute("UPDATE users SET pw_hash=? WHERE id=?", (security.hash_password(new), user["id"]))
        conn.commit()
        return redirect(request, "/account", "Password changed.")

    @app.post("/account/delete", dependencies=[Depends(csrf)])
    def delete_account(request: Request, password: str = Form(...), user=Depends(current_user), conn=Depends(db)):
        if not security.verify_password(password, user["pw_hash"]):
            return render(request, "account.html", status_code=400, error="Password is wrong, account not deleted.")
        if user["is_admin"] and conn.execute("SELECT COUNT(*) FROM users WHERE is_admin=1").fetchone()[0] == 1:
            return render(request, "account.html", status_code=400, error="You are the only admin. Make someone else admin first.")
        conn.execute("DELETE FROM users WHERE id=?", (user["id"],))
        conn.commit()
        request.session.clear()
        return redirect(request, "/", "Account deleted.")

    # ---------- dashboard & monitors ----------
    @app.get("/dashboard", response_class=HTMLResponse)
    def dashboard(request: Request, user=Depends(current_user), conn=Depends(db)):
        now = time.time()
        rows = []
        for m in conn.execute("SELECT * FROM monitors WHERE user_id=? ORDER BY name", (user["id"],)):
            last = conn.execute("SELECT latency_ms FROM checks WHERE monitor_id=? ORDER BY ts DESC LIMIT 1", (m["id"],)).fetchone()
            rows.append({"m": m, "uptime": uptime_pct(conn, m["id"], now - 86400), "latency": last["latency_ms"] if last else None})
        summary = {s: sum(1 for r in rows if r["m"]["status"] == s and not r["m"]["paused"]) for s in ("up", "down", "unknown")}
        return render(request, "dashboard.html", rows=rows, summary=summary, limit=settings.max_monitors)

    @app.get("/monitors/new", response_class=HTMLResponse)
    def new_monitor_page(request: Request, user=Depends(current_user)):
        return render(request, "monitor_new.html", min_interval=settings.min_interval, form={})

    @app.post("/monitors", dependencies=[Depends(csrf)])
    async def create_monitor(request: Request, name: str = Form(...), url: str = Form(...), interval: int = Form(300),
                             expect_text: str = Form(""), watch_changes: str = Form(""), change_pct: float = Form(5.0),
                             public: str = Form(""), user=Depends(current_user), conn=Depends(db)):
        form = {"name": name, "url": url, "interval": interval, "expect_text": expect_text, "change_pct": change_pct}
        url = url.strip()
        error = None
        if not name.strip():
            error = "Give the monitor a name."
        elif conn.execute("SELECT COUNT(*) FROM monitors WHERE user_id=?", (user["id"],)).fetchone()[0] >= settings.max_monitors:
            error = f"You reached the limit of {settings.max_monitors} monitors."
        elif interval < settings.min_interval or interval > 86400:
            error = f"Interval must be between {settings.min_interval} and 86400 seconds."
        elif not 0.5 <= change_pct <= 100:
            error = "Change threshold must be between 0.5 and 100 percent."
        else:
            error = await security.target_error(url, settings.allow_private_targets)
        if error:
            return render(request, "monitor_new.html", status_code=400, error=error, min_interval=settings.min_interval, form=form)
        cur = conn.execute(
            "INSERT INTO monitors (user_id, name, url, expect_text, interval_s, watch_changes, change_pct, public, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (user["id"], name.strip(), url, expect_text.strip(), interval, int(bool(watch_changes)), change_pct, int(bool(public)), time.time()))
        conn.commit()
        asyncio.create_task(check_monitor(app.state.ctx, cur.lastrowid))
        return redirect(request, f"/monitors/{cur.lastrowid}", "Monitor created. The first check is running.")

    @app.get("/monitors/{monitor_id}", response_class=HTMLResponse)
    def monitor_detail(request: Request, monitor_id: int, user=Depends(current_user), conn=Depends(db)):
        m = own_monitor(conn, user, monitor_id)
        now = time.time()
        recent = conn.execute("SELECT * FROM checks WHERE monitor_id=? ORDER BY ts DESC LIMIT 100", (monitor_id,)).fetchall()
        points = [(r["ts"], bool(r["ok"]), r["latency_ms"]) for r in reversed(recent)]
        incidents = conn.execute("SELECT * FROM incidents WHERE monitor_id=? ORDER BY started DESC LIMIT 20", (monitor_id,)).fetchall()
        alerts = conn.execute("SELECT * FROM alert_log WHERE monitor_id=? ORDER BY ts DESC LIMIT 15", (monitor_id,)).fetchall()
        return render(request, "monitor.html", m=m, recent=recent[:20], incidents=incidents, alerts=alerts,
                      chart=latency_chart(points), bars=uptime_bars(daily_uptime(conn, monitor_id)),
                      uptimes={label: uptime_pct(conn, monitor_id, now - secs) for label, secs in (("24 h", 86400), ("7 days", 7 * 86400), ("30 days", 30 * 86400))},
                      human_duration=human_duration, now=now)

    @app.post("/monitors/{monitor_id}/pause", dependencies=[Depends(csrf)])
    def toggle_pause(request: Request, monitor_id: int, user=Depends(current_user), conn=Depends(db)):
        m = own_monitor(conn, user, monitor_id)
        conn.execute("UPDATE monitors SET paused=? WHERE id=?", (0 if m["paused"] else 1, monitor_id))
        conn.commit()
        return redirect(request, f"/monitors/{monitor_id}", "Monitor resumed." if m["paused"] else "Monitor paused.")

    @app.post("/monitors/{monitor_id}/check", dependencies=[Depends(csrf)])
    async def check_now(request: Request, monitor_id: int, user=Depends(current_user), conn=Depends(db)):
        own_monitor(conn, user, monitor_id)
        await check_monitor(app.state.ctx, monitor_id)
        return redirect(request, f"/monitors/{monitor_id}", "Check finished.")

    @app.post("/monitors/{monitor_id}/delete", dependencies=[Depends(csrf)])
    def delete_monitor(request: Request, monitor_id: int, user=Depends(current_user), conn=Depends(db)):
        own_monitor(conn, user, monitor_id)
        conn.execute("DELETE FROM monitors WHERE id=?", (monitor_id,))
        conn.commit()
        return redirect(request, "/dashboard", "Monitor deleted.")

    # ---------- channels ----------
    @app.get("/channels", response_class=HTMLResponse)
    def channels_page(request: Request, user=Depends(current_user), conn=Depends(db)):
        rows = conn.execute("SELECT * FROM channels WHERE user_id=? ORDER BY id", (user["id"],)).fetchall()
        return render(request, "channels.html", channels=rows, kinds=KINDS, telegram_on=bool(settings.telegram_bot_token), email_on=bool(settings.smtp_host))

    @app.post("/channels", dependencies=[Depends(csrf)])
    def add_channel(request: Request, kind: str = Form(...), target: str = Form(...), label: str = Form(""), user=Depends(current_user), conn=Depends(db)):
        target = target.strip()
        error = validate_target(kind, target, settings)
        if not error and conn.execute("SELECT COUNT(*) FROM channels WHERE user_id=?", (user["id"],)).fetchone()[0] >= settings.max_channels:
            error = f"You can have at most {settings.max_channels} alert channels."
        if error:
            return redirect(request, "/channels", error)
        conn.execute("INSERT INTO channels (user_id, kind, target, label) VALUES (?,?,?,?)", (user["id"], kind, target, label.strip() or kind.title()))
        conn.commit()
        return redirect(request, "/channels", "Channel added. Send a test to make sure it works.")

    @app.post("/channels/{channel_id}/test", dependencies=[Depends(csrf)])
    async def test_channel(request: Request, channel_id: int, user=Depends(current_user), conn=Depends(db)):
        ch = conn.execute("SELECT * FROM channels WHERE id=? AND user_id=?", (channel_id, user["id"])).fetchone()
        if ch is None:
            raise HTTPException(404, "Channel not found")
        try:
            await deliver(app.state.ctx.client, settings, ch["kind"], ch["target"], "Uptime Hub test", "If you can read this, alerts reach you.")
            return redirect(request, "/channels", f"Test sent to {ch['label']}.")
        except Exception as exc:
            return redirect(request, "/channels", f"Test failed: {type(exc).__name__}")

    @app.post("/channels/{channel_id}/delete", dependencies=[Depends(csrf)])
    def delete_channel(request: Request, channel_id: int, user=Depends(current_user), conn=Depends(db)):
        cur = conn.execute("DELETE FROM channels WHERE id=? AND user_id=?", (channel_id, user["id"]))
        conn.commit()
        if cur.rowcount == 0:
            raise HTTPException(404, "Channel not found")
        return redirect(request, "/channels", "Channel removed.")

    # ---------- public status page ----------
    @app.get("/status/{user_id}", response_class=HTMLResponse)
    def status_page(request: Request, user_id: int, conn=Depends(db)):
        owner = conn.execute("SELECT id, disabled FROM users WHERE id=?", (user_id,)).fetchone()
        if owner is None or owner["disabled"]:
            raise HTTPException(404, "Not found")
        now = time.time()
        rows = []
        for m in conn.execute("SELECT * FROM monitors WHERE user_id=? AND public=1 AND paused=0 ORDER BY name", (user_id,)):
            rows.append({"name": m["name"], "status": m["status"], "uptime": uptime_pct(conn, m["id"], now - 30 * 86400), "bars": uptime_bars(daily_uptime(conn, m["id"]))})
        if not rows:
            raise HTTPException(404, "Not found")
        return render(request, "status.html", rows=rows, all_up=all(r["status"] == "up" for r in rows))

    # ---------- admin ----------
    @app.get("/admin", response_class=HTMLResponse)
    def admin(request: Request, user=Depends(admin_only), conn=Depends(db)):
        users = conn.execute(
            "SELECT u.*, (SELECT COUNT(*) FROM monitors m WHERE m.user_id=u.id) AS monitors FROM users u ORDER BY u.id").fetchall()
        stats = {
            "users": len(users),
            "monitors": conn.execute("SELECT COUNT(*) FROM monitors").fetchone()[0],
            "down": conn.execute("SELECT COUNT(*) FROM monitors WHERE status='down' AND paused=0").fetchone()[0],
            "checks_24h": conn.execute("SELECT COUNT(*) FROM checks WHERE ts>?", (time.time() - 86400,)).fetchone()[0],
            "alerts_failed_24h": conn.execute("SELECT COUNT(*) FROM alert_log WHERE ok=0 AND ts>?", (time.time() - 86400,)).fetchone()[0],
        }
        return render(request, "admin.html", users=users, stats=stats)

    @app.post("/admin/users/{user_id}/{action}", dependencies=[Depends(csrf)])
    def admin_user_action(request: Request, user_id: int, action: str, admin=Depends(admin_only), conn=Depends(db)):
        if action not in ("disable", "enable", "promote", "demote"):
            raise HTTPException(404, "Unknown action")
        target = conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
        if target is None:
            raise HTTPException(404, "User not found")
        if target["id"] == admin["id"] and action in ("disable", "demote"):
            return redirect(request, "/admin", "You cannot do that to your own account.")
        column, value = {"disable": ("disabled", 1), "enable": ("disabled", 0), "promote": ("is_admin", 1), "demote": ("is_admin", 0)}[action]
        conn.execute(f"UPDATE users SET {column}=? WHERE id=?", (value, user_id))
        conn.commit()
        return redirect(request, "/admin", f"User {target['email']}: {action} done.")

    return app
