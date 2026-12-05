import asyncio
import re
import time

import httpx
import pytest
from fastapi.testclient import TestClient

from uptimehub.app import create_app
from uptimehub.config import Settings

DISCORD = "https://discord.com/api/webhooks/123456/abcdef-token"


class World:
    """The fake internet: what monitored sites answer, and every alert that was posted."""

    def __init__(self):
        self.pages: dict[str, tuple[int, str]] = {}
        self.delay = 0.0
        self.posts: list[tuple[str, dict]] = []
        self.fail_posts = False

    async def handler(self, request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            if self.fail_posts:
                return httpx.Response(500)
            import json
            self.posts.append((str(request.url), json.loads(request.content)))
            return httpx.Response(204)
        if self.delay:
            await asyncio.sleep(self.delay)
        status, body = self.pages.get(str(request.url), (404, "not found"))
        return httpx.Response(status, text=body)


def make_settings(tmp_path, **overrides) -> Settings:
    values = dict(database_path=str(tmp_path / "t.db"), secret_key="test-secret", allow_private_targets=True,
                  min_interval=10, run_scheduler=False, fail_threshold=2, telegram_bot_token="", smtp_host="")
    values.update(overrides)
    return Settings(**values)


@pytest.fixture
def world():
    return World()


@pytest.fixture
def make_app(tmp_path, world):
    def factory(**overrides):
        client = httpx.AsyncClient(transport=httpx.MockTransport(world.handler))
        return create_app(make_settings(tmp_path, **overrides), client=client)
    return factory


@pytest.fixture
def app(make_app):
    return make_app()


class Browser:
    """A logged-in (or anonymous) user driving the real HTML forms."""

    def __init__(self, app):
        self.http = TestClient(app, follow_redirects=False)
        self.app = app

    def token(self, path="/login") -> str:
        html = self.http.get(path, headers={"accept": "text/html"}).text
        return re.search(r'name="csrf" value="([^"]+)"', html).group(1)

    def post(self, path, data=None, page="/dashboard", **kw):
        data = dict(data or {})
        data["csrf"] = self.token(page)
        return self.http.post(path, data=data, **kw)

    def get(self, path, **kw):
        return self.http.get(path, headers={"accept": "text/html"}, **kw)

    def signup(self, email, password="correct horse battery"):
        r = self.http.post("/signup", data={"email": email, "password": password, "csrf": self.token("/signup")})
        assert r.status_code == 303, r.text
        return self

    def login(self, email, password="correct horse battery"):
        return self.http.post("/login", data={"email": email, "password": password, "csrf": self.token("/login")})

    def run_checks(self, now=None):
        from uptimehub.checker import run_due
        return asyncio.run(run_due(self.app.state.ctx, now or time.time()))


@pytest.fixture
def browser(app):
    return lambda a=None: Browser(a or app)


@pytest.fixture
def admin(app, browser):
    return browser().signup("admin@example.com")


@pytest.fixture
def alice(app, browser, admin):
    return browser().signup("alice@example.com")
