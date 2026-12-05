import os
import secrets
from pathlib import Path
from dataclasses import dataclass, field


def _flag(name: str, default: bool) -> bool:
    return os.environ.get(name, "1" if default else "0").lower() in ("1", "true", "yes")


@dataclass
class Settings:
    database_path: str = field(default_factory=lambda: os.environ.get("DATABASE_PATH", "uptimehub.db"))
    secret_key: str = field(default_factory=lambda: os.environ.get("SECRET_KEY", ""))
    allow_signup: bool = field(default_factory=lambda: _flag("ALLOW_SIGNUP", True))
    allow_private_targets: bool = field(default_factory=lambda: _flag("ALLOW_PRIVATE_TARGETS", False))
    secure_cookies: bool = field(default_factory=lambda: _flag("SECURE_COOKIES", False))
    min_interval: int = field(default_factory=lambda: int(os.environ.get("MIN_INTERVAL", "60")))
    max_monitors: int = field(default_factory=lambda: int(os.environ.get("MAX_MONITORS", "20")))
    max_channels: int = field(default_factory=lambda: int(os.environ.get("MAX_CHANNELS", "5")))
    fail_threshold: int = field(default_factory=lambda: int(os.environ.get("FAIL_THRESHOLD", "2")))
    retention_days: int = field(default_factory=lambda: int(os.environ.get("RETENTION_DAYS", "30")))
    request_timeout: float = field(default_factory=lambda: float(os.environ.get("REQUEST_TIMEOUT", "10")))
    tick_seconds: float = field(default_factory=lambda: float(os.environ.get("TICK_SECONDS", "10")))
    run_scheduler: bool = field(default_factory=lambda: _flag("RUN_SCHEDULER", True))
    telegram_bot_token: str = field(default_factory=lambda: os.environ.get("TELEGRAM_BOT_TOKEN", ""))
    smtp_host: str = field(default_factory=lambda: os.environ.get("SMTP_HOST", ""))
    smtp_port: int = field(default_factory=lambda: int(os.environ.get("SMTP_PORT", "587")))
    smtp_user: str = field(default_factory=lambda: os.environ.get("SMTP_USER", ""))
    smtp_password: str = field(default_factory=lambda: os.environ.get("SMTP_PASSWORD", ""))
    smtp_from: str = field(default_factory=lambda: os.environ.get("SMTP_FROM", ""))
    smtp_starttls: bool = field(default_factory=lambda: _flag("SMTP_STARTTLS", True))
    base_url: str = field(default_factory=lambda: os.environ.get("BASE_URL", ""))


def ensure_secret(settings: Settings) -> str:
    """Use SECRET_KEY when given, else create one next to the database so a one-command start still keeps sessions across restarts."""
    if settings.secret_key:
        return settings.secret_key
    path = Path(settings.database_path + ".secret")
    if not path.exists():
        path.write_text(secrets.token_urlsafe(48))
        path.chmod(0o600)
    return path.read_text().strip()
