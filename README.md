# Uptime Hub

Self-hosted website monitoring. Sign up, add your sites, get alerts on Discord, Telegram or email, and see uptime history and response-time charts. One process, one SQLite file, no JavaScript build.

[![tests](https://github.com/Markoksa/uptime-hub/actions/workflows/tests.yml/badge.svg)](https://github.com/Markoksa/uptime-hub/actions/workflows/tests.yml) ![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-0d1117?style=flat-square&logo=python&logoColor=7fd9bd) ![Docker](https://img.shields.io/badge/docker-ready-0d1117?style=flat-square&logo=docker&logoColor=7fd9bd) ![MIT license](https://img.shields.io/badge/license-MIT-0d1117?style=flat-square)

![dashboard](docs/dashboard.png)

## What makes it different
![landing](docs/landing.png)
- **Noise-aware change detection.** Pages are reduced to visible text and volatile bits (timestamps, "5 minutes ago", ids, session tokens, view counters, copyright years) are masked. Two versions are compared by how many word 4-grams differ, and you choose the threshold per monitor. A new timestamp never alerts you, a price change does, and the alert shows the lines that were added and removed.
- **Latency alerts that learn.** Each monitor builds its own baseline from the median and median absolute deviation of its recent checks. You are told when responses are far outside that site's own normal for three checks in a row, not when they pass a number you guessed. You also get a "back to normal" message.
- **No flapping.** A site is DOWN after 2 failed checks in a row (configurable), and you get one DOWN and one RECOVERED message with the downtime, never repeats.
- **Certificate expiry warnings** at 14 days, once per certificate.
- **Safe for hosting.** Private and internal addresses (127.0.0.1, 10.x, 169.254.x, ::1, anything that resolves to them) cannot be monitored, redirects are not followed, so the monitor cannot be used to probe your network.
- **Self-healing scheduler.** A failing tick is logged and the loop keeps going.

## Features
- Accounts with roles: the first account is the admin, everyone else is a user. Users only see their own data.
- Admin page: platform stats, disable or enable users, promote or demote admins
- Dashboard, per-monitor page with 24 h, 7 day and 30 day uptime, response chart, a 30-day uptime strip, incidents and the log of alerts sent (including failed deliveries)
- Optional public status page, with the monitors you choose
- Check now, pause, resume, delete; test button for every alert channel
- Login lockout after 5 wrong passwords, scrypt password hashing, CSRF tokens on every form, signed session cookies, HTML escaping everywhere

## Run it (one command)
```bash
pip install -r requirements.txt
python -m uptimehub          # http://localhost:8000
```
Open the page, create your account (it becomes the admin) and add a monitor. The session secret is generated and stored next to the database on first start.

Or with Docker:
```bash
docker compose up -d
```

## Deploy online
- **Any VPS**: `docker compose up -d` behind a reverse proxy with https (Caddy, nginx), then set `SECURE_COOKIES=1` and `ALLOW_SIGNUP=0` once your account exists.
- **Render**: `render.yaml` is a blueprint (Docker, 1 GB disk for the database, generated secret). Create a "Blueprint" from the repo.
- Keep one instance only: the scheduler and SQLite are built for a single process.

## Settings
Environment variables, all optional, listed in `.env.example`. The useful ones: `ALLOW_SIGNUP`, `SECURE_COOKIES`, `MIN_INTERVAL`, `MAX_MONITORS`, `FAIL_THRESHOLD`, `RETENTION_DAYS`, `TELEGRAM_BOT_TOKEN` (enables Telegram channels), `SMTP_*` (enables email channels). A channel type is hidden in the UI until the server supports it.

## Alert channels
- **Discord**: channel settings, Integrations, Webhooks, copy the URL.
- **Telegram**: create a bot with @BotFather, set `TELEGRAM_BOT_TOKEN`, start the bot, and give your numeric chat id.
- **Email**: set the `SMTP_*` variables. The address is not verified, so on a public server think about who can sign up.

## Tests
```bash
pytest
```

## How it was tested
`pytest` runs 43 tests. There are end-to-end tests through the real HTML forms for each role: visitor (redirects, signup rules, lockout, CSRF), user (add monitor, down, recovery, alert content, pause, delete, channels, password change, account delete), a second user (cannot see or change anything of the first, never gets their alerts) and admin (disable users, promote, demote, cannot lock out themselves, stats). Unit tests cover the noise-masking, the latency baseline, the scheduler, retention and charts. Certificate checks run against a real local TLS server with a self-signed certificate.

I also started the real server and drove it with a headless browser: signed up, added a monitor, watched the real scheduler check a local test site every 10 seconds, switched the site to a 503 and back, and saw DOWN and recovery on the dashboard.

I also ran it against real services with a test setup: a real Discord webhook (test message, CHANGED with the added and removed lines, DOWN, RECOVERED all arrived in the channel) and a real Telegram bot (test message, DOWN and RECOVERED delivered to a private chat).

**Not tested against real services**: email through a real SMTP server (tested against a fake that checks the exact message). The `Dockerfile`, `docker-compose.yml` and `render.yaml` were written but not built or deployed here.

## License
MIT
