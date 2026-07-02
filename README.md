# FortiGate IP Blocklist Manager

A small, self-contained Flask web app that lets your team **add and remove
IPs/subnets/ranges** in a FortiGate threat-feed file **through a browser** —
without anyone editing the text file by hand.

FortiGate keeps pulling the same `ip-blocklist.txt` it already pulls; this app
just manages the contents of that file safely, with login, multiple accounts,
an audit log, and CSRF protection.

---

## Table of contents

- [What it does](#what-it-does)
- [Accounts model (single admin role)](#accounts-model-single-admin-role)
- [Getting started](#getting-started)
  - [Path A — With Docker (recommended)](#path-a--with-docker-recommended)
  - [Path B — Without Docker (Python venv)](#path-b--without-docker-python-venv)
- [First login & changing the password](#first-login--changing-the-password)
- [Day-to-day usage](#day-to-day-usage)
- [Managing accounts](#managing-accounts)
- [Connecting FortiGate to the feed](#connecting-fortigate-to-the-feed)
- [Configuration reference](#configuration-reference)
- [CLI commands](#cli-commands)
- [Security model](#security-model)
- [Project layout](#project-layout)
- [Troubleshooting](#troubleshooting)

---

## What it does

- Maintains a plain-text feed file, **one entry per line**:
  - single IP — `45.83.23.10` or `2001:db8::1`
  - CIDR subnet — `178.62.100.0/24`
  - start–end range — `203.0.113.40-203.0.113.60`
  - comment lines starting with `#` are kept out of the way and ignored by FortiGate
- Validates and normalizes every entry before it is written.
- De-duplicates entries and writes the file **atomically** (no half-written feed).
- Records an **audit log** of logins, feed changes, and account changes.

---

## Accounts model (single admin role)

There is **one kind of account: an admin.** Every account can:

- manage the blocklist (add / remove entries), **and**
- manage other accounts (create, reset password, enable/disable, delete).

So the "main actor" creates additional admins, and those admins can in turn
create and manage more accounts. There is no separate read-only or
feed-only role.

**Lockout protection:** the *last remaining active account* can never be
deleted or disabled, and you can't delete or disable your own account from the
list — so you can never lock everyone out.

---

## Getting started

You need to provide two things the first time:

1. **`BL_SECRET_KEY`** — a long random string used to sign session cookies.
2. **First-admin credentials** — `BL_ADMIN_USER` + `BL_ADMIN_PASSWORD`
   (or a pre-hashed `BL_ADMIN_PASSWORD_HASH`).

On first run (when no users exist yet) the app **seeds the first admin** from
those env vars. This is idempotent: it only happens when the user database is
empty, so it's safe to leave the variables set across restarts.

Generate a secret key any time with:

```bash
python3 -c 'import secrets; print(secrets.token_hex(32))'
```

### Path A — With Docker (recommended)

This is the simplest production-style path. Data (users, feed, audit log) is
stored in a named Docker volume so it survives restarts and rebuilds.

**1. Get the code**

```bash
git clone <your-repo-url> fortigate-blocklist
cd fortigate-blocklist
```

**2. Create a `.env` file** next to `docker-compose.yml`:

```dotenv
# .env  (never commit this file)
BL_SECRET_KEY=paste-a-long-random-string-here
BL_ADMIN_USER=admin
BL_ADMIN_PASSWORD=choose-a-strong-first-password
# Set to 1 once you put HTTPS in front (nginx/Caddy/etc.)
BL_COOKIE_SECURE=0
```

> Prefer not to put a plaintext password in `.env`? Generate a hash instead
> (see [CLI commands](#cli-commands)) and set `BL_ADMIN_PASSWORD_HASH=...`
> rather than `BL_ADMIN_PASSWORD`.

**3. Build and start**

```bash
docker compose up -d --build
```

**4. Watch the logs (optional) to confirm seeding**

```bash
docker compose logs -f
# look for: [INFO] Seeded first admin 'admin' (must_change_password=True).
```

**5. Open the app**

By default Compose publishes to `127.0.0.1:5000`:

```
http://127.0.0.1:5000/login
```

Sign in with the `BL_ADMIN_USER` / `BL_ADMIN_PASSWORD` you set. You'll be asked
to change the password immediately (see [First login](#first-login--changing-the-password)).

**Common Docker operations**

```bash
docker compose ps                 # status
docker compose logs -f            # follow logs
docker compose restart            # restart
docker compose down               # stop & remove containers (keeps the volume/data)
docker compose down -v            # stop & DELETE data volume (wipes users + feed!)
docker compose exec blocklist python app.py list-users   # run a CLI command
```

The feed file lives inside the container at `/data/ip-blocklist.txt` (on the
`blocklist-data` volume). To let FortiGate fetch it, front the container with a
reverse proxy or bind-mount `/data` to a path your web server serves — see
[Connecting FortiGate](#connecting-fortigate-to-the-feed).

---

### Path B — Without Docker (Python venv)

Use this on a plain Linux VM/host. Requires **Python 3.11+** (tested on 3.13).

**1. Get the code**

```bash
git clone <your-repo-url> fortigate-blocklist
cd fortigate-blocklist
```

**2. Create and activate a virtual environment**

```bash
python3 -m venv fortigate_blocker_env
source fortigate_blocker_env/bin/activate
```

**3. Install dependencies**

```bash
pip install -r requirements.txt
```

**4. Set the required environment variables**

```bash
export BL_SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
export BL_ADMIN_USER='admin'
export BL_ADMIN_PASSWORD='choose-a-strong-first-password'

# Where the feed file FortiGate downloads should live:
export BL_FEED_PATH='/var/www/html/feeds/ip-blocklist.txt'

# When serving over HTTPS (recommended), also:
# export BL_COOKIE_SECURE=1
```

**5a. Run it (production) with gunicorn**

```bash
gunicorn --bind 127.0.0.1:5000 --workers 2 --preload 'app:app'
```

`--preload` builds the app once in the master process, so seeding runs once and
a generated secret key (if you didn't set one) is shared by all workers.

**5b. Or run it (development only) with the built-in server**

```bash
python3 app.py
```

> The dev server is single-threaded and not meant for production — use gunicorn
> behind nginx for real deployments.

**6. Open the app**

```
http://127.0.0.1:5000/login
```

**Run it as a service (optional)** — a minimal `systemd` unit:

```ini
# /etc/systemd/system/blocklist.service
[Unit]
Description=FortiGate IP Blocklist Manager
After=network.target

[Service]
WorkingDirectory=/opt/fortigate-blocklist
EnvironmentFile=/opt/fortigate-blocklist/blocklist.env
ExecStart=/opt/fortigate-blocklist/fortigate_blocker_env/bin/gunicorn \
          --bind 127.0.0.1:5000 --workers 2 --preload app:app
Restart=on-failure
User=www-data

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now blocklist
```

(Put your `BL_*` variables in `/opt/fortigate-blocklist/blocklist.env`.)

---

## First login & changing the password

By default (`BL_ADMIN_FORCE_PASSWORD_CHANGE=1`) the seeded admin **must change
its password before doing anything else**:

1. Sign in at `/login` with the bootstrap username/password.
2. You're redirected to **Change password** and can't reach any other page
   until you set a new one.
3. Enter the current (bootstrap) password and a new password
   (min length is configurable, default **10** characters).
4. You're dropped into the blocklist and ready to go.

Any user can later change their own password from the **Password** link in the
top navigation. When an admin resets *someone else's* password, that user is
forced to change it at their next login too.

---

## Day-to-day usage

After login you land on the **Blocklist** page:

- **Add entry** — type an IP, CIDR, or range and click *Add*. Invalid input is
  rejected with a clear message; duplicates are ignored.
- **Current entries** — tick one or more checkboxes and click
  *Delete selected* to remove them.
- **Download** (top nav) — grab a backup copy of the current feed file.

---

## Managing accounts

Click **Users** in the top navigation (available to every logged-in account):

- **Add account** — username + password. Tick *Require password change at first
  login* (on by default) so the new user sets their own password.
- **Reset password** — set a new password for an account; that user is forced to
  change it next login.
- **Disable / Enable** — temporarily block an account from logging in without
  deleting it (keeps audit history intact).
- **Delete** — permanently remove an account.

You cannot delete/disable your own account from this list, and the **last active
account** is always protected from deletion/disabling.

---

## Connecting FortiGate to the feed

Nothing changes on the FortiGate side compared to your current setup: it pulls
`ip-blocklist.txt` as an **External Connector → Threat Feed (IP Address)** and
you reference that object in a deny policy.

The only job here is to make sure FortiGate (and only FortiGate) can read the
feed file this app writes:

- **Bare metal:** point `BL_FEED_PATH` at a path your web server serves
  (e.g. `/var/www/html/feeds/ip-blocklist.txt`) and restrict that URL to your
  FortiGate's IP.
- **Docker:** the feed is written to `/data/ip-blocklist.txt` in the
  `blocklist-data` volume; bind-mount or proxy that file out to your web server.

A sample nginx configuration that (1) lets only the FortiGate fetch the feed and
(2) restricts the admin GUI to your management subnet is in
[`nginx-example.conf`](nginx-example.conf).

---

## Configuration reference

All configuration is via environment variables.

| Variable                         | Default                 | Description                                              |
|----------------------------------|-------------------------|----------------------------------------------------------|
| `BL_SECRET_KEY`                  | *(random, ephemeral)*   | Session cookie signing key. **Set this in production.**   |
| `BL_ADMIN_USER`                  | `admin`                 | Username of the first admin seeded on first run.          |
| `BL_ADMIN_PASSWORD`              | *(empty)*               | Password for the first admin (plaintext, hashed on boot). |
| `BL_ADMIN_PASSWORD_HASH`         | *(empty)*               | Pre-computed Werkzeug hash (use instead of the plaintext). |
| `BL_ADMIN_FORCE_PASSWORD_CHANGE` | `1`                     | Force the seeded admin to change password at first login.  |
| `BL_FEED_PATH`                   | `./ip-blocklist.txt`    | Path to the feed file FortiGate downloads.                |
| `BL_USERS_PATH`                  | `./users.json`          | Path to the JSON user database (written mode `0600`).     |
| `BL_AUDIT_LOG`                   | `./blacklist-audit.log` | Path to the append-only audit log.                       |
| `BL_MIN_PASSWORD_LEN`            | `10`                    | Minimum password length.                                  |
| `BL_COOKIE_SECURE`               | `0`                     | `1` = only send the session cookie over HTTPS.            |
| `BL_SESSION_HOURS`               | `8`                     | Session lifetime, in hours.                               |
| `BL_BIND`                        | `127.0.0.1`             | Bind address for the dev server / Compose mapping.       |
| `BL_PORT`                        | `5000`                  | Bind port.                                               |

> If `BL_SECRET_KEY` is not set, a random one is generated at startup and you'll
> see a warning — sessions then reset on every restart. Always set it in prod.

---

## CLI commands

Run these the same way you run the app (`python app.py <command>`), or inside
the container with `docker compose exec blocklist python app.py <command>`:

```bash
python3 app.py hash-password   # prompt for a password, print a hash for BL_ADMIN_PASSWORD_HASH
python3 app.py list-users      # list accounts and their flags (disabled / must-change-pw)
```

---

## Security model

- **Passwords** are stored as Werkzeug hashes; credential checks are
  constant-time and disabled accounts are refused at login.
- **CSRF protection** on every state-changing form (add/delete entries,
  account actions, password changes).
- **Hardened session cookies**: `HttpOnly`, `SameSite=Lax`, and `Secure`
  (when `BL_COOKIE_SECURE=1`); sessions expire after `BL_SESSION_HOURS`.
- **Forced password rotation** for seeded and admin-reset accounts.
- **No-lockout guarantee**: the last active account can't be removed/disabled.
- **Open-redirect-safe** `next` handling on login.
- **Least-privilege files**: `users.json` is written with `0600` permissions.
- **Audit log** of logins/logouts, feed changes, and all account changes.

**Operational recommendations**

- Always run behind TLS (nginx/Caddy) and set `BL_COOKIE_SECURE=1`.
- Restrict the admin GUI to your management network.
- Serve the feed file only to your FortiGate IP(s).

---

## Project layout

```
app.py                 # app factory, first-run env seeding, CLI entrypoint
config.py              # configuration loaded from environment variables
feed.py                # feed file read/write/validate + audit log
users.py               # JSON user store (single admin role) + seeding
security.py            # login_required, CSRF, forced-password-change gate
services.py            # accessors for the app's singletons
views/
  auth.py              # login / logout
  account.py           # change own password
  feed.py              # blocklist add / delete / download
  admin.py             # account management (create / reset / disable / delete)
templates/             # Jinja2 templates (all extend base.html)
Dockerfile             # gunicorn image
docker-compose.yml     # one-command deploy with a persistent data volume
nginx-example.conf     # sample reverse-proxy restrictions
requirements.txt
```

---

## Troubleshooting

**"No accounts exist yet…" on the login page.**
The user database is empty and no bootstrap credentials were provided. Set
`BL_ADMIN_USER` + `BL_ADMIN_PASSWORD` (or `BL_ADMIN_PASSWORD_HASH`) and restart.

**I changed `BL_ADMIN_PASSWORD` but login still uses the old one.**
Seeding only happens when the database is empty. Once an admin exists, change
passwords from the **Users** panel or the **Password** page — env vars no longer
apply.

**Sessions log me out after every restart.**
You didn't set `BL_SECRET_KEY`, so a new random key is generated each boot. Set
a fixed `BL_SECRET_KEY`.

**Cookie not being sent / can't stay logged in over HTTPS.**
Make sure `BL_COOKIE_SECURE=1` only when you actually serve HTTPS, and `0`
for plain HTTP during local testing.

**I deleted/disabled the wrong account and worry about lockout.**
You can't — the last active account is protected, and you can't remove your own
account from the list.
