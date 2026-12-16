# Self-hosting OpenPassword

OpenPassword runs on your own server with Docker Compose: one command gives you the app behind HTTPS,
working email and automatic backups. Nothing external is required — no account, no billing, no
cloud service.

```
browsers ──HTTPS──▶ caddy ──▶ web (OpenPassword) ──▶ data volume: openpassword.db, server.secret, files/
                               │                        ▲
                               │ SMTP                   │ consistent snapshot
                               ▼                        │
                            mailpit                  backup ──▶ ./backups/*.tar.gz[.enc]
                    (web UI on 127.0.0.1:8025)
```

| Service   | What it does |
| --------- | ------------ |
| `web`     | The OpenPassword app (Next.js, SQLite via `node:sqlite`). Stores everything in the `data` volume. Not published on the host. To run several app processes behind a load balancer, see [Several server instances](#several-server-instances-postgresql) (PostgreSQL). |
| `caddy`   | Reverse proxy with automatic HTTPS: Let's Encrypt for a public domain, its own local CA for `localhost` and LAN names. |
| `mailpit` | Catches outgoing email so sign-up codes, invitations and recovery links work out of the box. Web UI on `127.0.0.1` only. Replace with real SMTP for production. |
| `backup`  | Takes a verified backup every 24 hours (configurable) into `./backups`. |

Contents: [Requirements](#requirements) · [Quick start](#quick-start) · [First account](#first-account) ·
[HTTPS and domains](#https-and-domains) · [Email](#email) · [Backups](#backups) · [Restore](#restore) ·
[Upgrading](#upgrading) · [Configuration reference](#configuration-reference) ·
[Several server instances](#several-server-instances-postgresql) ·
[Operations](#operations) ([logs](#logs), [metrics](#metrics), [attachment storage](#attachment-storage)) ·
[Security notes](#security-notes) · [Troubleshooting](#troubleshooting)

## Requirements

- Linux (x86-64 or arm64) with Docker Engine 25 or newer and the Docker Compose plugin v2.20+.
  Docker Desktop on macOS/Windows works for trying it out.
- About 512 MB of free RAM and 1 GB of disk, plus room for your data and backups.
- For access from other devices: either a **domain name** pointing at the server with ports **80 and
  443** reachable from the internet (for the free certificate), or a LAN name/IP whose certificate
  your devices trust (see [HTTPS and domains](#https-and-domains)).

## Quick start

```sh
git clone <this repository> openpassword && cd openpassword
cp .env.example .env        # set DOMAIN (and anything else) in .env
docker compose up -d        # builds the image on first run (a few minutes)
docker compose ps           # wait until every service shows "healthy"
```

Open `https://<DOMAIN>` — with the defaults that's <https://localhost>. On `localhost` your browser
warns about the certificate until you [trust Caddy's local CA](#trusting-caddys-local-certificate-authority).

## First account

1. Open `https://<DOMAIN>/signup` and create your account.
2. With email verification on (the default) you'll be asked for a 6-digit code. With the bundled
   Mailpit, read it at <http://127.0.0.1:8025> **on the server** (from elsewhere use an SSH tunnel:
   `ssh -L 8025:127.0.0.1:8025 you@server`).
3. Save your **Emergency Kit** (Secret Key + sign-in address). The server never sees your password or
   Secret Key; without them, nobody — including you as the admin — can decrypt your vault.
4. Using it alone or with invited people only? Set `ALLOW_SIGNUPS=false` in `.env` and run
   `docker compose up -d`. The very first account can always be created — so create yours before the
   server is reachable from the internet — and after that, new people need an invitation from an owner
   or administrator.

## HTTPS and domains

OpenPassword encrypts and decrypts your data in the browser using the WebCrypto API, which browsers only
offer in a **secure context**: `https://…` or `http://localhost`. That's why the app is always served
over HTTPS, and why **plain `http://192.168.1.10:3000` from another device will not work** — the page
loads, but sign-up and sign-in fail. (It also keeps your session cookie `Secure`.)

### A public domain (recommended)

1. Point a DNS `A`/`AAAA` record (e.g. `vault.example.com`) at the server.
2. Open ports 80 and 443 to the internet (Let's Encrypt needs them to issue the certificate).
3. In `.env`: `DOMAIN=vault.example.com`, keep `HTTP_PORT=80` and `HTTPS_PORT=443`.
4. `docker compose up -d`. Caddy gets and renews the certificate automatically; `docker compose logs caddy`
   shows progress.

For real domains Caddy also sends `Strict-Transport-Security` (HSTS, one year, without
`includeSubDomains`). Set `HSTS_MAX_AGE=0` while you're still experimenting with a domain.

### localhost, a LAN IP or a local name

For `localhost`, IP addresses (`DOMAIN=192.168.1.10`) and names ending in `.local`, `.internal` or
`.home.arpa`, Caddy issues the certificate from its **own local certificate authority**. To force that
for any other name (say a private DNS name), set `CADDY_GLOBAL_OPTIONS=local_certs`.

Every device that uses OpenPassword must trust that CA once:

#### Trusting Caddy's local certificate authority

Copy the root certificate out of the container:

```sh
docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt ./caddy-root.crt
```

Then install it as a trusted root:

| Platform | How |
| -------- | --- |
| macOS | `sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain caddy-root.crt` |
| Debian/Ubuntu | `sudo cp caddy-root.crt /usr/local/share/ca-certificates/caddy-local.crt && sudo update-ca-certificates` |
| Fedora/RHEL | `sudo cp caddy-root.crt /etc/pki/ca-trust/source/anchors/ && sudo update-ca-trust` |
| Windows | In an administrator prompt: `certutil -addstore -f ROOT caddy-root.crt` |
| Firefox | Settings → Privacy & Security → Certificates → View Certificates → Authorities → Import |
| iOS | AirDrop/email the file, install the profile, then Settings → General → About → Certificate Trust Settings → enable it |
| Android | Settings → Security → Encryption & credentials → Install a certificate → CA certificate |

Restart the browser afterwards. The CA lives in the `caddy_data` volume — keep that volume (don't
`docker compose down -v`), or you'll get a new CA that has to be trusted again.

### Other ports

`HTTP_PORT`/`HTTPS_PORT` change the ports Caddy publishes (e.g. `8080`/`8443` if 80/443 are taken).
Links in emails then include the port automatically (`https://DOMAIN:8443`). Let's Encrypt can't
validate a public domain on other ports, so this is for local/LAN use or behind port forwarding.

### Bring your own reverse proxy

If the server already runs nginx, Traefik, a tunnel, etc., skip Caddy and publish the app on
`127.0.0.1` only. In `.env`:

```sh
COMPOSE_FILE=docker-compose.yml:compose.byo-proxy.yml   # on Windows use ; instead of :
APP_PORT=3000
PUBLIC_URL=https://vault.example.com
```

`docker compose up -d` now starts `web` (on `127.0.0.1:3000`), `mailpit` and `backup`, without Caddy.
Your proxy must terminate HTTPS, overwrite (not append to) `X-Forwarded-For`, and set
`X-Forwarded-Proto: https` — OpenPassword uses them for rate limiting, the activity log and the
`Secure` cookie flag. Allow request bodies of at least 64 MB (attachments are up to 50 MB). Don't cache the pages
and don't add or replace the `Content-Security-Policy` header: each page response carries its own one-time nonce.
For nginx:

```nginx
location / {
    proxy_pass http://127.0.0.1:3000;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto https;
    proxy_set_header X-Forwarded-Host $host;
    client_max_body_size 64m;
    proxy_buffering off;   # streamed responses
}
```

Never publish port 3000 on a public interface: without a proxy in front, clients could forge
`X-Forwarded-*` headers.

## Email

OpenPassword sends email for sign-up verification codes, invitations, account recovery and item-sharing
codes. By default everything goes to **Mailpit**, which keeps the last 500 messages (until the container
restarts) and shows them at <http://127.0.0.1:8025> on the server (port `MAILPIT_UI_PORT`). That's fine for trying things
out or a single-person server, but nobody else receives anything — use real SMTP for other people.

### Real SMTP

In `.env`, set your provider's SMTP server and a sender address it allows, then `docker compose up -d`:

```sh
# Implicit TLS (port 465)
SMTP_URL=smtps://USERNAME:PASSWORD@smtp.example.com:465
# STARTTLS (port 587)
SMTP_URL=smtp://USERNAME:PASSWORD@smtp.example.com:587
MAIL_FROM="OpenPassword <vault@example.com>"
```

URL-encode special characters in the username and password (`@` → `%40`, `:` → `%3A`, `/` → `%2F`).
Most transactional email services (Amazon SES, Postmark, Mailgun, SendGrid, Brevo, Fastmail, …)
provide SMTP credentials. Set up SPF/DKIM for the sender domain so mail isn't flagged as spam. Failed
deliveries are logged: `docker compose logs web | grep '\[mail\]'`.

To stop running Mailpit once real SMTP works, create `docker-compose.override.yml` next to
`docker-compose.yml`:

```yaml
services:
  mailpit:
    profiles: ["disabled"]
```

(If you use `COMPOSE_FILE`, add `:docker-compose.override.yml` to it.) Then `docker compose up -d --remove-orphans`.

Setting `SMTP_URL=` (empty) disables sending entirely: messages are written to `/data/outbox` in the
data volume instead. Administrators can still copy invitation and recovery links from the admin
console, but sign-up verification codes can't reach anyone — set `SIGNUP_EMAIL_VERIFICATION=false`
in that case.

## Backups

The `backup` service takes a backup **every 24 hours** (`BACKUP_INTERVAL_HOURS`) and keeps the newest
**14** (`BACKUP_KEEP`, `0` = keep all) in **`./backups`** next to `docker-compose.yml` (`BACKUP_DIR`).
The first one is taken a minute after the service starts (or when the previous one is overdue).

Each backup is a single file, `openpassword-backup-<UTC time>.tar.gz` — an ordinary gzip'd tar archive:

| Entry | Contents |
| ----- | -------- |
| `openpassword.db` | A consistent snapshot of the database (SQLite `VACUUM INTO`, safe while OpenPassword is in use) |
| `server.secret` | The server's own key, which seals two-factor (TOTP) secrets and the SSO client secret. Without it, restored users must reset two-factor authentication. |
| `files/` | Attachments (end-to-end encrypted). With [S3 storage](#s3-compatible-storage) they are downloaded from the bucket into the backup, unless `BACKUP_ATTACHMENTS=false` |
| `manifest.json` | Creation time, app version, database schema version and a SHA-256 of every file |

**Not in a backup:** your `.env` (including the S3 keys and `BACKUP_PASSPHRASE`), Caddy's certificates and local CA
(the `caddy_data` volume), mail held by Mailpit, and the S3 bucket's configuration, versions and policies. With
`BACKUP_ATTACHMENTS=false`, the attachments in S3 are not in it either — `backup.mjs verify` says so — and the bucket
needs a backup of its own (versioning, replication or `rclone sync`).

After writing, every backup is read back and verified — decryption, checksums and SQLite
`PRAGMA integrity_check` — before it gets its final name. A failed backup is deleted, logged, retried
after 15 minutes, and turns the `backup` container **unhealthy** (`docker compose ps`).

```sh
docker compose exec backup node scripts/backup.mjs                    # back up now
docker compose exec backup node scripts/backup.mjs list               # list backups
docker compose exec backup node scripts/backup.mjs verify /backups/<file>
docker compose logs backup                                            # schedule and results
```

After each backup the script also writes `backup-status.json` into the data volume (time, file and size of the
last success or failure); the app's [metrics](#metrics) report the backup's age from it, so you can alert when
backups stop.

Want backups at a fixed time instead? Set `BACKUP_INTERVAL_HOURS` high and use the host's cron, e.g.
`0 3 * * * cd /srv/openpassword && docker compose exec -T backup node scripts/backup.mjs`.

Backup files belong to the container's user (uid 1000) with mode `600`, because they contain secrets
(see below); use `sudo` to read them if your user isn't uid 1000.

### Encryption

Set `BACKUP_PASSPHRASE` in `.env` (then `docker compose up -d`) and new backups are encrypted:
`openpassword-backup-<time>.tar.gz.enc`, using scrypt (N=2¹⁷, r=8) to derive a key and AES-256-GCM,
which also authenticates the whole file, so tampering or a wrong passphrase is detected before
anything is restored. Use a long random passphrase (e.g. `openssl rand -base64 24`) and **store it
separately from the backups** — a password manager on another device, or printed with your Emergency
Kit. An encrypted backup can't be restored without it. If the passphrase contains `$`, wrap it in
single quotes in `.env`.

### Off-site copies

A backup on the same disk doesn't survive a dead disk or a lost server. Copy `./backups` somewhere else
regularly — and encrypt first if that place isn't fully under your control:

```sh
rsync -a --delete ./backups/ backup-host:/srv/openpassword-backups/   # another machine
rclone sync ./backups remote:openpassword-backups                     # S3, B2, Drive, …
```

Test a restore now and then (below) — a backup you have never restored is a hope, not a backup.

### Without Docker

From a checkout (Node.js 22.13 or newer), the same scripts work directly. They use
`OPENPASSWORD_DATA_DIR` (default `apps/web/.data`) and `BACKUP_DIR` (default `./backups`):

```sh
npm run backup                         # one backup now
npm run backup -- schedule             # keep running, every BACKUP_INTERVAL_HOURS
npm run backup -- verify backups/<file>
npm run restore -- backups/<file>      # see below
```

Options: `--data-dir`, `--dir`, `--keep`, `--passphrase-file` (or the `BACKUP_PASSPHRASE` /
`BACKUP_PASSPHRASE_FILE` environment variables); `npm run backup -- --help` lists them.

## Restore

`scripts/restore.mjs` verifies the whole archive (passphrase, checksums, database integrity, schema
version) in a staging folder before touching anything. Backups made by an older OpenPassword restore fine: the
database is [upgraded](#upgrading) when OpenPassword starts. Backups from a newer version are refused — upgrade first. It refuses to run while OpenPassword is using
the database, and refuses to replace existing data unless you pass `--force` — in which case the old
data is moved to `/data/pre-restore-<time>/` rather than deleted.

With `ATTACHMENT_STORAGE=s3`, the backup's attachments are uploaded to the bucket (before anything local is
replaced); without it, they are written to `/data/files` — so restoring is also how you move from S3 back to disk.
Objects in the bucket aren't moved aside like local files: attachments uploaded after the backup have no record in the
restored database, so the hourly clean-up deletes them. If you may want to go forward again, copy the bucket (or turn
on versioning) first.

**On the same server:**

```sh
docker compose stop web
docker compose exec backup node scripts/restore.mjs /backups/openpassword-backup-<time>.tar.gz --force
docker compose start web
```

For an encrypted backup, the `backup` service already has `BACKUP_PASSPHRASE` from `.env`; for a
backup made with a different passphrase, pass it explicitly:
`docker compose exec -e BACKUP_PASSPHRASE='…' backup node scripts/restore.mjs /backups/<file> --force`.

When everything looks right, remove the moved-aside data:
`docker compose exec backup sh -c 'rm -rf /data/pre-restore-*'`.

**On a new server** (or into an empty data volume):

```sh
git clone <this repository> openpassword && cd openpassword
cp /path/to/your/.env .env           # or cp .env.example .env and set the same DOMAIN etc.
mkdir -p backups && cp /path/to/openpassword-backup-<time>.tar.gz.enc backups/
docker compose run --rm backup node scripts/restore.mjs /backups/openpassword-backup-<time>.tar.gz.enc
docker compose up -d
```

People then sign in as before, with their email, Secret Key and password. Anything created after the
backup was taken is gone, so tell your users which point in time you restored.

**From a checkout**, stop `npm start` / `npm run dev` first, then
`npm run restore -- backups/<file> [--force]`.

## Upgrading

```sh
docker compose exec backup node scripts/backup.mjs   # 1. back up first, always
git pull                                             # 2. get the new version
docker compose up -d --build                         # 3. rebuild and restart
docker compose ps                                    # 4. wait for "healthy"
```

Read the [changelog](../CHANGELOG.md) before upgrading. `curl -s https://DOMAIN/api/health` shows the running
version and database schema version.

**Database migrations are automatic.** When a new version starts on an older database it:

1. saves a complete copy of the database next to it, `openpassword-v<old schema>-pre-migration-<time>.db` in the
   data volume (SQLite `VACUUM INTO`, mode `600`);
2. applies the numbered migrations in one transaction — all or nothing; if one fails, the database is left as it
   was and the server doesn't start;
3. logs `database upgraded` with both versions and the copy's location.

Several processes can start at once (the `backup` job, a second container by mistake): exactly one migrates, the
others wait for it. Once you're happy with the upgrade, delete the copy:
`docker compose exec web sh -c 'rm /data/openpassword-v*-pre-migration-*.db'`.

**Downgrades aren't supported.** An older OpenPassword refuses to start on a newer database (`OpenPassword can't start:
The database … is from a newer version of OpenPassword`) rather than risk damaging it. To roll back, check out the
previous version, `docker compose up -d --build`, then [restore](#restore) the backup from step 1 — or, with the
app stopped, put the pre-migration copy back as `openpassword.db` (delete `openpassword.db-wal` and `-shm` first).

**Prebuilt images.** Releases are also published as `ghcr.io/<owner>/<repo>:<version>` (linux/amd64 and arm64).
To use one instead of building, set `OPENPASSWORD_IMAGE=ghcr.io/<owner>/<repo>:<version>` in `.env`, then
`docker compose pull web backup && docker compose up -d --no-build`.

Base images (Node.js, Caddy, Mailpit) get security fixes between OpenPassword releases; pick them up with
`docker compose pull --ignore-buildable && docker compose build --pull && docker compose up -d`.

## Configuration reference

All settings go in `.env` next to `docker-compose.yml`; run `docker compose up -d` after a change.

| Variable | Default | Meaning |
| -------- | ------- | ------- |
| `DOMAIN` | `localhost` | Name people use to reach OpenPassword. Decides the certificate (see [HTTPS](#https-and-domains)). |
| `HTTP_PORT` | `80` | Host port for HTTP (redirects to HTTPS, ACME challenges). |
| `HTTPS_PORT` | `443` | Host port for HTTPS (TCP, plus UDP for HTTP/3). |
| `PUBLIC_URL` | derived | Base URL in emails and SSO redirects. Empty = `https://DOMAIN`, plus `:HTTPS_PORT` when it isn't 443. Set it with your own proxy. |
| `CADDY_GLOBAL_OPTIONS` | – | Extra Caddy global options, e.g. `local_certs` or `email you@example.com`. |
| `HSTS_MAX_AGE` | `31536000` | HSTS lifetime (seconds) for real domains; `0` disables. Never sent for localhost. |
| `ALLOW_SIGNUPS` | `true` | `false`: only the very first account can be created without an invitation. |
| `SIGNUP_EMAIL_VERIFICATION` | `true` | New accounts confirm their email address with a 6-digit code. |
| `ATTACHMENT_QUOTA_MB` | `1024` | [Attachment storage](#attachment-storage) per account in MB; `0` = unlimited. |
| `ATTACHMENT_STORAGE` | `disk` | `disk` (the data volume) or `s3`: [S3-compatible storage](#s3-compatible-storage). |
| `S3_BUCKET`, `S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY` | – | Required with `s3`. The secret can instead be read from the file in `S3_SECRET_ACCESS_KEY_FILE`. |
| `S3_ENDPOINT`, `S3_REGION` | AWS, `us-east-1` | The service's URL (empty = AWS S3 in that region). |
| `S3_PATH_STYLE` | auto | `true`: `endpoint/bucket/key`; `false`: `bucket.endpoint/key`. Empty: path style when `S3_ENDPOINT` is set. |
| `S3_PREFIX` | `attachments/` | Put before every object name. One prefix per installation. |
| `SECURITY_CONTACT` | – | Publishes [`security.txt`](#security-contact): email addresses or `https://` links, comma-separated. |
| `RECOVERY_COOLDOWN_HOURS` | `24` | After someone cancels an admin-started account recovery by signing in, how long before a new one can start; `0` = right away. |
| `ALLOW_ACCOUNT_RESET` | `true` | People who lost every way in can erase their data and start over ([how](account-security.md#starting-over)). `false`: only with `scripts/reset-account.mjs`. |
| `ACCOUNT_RESET_DELAY_HOURS` | `168` | How long such a request waits (and can be cancelled) before anything can be erased. |
| `METRICS_TOKEN` | – | Turns on [`/api/metrics`](#metrics) for scrapers that send it as a bearer token. |
| `LOG_LEVEL` | `info` | `debug` (adds health/metrics requests), `info`, `warn` or `error`. |
| `LOG_FORMAT` | `json` | `json`: one JSON object per line; `pretty`: short human-readable lines. |
| `SMTP_URL` | `smtp://mailpit:1025` | Outgoing mail server (`smtp://` or `smtps://`, credentials in the URL). Empty = write to `/data/outbox`. |
| `MAIL_FROM` | `OpenPassword <no-reply@openpassword.local>` | Sender address. |
| `MAILPIT_UI_PORT` | `8025` | Port for Mailpit's web UI, always on `127.0.0.1`. |
| `BACKUP_DIR` | `./backups` | Host folder for backups. |
| `BACKUP_INTERVAL_HOURS` | `24` | Hours between automatic backups (fractions allowed, minimum 0.1). |
| `BACKUP_KEEP` | `14` | Number of backups to keep; `0` keeps all. |
| `BACKUP_PASSPHRASE` | – | Encrypt backups with this passphrase. |
| `BACKUP_ATTACHMENTS` | `true` | S3 storage only: `false` leaves the attachments out of backups. |
| `OPENPASSWORD_IMAGE` | `openpassword:local` | Name of the app image (built locally). |
| `COMPOSE_FILE` | – | `docker-compose.yml:compose.byo-proxy.yml` to use your own reverse proxy. |
| `DATABASE_URL` | – | `postgres://user:password@host:5432/database`: keep the data in [PostgreSQL](#several-server-instances-postgresql) instead of SQLite in the data volume. Empty = SQLite. |
| `OPENPASSWORD_SERVER_SECRET` | – | The server secret as base64 (`base64 < server.secret`), for [several server processes](#several-server-instances-postgresql) that share no data volume. Empty = `server.secret` in the data volume. |
| `POSTGRES_PASSWORD` | – | `compose.ha.yml` only: password of its PostgreSQL. |
| `APP_PORT` | `3000` | With your own proxy: port on `127.0.0.1` where the app listens. |

Inside the containers (normally left alone): `OPENPASSWORD_DATA_DIR=/data` (data directory),
`BACKUP_PASSPHRASE_FILE` (read the passphrase from a file, e.g. a Docker secret),
`BACKUP_STARTUP_DELAY_SECONDS` (default 60), `PORT=3000`.

## Several server instances (PostgreSQL)

SQLite in the data volume suits most installations: one `web` container serves many people. To run **more than one
app process** — so one can restart, be upgraded or fail while the others keep serving — keep the data in PostgreSQL
instead: set `DATABASE_URL=postgres://user:password@host:5432/database`. Everything the processes must agree on then
lives in that database: accounts and vaults, but also sign-in handshakes (the two requests of a sign-in may reach
different processes), rate limits, one-time codes and tokens, and which process runs each hourly background job. The
load balancer needs no sticky sessions.

[`compose.ha.yml`](../compose.ha.yml) is a complete example on one host: PostgreSQL 17, two app processes (`web1`,
`web2`), Caddy balancing between them, Mailpit and a [`pg-backup`](#backups-with-postgresql) service.

```sh
cp .env.example .env                                         # DOMAIN etc., as above
echo "POSTGRES_PASSWORD=$(openssl rand -hex 24)" >> .env
docker compose -f compose.ha.yml up -d
docker compose -f compose.ha.yml ps                          # wait until every service shows "healthy"
```

It is a Compose project of its own (`openpassword-ha`, with its own volumes), so it doesn't touch — or see — an
installation started from `docker-compose.yml`. There is no tool yet to move an existing SQLite installation's data
to PostgreSQL: start a new installation, and have people [export](import-export.md) from the old one and import.

Caddy (`docker/Caddyfile.ha`) sends requests to both processes in turn, checks `/api/health` on each every 5 seconds,
and tries the other process when it can't connect to one (only connection failures are retried, so no request is
handled twice). Restarting one process at a time — `docker compose -f compose.ha.yml restart web1`, then `web2` —
keeps the service up.

**What every process must share**

| | |
| --- | --- |
| The database | `DATABASE_URL`, the same for all. |
| `server.secret` | The same secret everywhere: it seals two-factor secrets and sign-in handshakes, and keys rate limits. `compose.ha.yml` shares the `data` volume, where the first process to start creates it. For processes on different hosts, set `OPENPASSWORD_SERVER_SECRET` to `base64 < server.secret` (a server refuses to start if it also finds a different `server.secret` in its data directory). |
| Attachments | Disk storage on a volume every process mounts (the shared `data` volume here) or, for processes on different hosts, [S3](#s3-compatible-storage) (`ATTACHMENT_STORAGE=s3`). |

**What stays in each process, on purpose:** the [metrics](#metrics) counters (scrape every process, `web1:3000` and
`web2:3000` with `compose.ha.yml`, and sum them in Prometheus), the flood limit on browsers' CSP reports, and caches —
single sign-on discovery documents, website icons (`/data/icons`), the breach list, prepared statements. None of these
affects what people see beyond a process fetching something once more.

**Requirements and behaviour**

- PostgreSQL 14 or newer (tested with 17), and an empty database the server can create tables in. To share a database
  with other software, give OpenPassword a schema of its own:
  `…/database?options=-c%20search_path%3Dopenpassword` (after `CREATE SCHEMA openpassword`). Put special characters in
  the password URL-encoded; `?sslmode=require` (or `verify-full`) encrypts the connection.
- The first process to start creates the schema; [migrations](#upgrading) run as with SQLite, in one transaction while
  the others wait, but without the automatic pre-migration copy — back up first. **Upgrade every process together**
  (`docker compose -f compose.ha.yml up -d --build`): a migration may change what the previous version expects.
- Each process holds one database connection. Writes keep SQLite's model — one writer at a time, now across all
  processes (a transaction-scoped advisory lock), while reads run in parallel — so more processes add availability
  and read capacity, not write throughput. A write waits up to 60 seconds for the lock; a database call fails after
  `OPENPASSWORD_DB_TIMEOUT_MS` (default 120000).
- `opw_database_size_bytes{file="db"}` reports the PostgreSQL database's size.

### Backups with PostgreSQL

`scripts/backup.mjs` backs up SQLite installations and refuses to run when `DATABASE_URL` is set. In
`compose.ha.yml`, the `pg-backup` service (`docker/pg-backup.sh`, in the same `postgres` image as the database) takes a
backup every `BACKUP_INTERVAL_HOURS` (24) and keeps the newest `BACKUP_KEEP` (14) in `./backups`: one file,
`openpassword-pg-backup-<UTC time>.tar.gz`, with

| Entry | Contents |
| ----- | -------- |
| `openpassword.pgdump` | `pg_dump --format=custom`: one consistent snapshot, taken while OpenPassword runs |
| `server.secret` | The server's key ([why it matters](#backups)) |
| `files/` | Attachments on disk. With S3, back the bucket up separately (versioning, replication or `rclone sync`). |

```sh
docker compose -f compose.ha.yml exec pg-backup /pg-backup.sh now        # back up now
docker compose -f compose.ha.yml logs pg-backup                         # schedule and results
```

These files are not encrypted (`BACKUP_PASSPHRASE` is for `backup.mjs`) and belong to root with mode `600`: encrypt
them before they leave the machine (e.g. `age`, `gpg` or an `rclone crypt` remote). Each success updates
`backup-status.json` in the data volume, so `opw_backup_age_seconds` works as with SQLite.

With your own PostgreSQL (a managed service, or point-in-time recovery from WAL archives), back up the database your
usual way — **and** `server.secret` and the attachments: a database restored without its `server.secret` works, but
everyone has to set up two-factor authentication again.

**Restore** into an empty database, with the app stopped:

```sh
docker compose -f compose.ha.yml stop web1 web2 pg-backup
mkdir -p restore && tar -xzf backups/openpassword-pg-backup-<time>.tar.gz -C restore
docker compose -f compose.ha.yml exec postgres dropdb -U openpassword --force openpassword
docker compose -f compose.ha.yml exec postgres createdb -U openpassword openpassword
docker compose -f compose.ha.yml exec -T postgres pg_restore --no-owner -U openpassword -d openpassword < restore/openpassword.pgdump
docker compose -f compose.ha.yml run --rm --no-deps -v "$PWD/restore:/restore:ro" --entrypoint sh web1 \
  -c 'install -m 600 /restore/server.secret /data/server.secret && mkdir -p /data/files && cp -R /restore/files/. /data/files/'
docker compose -f compose.ha.yml start web1 web2 pg-backup
```

A backup made by an older OpenPassword is upgraded when the app starts; one from a newer version is refused.

## Optional services

`docker compose --profile scim up -d` runs the SCIM provisioning bridge ([scim.md](scim.md)) and
`docker compose --profile connect up -d` the REST server for secrets automation ([connect.md](connect.md)). Both use
a second, smaller image (`docker/cli.Dockerfile`) and need an account token in `.env`.

## Operations

- **Logs:** `docker compose logs -f web` (also `caddy`, `backup`, `mailpit`). See [Logs](#logs).
- **Health:** `GET /api/health` returns `{"status":"ok","version":"…","schemaVersion":3}` when the app and database
  respond; Docker uses it for the `web` healthcheck, and you can point an uptime monitor at `https://DOMAIN/api/health`.
- **Data:** everything lives in the `data` volume (`openpassword_data`): `openpassword.db` (+ `-wal`/`-shm`),
  `server.secret`, `files/`, `backup-status.json` and any `openpassword-v*-pre-migration-*.db` copies from upgrades.
  Don't copy the database file while the app runs — use the backup script.
- **One `web` container with SQLite.** SQLite is a file in the `data` volume: with `docker-compose.yml`, run a single
  `web` container (don't `--scale web=2`, and don't put the volume on network storage); give it more CPU/RAM if
  needed. For several app processes behind a load balancer, use [PostgreSQL](#several-server-instances-postgresql).
- **Stop / start:** `docker compose stop` / `docker compose up -d`. `docker compose down` keeps your
  data; **`docker compose down -v` deletes all volumes — your vaults and Caddy's certificates**.

### Logs

The app writes one JSON object per line (`LOG_FORMAT=json`, the default in Docker), ready for Loki, Elasticsearch,
CloudWatch or `jq`. Every API request gets one `"msg":"request"` line:

```json
{"time":"2026-12-13T18:35:30.495Z","level":"info","msg":"request","requestId":"8095f690-…","method":"PUT",
 "path":"/api/items/k3x…","route":"/api/items/[id]","status":200,"durationMs":1.4,"userId":"artvo…","ip":"203.0.113.7"}
```

- `requestId` is returned to the client as the `X-Request-Id` response header. If your proxy sends its own
  `X-Request-Id` (8–128 letters, digits, `.`, `_`, `:`, `-`), the app uses it, so proxy and app logs line up.
  Error responses (500) include it too — ask users for it when they report a problem.
- `level` is `error` for 5xx responses (with the error's stack in `err`), `warn` for rate-limited requests (429),
  `info` otherwise; successful health checks and metrics scrapes are `debug`, so they're hidden at the default
  `LOG_LEVEL=info`.
- Never logged: request or response bodies, query strings, cookies, tokens, passwords, codes or other headers.
  (Without SMTP, the `[mail]` lines name the recipient and subject of each message written to the outbox.)
- Other events: `OpenPassword server starting` (version, schema, data directory) and `database upgraded`.

`docker compose logs web --no-log-prefix | jq 'select(.msg=="request" and .status>=500)'` lists failed requests.
`LOG_FORMAT=pretty` gives short lines instead.

### Metrics

Set `METRICS_TOKEN` (e.g. `openssl rand -hex 32`) in `.env` and `docker compose up -d`; then
`GET https://DOMAIN/api/metrics` with `Authorization: Bearer <token>` returns Prometheus metrics. Without the token
the endpoint answers 404; with a wrong one, 401. It contains counts, sizes and latencies, no personal data.

```yaml
# prometheus.yml
scrape_configs:
  - job_name: openpassword
    scheme: https
    metrics_path: /api/metrics
    authorization: { credentials: "<METRICS_TOKEN>" }
    static_configs: [{ targets: ["vault.example.com"] }]
```

| Metric | |
| --- | --- |
| `opw_http_requests_total{route,method,status}` | API requests by route pattern (e.g. `/api/items/[id]`) |
| `opw_http_request_duration_seconds{route}` | Latency histogram |
| `opw_rate_limited_total{route}` | Requests refused with 429 |
| `opw_signins_total{method}`, `opw_signin_failures_total{step}` | Sign-ins (password, sso) and failures (password, two_factor) |
| `opw_syncs_total{type}`, `opw_sync_items_total{type}` | Full and delta syncs, and the items they sent |
| `opw_sessions_active`, `opw_sessions_seen_24h` | Unexpired sessions; those used in the last day |
| `opw_accounts`, `opw_users`, `opw_vaults`, `opw_items` | Totals |
| `opw_attachments`, `opw_attachment_bytes`, `opw_attachment_uploads_total`, `opw_attachment_quota_rejections_total` | Attachment storage |
| `opw_database_size_bytes{file="db"\|"wal"}` | SQLite database and write-ahead log size (PostgreSQL: the database, `file="db"`) |
| `opw_backup_last_success_timestamp_seconds`, `opw_backup_age_seconds` | Last successful backup (absent until the first) |
| `opw_build_info{version,schema,node}` | Running version |
| `process_*`, `nodejs_heap_used_bytes` | CPU, memory, start time |

Counters reset when the app restarts, as usual for Prometheus. Useful alerts: `opw_backup_age_seconds > 2 * 86400`
(backups stopped), `absent(opw_build_info)` (app down), a rising
`rate(opw_signin_failures_total[15m])` (password guessing), and 5xx responses in `opw_http_requests_total`.

### Attachment storage

Each account (an individual, family or team account together with all its people) can store up to
`ATTACHMENT_QUOTA_MB` of attachments — 1024 MB by default, `0` for no limit. The size counted is that of the
encrypted files as stored (on disk or in the bucket); a single file can be up to 50 MB. An upload that doesn't fit is refused with HTTP 413 and
`{"code":"quota_exceeded","storage":{"used":…,"limit":…}}`; deleting attachments frees space immediately. Apps can
show usage from `GET /api/me` → `storage: { used, limit }` (bytes; `limit` is `null` when unlimited) or
`GET /api/files`. Raising or removing the limit takes effect on restart; lowering it never deletes anything, it
only stops new uploads.

Attachments nothing uses any more are deleted with their item or vault, and an hourly clean-up removes leftovers —
the same for both kinds of storage.

#### S3-compatible storage

By default attachments are files in the data volume (`/data/files`). To keep them in a bucket instead — AWS S3,
MinIO, Cloudflare R2, Backblaze B2, Garage and other S3-compatible services — create a **private** bucket and keys
limited to it (`s3:ListBucket` on the bucket; `s3:GetObject`, `s3:PutObject`, `s3:DeleteObject` on its objects), then
set in `.env`:

```sh
ATTACHMENT_STORAGE=s3
S3_BUCKET=my-openpassword
S3_ACCESS_KEY_ID=…
S3_SECRET_ACCESS_KEY=…
S3_REGION=eu-central-1                    # AWS
# S3_ENDPOINT=https://s3.example.com      # anything else; e.g. http://minio:9000
```

Only the attachments move; the database stays in the data volume. They are encrypted on people's devices before the
server sees them, so the storage service only ever holds ciphertext (it does see object sizes and times). The
server — not browsers — talks to the bucket, so no CORS or public access is needed. Requests are signed with AWS
Signature Version 4; use `https://` unless the service is on the same private network. Uploads go through
`PUT` as single objects (at most 50 MB each), downloads are streamed. While the service is unreachable, uploads and
downloads fail with `503` and everything else keeps working.

**Moving existing attachments.** The migration copies them and can be repeated; files already in the bucket are
skipped. It works while OpenPassword runs:

```sh
# 1. put the S3_* settings in .env, still with ATTACHMENT_STORAGE=disk, and apply them
docker compose up -d
docker compose exec backup node scripts/migrate-attachments-to-s3.mjs --dry-run
docker compose exec backup node scripts/migrate-attachments-to-s3.mjs
# 2. set ATTACHMENT_STORAGE=s3, restart, and copy what was uploaded in between
docker compose up -d
docker compose exec backup node scripts/migrate-attachments-to-s3.mjs
# 3. once you've checked a few attachments: read every object back, compare, then delete the local copies
docker compose exec backup node scripts/migrate-attachments-to-s3.mjs --delete-local
```

From step 2's restart until its migration finishes, an attachment uploaded after step 1's copy reports "File not found".
Without Docker: `node scripts/migrate-attachments-to-s3.mjs --data-dir <dir>`. To go back to disk, take
a backup, set `ATTACHMENT_STORAGE=disk` and [restore](#restore) it.

**One installation per bucket prefix.** The clean-up deletes objects its database doesn't know. To guard against a
second server pointed at the same place, the prefix holds an owner object (`.openpassword-owner`, derived from
`server.secret`): a server with another secret never deletes leftovers there and logs a warning. A **copy** of your
server — a test restore of a backup — has the same secret: give it a different `S3_PREFIX` or bucket.

### Security contact

Set `SECURITY_CONTACT` to tell people where to report a security problem with your server — one or more email
addresses or `https://` links, separated by commas. It is published at `/.well-known/security.txt`
([RFC 9116](https://www.rfc-editor.org/rfc/rfc9116)). Without it there is no such file. Problems in OpenPassword itself
go to the project: see [SECURITY.md](../SECURITY.md).

## Security notes

- **Vault contents are end-to-end encrypted**: item data and attachments are encrypted in the browser
  with keys derived from each person's password and Secret Key, which the server never receives.
  The database alone doesn't reveal them.
- **TLS key exchange:** the bundled Caddy negotiates the hybrid post-quantum group `X25519MLKEM768` with clients that
  offer it, and `X25519` with older ones. If you bring your own proxy, check what it offers (see the
  [security design](security-whitepaper.md#transport)). Certificates remain classical.
- **Backups still contain sensitive data**: `server.secret` (which unseals stored TOTP secrets and the
  SSO client secret), the SRP verifiers of every account (usable for offline guessing of weak
  passwords, though the Secret Key makes that infeasible), email addresses and names, sharing
  metadata, and the activity log with IP addresses. Treat backups like the server itself: keep them
  private (they're mode `600`), and **set `BACKUP_PASSPHRASE` before backups leave the machine**.
- `BACKUP_PASSPHRASE` sits in `.env` and the container environment, so anyone with root or Docker
  access on the server can read it. It protects copies elsewhere, not the server itself.
- **Mailpit's UI shows sign-up codes, invitation and recovery links.** It's bound to `127.0.0.1`; never
  publish it on a public interface. Use real SMTP for anything beyond personal use.
- The app container isn't published on the host; only Caddy is. It runs as an unprivileged user
  (uid 1000), and the application code in the image is owned by root. The `backup` container starts as root only to make `./backups`
  writable, then switches to the data's owner.
- **Account recovery** by an administrator only goes ahead if the person can't sign in: if they sign in with their
  current password (and two-factor) while a recovery is pending, it's cancelled, its link stops working, the
  administrators who started it and the person get an email, the activity log records it, and a new recovery for
  them must wait `RECOVERY_COOLDOWN_HOURS`.
- `/api/metrics` is off by default. When you turn it on, use a long random `METRICS_TOKEN`; the metrics don't
  contain personal data, but they do reveal how many people and items the server has.
- Set `ALLOW_SIGNUPS=false` on a server reachable from the internet unless you want strangers to be
  able to create accounts (they can't see other accounts' data, but they use your disk and email).
- Keep the host, Docker and the images updated, and restrict SSH. OpenPassword's security depends on
  the server not being compromised while people sign in: an attacker who controls the server could
  serve modified JavaScript.

## Troubleshooting

| Problem | Fix |
| ------- | --- |
| Certificate warning on `localhost`/LAN | [Trust Caddy's local CA](#trusting-caddys-local-certificate-authority). |
| Let's Encrypt fails (`docker compose logs caddy`) | Check DNS points at this server and ports 80/443 are reachable from the internet (firewall, router, cloud security group). |
| Sign-up/sign-in fails over plain `http://<IP>` | Expected: browsers disable WebCrypto outside secure contexts. Use HTTPS (above). |
| `port is already allocated` | Another service uses 80/443/8025: change `HTTP_PORT`, `HTTPS_PORT` or `MAILPIT_UI_PORT`, or use your own proxy. |
| No verification email | With Mailpit, look at <http://127.0.0.1:8025>. With SMTP, `docker compose logs web \| grep '\[mail\]'`. |
| `backup` is unhealthy | `docker compose logs backup` shows the error; `docker compose exec backup node scripts/backup.mjs health` the last status. Common causes: a full disk or an unwritable `BACKUP_DIR`. |
| Restore says OpenPassword is still running | `docker compose stop web` first. |
| `web` restarts with "OpenPassword can't start: The database … is from a newer version" | You started an older OpenPassword on a database a newer one already upgraded. Go back to the newer version, or restore a backup made with this one ([Upgrading](#upgrading)). |
| Uploads fail with "Not enough attachment storage" | The account reached `ATTACHMENT_QUOTA_MB`: delete attachments or raise the limit. |
| Too many attempts (429) after a restart | Rate limits now survive restarts; wait for the time in the message (`Retry-After`). |
| Restore says "Wrong passphrase" | The backup was made with a different `BACKUP_PASSPHRASE`; pass the right one with `-e BACKUP_PASSPHRASE='…'`. |
