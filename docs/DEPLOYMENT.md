# Deployment

CloudSec ships as a Docker Compose stack: PostgreSQL 16, Redis 7, the API,
a Celery worker, the Next.js console and an nginx TLS proxy. This guide
covers a single host. Read [SECURITY.md](SECURITY.md) first; the platform
holds credentials for the accounts it assesses, so treat the host as
sensitive.

## 1. Requirements

- Linux host with Docker Engine 24+ and Compose v2, `openssl`.
- Outbound HTTPS from the host to the cloud provider APIs you will assess
  (and to Debian, PyPI and npm while building).
- 2 vCPU and 4 GB RAM is enough for a few concurrent assessments.

## 2. Secrets

```sh
./scripts/init-secrets.sh [console-host-name]
```

It creates, and never overwrites:

| File | What it is |
|---|---|
| `.env` | Non-secret settings, copied from `.env.example` |
| `secrets/master_key` | 32-byte key that encrypts every stored cloud credential |
| `secrets/db_password` | PostgreSQL password |
| `secrets/redis_password` | Redis password |
| `secrets/tls.crt`, `secrets/tls.key` | Self-signed certificate for the host name you give (default `localhost`) |

The API and worker run as uid 10001 and Redis as uid 999 (group 1000), so
the files need these owners. Run the script once as root, or:

```sh
sudo chown 10001 secrets/master_key secrets/db_password
sudo chmod 0400 secrets/master_key secrets/db_password
sudo chown 10001:1000 secrets/redis_password
sudo chmod 0440 secrets/redis_password
```

**Back up `secrets/master_key` in your secrets manager now.** Without it,
every stored credential is unreadable. Never keep it in the same backup as
the database.

These values reach the containers only as Docker secret files. The app
builds its database and broker URLs from the files, so no password is in an
environment variable or in `docker inspect`.

## 3. Settings

Edit `.env` (see [CONFIGURATION.md](CONFIGURATION.md) for every setting):

- `CLOUDSEC_TRUSTED_HOSTS`: the console's host name.
- `CLOUDSEC_BIND`: `127.0.0.1` by default. Change it only once the
  certificate is real and the host is firewalled.
- `CLOUDSEC_REPORT_COMPANY_NAME`: shown on reports.
- `CLOUDSEC_AI_PROVIDER`: leave `none` unless you want the optional narrative.

## 4. Build and start

```sh
docker compose up -d --build
docker compose ps            # all services healthy within about a minute
docker compose exec api python -m app.cli create-admin you@example.com
```

Open `https://<host>:8443`, sign in and enrol MFA. MFA is required in this
mode and cannot be turned off.

Behind a TLS-inspecting proxy, build with the proxy's CA as a build secret
(see the README), then `docker compose up -d --no-build`.

To check a **fresh test stack** end to end (it enrols MFA on the admin, so
never run it against a real deployment):

```sh
printf '%s' 'admin-password' > /tmp/admin_pw && chmod 600 /tmp/admin_pw
CLOUDSEC_SMOKE_EMAIL=you@example.com CLOUDSEC_SMOKE_PASSWORD_FILE=/tmp/admin_pw \
  python3 scripts/stack-smoke-test.py      # needs: pip install httpx
```

## 5. TLS

Replace `secrets/tls.crt` and `secrets/tls.key` with a certificate from your
CA (full chain in `tls.crt`), then `docker compose restart proxy`. nginx
serves TLS 1.2 and 1.3 only, with HSTS.

## 6. Network layout

| Network | Members | Internet |
|---|---|---|
| `data` | db, redis, api, worker | none |
| `web` | proxy, api, frontend | none |
| `egress` | api, worker | yes: cloud APIs and passive discovery |
| `edge` | proxy | publishes 8080 (redirect) and 8443 |

PostgreSQL and Redis publish no ports.

## 7. Stronger key protection: AWS KMS

Set `CLOUDSEC_VAULT_BACKEND=aws-kms` and `CLOUDSEC_VAULT_KMS_KEY_ID` to a KMS key
the API's and worker's AWS identity may use for `kms:Encrypt` and
`kms:Decrypt` (each data key is wrapped with an encryption context). Give the full key
ARN so the region comes with it; with a key ID or alias, set `AWS_REGION`.
The key-encryption key then never sits on the host. The containers need an
AWS identity for this, for example an instance role.
**This backend has only been tested against an emulator (moto).** Credentials
stored under the local backend stay readable only with the local key.

## 8. Backups

```sh
docker compose exec -T db pg_dump -U cloudsec -Fc cloudsec > cloudsec-$(date +%F).dump
```

Stored credentials in the dump are encrypted; they are only as safe as the
separate copy of `master_key` (or the KMS key). Restore with `pg_restore`
into an empty database before starting the API.

## 9. Upgrades

```sh
docker compose exec -T db pg_dump -U cloudsec -Fc cloudsec > before-upgrade.dump
docker compose build && docker compose up -d
```

The API runs `alembic upgrade head` on start. Check `docker compose logs api`.

## 10. Operating notes

- One API process per container: rate limits live in its memory. To scale,
  add API containers behind the proxy; nginx also limits per IP.
- Scale workers with `docker compose up -d --scale worker=N` and
  `CLOUDSEC_WORKER_CONCURRENCY`.
- Revoke an account in the console when an engagement ends, **and** revoke
  the key or role at the provider.
- Logs go to stdout (`docker compose logs`). Credentials, tokens and SAS
  signatures are redacted before logging.

## Not verified in the build environment

The backend Dockerfile's `apt-get` step (Pango for PDF reports, `tini`)
could not run where this was built, because Debian's mirror was not
reachable. The stack was run end to end with that one step left out. Run
`docker compose build` on your host and generate one PDF report before you
rely on PDF export. See [TESTING.md](TESTING.md).
