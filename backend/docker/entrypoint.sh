#!/bin/sh
# Roles: api (migrate, then serve), worker (Celery), migrate (migrate only),
# or any other command.
set -eu
# Database and broker URLs are built by the app's settings from
# CLOUDSEC_DATABASE_PASSWORD_FILE and CLOUDSEC_BROKER_PASSWORD_FILE, so the same
# happens for `docker compose exec` and `docker compose run`.
role="${1:-api}"
case "$role" in
  api)
    alembic upgrade head
    # One process per container: the login and API rate limiters live in
    # process memory, so scale with more containers behind the proxy.
    exec uvicorn app.api.main:app --host 0.0.0.0 --port 8000 --no-server-header \
      --timeout-keep-alive 15 --log-level "${CLOUDSEC_LOG_LEVEL:-info}"
    ;;
  worker)
    exec celery -A app.workers.celery_app worker --loglevel "${CLOUDSEC_LOG_LEVEL:-info}" \
      --concurrency "${CLOUDSEC_WORKER_CONCURRENCY:-2}" --without-gossip --without-mingle
    ;;
  migrate)
    exec alembic upgrade head
    ;;
  *)
    exec "$@"
    ;;
esac
