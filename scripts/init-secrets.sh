#!/bin/sh
# Create the files docker-compose.yml mounts as secrets. Safe to re-run: it
# never overwrites an existing secret (losing master_key makes every stored
# cloud credential unreadable, so back it up in your secrets manager).
set -eu
cd "$(dirname "$0")/.."
umask 077
mkdir -p secrets
[ -f .env ] || cp .env.example .env

if [ ! -s secrets/master_key ]; then
  head -c 32 /dev/urandom | base64 > secrets/master_key
  echo "created secrets/master_key (back this up)"
fi
if [ ! -s secrets/db_password ]; then
  head -c 32 /dev/urandom | base64 | tr -d '/+=' | head -c 40 > secrets/db_password
  echo "created secrets/db_password"
fi
if [ ! -s secrets/redis_password ]; then
  head -c 32 /dev/urandom | base64 | tr -d '/+=' | head -c 40 > secrets/redis_password
  echo "created secrets/redis_password"
fi
if [ ! -s secrets/tls.crt ] || [ ! -s secrets/tls.key ]; then
  host="${1:-localhost}"
  openssl req -x509 -newkey rsa:3072 -sha256 -days 365 -nodes \
    -keyout secrets/tls.key -out secrets/tls.crt -subj "/CN=$host" \
    -addext "subjectAltName=DNS:$host,DNS:localhost,IP:127.0.0.1" 2>/dev/null
  echo "created a self-signed certificate for $host (replace it with a real one for shared use)"
fi

# The API and worker run as uid 10001 and must read the first three files.
# Redis runs as uid 999, gid 1000 and reads redis_password through its group.
if [ "$(id -u)" = "0" ]; then
  chown 10001 secrets/master_key secrets/db_password
  chmod 0400 secrets/master_key secrets/db_password
  chown 10001:1000 secrets/redis_password
  chmod 0440 secrets/redis_password
else
  echo "Run once as root so the containers' users can read the secrets:"
  echo "  sudo chown 10001 secrets/master_key secrets/db_password && sudo chmod 0400 secrets/master_key secrets/db_password"
  echo "  sudo chown 10001:1000 secrets/redis_password && sudo chmod 0440 secrets/redis_password"
fi
