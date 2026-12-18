# syntax=docker/dockerfile:1.7
# CloudSec API and worker image. One image, two roles: "api" and "worker".
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1

# Pango and HarfBuzz are what WeasyPrint needs for PDF reports.
# An optional build secret "extra_ca" adds a corporate TLS-inspection CA for
# the build only; it is never copied into the image.
RUN --mount=type=secret,id=extra_ca,required=false \
    set -eu; \
    sed -i 's|http://deb.debian.org|https://deb.debian.org|g' /etc/apt/sources.list.d/debian.sources; \
    if [ -s /run/secrets/extra_ca ]; then echo 'Acquire::https::CAInfo "/run/secrets/extra_ca";' > /etc/apt/apt.conf.d/99extra-ca; fi; \
    apt-get update; \
    apt-get install -y --no-install-recommends libpango-1.0-0 libpangoft2-1.0-0 \
        libharfbuzz-subset0 fonts-dejavu-core tini; \
    rm -rf /var/lib/apt/lists/* /etc/apt/apt.conf.d/99extra-ca; \
    useradd --system --uid 10001 --home-dir /app --shell /usr/sbin/nologin cloudsec

WORKDIR /app
COPY requirements.txt .
RUN --mount=type=secret,id=extra_ca,required=false \
    set -eu; \
    if [ -s /run/secrets/extra_ca ]; then export PIP_CERT=/run/secrets/extra_ca; fi; \
    pip install -r requirements.txt

COPY alembic.ini ./
COPY migrations ./migrations
COPY app ./app
COPY docker/entrypoint.sh ./docker/
RUN chmod 0555 docker/entrypoint.sh && mkdir -p /app/data && chown cloudsec /app/data

USER 10001
ENV CLOUDSEC_ENV=production CLOUDSEC_IP_RANGES_CACHE_DIR=/app/data/ip-ranges
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD python -c "import sys,urllib.request as u; sys.exit(0 if u.urlopen('http://127.0.0.1:8000/api/health',timeout=4).status==200 else 1)" || exit 1
ENTRYPOINT ["/usr/bin/tini", "--", "/app/docker/entrypoint.sh"]
CMD ["api"]
