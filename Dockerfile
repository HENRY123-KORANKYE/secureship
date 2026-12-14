# Hardened, minimal, non-root container image.
FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

# Patch OS packages so the scanner does not flag already-fixed vulnerabilities.
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd --system app && useradd --system --gid app --no-create-home --shell /usr/sbin/nologin app

WORKDIR /srv
COPY requirements.txt .
# The base image bundles an old setuptools (CVE-2025-47273); upgrade it along with pip.
RUN pip install --upgrade pip "setuptools>=78.1.1" && pip install -r requirements.txt

COPY app/ ./app/

USER app
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health')" || exit 1

# SECURESHIP_SECRET must be injected at runtime (never baked into the image).
CMD ["gunicorn", "--bind", "0.0.0.0:8080", "--workers", "2", "app.main:create_app()"]
