# Slim base, non-root user, no build tools left in the final image.
# 3.13-slim ships without setuptools, which the app does not need at runtime.
FROM python:3.13-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    INVENTORY_DB=/data/inventory.db

# Apply OS security updates the base image hasn't picked up yet, and update pip
# itself. Without this the image scan fails on fixable glibc/OpenSSL/zstd/pip CVEs.
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir --upgrade pip

RUN groupadd --system app && useradd --system --gid app --home /app app \
    && mkdir -p /data && chown app:app /data

WORKDIR /app
COPY requirements.txt .
# Remove pip once dependencies are in: the app never uses it at runtime, and pip
# bundles its own old copy of setuptools code that image scanners flag.
RUN pip install --no-cache-dir -r requirements.txt \
    && python -m pip uninstall -y pip

COPY app/ ./
USER app

EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health')"

CMD ["gunicorn", "--bind", "0.0.0.0:8080", "--workers", "2", "app:app"]
