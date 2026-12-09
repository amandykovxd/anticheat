# Reference telemetry receiver for local 5-minute demo evaluation.
# Pinned by digest; Dependabot (docker, /tools/docker) proposes updates.
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY tools/reference_receiver.py tools/transport_common.py tools/correlation_rules.py /app/tools/

RUN groupadd --system anticheat \
    && useradd --system --gid anticheat --home-dir /var/lib/anticheat --no-create-home anticheat \
    && mkdir -p /var/lib/anticheat \
    && chown -R anticheat:anticheat /var/lib/anticheat /app

VOLUME ["/var/lib/anticheat"]
EXPOSE 8443

USER anticheat

HEALTHCHECK --interval=5s --timeout=3s --start-period=5s --retries=5 \
    CMD ["python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8443/healthz', timeout=2)"]

ENTRYPOINT ["python3", "-u", "/app/tools/reference_receiver.py"]
CMD ["--listen", "0.0.0.0", "--port", "8443", "--database", "/var/lib/anticheat/anchors.sqlite3", "--allow-insecure-http"]
