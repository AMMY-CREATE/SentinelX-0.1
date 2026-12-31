FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    HOME=/tmp \
    UPLOAD_FOLDER=/tmp/malware_analyzer_uploads \
    REPORTS_FOLDER=/app/reports \
    MAX_UPLOAD_SIZE_MB=500

WORKDIR /app

COPY requirements.txt ./
RUN python -m pip install --no-cache-dir -r requirements.txt \
    && groupadd --gid 10001 sentinelx \
    && useradd --uid 10001 --gid sentinelx --no-create-home --home-dir /app --shell /usr/sbin/nologin sentinelx \
    && mkdir -p /app/reports /tmp/malware_analyzer_uploads \
    && chown -R sentinelx:sentinelx /app/reports /tmp/malware_analyzer_uploads

COPY malware_analyzer ./malware_analyzer
RUN chown -R sentinelx:sentinelx /app/malware_analyzer

USER 10001:10001

EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/healthz', timeout=3)" || exit 1

CMD ["waitress-serve", "--listen=0.0.0.0:5000", "--threads=4", "malware_analyzer.app:app"]
