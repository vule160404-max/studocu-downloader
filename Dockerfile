FROM mcr.microsoft.com/playwright/python:v1.48.0-noble

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends xvfb curl && rm -rf /var/lib/apt/lists/*

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r requirements.txt && playwright install chromium

COPY studocu_web_app.py /app/studocu_web_app.py
COPY google_apps_script_cake.gs /app/google_apps_script_cake.gs
COPY web /app/web

RUN mkdir -p /app/cookie_pool /app/pdf_cache /app/data

ENV PORT=8000
ENV STUDOCU_MAX_CONCURRENCY=2
ENV STUDOCU_CACHE_TTL=86400

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=10s --start-period=15s --retries=3 \
    CMD curl -fsS http://127.0.0.1:${PORT:-8000}/api/health || exit 1

CMD ["sh", "-c", "xvfb-run -a --server-args='-screen 0 1440x1080x24' python studocu_web_app.py"]
