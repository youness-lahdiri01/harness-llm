FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp \
    SEMGREP_SEND_METRICS=off SEMGREP_ENABLE_VERSION_CHECK=0
RUN apt-get update && apt-get install -y --no-install-recommends nmap iptables util-linux \
    && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir 'semgrep>=1.100,<2' 'playwright==1.64.1' \
    && PLAYWRIGHT_BROWSERS_PATH=/opt/browsers playwright install --with-deps chromium \
    && chmod -R a+rX /opt/browsers
ENV PLAYWRIGHT_BROWSERS_PATH=/opt/browsers
COPY worker_main.py rules.yml /worker/
ENTRYPOINT ["python", "-I", "/worker/worker_main.py"]
