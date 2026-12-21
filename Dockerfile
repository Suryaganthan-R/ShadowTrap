FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 DATA_DIR=/data DASHBOARD_BIND=0.0.0.0

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY shadowtrap ./shadowtrap

RUN useradd --system --uid 10001 --no-create-home shadowtrap \
    && mkdir /data && chown shadowtrap /data && chmod 700 /data
USER shadowtrap

EXPOSE 2222 2323 8080 2121 6379 8000
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=4)"

CMD ["python", "-m", "shadowtrap"]
