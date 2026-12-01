FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && groupadd --system app && useradd --system --gid app --uid 10001 app
COPY --chown=app:app peephole ./peephole
COPY --chown=app:app web ./web
COPY --chown=app:app models ./models
COPY --chown=app:app data ./data
COPY --chown=app:app tools ./tools
RUN python tools/make_synthetic_sample.py \
    && python -m peephole.train --data data/sample_synthetic.csv --out models
USER app
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=4)"
# One worker, so the in-memory rate limiter sees every request in this container.
# For several containers, point RATELIMIT_STORAGE_URI at a shared Redis instance.
CMD ["gunicorn", "--bind", "0.0.0.0:8000", "--workers", "1", "--threads", "8", "--timeout", "30", "peephole.api:create_app()"]
