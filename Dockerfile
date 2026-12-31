# The detector, its dashboard and its tests.   docker compose up -d --build
# exact release: how the HTML reader behaves depends on it (see README, Running it with Docker)
FROM python:3.12.16-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 MPLBACKEND=Agg
RUN apt-get update && apt-get install -y --no-install-recommends libgomp1 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
# xgboost-cpu is the same library without the graphics-card files
RUN sed 's/^xgboost==/xgboost-cpu==/' requirements.txt > /tmp/requirements.txt && pip install -r /tmp/requirements.txt
RUN useradd --create-home --uid 1000 app && mkdir /data && chown app /data
COPY --chown=app . .
USER app
EXPOSE 8000 8501
CMD ["python", "-m", "uvicorn", "src.api.app:app", "--host", "0.0.0.0", "--port", "8000"]
