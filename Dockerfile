FROM python:3.13-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && useradd --create-home --uid 10001 appuser \
    && mkdir -p /app/data && chown appuser:appuser /app/data
COPY identitybridge identitybridge
USER appuser
EXPOSE 8000
CMD ["uvicorn","identitybridge.api:from_env","--factory","--host","0.0.0.0","--port","8000","--no-access-log"]
