FROM python:3.14-slim
WORKDIR /service
RUN useradd --create-home btis && mkdir -p /data/models && chown btis:btis /data/models
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
USER btis
ENV PYTHONUNBUFFERED=1 BTIS_ENV=production BTIS_MODEL_DIR=/data/models
EXPOSE 8000
CMD ["gunicorn", "--bind", "0.0.0.0:8000", "--workers", "1", "--threads", "12", "--timeout", "180", "wsgi:app"]
