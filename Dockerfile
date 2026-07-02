FROM python:3.13-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    BL_BIND=0.0.0.0 \
    BL_PORT=5000 \
    BL_FEED_PATH=/data/ip-blocklist.txt \
    BL_USERS_PATH=/data/users.json \
    BL_AUDIT_LOG=/data/blacklist-audit.log

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt gunicorn

COPY . .

# Persist user DB / feed / audit log on a volume.
VOLUME ["/data"]
EXPOSE 5000

# Run via gunicorn (the app factory is exposed as `app:app`).
# --preload builds the app once in the master so seeding runs once and a
# generated secret key is shared across workers.
CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--workers", "2", "--preload", "app:app"]
