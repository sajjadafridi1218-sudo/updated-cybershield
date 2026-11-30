# Build from the repository root:  docker build -f backend/Dockerfile -t cybershield .
# NOT BUILT OR RUN in the development sandbox (no Docker available). Review before use. Pin image digests for production (SR-18).
FROM node:22-bookworm-slim AS ui
WORKDIR /ui
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/index.html frontend/vite.config.js ./
COPY frontend/src ./src
RUN npm run build

FROM python:3.12-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 ARCHIVE_DIR=/data/archive DATABASE_URL=sqlite:////data/cybershield.db
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin app && mkdir -p /data/archive && chown -R 10001:10001 /data
WORKDIR /srv/cybershield/backend
COPY backend/requirements.txt ./
RUN pip install -r requirements.txt
COPY backend/ ./
COPY --from=ui /ui/dist /srv/cybershield/frontend/dist
USER 10001
EXPOSE 8000
# migrations first (retry briefly in case DB is still waking up), then one API process
CMD ["sh", "-c", "for i in 1 2 3 4 5; do alembic upgrade head && break || { echo \"alembic retry $i/5\"; sleep 2; }; done && exec uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000} --proxy-headers --forwarded-allow-ips='*'"]
