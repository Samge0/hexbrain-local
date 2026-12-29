FROM python:3.12-alpine

WORKDIR /app

# server is stdlib-only: no pip install needed
COPY server.py .

# static site and database come in via volumes (read-only), see compose.yaml
ENV PORT=8846 \
    SITE_DIR=/data/site \
    DB_PATH=/data/hexbrain.db

EXPOSE 8846

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD wget -qO- http://127.0.0.1:8846/api/cve-find?q=nginx >/dev/null 2>&1 || exit 1

CMD ["python", "server.py"]
