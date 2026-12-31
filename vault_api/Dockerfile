# syntax=docker/dockerfile:1
FROM python:3.12-slim AS build
RUN python -m venv /opt/venv
ENV PATH=/opt/venv/bin:$PATH
# Same bounds as pyproject.toml; the vault image does not need the MCP SDK.
RUN pip install --no-cache-dir "fastapi>=0.115.0,<1" "uvicorn[standard]>=0.32.0,<1" "pydantic>=2.9.0,<3"

FROM python:3.12-slim
ENV PATH=/opt/venv/bin:$PATH PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
# Fixed uid shared with the MCP image so both can use the same named volumes.
RUN useradd --system --uid 10001 --no-create-home maskbox \
 && mkdir -p /data/vault /data/aliases /data/audit /data/access \
 && chown -R maskbox:maskbox /data
COPY --from=build /opt/venv /opt/venv
WORKDIR /app
COPY vault_api ./vault_api
COPY web ./web
COPY docs ./docs
USER maskbox
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=4)"]
CMD ["uvicorn", "vault_api.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-proxy-headers"]
