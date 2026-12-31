# syntax=docker/dockerfile:1
FROM python:3.12-slim AS build
RUN python -m venv /opt/venv
ENV PATH=/opt/venv/bin:$PATH
RUN pip install --no-cache-dir "mcp>=2.1,<3"

FROM python:3.12-slim
ENV PATH=/opt/venv/bin:$PATH PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
# Same uid as the vault image. No vault code, no vault directory, no crypto.
RUN useradd --system --uid 10001 --no-create-home maskbox \
 && mkdir -p /data/aliases /data/audit /data/access \
 && chown -R maskbox:maskbox /data
COPY --from=build /opt/venv /opt/venv
WORKDIR /app
COPY mcp_server ./mcp_server
USER maskbox
EXPOSE 8001
# Any TCP accept on the MCP port counts as healthy; the HTTP route needs MCP headers.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import socket; socket.create_connection(('127.0.0.1', 8001), 4).close()"]
CMD ["python", "mcp_server/server.py", "--transport", "streamable-http", "--host", "0.0.0.0", "--port", "8001"]
