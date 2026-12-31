# One Fly.io machine running Caddy, the vault API and the MCP server.
# Build from the repo root: fly deploy --dockerfile deploy/fly/Dockerfile (with fly.toml copied to the root)
FROM caddy:2 AS caddy

FROM python:3.12-slim
COPY --from=caddy /usr/bin/caddy /usr/bin/caddy
WORKDIR /app
RUN pip install --no-cache-dir fastapi "uvicorn[standard]" pydantic "mcp>=2.1,<3"

COPY vault_api ./vault_api
COPY web ./web
COPY docs ./docs
COPY mcp_server ./mcp_server
COPY deploy/Caddyfile /etc/caddy/Caddyfile
COPY deploy/fly/start.sh /start.sh

# Two unix users stand in for the two containers of docker-compose: the MCP user
# cannot read the vault directory.
RUN groupadd --system maskbox \
 && useradd --system --no-create-home -g maskbox vault \
 && useradd --system --no-create-home -g maskbox mcp \
 && chmod +x /start.sh

ENV MASKBOX_SITE_ADDRESS=":8080" \
    MASKBOX_VAULT_UPSTREAM="127.0.0.1:8000" \
    MASKBOX_MCP_UPSTREAM="127.0.0.1:8001"
EXPOSE 8080
CMD ["/start.sh"]
