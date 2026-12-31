FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir "mcp>=2.1,<3"

COPY mcp_server ./mcp_server

EXPOSE 8001
CMD ["python", "mcp_server/server.py", "--transport", "streamable-http", "--host", "0.0.0.0", "--port", "8001"]
