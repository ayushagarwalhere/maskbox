FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir fastapi "uvicorn[standard]" pydantic

COPY vault_api ./vault_api
COPY web ./web

EXPOSE 8000
CMD ["uvicorn", "vault_api.main:app", "--host", "0.0.0.0", "--port", "8000"]
