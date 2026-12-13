FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Install Node.js 20 LTS (node/npm/npx) and curl/ca-certificates for MCP server & npm sandboxing
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl ca-certificates gnupg \
    && mkdir -p /etc/apt/keyrings \
    && curl -fsSL https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key | gpg --dearmor -o /etc/apt/keyrings/nodesource.gpg \
    && echo "deb [signed-by=/etc/apt/keyrings/nodesource.gpg] https://deb.nodesource.com/node_20.x nodistro main" > /etc/apt/sources.list.d/nodesource.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends nodejs \
    && rm -rf /var/lib/apt/lists/*

# Install uv / uvx globally so stdio MCP servers launched via uvx work in the sandbox
COPY --from=ghcr.io/astral-sh/uv:latest /uv /uvx /usr/local/bin/

COPY pyproject.toml README.md ./
COPY polygraph_mcp ./polygraph_mcp
COPY update_gate ./update_gate
COPY demo_suite ./demo_suite

RUN pip install . \
    && useradd --create-home --uid 10001 polygraph \
    && chown -R polygraph:polygraph /app
USER polygraph

EXPOSE 8000 8001

# Public hosts inject $PORT; default to 8000 for local/compose runs.
CMD ["sh", "-c", "exec uvicorn polygraph_mcp.api:app --host 0.0.0.0 --port ${PORT:-8000}"]
