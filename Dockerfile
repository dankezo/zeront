# Zeront MCP server container.
# Used by directory builders (Glama) to run the server for listing checks.
# The server is pure Python 3 standard library - no pip installs - and it
# starts with no secrets set: data tools fetch the public Zeront feed at
# call time, scan tools call the public gateway.
FROM python:3.12-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY mcp/server.py /app/mcp/server.py
CMD ["python3", "/app/mcp/server.py"]
