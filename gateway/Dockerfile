# mcp-gate — OAuth 2.1 gate + MCP proxy. No secret (opaque tokens stored as hashes in /data/gate.db) -> non-root.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app
COPY requirements.txt ./
RUN pip install -r requirements.txt
COPY --chown=1000:1000 mcp_gate/ /app/mcp_gate/
COPY --chown=1000:1000 servers.example.yml /app/servers.yml
RUN mkdir -p /data && chown 1000:1000 /data
USER 1000:1000
EXPOSE 8080
CMD ["uvicorn", "mcp_gate.gate:create_app", "--factory", "--host", "0.0.0.0", "--port", "8080", \
     "--no-server-header"]
