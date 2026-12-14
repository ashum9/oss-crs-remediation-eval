FROM python:3.12-slim

# Built by `oss-crs` with build context `mcp/verify_mcp/` (`oss_crs/src/config/mcp.py`).
# `server.py` runs 100% standalone using only the Python standard library — zero external
# Python packages or parent-directory COPY paths required.
RUN apt-get update && apt-get install -y --no-install-recommends \
    cbmc \
    clang \
    git \
    lldb \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/verify_mcp
COPY server.py /opt/verify_mcp/server.py

EXPOSE 3102
HEALTHCHECK --interval=15s --timeout=3s --retries=3 \
    CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:3102/health', timeout=2)"

CMD ["python3", "/opt/verify_mcp/server.py", "--host", "0.0.0.0", "--port", "3102"]
