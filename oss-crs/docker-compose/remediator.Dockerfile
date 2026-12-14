FROM python:3.12-slim

ARG crs_version=0.2.0
LABEL org.opencontainers.image.title="crs-verified-remediator"
LABEL org.opencontainers.image.version="${crs_version}"

# Includes curl (required by /opt/libCRS/install.sh) plus clang, lldb, and cbmc
# for local Stage-0..4 verification inside the container.
RUN apt-get update && apt-get install -y --no-install-recommends \
    bash \
    ca-certificates \
    cbmc \
    clang \
    curl \
    git \
    lldb \
    patch \
    rsync \
    && rm -rf /var/lib/apt/lists/*

# Install framework-supplied libCRS build context during `oss-crs prepare`
COPY --from=libcrs . /opt/libCRS
RUN /opt/libCRS/install.sh

# Build context is the repository root (matching `oss_crs/src/crs.py` CRS_YAML_PATH="oss-crs/crs.yaml")
WORKDIR /opt/remediator
COPY pyproject.toml /opt/remediator/pyproject.toml
COPY src/ /opt/remediator/src/
RUN pip install --no-cache-dir pydantic PyYAML \
    && pip install --no-cache-dir --no-deps -e /opt/remediator

COPY oss-crs/docker-compose/run-remediator.sh /usr/local/bin/run-remediator.sh
RUN chmod +x /usr/local/bin/run-remediator.sh

ENTRYPOINT ["/usr/local/bin/run-remediator.sh"]
