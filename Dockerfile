# syntax=docker/dockerfile:1
FROM python:3.13-slim@sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534 AS builder

ARG INSTALL_DEEP=0

ENV VIRTUAL_ENV=/opt/venv
RUN python -m venv "$VIRTUAL_ENV"
ENV PATH="$VIRTUAL_ENV/bin:$PATH"

WORKDIR /build
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY ci/requirements ./ci/requirements
COPY src ./src

# Exact versions with their hashes: a package that somebody replaced is refused.
RUN pip install --no-cache-dir --require-hashes -r ci/requirements/runtime.txt
RUN if [ "$INSTALL_DEEP" = "1" ]; then pip install --no-cache-dir "sentence-transformers>=2.2.0" "torch>=2.0.0"; fi
# The tools that build LogLens stay out of the image.
RUN python -m venv /opt/build && /opt/build/bin/pip install --no-cache-dir --require-hashes -r ci/requirements/release.txt && \
    /opt/build/bin/python -m build --wheel --no-isolation --outdir /dist && \
    pip install --no-cache-dir --no-deps /dist/*.whl && pip uninstall -y pip


FROM python:3.13-slim@sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534 AS runtime

LABEL org.opencontainers.image.title="LogLens AI" \
      org.opencontainers.image.description="AI log analyzer: anomaly detection and root cause analysis for Docker, Kubernetes, nginx and application logs. Self-hosted, works offline, no cloud." \
      org.opencontainers.image.url="https://loglensai.com" \
      org.opencontainers.image.source="https://github.com/LoglensAI/LogLens-AI" \
      org.opencontainers.image.documentation="https://loglensai.com/docs" \
      org.opencontainers.image.licenses="LicenseRef-PolyForm-Shield-1.0.0" \
      org.opencontainers.image.vendor="LogLens AI"

ENV VIRTUAL_ENV=/opt/venv \
    PATH="/opt/venv/bin:$PATH" \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    LOGLENS_IN_DOCKER=1 \
    LOGLENS_STATE_DIR=/data/state \
    XDG_CACHE_HOME=/data/.cache

COPY --from=builder /opt/venv /opt/venv

RUN useradd --create-home --uid 1000 loglens && \
    mkdir -p /data && chown -R loglens:loglens /data

USER loglens
WORKDIR /data
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --retries=2 \
    CMD ["loglens", "version"]

ENTRYPOINT ["loglens"]
CMD ["--help"]