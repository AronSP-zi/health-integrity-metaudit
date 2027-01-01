FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    HOME=/home/auditor

# Dependencias mínimas de runtime para OpenCV headless y PyMuPDF
RUN apt-get update \
    && apt-get install -y --no-install-recommends libglib2.0-0 libgl1 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 auditor \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin auditor

WORKDIR /app

COPY pyproject.toml README.md LICENSE CITATION.cff .zenodo.json requirements.txt ./
COPY src/ ./src/

RUN python -m pip install --upgrade pip \
    && python -m pip install --no-cache-dir . \
    && mkdir -p /input /output \
    && chown -R auditor:auditor /app /input /output

USER auditor

ENTRYPOINT ["health-audit"]
CMD ["--help"]
