FROM golang:1.25-bookworm AS contract-check-build

LABEL org.opencontainers.image.title="CycloSec Schema Contract Check"
LABEL org.opencontainers.image.description="Validates generated CycloSec schema bindings and shared validation contracts"

ENV GOCACHE=/tmp/cyclosec-schema-go-cache
ENV VIRTUAL_ENV=/opt/cyclosec-schema-venv
ENV PATH="${VIRTUAL_ENV}/bin:${PATH}"

WORKDIR /schema

COPY . .

RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 python3-venv \
    && rm -rf /var/lib/apt/lists/* \
    && python3 -m venv "${VIRTUAL_ENV}" \
    && pip install --no-cache-dir './python[test]'

RUN go run ./cmd/schemac --check \
    && go test ./... \
    && python scripts/register_schemas.py --format JSON --dry-run \
    && python scripts/register_schemas.py --format AVRO --dry-run \
    && PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=python pytest -q -p no:cacheprovider python/tests

CMD ["sh", "-c", "go run ./cmd/schemac --check && go test ./... && python scripts/register_schemas.py --format JSON --dry-run && python scripts/register_schemas.py --format AVRO --dry-run && PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=python pytest -q -p no:cacheprovider python/tests"]

FROM contract-check-build AS contract-check

FROM python:3.12-alpine AS registry-init

WORKDIR /contracts

COPY generated ./generated
COPY scripts/register_schemas.py ./scripts/register_schemas.py

ENTRYPOINT ["python", "/contracts/scripts/register_schemas.py"]
