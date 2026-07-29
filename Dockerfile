FROM golang:1.25-bookworm AS contract-check-build

LABEL org.opencontainers.image.title="CycloSec Schema Contract Check"
LABEL org.opencontainers.image.description="Validates generated CycloSec schema bindings and shared validation contracts"

ENV GOCACHE=/tmp/cyclosec-schema-go-cache

WORKDIR /schema

COPY . .

RUN go generate ./... \
    && go run ./cmd/schemac --check \
    && go test ./...

CMD ["sh", "-c", "go generate ./... && go run ./cmd/schemac --check && go test ./..."]

FROM python:3.12-alpine AS registry-init

WORKDIR /contracts

COPY generated ./generated
COPY scripts/register_schemas.py ./scripts/register_schemas.py

ENTRYPOINT ["python", "/contracts/scripts/register_schemas.py"]

FROM contract-check-build AS contract-check
