FROM golang:1.25-bookworm AS contract-check

LABEL org.opencontainers.image.title="CycloSec Schema Contract Check"
LABEL org.opencontainers.image.description="Validates generated CycloSec schema bindings and shared validation contracts"

ENV GOCACHE=/tmp/cyclosec-schema-go-cache

WORKDIR /schema

COPY . .

RUN go generate ./... \
    && go run ./cmd/schemac --check \
    && go test ./...

CMD ["sh", "-c", "go generate ./... && go run ./cmd/schemac --check && go test ./..."]
