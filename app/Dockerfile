# syntax=docker/dockerfile:1

FROM golang:1.26-alpine AS builder

WORKDIR /src

COPY go.mod ./
RUN go mod download

COPY main.go main_test.go ./

ARG VERSION=dev
ARG COMMIT=none
ARG BUILD_DATE=unknown

# Build a static, symbol-stripped binary with reproducible paths (-trimpath).
RUN CGO_ENABLED=0 GOOS=linux go build \
    -trimpath \
    -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.buildDate=${BUILD_DATE}" \
    -o /out/app .

# Distroless nonroot image eliminates shells, package managers, and root privileges.
FROM gcr.io/distroless/static-debian12:nonroot

ARG VERSION=dev
ARG COMMIT=none
ARG BUILD_DATE=unknown

LABEL org.opencontainers.image.title="devsecops-demo" \
      org.opencontainers.image.description="Hardened Zero-Trust Go reference workload" \
      org.opencontainers.image.source="https://github.com/hossein8360/devsecops-pipeline-kit" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${COMMIT}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=builder --chown=65532:65532 /out/app /app

USER 65532:65532

EXPOSE 8080

ENTRYPOINT ["/app"]
