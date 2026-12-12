# Build stage
FROM golang:1.27.5-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS builder

WORKDIR /src

# Module files first so the dependency layer stays cached across source edits.
COPY go.mod go.sum ./
RUN go mod download && go mod verify

COPY config.go connectors.go demo.go main.go sources.go ./
COPY cmd/attn-send/main.go ./cmd/attn-send/
# .dockerignore limits internal to Go source and embedded web assets.
COPY internal/ ./internal/

# Templates, static files and tz data are embedded; both binaries are static.
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-w -s" -o /out/server . \
 && CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-w -s" -o /out/attn-send ./cmd/attn-send \
 && mkdir -p /out/data

# Runtime stage: static distroless image (CA certs included, no shell).
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5

WORKDIR /app

COPY --from=builder /out/server /app/server
# Shipped for installing on the host: docker cp <container>:/app/attn-send .
COPY --from=builder /out/attn-send /app/attn-send

# SQLite and its daily backup live here. The directory is owned by the
# nonroot user (65532) so a fresh named volume mounted on it, such as Coolify
# persistent storage, inherits that owner and stays writable.
COPY --from=builder --chown=65532:65532 /out/data /data
ENV ATTN_DATA_DIR=/data

USER nonroot:nonroot

# 8080: internal listener (/in/*, /v1/household, /health)
# 8081: owner listener (inbox UI), for localhost or an HTTPS proxy
EXPOSE 8080 8081

# Exec form: distroless has no shell, curl or wget. The binary probes /health
# itself.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["/app/server", "-health"]

CMD ["/app/server"]
