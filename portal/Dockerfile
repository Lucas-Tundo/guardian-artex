# syntax=docker/dockerfile:1
# Portal guardIAn. The build context is the repository root
# (the binary imports integrations/guardian). The image only ships the
# portal binary — the engine stays on the private compose network.

FROM golang:1.26.12-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/guardian-portal ./portal/cmd/guardian-portal

FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --home /var/lib/guardian --shell /usr/sbin/nologin guardian \
 && mkdir -p /var/lib/guardian \
 && chown guardian:guardian /var/lib/guardian
COPY portal/deploy/entrypoint.sh /entrypoint.sh
RUN chmod 755 /entrypoint.sh
COPY --from=build /out/guardian-portal /usr/local/bin/guardian-portal
EXPOSE 8790
ENV GUARDIAN_BIND=0.0.0.0:8790 \
    GUARDIAN_DB=/var/lib/guardian/portal.db
ENTRYPOINT ["/entrypoint.sh"]
HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8790/api/saude || exit 1
