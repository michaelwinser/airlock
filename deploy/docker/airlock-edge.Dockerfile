# airlock-edge image. Build context: repository root.
# ENGINE_IMAGE is the pinned engine (third_party/engine/VERSION): the edge
# carries its CLI, unmodified, to check and reload the engine's
# configuration (ADR-0015).
ARG ENGINE_IMAGE
FROM ${ENGINE_IMAGE} AS engine

FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
ARG COMMIT=unknown
RUN CGO_ENABLED=0 go build -trimpath \
      -ldflags "-s -w -X github.com/michaelwinser/airlock/internal/shared/buildinfo.Version=${VERSION} -X github.com/michaelwinser/airlock/internal/shared/buildinfo.Commit=${COMMIT}" \
      -o /airlock-edge ./cmd/airlock-edge

FROM alpine:3.22
RUN apk upgrade --no-cache && adduser -D -u 1000 airlock \
 && mkdir -p /var/log/airlock /var/lib/airlock/spool /run/engine \
 && chown airlock /var/log/airlock /var/lib/airlock /var/lib/airlock/spool /run/engine && chmod 700 /run/engine
COPY --from=engine /usr/local/bin/proxy /usr/local/bin/proxy
COPY third_party/engine/NOTICE third_party/engine/LICENSE /usr/share/licenses/git-pkgs-proxy/
USER airlock
COPY --from=build /airlock-edge /usr/local/bin/airlock-edge
EXPOSE 8443 9090
HEALTHCHECK --interval=3s --timeout=3s --start-period=3s --retries=20 \
  CMD wget -q -O /dev/null http://127.0.0.1:9090/readyz || exit 1
ENTRYPOINT ["airlock-edge"]
