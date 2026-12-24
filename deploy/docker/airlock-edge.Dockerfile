# airlock-edge image. Build context: repository root.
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
 && mkdir -p /var/log/airlock /var/lib/airlock/spool && chown airlock /var/log/airlock /var/lib/airlock /var/lib/airlock/spool
USER airlock
COPY --from=build /airlock-edge /usr/local/bin/airlock-edge
EXPOSE 8443 9090
HEALTHCHECK --interval=3s --timeout=3s --start-period=3s --retries=20 \
  CMD wget -q -O /dev/null http://127.0.0.1:9090/readyz || exit 1
ENTRYPOINT ["airlock-edge"]
