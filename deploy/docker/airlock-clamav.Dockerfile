# airlock-clamav image. Build context: repository root.
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
ARG COMMIT=unknown
RUN CGO_ENABLED=0 go build -trimpath \
      -ldflags "-s -w -X github.com/michaelwinser/airlock/internal/shared/buildinfo.Version=${VERSION} -X github.com/michaelwinser/airlock/internal/shared/buildinfo.Commit=${COMMIT}" \
      -o /airlock-clamav ./cmd/airlock-clamav

FROM alpine:3.22
RUN apk upgrade --no-cache && adduser -D -u 1000 airlock
USER airlock
COPY --from=build /airlock-clamav /usr/local/bin/airlock-clamav
EXPOSE 8080
HEALTHCHECK --interval=5s --timeout=6s --start-period=5s --retries=20 \
  CMD wget -q -O /dev/null http://127.0.0.1:8080/healthz || exit 1
ENTRYPOINT ["airlock-clamav"]
