# airlock-cp image. Build context: repository root.
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
ARG COMMIT=unknown
RUN CGO_ENABLED=0 go build -trimpath \
      -ldflags "-s -w -X github.com/michaelwinser/airlock/internal/shared/buildinfo.Version=${VERSION} -X github.com/michaelwinser/airlock/internal/shared/buildinfo.Commit=${COMMIT}" \
      -o /airlock-cp ./cmd/airlock-cp

FROM alpine:3.22
RUN apk upgrade --no-cache && adduser -D -u 1000 airlock
USER airlock
COPY --from=build /airlock-cp /usr/local/bin/airlock-cp
EXPOSE 8444
# The health check runs inside the container, against loopback: TLS is
# not verified there (the certificate is for the service's names).
HEALTHCHECK --interval=3s --timeout=3s --start-period=5s --retries=20 \
  CMD wget -q --no-check-certificate -O /dev/null https://127.0.0.1:8444/readyz || exit 1
ENTRYPOINT ["airlock-cp"]
