# Fixture registry image for the compose stack and CI (test infrastructure
# only; never deployed). Build context: repository root.
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /fixtureregistry ./test/fixtureregistry/cmd/fixtureregistry

FROM alpine:3.22
RUN adduser -D -u 1000 fixture
USER fixture
COPY --from=build /fixtureregistry /usr/local/bin/fixtureregistry
EXPOSE 8081
ENTRYPOINT ["fixtureregistry"]
