# syntax=docker/dockerfile:1
FROM golang:1.24-bookworm AS build
WORKDIR /src
COPY go.mod ./
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/server ./cmd/server && \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/aipd ./cmd/aipd && \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/aip ./cmd/aip && \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/token-socket ./cmd/token-socket
FROM gcr.io/distroless/static-debian12:nonroot
WORKDIR /app
# aip is the CLI (docs + `aip health`); docker-compose.yml uses it as
# the api service's healthcheck because distroless has no shell/curl.
# token-socket is the Omnigent credential-broker socket server
# (docs/omnigent-slice.md): run it as a second service with
# entrypoint /app/token-socket, next to the Omnigent server — never
# inside a sandbox.
COPY --from=build /out/server /out/aipd /out/aip /out/token-socket /app/
COPY openapi.yaml /app/openapi.yaml
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/app/server"]
