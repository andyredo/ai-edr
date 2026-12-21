# Build context: repository root (docker compose -f deploy/docker-compose.yml build)
FROM golang:1.24-alpine AS build
WORKDIR /src
COPY server/go.mod server/go.sum ./
RUN go mod download
COPY server/ ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/edr-server ./cmd/edr-server

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/edr-server /usr/local/bin/edr-server
VOLUME /data
EXPOSE 8443 8080
ENTRYPOINT ["/usr/local/bin/edr-server"]
CMD ["serve", "-config", "/etc/edr/config.yaml"]
