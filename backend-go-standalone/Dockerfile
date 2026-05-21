# syntax=docker/dockerfile:1
FROM golang:1.22-alpine AS build
WORKDIR /app
COPY go.mod ./
COPY cmd ./cmd
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/domain-dns-api ./cmd/domain-dns-api

FROM alpine:3.22
RUN adduser -D -H -s /sbin/nologin appuser
USER appuser
COPY --from=build /out/domain-dns-api /usr/local/bin/domain-dns-api
EXPOSE 8080
ENV ADDR=:8080
ENV DNS_SERVERS=180.131.144.144,180.131.145.145
ENV MAX_BULK_DOMAINS=0
CMD ["/usr/local/bin/domain-dns-api"]
